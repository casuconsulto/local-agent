// phase 2b slice 3 integration proof: real agent binary + software
// authenticator + fake relay + approve page logic headless.
//
// LABELS, honestly: the authenticator is a generated ES256 keypair in
// this process constructing real webauthn byte shapes (attestation fmt
// none, assertions with origin https://approve.casuconsulto.click,
// rpIdHash of approve.casuconsulto.click, UP+UV flags, advancing sign
// counts). it is NOT a phone passkey ceremony: no secure enclave, no
// biometric, no platform credential manager. the relay is a local fake
// implementing the documented contract (relay.go + casu-mcp relay.py
// page routes); it is NOT the prod relay and proves nothing about the
// box .env relay key. the approve page logic is the real assets/app.js
// imported under a minimal DOM shim with navigator.credentials stubbed
// to the software authenticator; it is NOT a prod deploy proof and NOT
// a browser. what it does prove: the three codebases' wire shapes agree
// end to end through the real binary's MCP + admin + relay-client
// surfaces, enrollment fingerprint confirmation included, and replay /
// tamper / denial / revoke behave through that same path.
//
// usage: node integration/phase2b-proof.mjs [--bin path] [--approve-dir path] [--keep]
//   --bin          prebuilt linux local-agent binary (default: go build)
//   --approve-dir  approve page repo (default: ../../vercel-apps/approve)
// takes ~80s: proposals obey the real 20s minimum gap, no clock tricks.
import { spawn, execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign } from "node:crypto";
import { createServer } from "node:http";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, "..");
const args = process.argv.slice(2);
const opt = (name, dflt) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : dflt;
};
const approveDir = resolve(opt("--approve-dir", join(repo, "..", "vercel-apps", "approve")));
const keep = args.includes("--keep");

let pass = 0, fail = 0;
function check(name, cond, detail = "") {
  if (cond) { pass++; console.log(`ok   ${name}`); }
  else { fail++; console.log(`FAIL ${name}${detail ? " -- " + detail : ""}`); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(label, fn, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    last = await fn();
    if (last) return last;
    await sleep(200);
  }
  throw new Error("timed out waiting for " + label);
}
const b64url = (buf) => Buffer.from(buf).toString("base64url");
const sha256 = (buf) => createHash("sha256").update(buf).digest();

// ---------- software authenticator (ES256, fmt none) ----------
function cborHead(major, n) {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  if (n < 65536) { const b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(n, 1); return b; }
  const b = Buffer.alloc(5); b[0] = (major << 5) | 26; b.writeUInt32BE(n, 1); return b;
}
function cbor(v) {
  if (typeof v === "number") return v >= 0 ? cborHead(0, v) : cborHead(1, -1 - v);
  if (Buffer.isBuffer(v)) return Buffer.concat([cborHead(2, v.length), v]);
  if (typeof v === "string") { const s = Buffer.from(v, "utf8"); return Buffer.concat([cborHead(3, s.length), s]); }
  if (Array.isArray(v)) return Buffer.concat([cborHead(4, v.length), ...v.map(cbor)]);
  if (v instanceof Map) {
    const entries = [...v.entries()].map(([k, val]) => [cbor(k), cbor(val)]);
    entries.sort((a, b) => Buffer.compare(a[0], b[0]));
    return Buffer.concat([cborHead(5, entries.length), ...entries.flat()]);
  }
  throw new Error("cbor: unsupported " + typeof v);
}

const RP_ID = "approve.casuconsulto.click";
const ORIGIN = "https://approve.casuconsulto.click";
class SoftwareAuthenticator {
  constructor() {
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.priv = privateKey;
    const jwk = publicKey.export({ format: "jwk" });
    this.x = Buffer.from(jwk.x, "base64url");
    this.y = Buffer.from(jwk.y, "base64url");
    this.credID = randomBytes(32);
    this.signCount = 0;
    this.ceremonies = [];
  }
  authData(flags, attested) {
    const parts = [sha256(Buffer.from(RP_ID)), Buffer.from([flags])];
    const count = Buffer.alloc(4);
    count.writeUInt32BE(this.signCount);
    parts.push(count);
    if (attested) {
      const len = Buffer.alloc(2);
      len.writeUInt16BE(this.credID.length);
      const cose = new Map([[1, 2], [3, -7], [-1, 1], [-2, this.x], [-3, this.y]]);
      parts.push(Buffer.alloc(16), len, this.credID, cbor(cose));
    }
    return Buffer.concat(parts);
  }
  clientData(type, challenge) {
    return Buffer.from(JSON.stringify({
      type, challenge: b64url(challenge), origin: ORIGIN, crossOrigin: false,
    }), "utf8");
  }
  // navigator.credentials.create stub: attestation fmt none, UP+UV+AT.
  create(publicKey) {
    if (publicKey.rp.id !== RP_ID) throw new Error("create rp.id " + publicKey.rp.id);
    if (publicKey.userVerification !== undefined && publicKey.authenticatorSelection?.userVerification !== "required") {
      throw new Error("create without userVerification required");
    }
    this.ceremonies.push("create");
    const authData = this.authData(0x01 | 0x04 | 0x40, true);
    const cd = this.clientData("webauthn.create", Buffer.from(publicKey.challenge));
    const attObj = cbor(new Map([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]));
    return {
      rawId: this.credID,
      response: { attestationObject: attObj, clientDataJSON: cd },
    };
  }
  // navigator.credentials.get stub: assertion, UP+UV, advancing count.
  get(publicKey) {
    if (publicKey.rpId !== RP_ID) throw new Error("get rpId " + publicKey.rpId);
    if (publicKey.userVerification !== "required") throw new Error("get without UV required");
    this.ceremonies.push("get");
    return this.assertion(Buffer.from(publicKey.challenge));
  }
  assertion(challenge) {
    this.signCount++;
    const authData = this.authData(0x01 | 0x04, false);
    const cd = this.clientData("webauthn.get", challenge);
    const sig = cryptoSign("sha256", Buffer.concat([authData, sha256(cd)]),
      { key: this.priv, dsaEncoding: "der" });
    return {
      rawId: this.credID,
      response: { authenticatorData: authData, clientDataJSON: cd, signature: sig },
    };
  }
  assertionJSON(challenge) {
    const a = this.assertion(challenge);
    return {
      credential_id: b64url(a.rawId),
      authenticator_data: b64url(a.response.authenticatorData),
      client_data_json: b64url(a.response.clientDataJSON),
      signature: b64url(a.response.signature),
    };
  }
}
const authenticator = new SoftwareAuthenticator();

// ---------- fake relay (documented contract, both route sets) ----------
function makeFakeRelay(relayKey) {
  const proposals = new Map(), enrollments = new Map();
  const revocations = [], pagePosts = [];
  let authFailures = 0, revSeq = 0;
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    const path = url.pathname.replace("/local-agent/relay/v1", "");
    const parts = path.split("/").filter(Boolean);
    const send = (code, obj) => {
      res.writeHead(code, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify(obj));
    };
    let body = null;
    if (req.method === "POST") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      try { body = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { return send(400, { ok: false }); }
    }
    const agentRoute = parts[0] !== "page";
    if (agentRoute && req.headers.authorization !== "Bearer " + relayKey) {
      authFailures++;
      return send(401, { ok: false, error: "unauthorized" });
    }
    // agent routes
    if (req.method === "POST" && path === "/proposals") {
      const ex = proposals.get(body.request_id);
      proposals.set(body.request_id, { payload: body, response: ex?.response ?? null });
      return send(200, { ok: true });
    }
    if (req.method === "POST" && path === "/enrollments") {
      const ex = enrollments.get(body.enrollment_id);
      enrollments.set(body.enrollment_id, { payload: body, response: ex?.response ?? null });
      return send(200, { ok: true });
    }
    if ((parts[0] === "proposals" || parts[0] === "enrollments") && parts[2] === "response") {
      const store = parts[0] === "proposals" ? proposals : enrollments;
      const entry = store.get(parts[1]);
      if (req.method === "DELETE") { if (entry) entry.response = null; return send(200, { ok: true }); }
      if (!entry || !entry.response) return send(404, { ok: false });
      return send(200, entry.response);
    }
    if (req.method === "GET" && path === "/revocations") {
      const node = url.searchParams.get("node_id");
      return send(200, { revocations: revocations.filter((r) => r.node_id === node).map((r) => ({ id: r.id, message: r.message })) });
    }
    if (req.method === "DELETE" && parts[0] === "revocations") {
      const i = revocations.findIndex((r) => r.id === parts[1]);
      if (i >= 0) revocations.splice(i, 1);
      return send(200, { ok: true });
    }
    // page routes (mirror casu-mcp relay.py semantics)
    if (req.method === "GET" && parts[0] === "page" && parts[1] === "proposals") {
      const entry = proposals.get(parts[2]);
      if (!entry) return send(404, { ok: false });
      return send(200, { ...entry.payload, answered: entry.response !== null });
    }
    if (req.method === "POST" && parts[0] === "page" && parts[1] === "proposals" && parts[3] === "response") {
      const entry = proposals.get(parts[2]);
      if (!entry) return send(404, { ok: false });
      if (!["approval", "denial"].includes(body.kind)) return send(400, { ok: false });
      body.request_id = parts[2];
      entry.response = body;
      pagePosts.push(structuredClone(body));
      return send(200, { ok: true });
    }
    if (req.method === "GET" && parts[0] === "page" && parts[1] === "enrollments" && parts[2] === "by-code") {
      for (const entry of enrollments.values()) {
        if (entry.payload.code_hash === parts[3]) return send(200, { ...entry.payload, answered: entry.response !== null });
      }
      return send(404, { ok: false });
    }
    if (req.method === "GET" && parts[0] === "page" && parts[1] === "enrollments") {
      const entry = enrollments.get(parts[2]);
      if (!entry) return send(404, { ok: false });
      return send(200, { ...entry.payload, answered: entry.response !== null });
    }
    if (req.method === "POST" && parts[0] === "page" && parts[1] === "enrollments" && parts[3] === "response") {
      const entry = enrollments.get(parts[2]);
      if (!entry) return send(404, { ok: false });
      if (body.kind !== "enrollment") return send(400, { ok: false });
      body.enrollment_id = parts[2];
      entry.response = body;
      pagePosts.push(structuredClone(body));
      return send(200, { ok: true });
    }
    if (req.method === "POST" && path === "/page/revocations") {
      if (body.message?.kind !== "revoke_all") return send(400, { ok: false });
      body.message.node_id = body.node_id;
      revocations.push({ id: "rev-" + (++revSeq), node_id: body.node_id, message: body.message });
      pagePosts.push(structuredClone(body.message));
      return send(200, { ok: true });
    }
    return send(404, { ok: false, error: "no route " + req.method + " " + path });
  });
  return { server, proposals, enrollments, revocations, pagePosts, get authFailures() { return authFailures; } };
}

// ---------- DOM shim for the real approve page ----------
let elements = new Map();
class El {
  constructor() {
    this.innerHTML = ""; this.value = ""; this.hidden = false;
    this.disabled = false; this.textContent = ""; this.checked = true;
    this.dataset = {}; this.handlers = {};
    this.classList = { _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); }, contains(c) { return this._s.has(c); } };
  }
  addEventListener(ev, fn) { (this.handlers[ev] ||= []).push(fn); }
  querySelector(sel) { return el(sel); }
  querySelectorAll() { return []; }
  async click() { for (const fn of this.handlers.click || []) await fn(); }
  scrollIntoView() {}
}
const el = (sel) => { if (!elements.has(sel)) elements.set(sel, new El()); return elements.get(sel); };
let phaseSeq = 0;
async function loadPage(search, fakeBase) {
  elements = new Map();
  const realFetch = globalThis.fetch;
  globalThis.document = {
    querySelector: (sel) => el(sel),
    querySelectorAll: () => [],
    // deck.js home surface (card bus) registers visibilitychange;
    // the shim never fires it, home render just must not throw.
    addEventListener: () => {},
    hidden: false,
  };
  globalThis.location = { search };
  globalThis.localStorage = { _m: {}, getItem(k) { return this._m[k] ?? null; }, setItem(k, v) { this._m[k] = v; } };
  globalThis.window = globalThis;
  globalThis.matchMedia = () => ({ matches: false, addEventListener() {} });
  globalThis.PublicKeyCredential = function () {};
  Object.defineProperty(globalThis, "navigator", {
    value: {
      userAgent: "phase2b-proof", platform: "node", maxTouchPoints: 0,
      credentials: {
        create: async ({ publicKey }) => authenticator.create(publicKey),
        get: async ({ publicKey }) => authenticator.get(publicKey),
      },
    },
    configurable: true,
  });
  globalThis.fetch = (url, options) => {
    const u = String(url).replace("https://mcp.casuconsulto.click", fakeBase);
    return realFetch(u, options);
  };
  const appUrl = pathToFileURL(join(approveDir, "assets", "app.js")).href + "?phase=" + (++phaseSeq);
  await import(appUrl);
  return el;
}

// ---------- main ----------
const tmp = mkdtempSync(join(tmpdir(), "phase2b-proof-"));
const configDir = join(tmp, "config");
const home = join(tmp, "home");
const downloads = join(home, "Downloads");
const scratch = join(downloads, "la-drill");
mkdirSync(configDir, { recursive: true });
mkdirSync(scratch, { recursive: true });
writeFileSync(join(scratch, "junk.txt"), "junk to delete\n");
writeFileSync(join(downloads, "other.txt"), "outside the grant, must survive\n");
const configPath = join(configDir, "config.json");
const NODE = "proof-node";

let agentProc = null, relay = null;
try {
  console.log("phase 2b slice 3 integration proof");
  console.log("labels: software authenticator (not a phone passkey), fake local relay");
  console.log("        (not prod relay), approve app.js under DOM shim (not prod page,");
  console.log("        not a browser). real agent binary, real MCP/admin/relay-client paths.");
  check("approve page repo present", existsSync(join(approveDir, "assets", "app.js")), approveDir);

  // build + configure the real binary
  let bin = opt("--bin", "");
  if (!bin) {
    bin = join(tmp, "local-agent");
    const goBin = process.env.GO ||
      (existsSync(join(process.env.HOME || "", "workspace", "toolchains", "go1.27.5", "bin", "go"))
        ? join(process.env.HOME, "workspace", "toolchains", "go1.27.5", "bin", "go") : "go");
    execFileSync(goBin, ["build", "-o", bin, "."], { cwd: repo, stdio: "inherit" });
  }
  const version = execFileSync(bin, ["version"], { encoding: "utf8" }).trim();
  console.log("agent: " + version);

  const freePort = () => new Promise((res) => {
    const s = createServer();
    s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => res(p)); });
  });
  const agentPort = await freePort();
  const adminPort = await freePort();

  const genOut = execFileSync(bin, ["token", "generate", "--config", configPath,
    "--port", String(agentPort), "--node", NODE,
    "--profile-root", home, "--allow-root", downloads], { encoding: "utf8" });
  const token = genOut.match(/shown once[^\n]*\n(\S+)/)[1];

  // fake relay needs the relay key config ensure will generate; run
  // ensure against a placeholder port first, read our own temp config,
  // then start the fake on that port. (temp secret, never printed.)
  const relayPort = await freePort();
  const fakeBase = `http://127.0.0.1:${relayPort}`;
  execFileSync(bin, ["config", "ensure", "--config", configPath,
    "--profile-root", home, "--relay-base-url", fakeBase], { encoding: "utf8" });
  const cfg = JSON.parse(readFileSync(configPath, "utf8"));
  cfg.admin_port = adminPort;
  writeFileSync(configPath, JSON.stringify(cfg, null, 2));
  relay = makeFakeRelay(cfg.relay_key);
  await new Promise((res) => relay.server.listen(relayPort, "127.0.0.1", res));

  agentProc = spawn(bin, ["serve", "--config", configPath], { stdio: ["ignore", "pipe", "pipe"] });
  let agentLog = "";
  agentProc.stdout.on("data", (d) => { agentLog += d; });
  agentProc.stderr.on("data", (d) => { agentLog += d; });
  const healthz = () => fetch(`http://127.0.0.1:${agentPort}/healthz`).then((r) => r.json()).catch(() => null);
  const hz = await waitFor("agent healthz", async () => { const h = await healthz(); return h?.status === "ok" && h; });
  check("agent up, mode R", hz.mode === "R" && hz.node === NODE, JSON.stringify(hz));

  let rpcId = 0;
  async function mcp(method, params = {}) {
    const resp = await fetch(`http://127.0.0.1:${agentPort}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer " + token },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params }),
    });
    const body = await resp.json();
    if (body.error) throw new Error(method + ": " + body.error.message);
    return body.result;
  }
  const toolNames = async () => (await mcp("tools/list")).tools.map((t) => t.name);
  const callTool = (name, argsObj) => mcp("tools/call", { name, arguments: argsObj });
  const structured = (r) => r.structuredContent;

  const names0 = await toolNames();
  check("R mode: 14 tools, no write tools",
    names0.length === 14 && !names0.includes("file_delete") && names0.includes("grant_propose") && names0.includes("update_propose"),
    names0.join(","));

  // page render fixture check (canonical fixture vector, hard-delete):
  // injected into the fake relay mailbox, rendered by real app.js.
  const fx = JSON.parse(readFileSync(join(repo, "testdata", "canonical-fixtures.json"), "utf8"));
  const vec = fx.proposal_vectors.find((v) => v.name === "hard-delete-recursive-unicode-reason");
  relay.proposals.set("req-fixture", {
    response: null,
    payload: {
      request_id: "req-fixture", node_id: NODE,
      canonical_bytes: vec.canonical_bytes, canonical_hash: vec.canonical_sha256,
      nonce_b64url: vec.nonce_b64url, challenge_b64url: vec.challenge_b64url,
      expires_at: new Date(Date.now() + 5 * 60000).toISOString().replace(/\.\d+Z$/, "Z"),
      rp_id: RP_ID, origin: ORIGIN,
    },
  });
  // challenge in the fixture is derived for its own node_id; re-derive
  // for proof-node so the page cross-check passes like a real payload.
  {
    const { challengeInput, b64urlDecode, b64urlEncode } = await import(
      pathToFileURL(join(approveDir, "assets", "canonical.js")).href);
    const ch = sha256(challengeInput(vec.canonical_bytes, b64urlDecode(vec.nonce_b64url), NODE));
    relay.proposals.get("req-fixture").payload.challenge_b64url = b64urlEncode(ch);
  }
  let $ = await loadPage("?request=req-fixture", fakeBase);
  await waitFor("fixture render", () => $(" #proposal".trim()).innerHTML.includes("grant proposal"));
  const fixtureHTML = $("#proposal").innerHTML;
  check("page renders fixture proposal from canonical bytes",
    fixtureHTML.includes("destructive scope") && fixtureHTML.includes("hard delete") &&
    fixtureHTML.includes("dir_delete") && !fixtureHTML.includes("<all of it>") &&
    fixtureHTML.includes("&lt;all of it&gt;"),
    fixtureHTML.slice(0, 200));
  check("page cross-checks passed (no refusal banner)",
    !$("#status").innerHTML.includes("refusing to render"), $("#status").innerHTML);

  // --- enrollment ceremony: real cli + page logic + fake relay ---
  const enrollProc = spawn(bin, ["approve", "enroll", "--name", "iphone-proof", "--config", configPath],
    { stdio: ["pipe", "pipe", "pipe"] });
  let enrollOut = "";
  enrollProc.stdout.on("data", (d) => { enrollOut += d; });
  enrollProc.stderr.on("data", (d) => { enrollOut += d; });
  const enrollExit = new Promise((res) => enrollProc.on("exit", res));
  await waitFor("enrollment code from cli", () => /one-time code: (\S+)/.test(enrollOut));
  const code = enrollOut.match(/one-time code: (\S+)/)[1];
  const enrollId = enrollOut.match(/\?enroll=([A-Za-z0-9-]+)/)[1];
  check("cli opened ceremony with code + enroll url", !!code && !!enrollId);
  await waitFor("enrollment posted to fake relay", () => relay.enrollments.has(enrollId));
  const enrollPayload = relay.enrollments.get(enrollId).payload;
  check("relay enrollment payload carries code_hash, never the code",
    typeof enrollPayload.code_hash === "string" && !JSON.stringify(enrollPayload).includes(code.replace("-", "")));

  $ = await loadPage("?enroll=" + enrollId, fakeBase);
  await waitFor("enroll render", () => $("#enrollment").innerHTML.includes("enroll passkey"));
  $("#enroll-code").value = code;
  await $("#enroll-btn").click();
  check("page registered + test-signed (software authenticator)",
    $("#status").innerHTML.includes("registered and test-signed"), $("#status").innerHTML);
  await waitFor("cli fingerprint prompt", () => enrollOut.includes("credential fingerprint:"));
  const fingerprint = enrollOut.match(/credential fingerprint: (\S+)/)[1];
  check("cli shows fingerprint for local confirmation", fingerprint.length >= 8, fingerprint);
  enrollProc.stdin.write("yes\n");
  const enrollCode = await enrollExit;
  check("enrollment confirmed locally, key active",
    enrollCode === 0 && enrollOut.includes("enrolled and active"), enrollOut.slice(-300));
  const listOut = execFileSync(bin, ["approve", "list", "--config", configPath], { encoding: "utf8" });
  check("approve list shows active key", listOut.includes("iphone-proof") && listOut.includes("status=active"), listOut);

  // --- proposal 1: narrow D grant, approved through page logic ---
  let lastProposalAt = 0;
  async function propose(argsObj) {
    const gap = lastProposalAt + 20500 - Date.now();
    if (gap > 0) { console.log(`     (waiting ${(gap / 1000).toFixed(0)}s for proposal min-gap)`); await sleep(gap); }
    const r = await callTool("grant_propose", argsObj);
    if (!r.isError) lastProposalAt = Date.now();
    return r;
  }
  const statusOf = async (id) => structured(await callTool("grant_status", id ? { request_id: id } : {}));

  const p1 = structured(await propose({
    verbs: ["D"], paths: [scratch], tools: ["file_delete"], ttl_seconds: 600,
    reason: "slice 3 proof: delete junk in la-drill",
  }));
  check("proposal 1 pending with approval url", p1.status === "pending" && p1.approval_url.includes(p1.request_id), JSON.stringify(p1));
  await waitFor("proposal 1 in fake relay", () => relay.proposals.has(p1.request_id));
  check("agent declares path_normalization for page re-canonicalization",
    relay.proposals.get(p1.request_id).payload.path_normalization ===
      (process.platform === "win32" ? "windows" : "posix"),
    relay.proposals.get(p1.request_id).payload.path_normalization);
  const namesPending = await toolNames();
  check("proposal alone exposes no write tools", namesPending.length === 14 && !namesPending.includes("file_delete"));

  $ = await loadPage("?request=" + p1.request_id, fakeBase);
  await waitFor("proposal render", () => $("#proposal").innerHTML.includes("grant proposal"));
  const html1 = $("#proposal").innerHTML;
  check("page renders exact scope (D, scratch path, file_delete, reason)",
    html1.includes("destructive scope") && html1.includes(scratch) &&
    html1.includes("file_delete") && html1.includes("slice 3 proof"));
  await waitFor("signing summary", () => $("#signing-summary").innerHTML.includes("you are signing"));
  check("signing summary hash matches canonical hash",
    $("#signing-summary").innerHTML.includes(p1.canonical_hash.slice(0, 16)),
    $("#signing-summary").innerHTML);
  await $("#approve-btn").click();
  check("page signed + posted approval", $("#status").innerHTML.includes("signed and sent"), $("#status").innerHTML);
  const capturedApproval = relay.pagePosts.find((m) => m.kind === "approval" && m.request_id === p1.request_id);
  check("signed approval captured at relay", !!capturedApproval);

  const st1 = await waitFor("grant_status approved", async () => {
    const s = await statusOf(p1.request_id);
    return s.status === "approved" && s;
  });
  check("agent issued exactly the signed scope", !!st1.grant_id && st1.key_name === "iphone-proof", JSON.stringify(st1));
  const namesGrant = await toolNames();
  check("tools/list: file_delete only (no dir_delete/file_write)",
    namesGrant.includes("file_delete") && !namesGrant.includes("dir_delete") && !namesGrant.includes("file_write"),
    namesGrant.join(","));
  check("health mode R+grant", (await healthz()).mode === "R+grant");

  const del = await callTool("file_delete", { path: join(scratch, "junk.txt"), confirm: true, reason: "slice 3 proof delete" });
  check("delete inside grant works", !del.isError && !existsSync(join(scratch, "junk.txt")), JSON.stringify(del).slice(0, 200));
  const trashFiles = readdirSync(join(configDir, "trash"), { recursive: true }).map(String);
  check("deleted file landed in trash", trashFiles.some((f) => f.includes("junk")), trashFiles.join(","));
  const delOut = await callTool("file_delete", { path: join(downloads, "other.txt"), confirm: true, reason: "outside grant probe" });
  check("delete outside grant refuses, file survives",
    delOut.isError === true && existsSync(join(downloads, "other.txt")), JSON.stringify(delOut).slice(0, 200));

  // exact replay through admin submit (paste fallback, same verifier)
  const replayFile = join(tmp, "replay.json");
  writeFileSync(replayFile, JSON.stringify(capturedApproval));
  let replayRefused = false;
  try {
    execFileSync(bin, ["approve", "submit", "--file", replayFile, "--config", configPath], { encoding: "utf8" });
  } catch (e) {
    replayRefused = /refused|no pending/.test(String(e.stdout) + String(e.stderr));
  }
  check("exact replay of captured approval refuses (nonce burned)", replayRefused);
  check("grant still live after replay attempt", (await toolNames()).includes("file_delete"));

  // --- signed revoke-all through page home logic ---
  $ = await loadPage("", fakeBase);
  $("#home-node").value = NODE;
  await $("#home-revoke-btn").click();
  check("page signed revoke-all", $("#status").innerHTML.includes("revoke-all signed"), $("#status").innerHTML);
  await sleep(2600); // pollRelayOnce rate limit is the 2s poll interval
  await statusOf("");
  const namesAfterRevoke = await toolNames();
  check("revoke-all collected on grant_status cycle: tools vanish, mode R",
    namesAfterRevoke.length === 14 && !namesAfterRevoke.includes("file_delete") && (await healthz()).mode === "R",
    namesAfterRevoke.join(","));

  // --- proposal 2: replay captured approval into a fresh proposal ---
  const p2 = structured(await propose({
    verbs: ["D"], paths: [scratch], tools: ["file_delete"], ttl_seconds: 600,
    reason: "slice 3 proof: replay target",
  }));
  await waitFor("proposal 2 in fake relay", () => relay.proposals.has(p2.request_id));
  const replayResp = await fetch(`${fakeBase}/local-agent/relay/v1/page/proposals/${p2.request_id}/response`, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify(capturedApproval),
  });
  check("relay accepted replay post (mailbox, not authority)", replayResp.status === 200);
  const st2 = await waitFor("proposal 2 refused", async () => {
    const s = await statusOf(p2.request_id);
    return s.status === "refused" && s;
  });
  check("replayed approval against fresh proposal refuses, nonce burned", !!st2);
  check("no tools after replay refusal", (await toolNames()).length === 14);

  // --- proposal 3: scope edited after signing ---
  const p3 = structured(await propose({
    verbs: ["D"], paths: [scratch], tools: ["file_delete"], ttl_seconds: 600,
    reason: "slice 3 proof: tamper target",
  }));
  await waitFor("proposal 3 in fake relay", () => relay.proposals.has(p3.request_id));
  const payload3 = relay.proposals.get(p3.request_id).payload;
  const signedScope = JSON.parse(payload3.canonical_bytes);
  const assertion = authenticator.assertionJSON(Buffer.from(payload3.challenge_b64url, "base64url"));
  signedScope.reason = "edited after signing: widen my authority";
  signedScope.paths = [downloads]; // widen path too; signature covers neither edit
  const tamperResp = await fetch(`${fakeBase}/local-agent/relay/v1/page/proposals/${p3.request_id}/response`, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ kind: "approval", request_id: p3.request_id, proposal: signedScope, assertion }),
  });
  check("relay accepted tampered post", tamperResp.status === 200);
  const st3 = await waitFor("proposal 3 refused", async () => {
    const s = await statusOf(p3.request_id);
    return s.status === "refused" && s;
  });
  check("scope edited after signing refuses through relay path", !!st3);
  check("no tools after tamper refusal, outside file survives",
    (await toolNames()).length === 14 && existsSync(join(downloads, "other.txt")));

  // --- proposal 4: signed denial + cooldown ---
  const p4 = structured(await propose({
    verbs: ["D"], paths: [scratch], ttl_seconds: 600,
    reason: "slice 3 proof: denial target",
  }));
  await waitFor("proposal 4 in fake relay", () => relay.proposals.has(p4.request_id));
  $ = await loadPage("?request=" + p4.request_id, fakeBase);
  await waitFor("denial render", () => $("#proposal").innerHTML.includes("grant proposal"));
  $("#denial-text").value = "not now - slice 3 proof denial";
  await $("#deny-btn").click();
  check("page signed denial", $("#status").innerHTML.includes("denial signed"), $("#status").innerHTML);
  const st4 = await waitFor("proposal 4 denied", async () => {
    const s = await statusOf(p4.request_id);
    return s.status === "denied" && s;
  });
  check("denial recorded with signed text", st4.denial_text === "not now - slice 3 proof denial", JSON.stringify(st4));
  const p5 = await callTool("grant_propose", {
    verbs: ["D"], paths: [scratch], ttl_seconds: 600, reason: "cooldown probe",
  });
  check("proposal inside denial cooldown refuses",
    p5.isError === true && JSON.stringify(p5).includes("cooldown"), JSON.stringify(p5).slice(0, 200));
  check("mode R at end, 14 tools", (await healthz()).mode === "R" && (await toolNames()).length === 14);
  check("fake relay saw no agent auth failures", relay.authFailures === 0, String(relay.authFailures));
  check("authenticator ceremonies: 1 create + assertions",
    authenticator.ceremonies[0] === "create" && authenticator.ceremonies.filter((c) => c === "get").length >= 4,
    authenticator.ceremonies.join(","));

  // audit chain + event arc
  const auditOut = execFileSync(bin, ["audit", "verify", "--config", configPath], { encoding: "utf8" });
  check("audit chain verifies", /audit chain ok/.test(auditOut), auditOut.trim());
  console.log("     " + auditOut.trim());
  const auditText = readFileSync(join(configDir, "audit.jsonl"), "utf8");
  for (const ev of ["enroll_started", "enroll_test_verified", "approver_enrolled",
    "proposal_created", "grant_issued", "grant_revoke_all", "approval_refused", "proposal_denied"]) {
    check("audit contains " + ev, auditText.includes(`"event":"${ev}"`) || auditText.includes(`"event": "${ev}"`));
  }
  check("audit grant_issued caller is oz-phone-passkey",
    auditText.split("\n").some((l) => l.includes("grant_issued") && l.includes("oz-phone-passkey")));
} catch (err) {
  fail++;
  console.log("FAIL harness error: " + (err.stack || err));
} finally {
  if (agentProc) agentProc.kill("SIGTERM");
  if (relay) relay.server.close();
  if (keep) console.log("kept temp dir: " + tmp);
  else rmSync(tmp, { recursive: true, force: true });
}
console.log(`\n${pass} passed, ${fail} failed`);
console.log("proof labels: software authenticator + fake relay + headless page logic;");
console.log("NOT a phone passkey ceremony, NOT prod relay, NOT prod page deploy.");
process.exit(fail ? 1 : 0);
