// phase 2b.2 slice 3 integration proof: signed self-update end to end
// minus the parts only a phone, prod, and windows can prove.
//
// LABELS, honestly: same scaffolding as integration/phase2b-proof.mjs
// (generated ES256 software authenticator constructing real webauthn
// byte shapes, local fake relay implementing the documented contract
// incl. proposal kind grant|update validation, real approve
// assets/app.js under a DOM shim). NOT a phone passkey ceremony, NOT
// the prod relay, NOT a prod page deploy, NOT a browser, NOT the
// windows rename+scm swap (the Lenovo drill proves that).
//
// apply-path honesty: the download fetcher seam (agent.updateFetch)
// is internal only -- no env var, config field, or tool argument
// reaches it, by design, so this harness cannot point the real
// binary at a fake release server. approved-apply success therefore
// stays at go-test level (fake release server through the seam:
// linux exec-mode swap, rollback on health failure, hash mismatch
// no-swap, scm swap shape), and this file runs those named tests as
// a subprocess so one command reports both levels. what the harness
// itself proves through the real binary + real page logic: caps
// (downgrade/equal/rollback-newer/url/hash/changelog), rollback-
// flagged equal-version proposal renders with its banners and signs,
// the agent verifies the signature and launches apply, apply refuses
// because the signed hashes are deliberately fake (real fetcher,
// real pinned url; detail printed), no swap, replay refused, kind
// confusion both ways refused, signed update denial + shared
// cooldown across grant/update.
//
// usage: node integration/phase2b2-proof.mjs [--bin path]
//        [--approve-dir path] [--go path] [--skip-go-tests] [--keep]
// takes ~2min: proposals obey the real 20s minimum gap, no clock tricks.
import { spawn, execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign } from "node:crypto";
import { createServer } from "node:http";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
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
      // mirror prod relay kind validation: top-level and proposal.kind
      // (absent = grant) must agree and be grant|update|exec.
      const kinds = [body.kind, body.proposal?.kind].filter((k) => k !== undefined && k !== null);
      if (kinds.some((k) => !["grant", "update", "exec"].includes(k)) || new Set(kinds).size > 1) {
        return send(400, { ok: false, error: "proposal kind must be grant, update, or exec" });
      }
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
const tmp = mkdtempSync(join(tmpdir(), "phase2b2-proof-"));
const configDir = join(tmp, "config");
const home = join(tmp, "home");
const downloads = join(home, "Downloads");
const scratch = join(downloads, "la-drill");
mkdirSync(configDir, { recursive: true });
mkdirSync(scratch, { recursive: true });
const configPath = join(configDir, "config.json");
const NODE = "proof-node-2b2";
const FAKE_ZIP_HASH = "a".repeat(64);
const FAKE_EXE_HASH = "b".repeat(64);
const releaseURL = (v) =>
  `https://github.com/ozmos343/local-agent/releases/download/v${v}/local-agent-windows-amd64.zip`;

function resolveGo() {
  const explicit = opt("--go", process.env.GO || "");
  if (explicit) return explicit;
  const toolchain = join(homedir(), "workspace", "toolchains", "go1.27.5", "bin", "go");
  return existsSync(toolchain) ? toolchain : "go";
}
const goBin = resolveGo();

let agentProc = null, relay = null;
try {
  console.log("phase 2b.2 slice 3 integration proof (signed self-update)");
  console.log("labels: software authenticator (not a phone passkey), fake local relay");
  console.log("        (not prod relay), approve app.js under DOM shim (not prod page,");
  console.log("        not a browser), real linux agent binary. approved-apply success");
  console.log("        (linux swap + rollback) is go-test level via the internal");
  console.log("        fetcher seam; the harness itself proves proposal -> page sign");
  console.log("        -> agent verify -> apply-refusal (signed hashes are fake, so");
  console.log("        the real download cannot match them; no swap).");
  check("approve page repo present", existsSync(join(approveDir, "assets", "app.js")), approveDir);

  // --- go-test level: the apply paths the harness cannot reach ---
  // the fetcher seam (agent.updateFetch) is internal only: no env, no
  // config, no tool argument reaches it, by design. these named tests
  // drive it with a fake release server instead.
  const goTests = [
    "TestUpdateCaps",
    "TestSignedUpdateHappyPathAndReplay",
    "TestUpdateKindConfusion",
    "TestUpdateDenialSharedCooldown",
    "TestUpdateApplyHashMismatchNoSwap",
    "TestSCMSwapApply",
    "TestLinuxSwapApplyExecMode",
    "TestLinuxSwapRollbackOnHealthFailure",
  ];
  if (args.includes("--skip-go-tests")) {
    console.log("     (go-test apply proof skipped by --skip-go-tests)");
  } else {
    let out = "";
    try {
      out = execFileSync(goBin,
        ["test", "-run", "^(" + goTests.join("|") + ")$", "-v", "-count=1", "."],
        { cwd: repo, encoding: "utf8", timeout: 300000 });
    } catch (e) {
      out = String(e.stdout || "") + String(e.stderr || "");
    }
    for (const name of goTests) {
      check("go-test " + name, new RegExp("--- PASS: " + name + " ").test(out),
        out.split("\n").filter((l) => l.includes(name)).join(" | "));
    }
  }

  // build + configure the real binary
  let bin = opt("--bin", "");
  if (!bin) {
    bin = join(tmp, "local-agent");
    execFileSync(goBin, ["build", "-o", bin, "."], { cwd: repo, stdio: "inherit" });
  }
  const versionOut = execFileSync(bin, ["version"], { encoding: "utf8" }).trim();
  const currentVersion = versionOut.replace(/^local-agent\s+/, "");
  console.log("agent: " + versionOut);
  check("agent version parses", /^\d+\.\d+\.\d+/.test(currentVersion), versionOut);
  const binHashBefore = sha256(readFileSync(bin)).toString("hex");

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
  check("agent up, mode R, running version", hz.mode === "R" && hz.version === currentVersion, JSON.stringify(hz));

  let rpcId = 0;
  async function mcp(method, params = {}) {
    const resp = await fetch(`http://127.0.0.1:${agentPort}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer " + token },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params }),
    });
    const text = await resp.text();
    let body;
    try { body = JSON.parse(text); }
    catch { throw new Error(method + ": non-json response " + resp.status + " " + text.slice(0, 80)); }
    if (body.error) throw new Error(method + ": " + body.error.message);
    return body.result;
  }
  const toolNames = async () => (await mcp("tools/list")).tools.map((t) => t.name);
  const callTool = (name, argsObj) => mcp("tools/call", { name, arguments: argsObj });
  const structured = (r) => r.structuredContent;
  const statusOf = async (id) => structured(await callTool("grant_status", id ? { request_id: id } : {}));
  // status polling at 200ms trips the agent's own rate limiter
  // (120/min, burst 30) during the long apply wait; poll slowly and
  // tolerate transient refusals.
  async function waitStatus(id, pred, timeoutMs = 60000) {
    const deadline = Date.now() + timeoutMs;
    let last = null;
    while (Date.now() < deadline) {
      try { last = await statusOf(id); if (pred(last)) return last; } catch {}
      await sleep(1500);
    }
    throw new Error("timed out waiting for status of " + id + ", last " + JSON.stringify(last));
  }

  const names0 = await toolNames();
  check("R mode: 15 tools incl update_propose, no write tools",
    names0.length === 15 && names0.includes("update_propose") &&
    names0.includes("grant_propose") && !names0.includes("file_delete"),
    names0.join(","));

  // --- enrollment ceremony (same as phase2b proof) ---
  const enrollProc = spawn(bin, ["approve", "enroll", "--name", "iphone-proof", "--config", configPath],
    { stdio: ["pipe", "pipe", "pipe"] });
  let enrollOut = "";
  enrollProc.stdout.on("data", (d) => { enrollOut += d; });
  enrollProc.stderr.on("data", (d) => { enrollOut += d; });
  const enrollExit = new Promise((res) => enrollProc.on("exit", res));
  await waitFor("enrollment code from cli", () => /one-time code: (\S+)/.test(enrollOut));
  const code = enrollOut.match(/one-time code: (\S+)/)[1];
  const enrollId = enrollOut.match(/\?enroll=([A-Za-z0-9-]+)/)[1];
  await waitFor("enrollment posted to fake relay", () => relay.enrollments.has(enrollId));
  let $ = await loadPage("?enroll=" + enrollId, fakeBase);
  await waitFor("enroll render", () => $("#enrollment").innerHTML.includes("enroll passkey"));
  $("#enroll-code").value = code;
  await $("#enroll-btn").click();
  check("page registered + test-signed (software authenticator)",
    $("#status").innerHTML.includes("registered and test-signed"), $("#status").innerHTML);
  await waitFor("cli fingerprint prompt", () => enrollOut.includes("credential fingerprint:"));
  enrollProc.stdin.write("yes\n");
  const enrollCode = await enrollExit;
  check("enrollment confirmed locally, key active",
    enrollCode === 0 && enrollOut.includes("enrolled and active"), enrollOut.slice(-300));

  // --- hard caps at propose time (refusals record no proposal) ---
  // newer than whatever is running (hardcoding 0.3.4 broke when
  // phase 3 shipped 0.4.0: rollback-flagged 0.3.4 became legit).
  const newerVersion = currentVersion.replace(/^(\d+)\.(\d+)\.(\d+).*$/,
    (_, a, b, c) => `${a}.${b}.${Number(c) + 1}-phase2b2proof`);
  const updateArgs = (over) => ({
    version: newerVersion, url: releaseURL(newerVersion),
    zip_sha256: FAKE_ZIP_HASH, exe_sha256: FAKE_EXE_HASH,
    changelog: "phase 2b.2 proof update", ...over,
  });
  const capCases = [
    ["downgrade without rollback flag refused",
      updateArgs({ version: "0.3.2-phase2b1", url: releaseURL("0.3.2-phase2b1") })],
    ["equal version without rollback flag refused",
      updateArgs({ version: currentVersion, url: releaseURL(currentVersion) })],
    ["rollback-flagged newer version refused",
      updateArgs({ rollback: true })],
    ["url tag not naming version refused",
      updateArgs({ url: releaseURL("9.9.9-phase2b2proof") })],
    ["non-github url refused",
      updateArgs({ url: "https://example.com/local-agent-windows-amd64.zip" })],
    ["malformed zip hash refused",
      updateArgs({ zip_sha256: "xyz" })],
    ["empty changelog refused",
      updateArgs({ changelog: "  " })],
  ];
  for (const [name, a] of capCases) {
    const r = await callTool("update_propose", a);
    check(name, r.isError === true, JSON.stringify(r).slice(0, 200));
  }
  check("cap refusals left nothing pending",
    (await statusOf("")).status !== "pending");

  let lastProposalAt = 0;
  async function propose(tool, argsObj) {
    const gap = lastProposalAt + 20500 - Date.now();
    if (gap > 0) { console.log(`     (waiting ${(gap / 1000).toFixed(0)}s for proposal min-gap)`); await sleep(gap); }
    const r = await callTool(tool, argsObj);
    if (!r.isError) lastProposalAt = Date.now();
    return r;
  }
  const postAnswer = (requestId, body) => fetch(
    `${fakeBase}/local-agent/relay/v1/page/proposals/${requestId}/response`,
    { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

  // --- proposal A: rollback-flagged equal-version reinstall (the drill
  // shape), approved through real page logic. signed hashes are fake,
  // so apply must refuse after download/hash check: no swap, agent
  // keeps running the same binary. (hash-mismatch-exact is go-test
  // TestUpdateApplyHashMismatchNoSwap; here the detail is whichever
  // refusal the real fetcher reaches first.)
  const pA = structured(await propose("update_propose", updateArgs({
    version: currentVersion, url: releaseURL(currentVersion), rollback: true,
    changelog: "phase 2b.2 proof: rollback-flagged same-version reinstall drill",
  })));
  check("rollback-equal update proposal pending, kind update",
    pA.status === "pending" && pA.kind === "update" && pA.rollback === true &&
    pA.version === currentVersion && pA.current_version === currentVersion,
    JSON.stringify(pA).slice(0, 300));
  await waitFor("proposal A in fake relay", () => relay.proposals.has(pA.request_id));
  const payloadA = relay.proposals.get(pA.request_id).payload;
  check("relay payload kind update top-level and inside proposal",
    payloadA.kind === "update" && payloadA.proposal?.kind === "update" &&
    payloadA.proposal?.action === "update",
    JSON.stringify({ kind: payloadA.kind, inner: payloadA.proposal?.kind }));
  check("proposal alone exposes no write tools, mode R",
    (await toolNames()).length === 15 && (await healthz()).mode === "R");
  const stPending = await statusOf(pA.request_id);
  check("grant_status reports pending update with version/rollback",
    stPending.status === "pending" && stPending.kind === "update" &&
    stPending.version === currentVersion && stPending.rollback === true,
    JSON.stringify(stPending));

  $ = await loadPage("?request=" + pA.request_id, fakeBase);
  await waitFor("update render", () => $("#proposal").innerHTML.includes("update proposal"));
  const htmlA = $("#proposal").innerHTML;
  check("page renders update: code-execution banner, versions, url, changelog",
    htmlA.includes("self-update: code execution") &&
    htmlA.includes("v" + currentVersion) &&
    htmlA.includes(releaseURL(currentVersion)) &&
    htmlA.includes("rollback-flagged same-version reinstall drill"),
    htmlA.slice(0, 300));
  check("page renders rollback/downgrade banner + approve-rollback button",
    htmlA.includes("rollback / downgrade") &&
    htmlA.includes("approve rollback/downgrade with passkey"));
  check("page renders both hash prefixes, no narrowing note",
    htmlA.includes(FAKE_ZIP_HASH.slice(0, 16)) &&
    htmlA.includes(FAKE_EXE_HASH.slice(0, 16)) &&
    htmlA.includes("no narrowing"));
  check("page cross-checks passed (no refusal banner)",
    !$("#status").innerHTML.includes("refusing to render"), $("#status").innerHTML);
  await $("#approve-btn").click();
  check("page signed + posted update approval",
    $("#status").innerHTML.includes("update signed and sent"), $("#status").innerHTML);
  const capturedApproval = relay.pagePosts.find(
    (m) => m.kind === "approval" && m.request_id === pA.request_id);
  check("signed answer shape: kind approval + update object + assertion, no grant proposal",
    !!capturedApproval && !!capturedApproval.update && !!capturedApproval.assertion &&
    !capturedApproval.proposal && capturedApproval.update.action === "update" &&
    capturedApproval.update.version === currentVersion,
    JSON.stringify(capturedApproval).slice(0, 300));

  const stA = await waitStatus(pA.request_id,
    (s) => s.status === "update_failed", 240000);
  check("agent verified signature, apply refused (fake signed hashes), kind update",
    stA.kind === "update" && typeof stA.detail === "string" && stA.detail.length > 0,
    JSON.stringify(stA));
  console.log("     apply refusal detail: " + stA.detail);
  check("no swap: binary bytes unchanged, same version/mode/tools",
    sha256(readFileSync(bin)).toString("hex") === binHashBefore &&
    (await healthz()).version === currentVersion &&
    (await healthz()).mode === "R" && (await toolNames()).length === 15);

  // exact replay through admin submit (paste fallback, same verifier)
  const replayFile = join(tmp, "replay.json");
  writeFileSync(replayFile, JSON.stringify(capturedApproval));
  let replayRefused = false;
  try {
    execFileSync(bin, ["approve", "submit", "--file", replayFile, "--config", configPath], { encoding: "utf8" });
  } catch (e) {
    replayRefused = /refused|no pending/.test(String(e.stdout) + String(e.stderr));
  }
  check("exact replay of captured update approval refuses (nonce burned)", replayRefused);

  // --- kind confusion 1: signed update answering a grant proposal ---
  const pB = structured(await propose("grant_propose", {
    verbs: ["D"], paths: [scratch], tools: ["file_delete"], ttl_seconds: 600,
    reason: "phase 2b.2 proof: kind confusion target (grant pending)",
  }));
  await waitFor("proposal B in fake relay", () => relay.proposals.has(pB.request_id));
  {
    const { canonicalUpdateBytes, challengeInput, b64urlDecode } = await import(
      pathToFileURL(join(approveDir, "assets", "canonical.js")).href);
    const payloadB = relay.proposals.get(pB.request_id).payload;
    const now = new Date();
    const upd = {
      action: "update", changelog: "crossed update", current_version: currentVersion,
      exe_sha256: FAKE_EXE_HASH, zip_sha256: FAKE_ZIP_HASH,
      expires_at: payloadB.expires_at, id: pB.request_id,
      issued_at: now.toISOString().replace(/\.\d+Z$/, "Z"),
      issued_by: "oz-phone-passkey", node_id: NODE, rollback: true,
      url: releaseURL(currentVersion), version: currentVersion,
    };
    const challenge = sha256(challengeInput(
      canonicalUpdateBytes(upd), b64urlDecode(payloadB.nonce_b64url), NODE));
    const assertion = authenticator.assertionJSON(challenge);
    const resp = await postAnswer(pB.request_id,
      { kind: "approval", request_id: pB.request_id, update: upd, assertion });
    check("relay accepted crossed update answer (mailbox, not authority)", resp.status === 200);
  }
  const stB = await waitStatus(pB.request_id, (s) => s.status === "refused");
  check("signed update cannot answer grant proposal: refused, no grant, no tools",
    stB.kind === "grant" && (await toolNames()).length === 15 &&
    !(await toolNames()).includes("file_delete"), JSON.stringify(stB));

  // --- kind confusion 2: signed grant approval answering an update ---
  const pC = structured(await propose("update_propose", updateArgs({
    changelog: "phase 2b.2 proof: kind confusion target (update pending)",
  })));
  check("newer-version update proposal pending (no rollback flag)",
    pC.status === "pending" && pC.kind === "update" && pC.rollback === false,
    JSON.stringify(pC).slice(0, 200));
  await waitFor("proposal C in fake relay", () => relay.proposals.has(pC.request_id));
  {
    const payloadC = relay.proposals.get(pC.request_id).payload;
    const assertion = authenticator.assertionJSON(
      Buffer.from(payloadC.challenge_b64url, "base64url"));
    const resp = await postAnswer(pC.request_id, {
      kind: "approval", request_id: pC.request_id,
      proposal: { id: pC.request_id, verbs: ["D"], paths: [scratch] },
      assertion,
    });
    check("relay accepted crossed grant answer", resp.status === 200);
  }
  const stC = await waitStatus(pC.request_id, (s) => s.status === "refused");
  check("signed grant approval cannot answer update proposal: refused, no swap",
    stC.kind === "update" &&
    sha256(readFileSync(bin)).toString("hex") === binHashBefore &&
    (await toolNames()).length === 15, JSON.stringify(stC));

  // --- signed denial of an update + shared cooldown ---
  const pD = structured(await propose("update_propose", updateArgs({
    changelog: "phase 2b.2 proof: denial target",
  })));
  await waitFor("proposal D in fake relay", () => relay.proposals.has(pD.request_id));
  $ = await loadPage("?request=" + pD.request_id, fakeBase);
  await waitFor("denial render", () => $("#proposal").innerHTML.includes("update proposal"));
  check("newer update renders without rollback banner",
    !$("#proposal").innerHTML.includes("rollback / downgrade") &&
    $("#proposal").innerHTML.includes("approve update with passkey"));
  $("#denial-text").value = "not now - phase 2b.2 proof denial";
  await $("#deny-btn").click();
  check("page signed update denial", $("#status").innerHTML.includes("denial signed"),
    $("#status").innerHTML);
  const stD = await waitStatus(pD.request_id, (s) => s.status === "denied");
  check("denial recorded kind update with signed text",
    stD.kind === "update" && stD.denial_text === "not now - phase 2b.2 proof denial",
    JSON.stringify(stD));
  const coolGrant = await callTool("grant_propose", {
    verbs: ["D"], paths: [scratch], ttl_seconds: 600, reason: "cooldown probe",
  });
  check("grant proposal inside update-denial cooldown refuses (shared)",
    coolGrant.isError === true && JSON.stringify(coolGrant).includes("cooldown"),
    JSON.stringify(coolGrant).slice(0, 200));
  const coolUpdate = await callTool("update_propose", updateArgs({}));
  check("update proposal inside its own denial cooldown refuses",
    coolUpdate.isError === true && JSON.stringify(coolUpdate).includes("cooldown"),
    JSON.stringify(coolUpdate).slice(0, 200));
  check("mode R at end, 15 tools, binary unchanged",
    (await healthz()).mode === "R" && (await toolNames()).length === 15 &&
    sha256(readFileSync(bin)).toString("hex") === binHashBefore);
  check("fake relay saw no agent auth failures", relay.authFailures === 0,
    String(relay.authFailures));

  // audit chain + event arc
  const auditOut = execFileSync(bin, ["audit", "verify", "--config", configPath], { encoding: "utf8" });
  check("audit chain verifies", /audit chain ok/.test(auditOut), auditOut.trim());
  console.log("     " + auditOut.trim());
  const auditText = readFileSync(join(configDir, "audit.jsonl"), "utf8");
  for (const ev of ["proposal_created", "proposal_refused", "update_approved",
    "update_failed", "approval_refused", "proposal_denied"]) {
    check("audit contains " + ev,
      auditText.includes(`"event":"${ev}"`) || auditText.includes(`"event": "${ev}"`));
  }
  check("audit update_approved caller is oz-phone-passkey",
    auditText.split("\n").some((l) => l.includes("update_approved") && l.includes("oz-phone-passkey")));
  check("audit never issued a grant in this proof",
    !auditText.includes('"event":"grant_issued"') && !auditText.includes('"event": "grant_issued"'));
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
console.log("apply success (linux swap/rollback, hash mismatch) at go-test level via");
console.log("the internal fetcher seam; harness apply path is refusal-only (fake");
console.log("signed hashes). NOT a phone passkey ceremony, NOT prod relay/page,");
console.log("NOT the windows scm swap (that is the Lenovo drill).");
process.exit(fail ? 1 : 0);
