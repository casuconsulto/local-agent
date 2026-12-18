// phase 3 slice 3 integration proof: exec program-allowlist jobs
// end to end minus the parts only a phone, prod, and windows prove.
// extended Dec 18, 2026 with the phase 3.5 ssh segment: ssh caps,
// proposal payload kind ssh, software-authenticator approval of
// the canonical echo, managed authorized_keys line written in the
// temp config, second-proposal refusal while live, ssh_revoke
// removes the line. the approve page ssh card is a parallel slice,
// so the ssh approval is signed directly (like the kind-confusion
// segments), not through page logic; sshd itself, the windows
// session kill, and the installer Match block are Lenovo proof.
//
// LABELS, honestly: same scaffolding as integration/phase2b-proof.mjs
// (generated ES256 software authenticator constructing real webauthn
// byte shapes, local fake relay implementing the documented contract
// incl. proposal kind grant|update|exec validation, real approve
// assets/app.js under a DOM shim). NOT a phone passkey ceremony, NOT
// the prod relay, NOT a prod page deploy, NOT a browser, NOT the
// windows job-object/taskkill tree kill (the Lenovo drill proves
// that; linux process-group kill is what runs here).
//
// what it proves through the real linux binary + real page logic:
// enrollment, exec hard caps at propose (shell/relative/missing
// program, cwd outside allow roots, job/concurrency caps, free-string
// slot, path-slot under outside cwd), exec_propose exposes nothing,
// relay payload kind exec top-level + proposal.kind + exec object in
// both slots, page canonicalExecBytes over the live payload == agent
// canonical_bytes/hash/challenge byte-exact (exec_vectors rules),
// page renders the exact exec card (red code-execution banner,
// interpreter warning, not-a-sandbox, argv template with typed
// slots, no narrowing), approve exact scope, exec tools appear (18),
// disallowed starts refuse (entry/slot/confirm/argv-field), allowed
// entry runs real node + output, exact replay refused, kind
// confusion both ways (signed exec vs grant pending, signed grant
// vs exec pending), signed revoke-all kills the running sleeper and
// the exec tools vanish (14, mode R), audit chain + arc.
//
// usage: node integration/phase3-exec-proof.mjs [--bin path]
//        [--approve-dir path] [--go path] [--keep]
// takes ~90s: proposals obey the real 20s minimum gap, no clock tricks.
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
      if (kinds.some((k) => !["grant", "update", "exec", "ssh"].includes(k)) || new Set(kinds).size > 1) {
        return send(400, { ok: false, error: "proposal kind must be grant, update, exec, or ssh" });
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
const tmp = mkdtempSync(join(tmpdir(), "phase3-exec-proof-"));
const configDir = join(tmp, "config");
const home = join(tmp, "home");
const downloads = join(home, "Downloads");
const scratch = join(downloads, "la-drill");
const dataDir = join(scratch, "data");
mkdirSync(configDir, { recursive: true });
mkdirSync(dataDir, { recursive: true });
const configPath = join(configDir, "config.json");
const NODE = "proof-node-phase3";
// the allowlisted program: node itself (an interpreter, so the page
// must red-banner it), running literal script paths in scratch.
const NODE_BIN = process.execPath;
const runScript = join(scratch, "run.js");
const sleepScript = join(scratch, "sleep.js");
writeFileSync(runScript,
  "console.log('exec-proof-marker ' + process.argv.slice(2).join(' ') + ' cwd=' + process.cwd());\n");
writeFileSync(sleepScript,
  "console.log('sleeper-started'); setTimeout(() => console.log('sleeper-done'), 60000);\n");
writeFileSync(join(dataDir, "input.txt"), "proof input\n");

function resolveGo() {
  const explicit = opt("--go", process.env.GO || "");
  if (explicit) return explicit;
  const toolchain = join(homedir(), "workspace", "toolchains", "go1.27.5", "bin", "go");
  return existsSync(toolchain) ? toolchain : "go";
}
const goBin = resolveGo();

let agentProc = null, relay = null, agentLog = "";
try {
  console.log("phase 3 slice 3 integration proof (exec program-allowlist jobs)");
  console.log("labels: software authenticator (not a phone passkey), fake local relay");
  console.log("        (not prod relay), approve app.js under DOM shim (not prod page,");
  console.log("        not a browser), real linux agent binary, real node jobs on linux.");
  console.log("        windows job-object/taskkill tree kill is compile-checked +");
  console.log("        go-test shape only until the Lenovo drill.");
  check("approve page repo present", existsSync(join(approveDir, "assets", "app.js")), approveDir);

  // build + configure the real binary
  let bin = opt("--bin", "");
  if (!bin) {
    bin = join(tmp, "local-agent");
    execFileSync(goBin, ["build", "-o", bin, "."], { cwd: repo, stdio: "inherit" });
  }
  const versionOut = execFileSync(bin, ["version"], { encoding: "utf8" }).trim();
  console.log("agent: " + versionOut);
  check("agent version is phase35 ssh", versionOut.includes("phase35-ssh"), versionOut);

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
  // phase 3.5 ssh setup in the temp config: installer simulation.
  // ssh_user is the current os user so the linux session-kill
  // lookup resolves; ssh_sshd_path points at the agent binary
  // itself (an existing file) since this vm has no sshd.
  const sshUser = process.env.USER || "oz";
  const sshManagedDir = join(configDir, "ssh");
  mkdirSync(sshManagedDir, { recursive: true });
  const sshManagedFile = join(sshManagedDir, "authorized_keys");
  writeFileSync(sshManagedFile,
    'expiry-time="20200101000000",from="100.64.0.0/10" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFEzOVLQU6MAydp2gEC5crfD+DCgNrYhyTxPrfAv9awJ local-agent-ssh:ssh-stale-from-last-boot\n');
  cfg.ssh_user = sshUser;
  cfg.ssh_managed_dir = sshManagedDir;
  cfg.ssh_sshd_path = bin;
  writeFileSync(configPath, JSON.stringify(cfg, null, 2));
  relay = makeFakeRelay(cfg.relay_key);
  await new Promise((res) => relay.server.listen(relayPort, "127.0.0.1", res));

  agentProc = spawn(bin, ["serve", "--config", configPath], { stdio: ["ignore", "pipe", "pipe"] });
  agentProc.stdout.on("data", (d) => { agentLog += d; });
  agentProc.stderr.on("data", (d) => { agentLog += d; });
  const healthz = () => fetch(`http://127.0.0.1:${agentPort}/healthz`).then((r) => r.json()).catch(() => null);
  const hz = await waitFor("agent healthz", async () => { const h = await healthz(); return h?.status === "ok" && h; });
  check("agent up, mode R", hz.mode === "R", JSON.stringify(hz));
  check("startup cleared stale managed ssh line (no grant survives restart)",
    readFileSync(sshManagedFile, "utf8").trim() === "");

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
  async function waitStatus(id, pred, timeoutMs = 30000) {
    const deadline = Date.now() + timeoutMs;
    let last = null;
    while (Date.now() < deadline) {
      try { last = await statusOf(id); if (pred(last)) return last; } catch {}
      await sleep(700);
    }
    throw new Error("timed out waiting for status of " + id + ", last " + JSON.stringify(last));
  }
  const execTools = ["exec_start", "exec_status", "exec_output", "exec_kill"];
  const names0 = await toolNames();
  check("R mode: 14 tools incl exec_propose + ssh_propose, zero exec job/write tools",
    names0.length === 14 && names0.includes("exec_propose") && names0.includes("ssh_propose") &&
    !names0.includes("ssh_revoke") &&
    execTools.every((t) => !names0.includes(t)) && !names0.includes("file_delete"),
    names0.join(","));
  const unexposed = await callTool("exec_start",
    { entry_index: 0, confirm: true, reason: "unexposed probe" });
  check("exec_start by name in R refuses (unexposed backstop)", unexposed.isError === true,
    JSON.stringify(unexposed).slice(0, 200));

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
  const execArgs = (over) => ({
    entries: [{
      program: NODE_BIN,
      args: [runScript,
        { slot: "mode", kind: "enum", values: ["fast", "full"] },
        { slot: "epochs", kind: "int", min: 1, max: 100 },
        { slot: "data", kind: "path", under: dataDir }],
      env: [],
    }, {
      program: NODE_BIN, args: [sleepScript], env: [],
    }],
    cwd: scratch, max_job_seconds: 120, max_concurrent: 2,
    ttl_seconds: 1800, reason: "phase 3 proof: run + sleeper entries",
    ...over,
  });
  const capCases = [
    ["shell program refused at propose",
      execArgs({ entries: [{ program: "/bin/sh", args: [], env: [] }] })],
    ["relative program refused at propose",
      execArgs({ entries: [{ program: "node", args: [], env: [] }] })],
    ["missing program refused at propose",
      execArgs({ entries: [{ program: join(scratch, "nope-bin"), args: [], env: [] }] })],
    ["cwd outside allow roots refused at propose",
      execArgs({ cwd: home })],
    ["max_job_seconds over 4h cap refused",
      execArgs({ max_job_seconds: 14401 })],
    ["max_concurrent over 2 refused",
      execArgs({ max_concurrent: 3 })],
    ["free-string slot kind refused (no such slot in v1)",
      execArgs({ entries: [{ program: NODE_BIN, env: [],
        args: [runScript, { slot: "free", kind: "string" }] }] })],
    ["path slot under outside cwd refused",
      execArgs({ entries: [{ program: NODE_BIN, env: [],
        args: [runScript, { slot: "data", kind: "path", under: downloads }] }] })],
  ];
  for (const [name, a] of capCases) {
    const r = await callTool("exec_propose", a);
    check(name, r.isError === true, JSON.stringify(r).slice(0, 200));
  }
  check("cap refusals left nothing pending, still 14 tools",
    (await statusOf("")).status !== "pending" && (await toolNames()).length === 14);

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

  // --- proposal A: exact exec allowlist, approved through real page ---
  const pA = structured(await propose("exec_propose", execArgs({})));
  check("exec proposal pending, kind exec, approval url",
    pA.status === "pending" && pA.kind === "exec" &&
    pA.approval_url.includes(pA.request_id), JSON.stringify(pA).slice(0, 300));
  await waitFor("proposal A in fake relay", () => relay.proposals.has(pA.request_id));
  const payloadA = relay.proposals.get(pA.request_id).payload;
  check("relay payload kind exec top-level and inside proposal, exec object both slots",
    payloadA.kind === "exec" && payloadA.proposal?.kind === "exec" &&
    payloadA.exec?.action === "exec" && payloadA.proposal?.action === "exec" &&
    payloadA.exec.entries.length === 2,
    JSON.stringify({ kind: payloadA.kind, inner: payloadA.proposal?.kind }));
  // cross-slice wire compat, byte-exact: page canonical.js over the
  // agent's relay payload object reproduces the agent's canonical
  // bytes, hash, and challenge (exec_vectors rules, live payload).
  {
    const { canonicalExecBytes, challengeInput, b64urlDecode } = await import(
      pathToFileURL(join(approveDir, "assets", "canonical.js")).href);
    const pathMode = payloadA.path_normalization;
    check("agent declares path_normalization posix on linux", pathMode === "posix", pathMode);
    check("page canonicalExecBytes(payload.exec) == agent canonical_bytes",
      canonicalExecBytes(payloadA.exec, pathMode) === payloadA.canonical_bytes);
    check("canonical hash == sha256(canonical_bytes)",
      sha256(Buffer.from(payloadA.canonical_bytes, "utf8")).toString("hex") === payloadA.canonical_hash);
    check("challenge == sha256(canonical || nonce || node)",
      b64url(sha256(challengeInput(payloadA.canonical_bytes,
        b64urlDecode(payloadA.nonce_b64url), NODE))) === payloadA.challenge_b64url);
  }
  check("exec_propose alone exposes nothing: 14 tools, mode R, exec_start refuses",
    (await toolNames()).length === 14 && (await healthz()).mode === "R" &&
    (await callTool("exec_start", { entry_index: 0, confirm: true, reason: "pending probe" })).isError === true);
  const stPending = await statusOf(pA.request_id);
  check("grant_status reports pending exec with grant id + cwd",
    stPending.status === "pending" && stPending.kind === "exec" &&
    !!stPending.grant_id && stPending.cwd === scratch, JSON.stringify(stPending));

  $ = await loadPage("?request=" + pA.request_id, fakeBase);
  await waitFor("exec render", () => $("#proposal").innerHTML.includes("exec proposal"));
  const htmlA = $("#proposal").innerHTML;
  check("page renders exec card: code-execution banner, reason, cwd, caps",
    htmlA.includes("exec: code execution") &&
    htmlA.includes("phase 3 proof: run + sleeper entries") &&
    htmlA.includes(scratch) && htmlA.includes("120s") &&
    htmlA.includes("approve exec with passkey"), htmlA.slice(0, 300));
  check("page renders argv template with typed slots + literal script",
    htmlA.includes(runScript) &&
    (htmlA.includes("&lt;mode: enum fast|full&gt;") || htmlA.includes("<mode: enum fast|full>")));
  check("page renders int + path slot bounds",
    (htmlA.includes("epochs: int 1..100")) &&
    htmlA.includes("data: path under " + dataDir));
  check("page red-banners interpreter + not-a-sandbox, no narrowing",
    htmlA.includes("interpreter warning") &&
    htmlA.includes("not a sandbox") &&
    htmlA.includes("no narrowing for exec"));
  check("page cross-checks passed (no refusal banner)",
    !$("#status").innerHTML.includes("refusing to render"), $("#status").innerHTML);
  await $("#approve-btn").click();
  check("page signed + posted exec approval",
    $("#status").innerHTML.includes("exec signed and sent"), $("#status").innerHTML);
  const capturedApproval = relay.pagePosts.find(
    (m) => m.kind === "approval" && m.request_id === pA.request_id);
  check("signed answer shape: kind approval + exec object + assertion, no grant/update",
    !!capturedApproval && !!capturedApproval.exec && !!capturedApproval.assertion &&
    !capturedApproval.proposal && !capturedApproval.update &&
    capturedApproval.exec.action === "exec" &&
    capturedApproval.exec.entries.length === 2,
    JSON.stringify(capturedApproval).slice(0, 300));

  const stA = await waitStatus(pA.request_id, (s) => s.status === "approved");
  check("agent verified + issued exact exec scope (kind exec, key named)",
    stA.kind === "exec" && !!stA.grant_id && stA.key_name === "iphone-proof",
    JSON.stringify(stA));
  const namesExec = await toolNames();
  check("tools/list: 18 with exec job tools, no file write tools",
    namesExec.length === 18 && execTools.every((t) => namesExec.includes(t)) &&
    !namesExec.includes("file_delete") && !namesExec.includes("file_write"),
    namesExec.join(","));
  check("health mode R+grant with live exec grant", (await healthz()).mode === "R+grant");

  // --- disallowed starts refuse, nothing runs ---
  const goodSlots = { mode: "full", epochs: 7, data: join(dataDir, "input.txt") };
  const startCases = [
    ["entry_index outside grant entries refused",
      { entry_index: 5, slots: {}, confirm: true, reason: "probe" }],
    ["enum slot outside signed values refused",
      { entry_index: 0, slots: { ...goodSlots, mode: "turbo" }, confirm: true, reason: "probe" }],
    ["int slot out of signed range refused",
      { entry_index: 0, slots: { ...goodSlots, epochs: 101 }, confirm: true, reason: "probe" }],
    ["path slot escaping under refused",
      { entry_index: 0, slots: { ...goodSlots, data: join(scratch, "run.js") }, confirm: true, reason: "probe" }],
    ["extra slot value refused",
      { entry_index: 0, slots: { ...goodSlots, bogus: "x" }, confirm: true, reason: "probe" }],
    ["missing slot value refused",
      { entry_index: 0, slots: { mode: "fast" }, confirm: true, reason: "probe" }],
    ["start without confirm refused",
      { entry_index: 0, slots: goodSlots, reason: "probe" }],
    ["caller-supplied argv field refused (unknown argument)",
      { entry_index: 0, slots: goodSlots, argv: ["/bin/sh"], confirm: true, reason: "probe" }],
  ];
  for (const [name, a] of startCases) {
    const r = await callTool("exec_start", a);
    check(name, r.isError === true, JSON.stringify(r).slice(0, 200));
  }

  // --- allowed entry runs, output readable ---
  const started = structured(await callTool("exec_start",
    { entry_index: 0, slots: goodSlots, confirm: true, reason: "phase 3 proof run" }));
  check("allowed exec_start returns job id + exact argv",
    !!started.job_id && started.state === "running" &&
    started.argv[0] === NODE_BIN && started.argv[1] === runScript &&
    started.argv[2] === "full" && started.argv[3] === "7" &&
    started.argv[4] === join(dataDir, "input.txt"),
    JSON.stringify(started).slice(0, 300));
  const jobDone = await waitFor("job exited", async () => {
    const s = structured(await callTool("exec_status", { job_id: started.job_id }));
    return s.state === "exited" && s;
  });
  check("job exited 0", jobDone.exit_code === 0, JSON.stringify(jobDone));
  const out = structured(await callTool("exec_output", { job_id: started.job_id }));
  check("exec_output carries marker, slot values, cwd",
    out.content.includes("exec-proof-marker full 7 " + join(dataDir, "input.txt")) &&
    out.content.includes("cwd=" + scratch), JSON.stringify(out).slice(0, 300));

  // exact replay through admin submit (paste fallback, same verifier)
  const replayFile = join(tmp, "replay.json");
  writeFileSync(replayFile, JSON.stringify(capturedApproval));
  let replayRefused = false;
  try {
    execFileSync(bin, ["approve", "submit", "--file", replayFile, "--config", configPath], { encoding: "utf8" });
  } catch (e) {
    replayRefused = /refused|no pending/.test(String(e.stdout) + String(e.stderr));
  }
  check("exact replay of captured exec approval refuses (nonce burned)", replayRefused);
  check("exec grant still live after replay attempt",
    (await toolNames()).includes("exec_start"));

  // --- kind confusion 1: signed exec approval answering a grant ---
  const pB = structured(await propose("grant_propose", {
    verbs: ["D"], paths: [scratch], tools: ["file_delete"], ttl_seconds: 600,
    reason: "phase 3 proof: kind confusion target (grant pending)",
  }));
  await waitFor("proposal B in fake relay", () => relay.proposals.has(pB.request_id));
  {
    const { canonicalExecBytes, challengeInput, b64urlDecode } = await import(
      pathToFileURL(join(approveDir, "assets", "canonical.js")).href);
    const payloadB = relay.proposals.get(pB.request_id).payload;
    const now = new Date();
    const iso = (d) => d.toISOString().replace(/\.\d+Z$/, "Z");
    const execObj = {
      action: "exec", cwd: scratch,
      entries: [{ program: NODE_BIN, args: [runScript], env: [] }],
      expires_at: iso(new Date(now.getTime() + 1800000)),
      id: "exec-proof-crossed", issued_at: iso(now),
      issued_by: "oz-phone-passkey", max_concurrent: 1,
      max_job_seconds: 120, node_id: NODE, reason: "crossed exec",
    };
    const challenge = sha256(challengeInput(
      canonicalExecBytes(execObj, "posix"), b64urlDecode(payloadB.nonce_b64url), NODE));
    const assertion = authenticator.assertionJSON(challenge);
    const resp = await postAnswer(pB.request_id,
      { kind: "approval", request_id: pB.request_id, exec: execObj, assertion });
    check("relay accepted crossed exec answer (mailbox, not authority)", resp.status === 200);
  }
  const stB = await waitStatus(pB.request_id, (s) => s.status === "refused");
  check("signed exec cannot answer grant proposal: refused, no file tools",
    stB.kind === "grant" && !(await toolNames()).includes("file_delete"),
    JSON.stringify(stB));

  // --- kind confusion 2: signed grant approval answering an exec ---
  const pC = structured(await propose("exec_propose", execArgs({
    reason: "phase 3 proof: kind confusion target (exec pending)",
  })));
  check("second exec proposal pending while first grant live",
    pC.status === "pending" && pC.kind === "exec", JSON.stringify(pC).slice(0, 200));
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
  check("signed grant cannot answer exec proposal: refused, no file tools, exec grant A intact",
    stC.kind === "exec" && !(await toolNames()).includes("file_delete") &&
    (await toolNames()).includes("exec_start"), JSON.stringify(stC));

  // --- signed revoke-all kills the running job, tools vanish ---
  const sleeper = structured(await callTool("exec_start",
    { entry_index: 1, slots: {}, confirm: true, reason: "phase 3 proof sleeper" }));
  check("sleeper job started under grant A", !!sleeper.job_id && sleeper.state === "running",
    JSON.stringify(sleeper).slice(0, 200));
  await waitFor("sleeper output", async () => {
    const o = structured(await callTool("exec_output", { job_id: sleeper.job_id }));
    return o.content.includes("sleeper-started") && o;
  });
  check("sleeper running (output observed)", true);
  $ = await loadPage("", fakeBase);
  $("#home-node").value = NODE;
  await $("#home-revoke-btn").click();
  check("page signed revoke-all", $("#status").innerHTML.includes("revoke-all signed"),
    $("#status").innerHTML);
  await sleep(2600); // pollRelayOnce rate limit is the 2s poll interval
  await statusOf("");
  // status/output/kill stay exposed while the killed job's exit is
  // still being reaped; wait for the vanish, bounded.
  let namesAfter = await toolNames();
  for (let i = 0; i < 40 && namesAfter.length !== 14; i++) {
    await sleep(500);
    namesAfter = await toolNames();
  }
  check("revoke-all: exec tools vanish, back to 14, mode R",
    namesAfter.length === 14 && execTools.every((t) => !namesAfter.includes(t)) &&
    (await healthz()).mode === "R", namesAfter.join(","));
  // job state after revoke: observe tools are gone, so read the audit
  // arc below; the sleeper must not still be running -- its log must
  // never gain sleeper-done and the audit must record the kill.
  const startAfter = await callTool("exec_start",
    { entry_index: 1, slots: {}, confirm: true, reason: "post-revoke probe" });
  check("exec_start after revoke refuses", startAfter.isError === true);
  check("fake relay saw no agent auth failures", relay.authFailures === 0,
    String(relay.authFailures));

  // --- phase 3.5 ssh segment ---
  {
    const health0 = structured(await callTool("health", {}));
    check("health reports ssh_available with temp installer setup",
      health0.ssh_available === true && health0.live_ssh_grant === false,
      JSON.stringify(health0));
    // ephemeral ed25519 keypair, public key in openssh wire form
    const { publicKey: sshPub } = generateKeyPairSync("ed25519");
    const rawPub = Buffer.from(sshPub.export({ format: "jwk" }).x, "base64url");
    const wireField = (b) => { const n = Buffer.alloc(4); n.writeUInt32BE(b.length); return Buffer.concat([n, b]); };
    const wire = Buffer.concat([wireField(Buffer.from("ssh-ed25519")), wireField(rawPub)]);
    const sshPublicKey = "ssh-ed25519 " + wire.toString("base64");
    const sshFingerprint = "SHA256:" + sha256(wire).toString("base64").replace(/=+$/, "");
    const sshArgs = (over) => ({
      public_key: sshPublicKey, cwd: scratch, ttl_seconds: 3600,
      reason: "phase 3.5 proof: sequential debug session", ...over,
    });
    for (const [name, a] of [
      ["ssh key with comment refused at propose", sshArgs({ public_key: sshPublicKey + " tacitus@vm" })],
      ["ssh ttl over 240m cap refused at propose", sshArgs({ ttl_seconds: 14401 })],
      ["ssh cwd outside allow roots refused at propose", sshArgs({ cwd: home })],
    ]) {
      const r = await callTool("ssh_propose", a);
      check(name, r.isError === true, JSON.stringify(r).slice(0, 200));
    }
    const pS = structured(await propose("ssh_propose", sshArgs({})));
    check("ssh proposal pending, kind ssh, fingerprint + full_shell in view",
      pS.status === "pending" && pS.kind === "ssh" &&
      pS.fingerprint === sshFingerprint && pS.full_shell === true &&
      pS.user === sshUser, JSON.stringify(pS).slice(0, 300));
    await waitFor("ssh proposal in fake relay", () => relay.proposals.has(pS.request_id));
    const payloadS = relay.proposals.get(pS.request_id).payload;
    check("relay payload kind ssh top-level and inside proposal, ssh object both slots",
      payloadS.kind === "ssh" && payloadS.proposal?.kind === "ssh" &&
      payloadS.ssh?.action === "ssh" && payloadS.proposal?.action === "ssh" &&
      payloadS.ssh.public_key === sshPublicKey && payloadS.ssh.user === sshUser,
      JSON.stringify({ kind: payloadS.kind, inner: payloadS.proposal?.kind }));
    check("ssh canonical hash + challenge cross-check",
      sha256(Buffer.from(payloadS.canonical_bytes, "utf8")).toString("hex") === payloadS.canonical_hash &&
      b64url(sha256(Buffer.concat([
        Buffer.from(payloadS.canonical_bytes, "utf8"),
        Buffer.from(payloadS.nonce_b64url, "base64url"),
        Buffer.from(NODE, "utf8"),
      ]))) === payloadS.challenge_b64url);
    check("ssh_propose alone authorizes nothing: managed file empty, 14 tools",
      readFileSync(sshManagedFile, "utf8").trim() === "" &&
      (await toolNames()).length === 14);
    const stSpending = await statusOf(pS.request_id);
    check("grant_status reports pending ssh with user + fingerprint",
      stSpending.status === "pending" && stSpending.kind === "ssh" &&
      stSpending.user === sshUser && stSpending.fingerprint === sshFingerprint,
      JSON.stringify(stSpending));
    // sign exactly what the page echoes: JSON.parse(canonical_bytes)
    const signedSSH = JSON.parse(payloadS.canonical_bytes);
    const assertion = authenticator.assertionJSON(
      Buffer.from(payloadS.challenge_b64url, "base64url"));
    const respS = await postAnswer(pS.request_id,
      { kind: "approval", request_id: pS.request_id, ssh: signedSSH, assertion });
    check("relay accepted signed ssh approval", respS.status === 200);
    const stS = await waitStatus(pS.request_id, (s) => s.status === "approved");
    check("agent verified + issued ssh grant (kind ssh, key named)",
      stS.kind === "ssh" && !!stS.grant_id && stS.key_name === "iphone-proof",
      JSON.stringify(stS));
    const managed = readFileSync(sshManagedFile, "utf8");
    check("managed line written: expiry-time, tailnet from, no forwarding, key, grant comment",
      managed.includes('expiry-time="') && managed.includes('from="100.64.0.0/10"') &&
      managed.includes("no-agent-forwarding") && managed.includes("no-port-forwarding") &&
      managed.includes("no-X11-forwarding") && managed.includes(sshPublicKey) &&
      managed.includes("local-agent-ssh:" + stS.grant_id), managed);
    const namesSSH = await toolNames();
    check("tools/list: 15 with ssh_revoke while grant live, mode R+grant",
      namesSSH.length === 15 && namesSSH.includes("ssh_revoke") &&
      (await healthz()).mode === "R+grant", namesSSH.join(","));
    const healthLive = structured(await callTool("health", {}));
    check("health reports live ssh grant", healthLive.live_ssh_grant === true,
      JSON.stringify(healthLive));
    const second = await propose("ssh_propose", sshArgs({ reason: "second while live" }));
    check("second ssh proposal while one live refuses", second.isError === true,
      JSON.stringify(second).slice(0, 200));
    const noConfirm = await callTool("ssh_revoke", { reason: "no confirm" });
    check("ssh_revoke without confirm refuses, line intact",
      noConfirm.isError === true && readFileSync(sshManagedFile, "utf8").includes(sshPublicKey));
    const revoked = structured(await callTool("ssh_revoke",
      { confirm: true, reason: "phase 3.5 proof done" }));
    check("ssh_revoke ends grant", revoked.status === "revoked" && revoked.grant_id === stS.grant_id,
      JSON.stringify(revoked));
    check("managed line removed by revoke, back to 14 tools, mode R",
      readFileSync(sshManagedFile, "utf8").trim() === "" &&
      (await toolNames()).length === 14 && (await healthz()).mode === "R");
  }

  // audit chain + event arc
  await sleep(1000);
  const auditOut = execFileSync(bin, ["audit", "verify", "--config", configPath], { encoding: "utf8" });
  check("audit chain verifies", /audit chain ok/.test(auditOut), auditOut.trim());
  console.log("     " + auditOut.trim());
  const auditText = readFileSync(join(configDir, "audit.jsonl"), "utf8");
  for (const ev of ["proposal_created", "proposal_refused", "exec_grant_issued",
    "exec_job_started", "exec_job_exited", "exec_job_refused",
    "approval_refused", "grant_revoke_all", "ssh_managed_cleared",
    "ssh_grant_issued", "ssh_key_authorized", "ssh_grant_revoked",
    "ssh_key_removed", "ssh_sessions_killed"]) {
    check("audit contains " + ev,
      auditText.includes(`"event":"${ev}"`) || auditText.includes(`"event": "${ev}"`));
  }
  check("audit exec_grant_issued caller is oz-phone-passkey",
    auditText.split("\n").some((l) => l.includes("exec_grant_issued") && l.includes("oz-phone-passkey")));
  check("audit revoke-all recorded killed sleeper job",
    auditText.split("\n").some((l) => l.includes("grant_revoke_all") && l.includes(sleeper.job_id)));
  check("audit sleeper exit is killed with revoke reason, never exited clean",
    auditText.split("\n").some((l) => l.includes("exec_job_exited") &&
      l.includes(sleeper.job_id) && l.includes("killed")));
  check("audit never issued a file grant in this proof",
    !auditText.includes('"event":"grant_issued"') && !auditText.includes('"event": "grant_issued"'));
  check("audit exec_job_started carries full argv",
    auditText.split("\n").some((l) => l.includes("exec_job_started") &&
      l.includes(runScript) && l.includes('"full"')));
} catch (err) {
  fail++;
  console.log("FAIL harness error: " + (err.stack || err));
  if (agentLog) console.log("agent log tail:\n" + agentLog.slice(-2000));
} finally {
  if (agentProc) agentProc.kill("SIGTERM");
  if (relay) relay.server.close();
  if (keep) console.log("kept temp dir: " + tmp);
  else rmSync(tmp, { recursive: true, force: true });
}
console.log(`\n${pass} passed, ${fail} failed`);
console.log("proof labels: software authenticator + fake relay + headless page logic,");
console.log("real linux binary + real node jobs (run/output/refusals/revoke-kill).");
console.log("NOT a phone passkey ceremony, NOT prod relay/page, NOT windows");
console.log("job-object tree kill (Lenovo drill).");
process.exit(fail ? 1 : 0);
