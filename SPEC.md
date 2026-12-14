# local-agent — gated local harness for oz's machines

status: spec v0, Dec 14, 2026. oz's call same day: option 2 (local MCP
agent) over raw ssh, because the actions can be gated. "only expose C_UD
when those needs to be exposed, but default to R." ssh stays as phase 0
bootstrap / break-glass only.

working name `local-agent` until oz renames it.

## 1. purpose

let tacitus run commands and inspect files on oz's local machine (first
target: the Lenovo, Windows side) without oz copy-pasting PowerShell
output back and forth, and without handing a remote agent an ungated
shell on his daily machine.

the motivating incident, Dec 14, 2026: the Lenovo's Windows disk hit
75mb free while oz was at New Obsession. diagnosis meant oz running a
pasted script and relaying output. with this agent, tacitus reads the
disk state directly, proposes the cleanup, and only gets write access
for the specific cleanup oz approves.

verified starting facts (Dec 14, 2026):

- the muse vm is already enrolled on oz's tailnet, and the Lenovo
  (Windows side) is an enrolled node on it. Tailscale was installed on
  the Windows side, not the Arch side (recorded Nov 18, 2026).
- reachability is proven, not assumed: an existing local service on the
  Lenovo answered a read-only request from the vm over the tailnet on
  Dec 14. the tunnel works; what is missing is an endpoint designed
  for tacitus.
- no ssh server answered properly on the Lenovo that day (banner
  exchange timed out — inconclusive between "not installed", "not
  running", and "firewalled", but certainly not usable as-is).
- the disk at 75mb free is a hard prerequisite: nothing gets installed
  or enabled until gigabytes are freed. phase 0 starts after cleanup.

## 2. principles

1. **R by default.** the agent boots, restarts, and idles in read-only
   mode. read tools are always exposed. that is the resting state,
   not a setting someone has to remember to restore.
2. **C_UD unexposed, not merely denied.** create, update, and delete
   tools do not appear in `tools/list` at all until a grant exposes
   them. a caller in R mode cannot even see the write surface, let
   alone call it. (calls to unexposed tools still refuse, defense in
   depth — unexposed is the policy, refusal is the backstop.)
3. **the agent cannot escalate itself.** no MCP tool issues, extends,
   or widens a grant. grants originate locally on the machine (cli /
   tray, oz physically or remotely present at the machine) or arrive
   through the phase-0 ssh channel. if tacitus could grant itself
   write access, the gate would be theater.
4. **grants are narrow and mortal.** a grant names verbs (any subset
   of C, U, D separately), path scopes, an expiry, and a reason.
   default ttl 30 minutes. grants live in memory only: restarting the
   agent revokes everything and returns to R. expiry and revocation
   both remove the tools from `tools/list` again.
5. **every mutation is confirmed, reasoned, and audited.** even inside
   a live grant, each C/U/D call carries `confirm=true` and a
   non-empty `reason`, enforced server-side. every call, read or
   write, allowed or refused, lands in a hash-chained audit log on
   the machine (same pattern as casu-discord-admin).
6. **fail closed.** config unreadable, audit log unwritable, grant
   state ambiguous, path canonicalization failing — the agent refuses
   writes, and if in doubt refuses everything except health. a broken
   gate must never fail open.
7. **ssh undermines the gate, so ssh is temporary.** a permanently
   open raw shell next to a gated agent makes the gating policy, not
   a boundary. phase 0 ssh exists to bootstrap and as break-glass;
   once the agent is proven, ssh server gets disabled (or kept only
   by explicit oz ruling with this tradeoff named in the record).
8. **local kill switch.** oz can stop the service, revoke all grants,
   or rotate the token from the machine itself, without tacitus, the
   vm, or the network cooperating.

## 3. architecture

```
tacitus (muse vm)
  |  https, bearer token from vault (custom connector)
  |  via tailscale proxy to the node's MagicDNS name
  v
tailscale serve (on the Lenovo)  -- publicly trusted cert for
  |                                 <node>.<tailnet>.ts.net
  v
local-agent (go, stdlib only, windows service)
  binds 127.0.0.1 only; tailscale serve is the only way in
  |
  +-- mcp endpoint (streamable http): initialize, tools/list, tools/call
  +-- grant state (memory only) + local grant cli / tray
  +-- path policy (allow roots, denylist, canonicalization)
  +-- hash-chained audit jsonl on disk
  +-- tool implementations (fixed argv diagnostics, file ops, gated exec)
```

why this shape:

- muse's credential system only swaps a saved credential into https
  requests to a registered host with a publicly trusted certificate.
  `tailscale serve` provides exactly that for the MagicDNS name, so
  the token lives in the vault and never in a file, env var, or chat
  on the vm side. (verified against the tailscale connector doc,
  Dec 14, 2026.)
- loopback bind + serve means the agent is unreachable from the lan,
  from the public internet, and from other tailnet nodes except
  through serve's https front door with the token.
- go stdlib only, one static exe, same as casu-discord-admin: no
  runtime to install on a disk-starved machine, cross-compiles from
  the vm, windows service support via the standard service manager
  interface.

## 4. exposure modes and grants

### modes

- **R** — resting state. read tools exposed. no grant active.
- **R + grant** — one or more grants active; the C/U/D tools those
  grants cover appear in `tools/list`, scoped as granted. when the
  last grant expires or is revoked, the agent is back in R and the
  tools vanish from the list.

there is no persistent "write mode" toggle. write exposure is always
a grant with a clock on it.

### grant shape

```json
{
  "id": "grant-20261214-01",
  "verbs": ["U", "D"],
  "paths": ["C:\\Users\\oz\\Downloads"],
  "tools": ["file_delete", "exec"],
  "issued_by": "oz-local-cli",
  "issued_at": "2026-12-14T11:30:00-06:00",
  "expires_at": "2026-12-14T12:00:00-06:00",
  "reason": "disk cleanup: clear downloads cache"
}
```

- `verbs`: subset of C, U, D. each verb is granted separately; a U
  grant does not imply D. oz's "C_UD" phrasing is the design: R is
  the constant, the other three are the variables.
- `paths`: absolute path scopes. a write outside every granted path
  refuses, even with the right verb.
- `tools`: optional narrowing to named tools within the verbs.
- `reason`: required, human-readable, lands in the audit log.

### issuance channels, in trust order

1. **local cli on the machine**: `local-agent grant --verbs UD
   --path C:\Users\oz\Downloads --ttl 30m --reason "..."`, plus
   `local-agent grants`, `local-agent revoke <id>`,
   `local-agent revoke-all`. talks to the service over a loopback
   admin socket / named pipe that is never exposed through serve.
2. **tray app** (phase 3, optional): same operations with a visible
   indicator when a grant is live — oz should be able to *see* that
   his machine is writable right now.
3. **phase-0 ssh**: oz (or tacitus, on oz's explicit instruction in
   the current conversation) runs the local cli over ssh. this is
   how grants get issued before the tray exists, and the break-glass
   path after.

explicitly not a channel: the MCP endpoint itself. no tool, no
"request elevation" flow inside the protocol. if tacitus needs write
access, it asks oz in chat; oz issues the grant through a local
channel; the tools appear. the asking happens in the open.

## 5. tools

### R — always exposed

- `health` — agent version, mode (R or grant summary), uptime, node
  name. no paths, no contents.
- `system_info` — os, cpu, ram, uptime, logged-in user.
- `disk_usage` — per-volume total/used/free; optional path argument
  returns that subtree's size breakdown one level deep (the Dec 14
  disk script, as a tool). bounded depth, bounded time, skips
  junctions it cannot resolve.
- `dir_list` — entries with size and mtime, paged, capped.
- `file_read` — text files only, size-capped (default 1mb), denylist
  enforced (section 6), binary content refused with metadata instead.
- `file_stat` — size, mtime, hash on request.
- `process_list` — name, pid, cpu, memory, start time. command lines
  omitted by default (they leak paths and sometimes secrets); a
  config flag can enable them.
- `service_list` — windows services and their state.
- `diagnose` — fixed-argv read-only diagnostics by name from a
  built-in catalog (e.g. `disk_suspects`: the known cache/model/temp
  locations and their sizes; `recent_large_files`; `listening_ports`).
  no caller-supplied argv, no shell. this is where "run a command"
  lives in R mode: pre-vetted commands, not arbitrary ones.

### C — exposed only under a C grant

- `file_create` — new file only; refuses if the path exists (that
  would be U). parent must be inside a granted path.
- `dir_create` — same shape.

### U — exposed only under a U grant

- `file_write` — replace contents of an existing file; atomic via
  temp-file-and-rename inside the same directory; keeps a timestamped
  backup copy unless the grant says otherwise; size-capped.
- `file_move` / `file_copy` — both endpoints must be inside granted
  paths.

### D — exposed only under a D grant

- `file_delete` — moves to the recycle bin / a local-agent trash
  directory by default, never hard-deletes. hard delete requires the
  grant to say so explicitly (`"hard_delete": true` in the grant,
  settable only at issuance, locally).
- `dir_delete` — empty dirs by default; recursive requires the grant
  to name that exact path.

### exec — the honest exception

generic command execution cannot be classified into C/U/D; a shell
can do all three. so:

- `exec` is exposed only under a grant covering **all of C, U, and D**
  plus the `exec` tool named in the grant. anything less, and the
  tool does not exist in the list.
- argv form by default (`program` + `args` array, no shell parsing).
  shell form (`powershell -Command ...`) requires `"shell": true` in
  the grant.
- cwd must be inside a granted path. timeout required (default 60s,
  max 10m). stdout/stderr capped and truncated with a marker. exit
  code returned. environment is a clean allowlist, not oz's full
  user environment.
- every exec lands in the audit log with full argv. no exceptions,
  including refused ones.

## 6. path policy

- **allow roots** in config: the only trees any tool may touch, read
  or write. default proposal: oz's user profile minus the denylist,
  plus explicitly added project roots. anything outside refuses.
- **denylist, always, even inside allow roots, even under grant:**
  credential and secret stores — `.ssh`, `.gnupg`, browser profile
  directories, password-manager data, `.env*` files, key/token/secret
  files by name pattern, the local-agent config and audit directory
  itself. reading these is refused in R mode too; the gate is not
  only about writes.
- **canonicalization before every check**: resolve `.`/`..`, symlinks,
  junctions, and 8.3 short names, then check the real path against
  allow roots, denylist, and grant paths. a junction inside an
  allowed tree pointing outside it does not smuggle access.
- case-insensitive comparison on windows; trailing-slash and
  separator normalization in one place, unit-tested.

## 7. auth and transport

- bearer token, generated at install, shown once to oz for vault
  registration via the custom-connector flow, stored on the machine
  in the service config with acl restricted to the service account
  and administrators. rotation = local cli command + re-register.
- constant-time token comparison. unauthenticated requests get 401
  and an audit entry; rate-limited.
- request size caps, per-call timeouts, no redirects, json only.
- the admin channel (grant cli) is loopback/named-pipe only and is
  not routed by serve. network callers, token or not, cannot reach it.

## 8. audit

append-only jsonl on the machine, hash-chained (each entry carries
the previous entry's hash), same pattern as casu-discord-admin.
every entry: timestamp, caller identity (token id), tool, verb,
arguments summary (paths and sizes; file contents never), grant id
if any, confirm/reason for mutations, result or refusal reason,
duration. grant issuance, expiry, and revocation are entries too.
`local-agent audit verify` checks the chain. if the audit log cannot
be written, mutations refuse (principle 6).

## 9. install and operation (windows first)

- single exe + `install.ps1` (pure ascii — powershell 5.1 encoding
  trap, standing rule): creates `%ProgramData%\local-agent\` (config,
  audit, trash), registers the windows service running as a
  least-privilege account that can still read oz's profile (open
  question, section 12), sets the config acl, generates the token,
  prints the `tailscale serve` command and the vault registration
  details for oz. idempotent; re-running upgrades in place and
  preserves config/audit.
- updates: signed release from the github repo with checksum
  verification in the installer; the agent never self-updates
  silently. version is reported by `health` so tacitus can see drift.
- uninstall removes the service and serve config; audit log and trash
  are kept unless oz says purge.
- arch/linux node later: same binary, systemd unit, same policy
  engine. the Lenovo's Arch side is a separate tailnet node and
  would be a separate agent instance with its own token and grants.

## 10. phases

- **phase 0 — ssh bootstrap.** prerequisite: disk cleanup done,
  gigabytes free. enable the windows OpenSSH server, tacitus's key
  in authorized_keys, firewall scoped to the tailscale interface,
  password auth off. prove: tacitus runs `whoami` and a disk read
  over the tailnet. purpose is bootstrap and break-glass, and it is
  explicitly temporary (principle 7).
- **phase 1 — agent, R only.** build the go service with health,
  system/disk/dir/file/process/service reads, diagnose catalog, path
  policy, audit, token auth, serve https, vault registration,
  connector helper on the vm. no C/U/D code paths compiled in yet —
  the write surface does not exist, which is stronger than disabled.
  prove: tacitus answers "what ate the disk" end to end through the
  agent, unauthenticated request 401s, denylist read refuses, audit
  chain verifies.
- **phase 2 — grants + C_UD.** grant state, local cli, dynamic
  tools/list, C/U/D tools, gated exec, confirm+reason enforcement.
  prove the gate with tests (section 11) and a live drill: R mode
  tools/list has no writes; oz issues a 5-minute D grant scoped to a
  scratch dir; delete works there and refuses outside it; grant
  expires; tools vanish; audit shows the whole arc.
- **phase 3 — tray + polish.** visible grant indicator, one-click
  revoke-all, grant presets ("disk cleanup", "project edit") that
  prefill verbs/paths/ttl for oz to approve locally. then disable
  the phase-0 ssh server, or record oz's ruling to keep it.
- **phase 4 — second node.** Arch side / MacBook instance, same
  spec, per-node token and policy. only if phase 1–3 earn it.

## 11. tests

the gate is the product; tests target it first.

- tools/list in R contains zero C/U/D/exec tools.
- calling an unexposed tool in R refuses and audits.
- grant with only U exposes U tools, not C or D; exec requires C+U+D
  and the named tool.
- expired grant: tools disappear, in-flight scope refuses.
- write outside granted paths refuses; junction escape refuses;
  `..` escape refuses; case-variant path is still caught.
- denylist read refuses in R and under a full grant.
- mutation without confirm or reason refuses.
- delete goes to trash; hard delete without grant flag refuses.
- audit chain verifies after a mixed allowed/refused session; audit
  write failure blocks mutations.
- unauthenticated and wrong-token requests 401; admin channel
  unreachable through serve.
- restart during a live grant returns to R.

## 12. open oz calls

- name: `local-agent` is a placeholder. rename freely.
- grant ttl default (30m proposed) and hard maximum.
- allow roots default: whole profile minus denylist, or a short
  explicit list oz extends as needed? (tacitus leans explicit list:
  downloads, documents, desktop, project dirs — R mode reading the
  whole profile is broader than the use case needs.)
- service account: run as oz (simple, full profile access, larger
  blast radius if the agent itself is compromised) vs a dedicated
  account with granted read access to the allow roots (more setup,
  real containment). tacitus leans dedicated account.
- exec in v1 of phase 2, or file tools only until the gate has a
  track record?
- phase-0 ssh end state: disable after phase 3 (proposed) or keep
  as permanent break-glass with the tradeoff recorded.
- tray app in phase 3, or cli-only forever?

## 13. risks, named plainly

- **token leak = read access to the allow roots.** R mode is not
  harmless; it is read access to oz's files. the denylist, allow
  roots, vault storage, and rotation exist because of this.
- **prompt injection through file contents.** tacitus reading files
  through the agent will read untrusted text that may try to talk it
  into requesting a grant or misusing one. the defense is structural:
  tacitus cannot issue grants, mutations need oz-issued scope plus
  confirm/reason, and the audit log makes misuse visible after the
  fact. it does not make tacitus immune to being talked into asking.
- **the agent is a new privileged service on the daily machine.**
  stdlib-only, loopback bind, serve-only ingress, least-privilege
  account, and signed updates are the mitigations; the residual risk
  is real and oz accepts it knowingly or not at all.
- **windows path semantics are a swamp** (junctions, short names,
  case, reserved names). canonicalization gets its own test suite
  before any write tool ships.
