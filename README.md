# local-agent

gated local harness: an MCP agent that runs on oz's own machine and
lets tacitus inspect it — read-only by default, with create/update/
delete tools exposed only under short-lived, path-scoped grants that
oz issues locally or approves from his phone with a passkey signature.
the agent cannot escalate itself.

spec: [SPEC.md](SPEC.md) (v0, Dec 14, 2026, amended since). phase 0 is
ssh bootstrap over tailscale; phase 1 is the read-only agent (installed
and proven live on the Lenovo Dec 15, 2026); phase 2a adds grants and
C/U/D file tools with local issuance; phase 2b is phone approval:
slice 1 agent core (proposal tools, webauthn verification, enrollment
ceremony, relay client), slice 2 approval page + relay server, slice 3
integration proof.

## status

phase 1 (R-only) is installed and proven live on the Lenovo, and phase
2a (grants + C/U/D file tools, local issuance) is live-drilled there.
phase 2b slices 1-3 are built and live-proven: agent core
(v0.3.1-phase2b), relay server live in casu-mcp at
mcp.casuconsulto.click, approval page live at
approve.casuconsulto.click, an end-to-end integration proof
(`integration/phase2b-proof.mjs`, 50 checks: real binary + ES256
software authenticator + fake relay + page logic headless — labeled
in-file, not a phone ceremony), and the real drill (iphone passkey
enrolled, phone-approved narrow D grant, delete to trash,
outside-scope refused). phase 2b.1 (v0.3.2-phase2b1) added the
denial cooldown ladder, proposal/enrollment re-post healing, enroll
re-prompt, terminal qr, and web-push doorbell (`approve
notify-code`); relay push + page pwa shipped with it. screenshot
does not exist in this build. in R mode `tools/list` returns
the 9 read tools plus `grant_propose`/`grant_status`/`update_propose`/
`exec_propose`/`ssh_propose` (14; a proposal exposes and issues
nothing), and calling a write, exec job, or `ssh_revoke` tool by
name refuses and audits. phase 2b.2 (v0.3.3-phase2b2) adds signed
self-update: tacitus proposes an exact github release (version, url,
zip + exe sha256, changelog), oz approves or denies by passkey, and
only then does the agent download, verify both hashes, safe-extract,
rename-swap the exe, and restart under a detached helper that rolls
back to the previous binary if the new one does not prove health.
hard caps pin the url to this repo's releases with the tag naming the
version, require a newer version unless explicitly rollback-flagged
(equal/older, labeled on the page), and share the one-pending slot,
denial cooldown ladder, and rate limits with grant proposals.
`grant_status` reports both kinds. release v0.3.3-phase2b2 is on
github (asset `local-agent-windows-amd64.zip`, slim zip: exe +
install.ps1 + this readme under `local-agent/`). integration proof:
`integration/phase2b2-proof.mjs`, 56 checks — real binary + page
logic + fake relay for proposal/render/sign/verify/apply-refusal,
kind confusion both ways, replay, shared cooldown; approved-apply
success (linux swap, rollback, hash mismatch) at go-test level via
the internal fetcher seam, labeled in-file. oz's one-time elevated
install bootstraps the acls the swap needs (superseded as a separate
paste by phase 3 below: v0.4.0 carries this and exec together, one
install); the same-version rollback-flagged reinstall is the first
drill after it. spec section 4 has the full design. phase 3
(v0.4.0-phase3-exec live on the Lenovo Dec 16, 2026 via
phone-approved self-update; v0.4.1-phase3-exec fixes the windows
page-echo path-form refusal that killed the first exec drill —
field diffs now compare canonical form, exact drill payload
pinned) adds exec as a
program-allowlist job model, not a shell: exec proposals originate
as api intents the agent picks up outbound from the relay (below;
`exec_propose` is the legacy/internal inbound route) and name
1-8 exact program entries (literal argv or typed enum/int/path
slots, env names to inherit), one cwd inside the allow roots,
`max_job_seconds` <= 14400, `max_concurrent` 1-2, for oz's passkey
approval (or local issuance: `local-agent grant --exec-file
exec.json`); shell interpreters refuse by basename. under a live
exec grant, `exec_start` returns a job id immediately (stdin
closed, scrubbed env, merged stdout+stderr to a 64MiB-capped log
in the agent data dir), `exec_status`/`exec_output` (64KiB tail,
offset paging)/`exec_kill` (process tree: windows job object /
taskkill, linux process group) observe and stop it. a job survives
grant expiry to its duration cap, with status/output/kill exposed
while it runs; revoke (local or signed revoke-all) kills running
jobs. allowlist boundary, not a sandbox: a running program can do
anything the service account can do. spec section 5 has the design.
integration proof: `integration/phase3-exec-proof.mjs`, 72 checks —
real binary + page logic + fake relay + real node jobs (caps,
propose-exposes-nothing, exact card, approve, run/output,
disallowed entry/slot refusals, kind confusion both ways, replay,
revoke-all kills running job, tools vanish), labeled in-file;
phase2b (50) and phase2b2 (56) proofs still green. one elevated
install of this version bootstraps 2b.2 self-update and exec
together; the same-version reinstall drill and a first phone-
approved exec job on the Lenovo are still owed. v0.4.2-phase3-exec
(Dec 17, 2026, agent slice; not installed on the Lenovo) adds
outbound api intent pickup: while the relay is configured the
agent ambiently polls `GET /local-agent/relay/v1/intents` every
`relay_intent_poll_seconds` (default 15s), claims the FIFO head
only when no proposal is pending, turns it into the pending exec
proposal through the same gate/caps/canonical/nonce path as
`exec_propose`, posts claim `{request_id, approval_url,
proposal_expires_at}`, and posts completion `{status, detail}`
(approved/denied/expired/refused) when the proposal resolves or
the intent itself is invalid/expired. a run plan on the intent is
never auto-run — the signed bytes cover the allowlist and reason
only, so approval issues the grant and jobs start explicitly via
`exec_start`. proof level: go gate tests against a fake relay
(`relay_intents_test.go`: claim/approve/complete, FIFO + invalid
refusal, pending-leaves-queued, denial cooldown deferral, expiry,
forged-answer refusal, claim/complete retry, ambient loop); the
api-side intents routes and a live pickup on the Lenovo are still
owed. phase 3.5 (v0.5.3-phase35-ssh, Dec 21, 2026: Match User
block before administrators block + sync reapplies trusted-file
acl inheritance-stripped on every write, both device-proven in
drill; v0.5.1 sshd-integration fix, v0.5.0 Dec 18,
not installed on the Lenovo) adds the ssh grant kind: a temporary
full user shell, honestly scoped by ttl + purpose + audit + key
expiry, not by confinement. proposals originate as api intents
(`local_ssh_propose`, picked up outbound like exec; `ssh_propose`
is the same gate inbound) naming one ephemeral ed25519 public key,
one declared cwd, ttl (default 3600s, hard max 14400s), and the
purpose; oz's passkey approval authorizes the key for the config
`ssh_user` in a managed `authorized_keys` (expiry-time,
from=100.64.0.0/10, no forwarding), one live grant at a time.
expiry/revoke (ssh_revoke, signed or local revoke-all, agent
restart) removes the line and kills sessions; connect/disconnect
are audited from the openssh log where available. health reports
`ssh_available`; without the installer's one-time elevated sshd
setup (marked Match block, managed-file acl, sshd + local-agent
autostart set and verified) proposals refuse. `service_list`
gained `start_type` and `name`/`name_contains` filters so
autostart is verifiable by read. proof level: go gate tests
(canonical fixture pinned byte-exact, page-echo zero diffs) and
the phase3 proof's ssh segment (software authenticator, temp
managed file); the approve-page ssh card, api intent route, and
the Lenovo installer/sshd/session drill are parallel/owed. spec
section 5 (ssh) has the contract.

## how it fits together

```
tacitus (muse vm)
  |  https + bearer token from the vault (custom connector)
  |  via the tailscale proxy to <node>.<tailnet>.ts.net
  v
tailscale serve (on the Lenovo, tailnet-only, trusted cert)
  v
local-agent (go, stdlib only, windows service, binds 127.0.0.1 only)
  +-- mcp streamable-http: initialize, tools/list, tools/call
  +-- grant state (memory only) + loopback admin channel (grant cli)
  +-- path policy: allow roots + denylist, canonicalization first
  +-- hash-chained audit jsonl; unwritable audit = refusal
```

## tools

| tool | what |
|---|---|
| `health` | version, mode (`R`), uptime, node |
| `system_info` | os, arch, cpus, ram, uptime, user |
| `disk_usage` | volumes; with `path`, one-level subtree sizes |
| `dir_list` | entries with size/mtime, paged, capped |
| `file_read` | text only, capped (default 1 MiB), binary refuses |
| `file_stat` | size, mtime, optional sha256 (256 MiB cap) |
| `process_list` | by memory desc; command lines omitted |
| `service_list` | os services, state, and `start_type`; `name`/`name_contains` filters reach past the alphabetical cap |
| `diagnose` | fixed catalog: `disk_suspects`, `recent_large_files`, `listening_ports` |
| `grant_propose` | propose an exact grant scope for oz's phone approval; exposes/issues nothing |
| `grant_status` | pending / approved / denied (+ oz's text) / expired / applied / rolled_back for a grant, update, exec, or ssh proposal (result carries `kind`) |
| `update_propose` | propose an exact self-update release for oz's phone approval; exposes/issues/downloads nothing |
| `exec_propose` | legacy/internal only: propose an exact exec program allowlist inbound for oz's phone approval; the primary route is api intents picked up outbound (below). exposes/issues/runs nothing |
| `exec_start` / `exec_status` / `exec_output` / `exec_kill` | job tools, only under a live exec grant (status/output/kill also while a job runs past grant expiry) |
| `ssh_propose` | propose a temporary full-shell ssh grant (ephemeral ed25519 key, declared cwd, ttl, purpose) for oz's phone approval; primary route is api intents outbound. exposes/issues nothing |
| `ssh_revoke` | end the live ssh grant (confirm + reason): key line removed, sessions killed; only exposed while a grant is live |

`diagnose` is where "run a command" lives in R mode: pre-vetted,
fixed-argv diagnostics. no caller-supplied argv and no shell in R;
exec argv exists only as oz-approved allowlist templates under an
exec grant. `disk_suspects` reports sizes only for its fixed catalog
of cache/model/temp locations, some outside the allow roots; contents
are never read through it and the denylist still binds. profile-relative
suspects resolve against `profile_root` in config (oz's profile), not
the service account's.

### C/U/D — only under a live grant

| verb | tools |
|---|---|
| C | `file_create` (create-only), `dir_create` |
| U | `file_write` (atomic, timestamped backup unless grant says otherwise), `file_move`, `file_copy` |
| D | `file_delete`, `dir_delete` (trash by default; hard delete and recursive need explicit grant flags) |

every mutation requires `confirm=true` and a non-empty `reason`,
enforced server-side, and lands in the audit log twice (started, then
outcome) with the grant id. if the pre-mutation audit entry cannot be
written, the mutation does not happen.

## grants

```
local-agent grant --verbs UD --path C:\Users\oz\Downloads --ttl 30m --reason "disk cleanup"
local-agent grants
local-agent revoke <grant-id>
local-agent revoke-all
```

grants name verbs separately, path scopes inside the allow roots,
optional tool narrowing, expiry (30m default, 60m hard max, both
config), and a reason. they live in memory only: expiry, revocation,
and service restart all return the agent to R and remove the tools
from `tools/list`. issuance talks to a loopback admin channel
(`admin_port`, default port+1, never routed by tailscale serve)
authenticated by an admin token file in the config dir — on windows
that means an elevated powershell, because the config dir acl is
SYSTEM/Administrators/service only. there is no MCP tool that issues,
extends, or widens a grant: `grant_propose` only records an exact scope
for oz to sign.

## phone approval (phase 2b)

tacitus asks oz in chat first, then a proposal is stored as the
single pending request (15-minute expiry (oz dec 18, was 5), 128-bit nonce,
rate-limited, denial cooldown ladder 60s/5m/15m-cap after signed
denials) and posted to the relay mailbox — re-posting every poll
cycle, so a relay restart mid-proposal heals instead of stranding
it. routing by kind: grant/update proposals still originate from
the inbound `grant_propose`/`update_propose` tools; exec proposals
originate at the api as intents (`{intent_id, kind:"exec",
request:{entries, cwd, reason, max_job_seconds, max_concurrent,
ttl_seconds}, created_at, expires_at, status}`) and the agent
picks them up outbound — ambient `GET
/local-agent/relay/v1/intents` every `relay_intent_poll_seconds`
(default 15s) while the relay is configured, FIFO, at most one
claim per cycle and only when no proposal is pending (while one
is pending the queue is left untouched). a claimed intent becomes
the pending proposal through the exact `exec_propose`
gate/caps/canonical/nonce path, then the agent posts
`POST /intents/{id}/claim` `{request_id, approval_url,
proposal_expires_at}`; invalid or already-expired intents complete
refused/expired with detail instead, and transient gate state
(denial cooldown, rate limit) leaves the intent queued. the agent
tracks the intent by request_id and posts
`POST /intents/{id}/complete` `{status, detail}` on signed
approval, signed denial, proposal expiry, or refusal (including a
signed revoke-all cancelling it, completed refused with the
revoke named). claim/complete retry the identical body until a
2xx lands. an intent run plan (`run:[{entry,args}]`) is never
auto-run: it is not in the signed bytes, so approval issues the
grant and jobs start explicitly via `exec_start`; the completion
detail says so. inbound `exec_propose` remains only as the
legacy/internal route. oz approves, narrows, or denies at
`https://approve.casuconsulto.click` with a passkey; the agent verifies
the webauthn signature itself (rpId `approve.casuconsulto.click` — the
narrowest binding, so no sibling subdomain can ever invoke these keys;
UV required; ES256/EdDSA/RS256) against pinned public keys in
`approvers.json`, re-validates the signed scope against the hard caps,
and only then issues, with `issued_by: oz-phone-passkey`. the nonce
burns on approve, deny, and garbage alike. signed denial carries oz's
optional text; signed revoke-all kills live grants and the pending
request; signed enroll/widen/extend refuse. the relay is untrusted
and polled outbound only: a fast cycle while a proposal is pending
or enrollment is open, one caller-driven cycle on
`grant_propose`/`grant_status`, and the ambient intent cycle
(default 15s) whenever the relay is configured, which also
collects signed revocations. relay down = proposals stay local
and expire, intents stay queued at the api; nothing fails open.

enrollment is a local ceremony, never remote:

```
local-agent approve enroll --name phone   # elevated; one-time code + qr + instructions
local-agent approve list
local-agent approve revoke phone
local-agent approve submit --file signed-message.json   # paste fallback
local-agent approve notify-code            # elevated; one-time push subscribe code + qr
local-agent approve notify-revoke          # drop all push subscriptions at the relay
```

the key cannot approve until its test signature verifies AND oz
confirms the credential fingerprint in the local cli (non-yes input
re-prompts; no/cancel/quit cancels). push notifications: `notify-code`
registers only the code's hash with the relay (10-minute expiry, fail
closed if the relay is unreachable); the page subscribes directly with
the relay, so the subscription never reaches the agent and the push is
a doorbell, not an authority. canonical
encoding + challenge fixture vectors for the approval page live in
`testdata/canonical-fixtures.json`; the relay interface contract is
documented in `relay.go`.

## security model, briefly

- bearer token, constant-time compare against a stored sha256 hash;
  the token itself is shown once at generation and stored nowhere.
  unauthenticated requests get 401 and an audit entry. rate limited,
  request-size capped, per-call timeouts, concurrency capped.
- path policy on every call: canonicalize (`.`, `..`, symlinks,
  junctions, 8.3 names), then allow roots, then denylist — `.ssh`,
  `.gnupg`, browser profiles, password-manager data, `.env*`,
  key/token/secret name patterns, and the agent's own config/audit
  tree refuse even inside an allow root.
- every call, allowed or refused, lands in the hash-chained audit
  jsonl (arguments summarized, contents never). if the audit write
  fails, the result is withheld. `local-agent audit verify` checks
  the chain; a corrupt chain at startup refuses to serve.
- loopback bind only. the lan, the internet, and other tailnet nodes
  cannot reach it except through `tailscale serve` https + token. the
  admin channel is a separate loopback port serve never proxies.
- grant caps bind every issuer, including a valid phone signature: ttl
  at/under the hard max, paths inside allow roots, never the
  config/audit tree, a denylisted tree, or the whole profile;
  verbs/tools from the known set (exec/screenshot grants refuse as
  unknown). the canonical grant encoding is fixture-tested — it is
  what the passkey signs.
- phone approval keys are pinned public keys only (`approvers.json`,
  config-dir acl); the private key never leaves oz's phone. someone at
  the open laptop cannot approve: local presence is not a signature.
- kill switch is local: `local-agent revoke-all`, stop the service,
  turn serve off, rotate the token — none of it needs tacitus or the
  network.

## build

go stdlib only, no dependencies.

```
go build -o local-agent .                              # host os
GOOS=windows GOARCH=amd64 go build -o local-agent.exe . # Lenovo
go vet ./... && go test ./...
```

## run (dev / linux)

```
./local-agent token generate --config ./config.json --allow-root ~/Downloads
./local-agent serve --config ./config.json
curl http://127.0.0.1:47832/healthz
./local-agent grant --config ./config.json --verbs D --path ~/Downloads --ttl 5m --reason "drill"
./local-agent grants --config ./config.json
./local-agent revoke-all --config ./config.json
./local-agent audit verify --config ./config.json
```

a systemd unit for the later linux node is in
[local-agent.service](local-agent.service).

## config

json, unknown fields refuse. defaults in parentheses:

| field | meaning |
|---|---|
| `port` (47832) | loopback listen port |
| `node_name` (hostname) | reported by `health` |
| `token_id`, `token_hash` | set by `token generate/rotate`; never hand-edit the hash |
| `allow_roots` | the only trees tools may touch; absolute paths, `~`/`%VAR%`/`$VAR` expand |
| `deny_paths` | extra trees to refuse, on top of the built-in denylist |
| `audit_path` (`<config dir>/audit.jsonl`) | hash-chained audit log |
| `max_file_read_bytes` (1 MiB) | `file_read` cap |
| `max_dir_entries` (500) | `dir_list` page cap |
| `max_request_bytes` (64 KiB) | http request cap |
| `rate_limit_per_minute` (120) | global token bucket |
| `command_lines_enabled` (false) | reserved; command lines are never returned |
| `profile_root` | oz's user profile; diagnose suspects + grant caps resolve against it |
| `admin_port` (port+1) | loopback grant-issuance channel; never serve-routed |
| `grant_default_ttl_seconds` (1800) | default grant lifetime |
| `grant_max_ttl_seconds` (3600) | hard grant lifetime cap |
| `max_write_bytes` (1 MiB) | per create/write text cap |
| `max_copy_bytes` (256 MiB) | per file_copy cap |
| `trash_dir` (`<config dir>/trash`) | where D-verb deletes land by default |
| `relay_base_url` (`https://mcp.casuconsulto.click`) | phone-approval relay mailbox (casu-mcp relay module) |
| `relay_key` | mailbox credential generated by `config ensure`; empty = relay disabled |
| `relay_intent_poll_seconds` (15) | ambient outbound api-intent pickup interval; 1..3600 |

default allow roots at token generation: `Downloads`, `Documents`,
`Desktop` under the user profile (the explicit short list from spec
section 12, not the whole profile). add project roots with
`--allow-root` or by editing config and restarting. **do not put the
config directory above an allow root** — the config tree is
denylisted, so everything under it refuses; the agent warns at
startup if it sees that layout.

## install on the Lenovo (oz's steps, after disk cleanup)

prerequisite: gigabytes free, not megabytes. then, in order:

1. phase 0 (optional but specced): enable the windows OpenSSH server,
   tacitus's key in `authorized_keys`, firewall scoped to the
   tailscale interface, password auth off; prove `whoami` over the
   tailnet. this is bootstrap/break-glass and gets disabled once the
   agent is proven (spec principle 7).
2. release zip extracts a `local-agent\` subfolder: from the
   download dir, `cd la\local-agent` first (adjust `la` to the
   extract dir), then elevated powershell:
   `powershell -ExecutionPolicy Bypass -File .\install.ps1`
   it creates `%ProgramData%\local-agent`, generates the token
   (shown once — that is the only copy), registers the service as
   `NT SERVICE\local-agent`, locks acls, grants the service read on
   the allow roots, starts it, and health-checks loopback.
3. expose tailnet-only https (never `funnel`, which is public):
   `tailscale serve --bg http://127.0.0.1:47832`
4. hand the token to tacitus for vault registration as a custom
   connector: host `<node>.<tailnet>.ts.net`, endpoint
   `https://<node>.<tailnet>.ts.net/mcp`, bearer in the
   `Authorization` header. tacitus builds the connector helper; the
   token never goes in chat, a file, or git on the vm side.
5. prove it: tacitus answers "what ate the disk" through
   `diagnose disk_suspects`, an unauthenticated request 401s, a
   denylist read refuses, `audit verify` passes.

upgrade: re-run `install.ps1` elevated with the new exe beside it. it
stops both services (`local-agent` + `local-agent-ssh-sync`, same
exe), replaces the exe, restarts both, records `profile_root`, widens
allow-root acls to modify, and restarts — config, token, and audit are
preserved, and live grants die with the restart (by design).

token rotation: `local-agent.exe token rotate --config
%ProgramData%\local-agent\config.json`, restart the service,
re-register in the vault. uninstall: stop + delete the service,
`tailscale serve --https=443 off`; audit and trash stay unless oz
purges them.

## known limits

- phase 2b.2 + phase 3 live proof is owed: oz's elevated bootstrap
  install of v0.4.0-phase3-exec (carries both), then the same-version
  rollback-flagged reinstall
  drill (windows rename-running-exe + service failure-action restart
  + helper rollback are compile-/linux-proven only until then).
  windows-specific proof outstanding: admin token file acl behavior,
  junction escapes on ntfs, service account modify on allow roots.
- write tools are text-only (utf-8, no nul); binary create/write is not
  a surface. `file_move` refuses cross-volume rather than silently
  becoming copy+delete.

- windows service-account containment cuts both ways: the virtual
  account reads only what install granted, so `disk_suspects`
  locations outside the allow roots (AppData caches, WSL packages)
  may under-report sizes until narrowly granted. sizes are floors
  when `partial` is set; entry budgets bound every walk.
- the audit log grows unbounded; rotation is a phase 2/3 question.
  verification is O(n) at startup and on demand.
- `process_list` cpu/start data is best-effort per os; command lines
  are never returned in this build.
- no tray, no screenshot (later cuts). if tacitus
  needs a write, it asks oz, and oz issues a grant locally or approves
  the exact proposed scope from his phone.
