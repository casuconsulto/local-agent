# local-agent

a gated agent that runs on the machine owner's own computer and lets
an ai agent inspect it — read-only by default. write, exec, and ssh
access exist only under short-lived, narrowly-scoped **grants** that
the owner issues locally or approves from their phone with a passkey
signature (a passkey is a device-held cryptographic credential,
approved with biometrics or a device pin; the private key never
leaves the phone). the ai cannot escalate itself: it can propose an exact
scope, and only the owner's signature (or a local command) turns a
proposal into access.

in this repo's setup the owner is oz, the ai is tacitus (an agent
running in a cloud vm), and the machine is oz's windows laptop; the
agent also builds and runs on linux. it speaks MCP (the model
context protocol ai tools use to call external tools) over http.

design: [SPEC.md](SPEC.md). dated build/proof history:
[docs/history.md](docs/history.md).

## how it fits together

```
ai agent (cloud vm)
  |  https + bearer token, via tailscale (private network) only
  v
tailscale serve (on the owner's machine, tailnet-only, trusted cert)
  v
local-agent (go, stdlib only, windows service or linux binary,
             binds 127.0.0.1 only)
  +-- mcp streamable-http: initialize, tools/list, tools/call
  +-- grant state (memory only) + loopback admin channel (grant cli)
  +-- path policy: allow roots + denylist, canonicalization first
  +-- hash-chained audit log; unwritable audit = refusal
```

## tools

read tools are always available (mode `R`):

| tool | what |
|---|---|
| `health` | version, mode, uptime, node |
| `system_info` | os, arch, cpus, ram, uptime, user |
| `disk_usage` | volumes; with `path`, one-level subtree sizes |
| `dir_list` | entries with size/mtime, paged, capped |
| `file_read` | text only, capped (default 1 MiB), binary refuses |
| `file_stat` | size, mtime, optional sha256 (256 MiB cap) |
| `process_list` | by memory desc; command lines omitted |
| `service_list` | os services, state, and `start_type`; name filters |
| `diagnose` | fixed catalog: `disk_suspects`, `recent_large_files`, `listening_ports` |

proposal tools are also always available, but a proposal exposes and
issues nothing — it records an exact scope for the owner to approve
or deny (see phone approval below):

| tool | proposes |
|---|---|
| `grant_propose` | a file create/update/delete grant |
| `update_propose` | a self-update to an exact signed release |
| `exec_propose` | an exec program allowlist (legacy/internal route; normally exec proposals arrive as api intents the agent picks up outbound) |
| `ssh_propose` | a temporary ssh shell grant (same intent route) |
| `grant_status` | status of any pending/queued/resolved proposal, with queue state |
| `proposal_cancel` | withdraw a queued proposal |

`diagnose` is where "run a command" lives in read mode: pre-vetted,
fixed-argv diagnostics. there is no caller-supplied argv and no shell
in read mode.

### only under a live grant

- **file writes** — `file_create` (create-only), `dir_create`,
  `file_write` (atomic, timestamped backup unless the grant says
  otherwise), `file_move`, `file_copy`, `file_delete`, `dir_delete`
  (trash by default; hard delete and recursive need explicit grant
  flags). every mutation requires `confirm=true` and a non-empty
  `reason`, enforced server-side, and is audit-logged before and
  after; if the pre-mutation audit entry cannot be written, the
  mutation does not happen.
- **exec jobs** — `exec_start` / `exec_status` / `exec_output` /
  `exec_kill`, under an owner-approved program allowlist (1–8 exact
  program entries with literal or typed argv slots, one working
  directory inside the allow roots, duration and concurrency caps).
  this is a job model, not a shell: shell interpreters refuse by
  basename, stdin is closed, the environment is scrubbed, and output
  goes to a capped log. it is an allowlist boundary, not a sandbox —
  a running program can do anything the service account can do.
- **ssh** — a temporary full user shell: an ephemeral ed25519 key
  authorized for a declared purpose and ttl (default 1h, hard max
  4h), tailnet-source-restricted, no forwarding. the live ssh
  grant cap defaults to 64 — unrealistically high, effectively
  uncapped; the owner can sign a cap override from the approval
  page to admit one specific queued ssh proposal and raise the
  cap (max 256) until the override's signed expiry (revoke-all
  also ends it; the admitted proposal resolving or the live
  count falling back does not). each grant has
  its own key line;
  expiry or revoke removes that line and kills only sessions
  attributed to that key's fingerprint (unattributed sessions are
  left running and audited; revoke-all is the blunt instrument).
  this is honestly scoped by time, purpose, and audit — not by
  confinement.
- **self-update** — the agent downloads an exact approved release
  from this repo's github releases, verifies both zip and exe
  sha256, swaps the binary, and rolls back automatically if the new
  one does not prove health.

when no grant is live, the grant-only tools do not appear in
`tools/list` at all, and calling one by name refuses and audits.

## grants

the owner can also issue grants locally, no phone involved:

```
local-agent grant --verbs UD --path C:\Users\oz\Downloads --ttl 30m --reason "disk cleanup"
local-agent grants
local-agent revoke <grant-id>
local-agent revoke-all
```

grants name verbs separately (`C` create, `U` update, `D` delete —
reads need no grant), path scopes inside the configured
allow roots, optional tool narrowing, an expiry (30m default, 60m
hard max for file grants), and a reason. they live in memory only:
expiry, revocation, and service restart all return the agent to
read-only. issuance talks to a loopback admin channel authenticated
by a token file in the config dir. there is no MCP tool that issues,
extends, or widens a grant.

## phone approval

the ai asks the owner in chat first; then a proposal enters a fifo
queue in the agent (max 64 queued + up to 64 signable at once
across grant, update, exec, and ssh; `settings.max_signable`,
default 64, range 1..256). each signable proposal carries its own
nonce/challenge and 15-minute expiry; signing one frees its spot
immediately while the signed grant runs, and the queue head
promotes into it. queued proposals expose and issue nothing,
expire after 4 hours waiting, and promote in fifo order with a
fresh nonce and clock. an ssh proposal reaching the head while
the ssh cap is full (live grants + signable ssh reservations)
waits there blocked-on-cap until a grant ends, a reservation
resolves, or the owner signs a cap override admitting that
specific proposal beside any other signable ones. proposals are
rate limited, with a denial cooldown ladder after signed denials
(cooldown blocks new promotions; already-signable proposals stay
signable). every signable proposal, plus a blocked queue head, is
posted to a relay mailbox the agent polls outbound-only. the owner approves,
narrows, or denies at an approval page with a passkey; the agent
verifies the webauthn signature itself against pinned public keys
(`approvers.json`), re-validates the signed scope against the hard
caps, and only then issues. the relay is untrusted: relay down means
proposals stay local and expire — nothing fails open. exec and ssh
proposals normally originate as intents at the api and are picked up
by the agent's outbound polling; an intent's run plan is never
auto-run, because the signed bytes cover the allowlist and reason
only.

enrollment of an approver key is a local ceremony, never remote:

```
local-agent approve enroll --name phone   # elevated; one-time code + qr
local-agent approve list
local-agent approve revoke phone
local-agent approve notify-code           # web-push doorbell subscribe code
```

## vault fill prompt

vault secret requests can be filled locally instead of the
in-chat widget or browser link: the vault-signed manifest
(recipient key, purpose, fields, scope, expiry inside the
signature) arrives over the relay poll, the agent verifies it
against the pinned vault identity, and the same binary's
`vault-prompt` helper — running in the owner's session via a
logon task, since the service cannot show ui — opens the
input window. values are sealed in the helper process to the
recipient key; only ciphertext crosses back to the service,
which posts it to vault. casu-deck gets a notification only,
never fields or values. cancel/timeout send nothing.
plaintext never enters audit, logs, clipboard, relay, or chat.

## security model, briefly

- bearer token auth, constant-time compare against a stored sha256
  hash; the token is shown once at generation and stored nowhere.
  unauthenticated requests get 401 and an audit entry. rate limited,
  request-size capped, per-call timeouts, concurrency capped.
- path policy on every call: canonicalize (`.`, `..`, symlinks,
  junctions, 8.3 names), then allow roots, then a denylist — `.ssh`,
  `.gnupg`, browser profiles, password-manager data, `.env*`,
  key/token/secret name patterns, and the agent's own config/audit
  tree refuse even inside an allow root.
- every call, allowed or refused, lands in a hash-chained audit log
  (arguments summarized, contents never). if the audit write fails,
  the result is withheld. `local-agent audit verify` checks the
  chain; a corrupt chain at startup refuses to serve.
- loopback bind only. the lan and the internet cannot reach it;
  remote access is tailscale serve https + token. the admin channel
  is a separate loopback port that serve never proxies.
- grant caps bind every issuer, including a valid phone signature.
- kill switch is local: `local-agent revoke-all`, stop the service,
  turn serve off, rotate the token — none of it needs the ai or the
  network.

## build

go (see `go.mod` for the version), stdlib only, no dependencies.

```
go build -o local-agent .                              # host os
GOOS=windows GOARCH=amd64 go build -o local-agent.exe . # windows
go vet ./... && go test ./...
```

`integration/` holds end-to-end proof scripts that drive the real
binary against a fake relay and a software authenticator.

## run it (dev / linux)

```
./local-agent token generate --config ./config.json --allow-root ~/Downloads
./local-agent serve --config ./config.json
curl http://127.0.0.1:47832/healthz
./local-agent grant --config ./config.json --verbs D --path ~/Downloads --ttl 5m --reason "drill"
./local-agent grants --config ./config.json
./local-agent revoke-all --config ./config.json
./local-agent audit verify --config ./config.json
```

a systemd unit is in [local-agent.service](local-agent.service).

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
| `profile_root` | the owner's user profile; diagnose suspects + grant caps resolve against it |
| `admin_port` (port+1) | loopback grant-issuance channel; never serve-routed |
| `grant_default_ttl_seconds` (1800) | default grant lifetime |
| `grant_max_ttl_seconds` (3600) | hard grant lifetime cap |
| `max_write_bytes` (1 MiB) | per create/write text cap |
| `max_copy_bytes` (256 MiB) | per file_copy cap |
| `trash_dir` (`<config dir>/trash`) | where delete-verb deletes land by default |
| `relay_base_url` (`https://mcp.casuconsulto.click`) | phone-approval relay mailbox |
| `relay_key` | mailbox credential; empty = relay disabled |
| `relay_intent_poll_seconds` (15) | outbound api-intent pickup interval; 1..3600 |

default allow roots at token generation are `Downloads`, `Documents`,
and `Desktop` under the user profile — an explicit short list, not
the whole profile. do not put the config directory above an allow
root: the config tree is denylisted, so everything under it refuses;
the agent warns at startup if it sees that layout.

## install on windows

1. download a release zip; it extracts a `local-agent\` subfolder.
   from an elevated powershell in that folder:
   `powershell -ExecutionPolicy Bypass -File .\install.ps1`
   it creates `%ProgramData%\local-agent`, generates the token (shown
   once — that is the only copy), registers the service, locks down
   acls, grants the service access to the allow roots, starts it,
   and health-checks loopback. it also performs the one-time sshd
   setup the ssh grant kind needs.
2. expose tailnet-only https (never `funnel`, which is public):
   `tailscale serve --bg http://127.0.0.1:47832`
3. give the token to the ai side through a credential vault — never
   in chat, a file, or git.
4. prove it: a read tool answers, an unauthenticated request 401s, a
   denylist read refuses, `audit verify` passes.

upgrade: re-run `install.ps1` elevated with the new exe beside it
(config, token, and audit are preserved; live grants die with the
restart, by design), or approve a self-update proposal. token
rotation: `local-agent.exe token rotate --config
%ProgramData%\local-agent\config.json`, restart, re-register.
uninstall: stop + delete the service, `tailscale serve --https=443
off`; audit and trash stay unless purged.

## known limits

- write tools are text-only (utf-8, no nul); binary create/write is
  not a surface. `file_move` refuses cross-volume rather than
  silently becoming copy+delete.
- the audit log grows unbounded; verification is O(n) at startup and
  on demand.
- `process_list` cpu/start data is best-effort per os; command lines
  are never returned.
- no tray, no screenshot. if the ai needs a write, it asks, and the
  owner issues a grant locally or approves the exact proposed scope
  from their phone.
