# local-agent

gated local harness: an MCP agent that runs on oz's own machine and
lets tacitus inspect it — read-only by default, with create/update/
delete tools exposed only under short-lived, path-scoped grants that
oz issues locally. the agent cannot escalate itself.

spec: [SPEC.md](SPEC.md) (v0, Dec 14, 2026). phase 0 is ssh bootstrap
over tailscale; phase 1 is the read-only agent; grants and C_UD come
in phase 2.

## status

phase 1 (R-only) is built and tested on the vm. it is **not installed
anywhere yet**: the Lenovo's disk cleanup comes first (spec section 1),
and install is oz's step, below. this build contains no C/U/D, grant,
or exec code paths at all — the write surface does not exist, which is
stronger than disabled. `tools/list` returns exactly the 9 read tools,
and calling a write tool by name refuses and audits.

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
  +-- path policy: allow roots + denylist, canonicalization first
  +-- hash-chained audit jsonl; unwritable audit = refusal
```

## tools (all R, always exposed)

| tool | what |
|---|---|
| `health` | version, mode (`R`), uptime, node |
| `system_info` | os, arch, cpus, ram, uptime, user |
| `disk_usage` | volumes; with `path`, one-level subtree sizes |
| `dir_list` | entries with size/mtime, paged, capped |
| `file_read` | text only, capped (default 1 MiB), binary refuses |
| `file_stat` | size, mtime, optional sha256 (256 MiB cap) |
| `process_list` | by memory desc; command lines omitted |
| `service_list` | os services and state |
| `diagnose` | fixed catalog: `disk_suspects`, `recent_large_files`, `listening_ports` |

`diagnose` is where "run a command" lives in R mode: pre-vetted,
fixed-argv diagnostics. no caller-supplied argv, no shell, ever, in
this build. `disk_suspects` reports sizes only for its fixed catalog
of cache/model/temp locations, some outside the allow roots; contents
are never read through it and the denylist still binds.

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
  cannot reach it except through `tailscale serve` https + token.
- kill switch is local: stop the service, turn serve off, rotate the
  token — none of it needs tacitus or the network.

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
| `command_lines_enabled` (false) | reserved; phase 1 never returns command lines |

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
2. copy `local-agent.exe` + `install.ps1` to the Lenovo, elevated
   powershell:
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

token rotation: `local-agent.exe token rotate --config
%ProgramData%\local-agent\config.json`, restart the service,
re-register in the vault. uninstall: stop + delete the service,
`tailscale serve --https=443 off`; audit and trash stay unless oz
purges them.

## known limits of phase 1

- windows service-account containment cuts both ways: the virtual
  account reads only what install granted, so `disk_suspects`
  locations outside the allow roots (AppData caches, WSL packages)
  may under-report sizes until narrowly granted. sizes are floors
  when `partial` is set; entry budgets bound every walk.
- the audit log grows unbounded; rotation is a phase 2/3 question.
  verification is O(n) at startup and on demand.
- `process_list` cpu/start data is best-effort per os; command lines
  are never returned in this build.
- no tray, no grants, no writes: phase 2/3 per spec. if tacitus
  needs a write before then, it asks oz, and oz does it or issues
  phase-0 ssh access explicitly.
