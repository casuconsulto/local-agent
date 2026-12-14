# local-agent — gated local harness for oz's machines

status: spec v0, Dec 14, 2026. oz's call same day: option 2 (local MCP
agent) over raw ssh, because the actions can be gated. "only expose C_UD
when those needs to be exposed, but default to R." ssh stays as phase 0
bootstrap / break-glass only.

working name `local-agent` until oz renames it.

amended Dec 14, 2026 ~12:12 CST: gated `screenshot` tool specced
(section 5). oz proposed leaving a browser session open on the Lenovo
so tacitus could drive it via CDP and take mobile screenshots at will
while the laptop is up; tacitus pushed back (CDP has no auth — a
reachable debugging port on a logged-in browser is a master key, not
a camera; ambient control contradicts the gated design above), oz
approved the gated-tool alternative instead: "your idea is fine by
me." the ambient-CDP design is declined, recorded in sections 5 and
13 so it does not get re-proposed as a shortcut. spec only; no
screenshot code exists yet, and it is not phase 1 work.

amended again Dec 14, 2026 ~12:22 CST: oz ruled on two of the three
screenshot open calls — headless by default, headful permitted when a
capture genuinely needs it; and on retention, deleting is D but the
principle protects what was already there, so a transient artifact
the agent itself created is something it owns (principle 9, section
5). oz then raised the loophole in his own principle — overwrite a
system file, call the result your transient artifact, delete it —
named provenance laundering and closed in principle 9, sections 5/6,
and section 13.

amended again Dec 14, 2026 ~12:23 CST: oz ruled on the last
screenshot open call, standing allowlist contents — "yeah you can
have *.casuconsulto.click and localhost dev servers and then if you
need anything outside of that you can make a request to me and i'll
approve them on a case by case basis. if necessary." the standing
preset is exactly that (section 4), no longer a proposal, and
anything outside it is a case-by-case request to oz materializing
as a grant naming the specific patterns. no screenshot open calls
remain. amended once more ~12:26 CST: oz added the apex —
"yeah include the apex too because i don't see any reason why you
shouldn't be able to do that" — so the preset also carries
`https://casuconsulto.click` explicitly (section 4).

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
9. **own transient artifacts are the agent's to delete; nothing else
   is.** (oz, Dec 14, 2026: deleting is D, but "you aren't supposed
   to delete anything that's already there if you create a transient
   artifact then that's something you own.") ownership attaches to
   an artifact's provenance, not its path or name. it holds only for
   artifacts the agent created create-only (no overwrite) inside a
   designated transient scope under the allow roots, with provenance
   recorded in the audit ledger at creation, and only while the file
   still matches that record. overwriting or replacing a pre-existing
   file is itself a U/D act on that file and never converts it into
   an agent-owned transient artifact; anything outside transient
   scope can never become one, however it was produced. deletion
   under this principle is audit-logged and needs no D grant;
   everything not provably agent-owned this way stays D-gated,
   exactly as before. this is a general principle; screenshot
   retention (section 5) is its first application.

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
  "urls": ["https://*.casuconsulto.click"],
  "headful": false,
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
- `urls`: url patterns, used only by `screenshot` (section 5). a
  screenshot grant must name them; a grant without `urls` exposes no
  screenshot tool. patterns are scheme + host (`*.` suffix wildcard
  allowed) + optional port and path prefix. a pattern with no port
  matches the scheme's default port only; no path prefix means any
  path.
  - the standing allowlist (oz ruling, Dec 14, 2026 ~12:23 CST:
    "you can have *.casuconsulto.click and localhost dev servers";
    apex added ~12:26 CST: "yeah include the apex too because i
    don't see any reason why you shouldn't be able to do that")
    is exactly these patterns, and nothing else:
    `https://casuconsulto.click`, `https://*.casuconsulto.click`,
    `http://localhost`, `https://localhost`, `http://127.0.0.1`,
    `https://127.0.0.1`
    (localhost patterns any port, for dev servers). it exists only
    as a preset oz can reference at issuance (`--urls standing`);
    it exposes nothing by itself — a grant must still opt into it,
    and the grant still expires like any other.
  - wildcard semantics: `*.casuconsulto.click` is a suffix match —
    any host ending in `.casuconsulto.click`, one or more labels
    deep (so preview hosts like `tacitus.preview.casuconsulto.click`
    are in), https default port. the wildcard alone does not match
    the apex `casuconsulto.click` itself — the apex is in the
    preset as its own explicit pattern (oz ruling ~12:26 CST,
    above), https default port, any path. neither pattern matches
    lookalikes (`evilcasuconsulto.click`,
    `casuconsulto.click.evil.example`).
  - outside the standing preset (oz ruling, same breath: "if you
    need anything outside of that you can make a request to me and
    i'll approve them on a case by case basis. if necessary"):
    tacitus asks oz in chat, case by case, and approval
    materializes as oz issuing a grant through a local channel
    (below) naming the specific url patterns explicitly — oz
    issuing the grant locally is the approval, same as paths. no
    standing additions by tacitus, no self-expansion of the preset:
    the preset changes only by oz ruling, recorded as a spec
    amendment, and every outside target is named in its own
    expiring grant.
- `headful`: screenshot only, default false. a grant must opt in
  (`"headful": true` at issuance, locally) before any capture under
  it may run headful; the per-capture request and its stated need
  are in section 5. a grant without it is headless-only, full stop.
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
channel; the tools appear. the asking happens in the open. screenshot
targets outside the standing preset follow exactly this path — a
case-by-case request in chat, approved (or not) by oz issuing a
grant naming the patterns; there is no in-protocol way to ask.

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

the one deletion that needs no D grant is not a tool at all: the
agent's internal cleanup of its own transient artifacts under
principle 9 (screenshot retention, section 5). it exposes no MCP
delete surface, accepts no caller-supplied path, and can only ever
remove files whose audit-ledger provenance proves the agent created
them create-only inside transient scope. `file_delete` semantics
for everything else are unchanged.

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

### screenshot — gated, not R (amended Dec 14, 2026)

capture a rendered page as a png, primarily so tacitus can verify
mobile layout on oz's own machine and browser engine instead of
asking oz to eyeball every deploy. classification, honestly: the
*output* is a read, but the mechanism is not a pure read. it launches
a browser process (exec-adjacent), writes a png (C), and fetches an
arbitrary url from oz's machine and network position — a capability
no R tool has, including reach into localhost and lan services the
file tools cannot touch. R tools are bounded reads of local state
with fixed argv (principle 1); this is not that. so `screenshot` is
gated like C_UD (principle 2): absent from `tools/list` until a grant
covers **the C verb, the `screenshot` tool named in the grant, a
`paths` scope covering the output directory, and `urls` patterns
covering the target**. it does not require U+D the way `exec` does,
because the argv is fixed by the agent — caller supplies no flags,
no script, no eval — so the blast radius is bounded in a way a shell
is not. each capture carries `confirm=true` and a `reason`, like any
mutation (principle 5); it writes a file, so it is one.

the browser instance is the whole safety story:

- **dedicated throwaway profile, never oz's.** a fresh temporary
  `--user-data-dir` under the agent state directory per capture,
  deleted after. no logins, no cookies, no history, nothing to steal
  and nothing carried between captures. explicitly forbidden:
  attaching to oz's real browser profile or session, however
  convenient. that was the declined ambient-CDP design — CDP has no
  authentication, so a reachable debugging port on a logged-in
  browser hands over cookies and script execution in every tab.
  modern Chrome requiring a non-default `--user-data-dir` for
  `--remote-debugging-port` is that same lesson, enforced upstream.
- **headless by default; headful only on stated need** (oz ruling,
  Dec 14, 2026: "if you need a [headful] session you can use one,
  but we could do headless by default that one's going to depend on
  what you need"). headless (`--headless=new`) is the default and
  fits the service account having no interactive desktop session.
  headful is a per-capture option, never ambient: the grant must
  opt in (`"headful": true`, section 4), the capture request must
  set `headful=true` with a `headful_reason` naming the concrete
  need, and both land in the audit entry. need means headless
  rendering is wrong for the thing being verified — gpu/canvas/
  webgl output, font rendering, device-emulation fidelity, a
  headless-only rendering bug — not convenience or curiosity.
  headful changes nothing else: same dedicated throwaway profile,
  same loopback-only ephemeral CDP, same per-capture teardown. it
  is not oz's session or profile; the declined ambient design stays
  declined. because a headful window runs in oz's desktop session,
  the implementation must keep it offscreen or minimized with no
  focus theft and no visible flash over oz's work; if it cannot do
  that from the service account without weakening the account's
  containment, the capture refuses rather than improvising.
- **launched per capture, torn down after.** no pooled browser, no
  lingering debugging port. CDP binds `127.0.0.1` only
  (`--remote-debugging-address=127.0.0.1`) on an ephemeral port
  (`--remote-debugging-port=0`, actual port read from the profile's
  `DevToolsActivePort` file), is never routed through serve, and
  dies with the capture — process tree included, timeout included.
  if per-capture cold start ever proves annoying, pooling needs its
  own spec amendment with idle teardown; it is not a config flag.
- browser binary from a fixed config catalog (Chrome, then Edge as
  fallback), flags fixed by the agent: extensions disabled,
  downloads disabled, popups and new windows refused, permission
  prompts (camera, mic, geolocation, notifications) denied by
  default. the agent never downloads or installs a browser.

inputs, all capped server-side:

- `url`: must match a `urls` pattern in the live grant (standing
  preset and wildcard semantics in section 4 — the preset carries
  the apex `https://casuconsulto.click` explicitly alongside the
  wildcard). https only,
  except http for localhost/127.0.0.1 dev servers. no credentials in
  the url, no `file:`, `chrome:`, `data:`, or other schemes, no ip
  literals except 127.0.0.1. every redirect hop is rechecked against
  the grant patterns; a redirect off-pattern aborts the capture,
  audits, and returns the refusal — it does not follow and flag
  after the fact. subresource loads (css, js, images, fonts from
  cdns) are allowed, since pages do not render without them; the
  restriction is on navigation, and that asymmetry is named here
  rather than hidden.
- `viewport`: presets `mobile` (390x844, dpr 2) and `desktop`
  (1440x900, dpr 1), or custom width/height within caps
  (width 320–2560, height 320–2560). `full_page` captures the whole
  scroll height, capped at 20000px; over the cap refuses rather
  than silently truncating.
- wait: page load plus network-idle (500ms quiet), optional fixed
  `delay_ms` capped at 10000. no wait-for-selector in v1 — that is
  dom access creeping in. hard timeout default 30s, max 60s; on
  timeout the browser process tree is killed and the refusal audits.
- `headful`: boolean, default false; true requires the grant's
  `headful` opt-in and a non-empty `headful_reason` (above), else
  the capture refuses and audits.
- output: png inside the designated captures directory (transient
  scope, section 6) under the grant's `paths` scope and the allow
  roots. caller may name the file; creation is create-only
  (O_EXCL-equivalent — existing path refuses, C semantics, no
  overwrite ever), generating a timestamped name when none is
  given. png capped at 10mb; over the cap refuses with metadata.
  symlinks/reparse points are not followed on create: if any path
  component inside the captures directory is one, the capture
  refuses rather than writing through it.
- rate: one capture at a time, max 10 per minute. this is a
  verification tool, not a rendering farm.

outputs: output path, pixel dimensions, byte size, sha256, final url
after redirects, http status, timestamp — plus the png itself as an
mcp image content block over the existing transport when it is
4mb or under, so tacitus actually sees the screenshot without a new
channel. over 4mb, path and metadata only (`file_read` stays
text-only; the file is on oz's disk for oz). no script injection or
eval tool, no cookie or session access, no dom readout — if a future
need wants those, it is a new tool with its own classification
argument, not a screenshot flag.

retention, under principle 9 (oz ruling, Dec 14, 2026): captures
are transient artifacts the agent owns. at creation the audit entry
records provenance — canonical path, sha256, byte size, creating
tool and grant id, timestamp — and that record is the ownership
title. default retention: keep the newest 50 agent-created captures
and none older than 30 days, whichever bound bites first (config
may tighten or loosen it locally; it is oz's disk). cleanup runs
internally after a successful capture and at agent startup, needs
no D grant, hard-deletes only files that still match their
provenance record exactly (same canonical path inside the captures
directory, regular file, not a symlink/reparse point, hash and size
unchanged), and audit-logs every deletion. a capture oz wants to
keep, he copies or moves out of the captures directory; once moved
it is his file, not a transient artifact, and this rule can never
touch it.

provenance laundering — the named attack on this rule, raised by
oz himself minutes after stating the principle: "what if i somehow
find a way to overwrite /etc/hosts — i created that transient hosts
artifact so i can just delete it right? or same with /etc/passwd —
granted this is a windows system but you get what i'm saying." the
design closes it at every step. ownership attaches to provenance,
not path or name. overwriting/replacing a pre-existing file is a
U/D act on that file, gated as such, and never converts it into an
agent-owned artifact — there is no sequence of tool calls that
launders a system file (or any pre-existing file) into deletable
transience. transient artifacts exist only where create-only
creation inside designated transient scope made them; system paths
and anything outside that scope can never become transient
artifacts regardless of how they were produced. and if a capture
file was replaced, modified externally, or swapped for a
symlink/reparse point after creation, it no longer matches its
provenance record: ownership is void, cleanup leaves it in place and
audits the voiding, and deleting it from then on is ordinary
D-gated `file_delete`. pre-existing files sitting in the captures
directory are likewise never counted, never overwritten, and never
deleted under this rule.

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
- screenshot specifics: the temporary browser profile lives under
  the agent state directory, which is already denylisted for the
  file tools — captures can never read their own profile back, and
  neither can anything else. capture output is an ordinary write:
  allow roots, grant `paths`, and canonicalization all apply.
- **transient scope** (principle 9): designated directories under
  the allow roots (the captures directory is the first) where
  create-only creation confers agent ownership with audit-ledger
  provenance. outside transient scope, no file is ever an agent-
  owned transient artifact, however it was produced — system paths
  included, categorically. symlinks/reparse points are not followed
  on create or on own-artifact delete within transient scope; a
  link in the path refuses the operation.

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
screenshot captures are entries in the same shape: actor, grant id,
requested and final url, viewport, output path, byte size, result
or refusal reason. a refused off-pattern redirect audits with the
url it refused to follow. a headful capture's entry carries the
headful flag and its stated need. capture creation entries carry
the provenance record (path, sha256, size, tool, grant, timestamp)
that principle 9 ownership rests on, and retention cleanup writes
an entry per deletion — and per ownership voided by a provenance
mismatch, with the mismatch named.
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
- screenshot prerequisites (phase 2.5): the installer records the
  browser binary path in config if Chrome or Edge is present; if
  neither is, the tool stays unexposed even under grant and `health`
  says why. no browser is downloaded or installed by the agent, and
  oz's own browser profile is never read, copied, or attached to.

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
- **phase 2.5 — gated screenshot.** depends on phase 2's grant state
  and dynamic tools/list being proven by the live drill; explicitly
  not phase 1 (it is not an R tool and phase 1 compiles in no write
  surface at all) and not in the first phase-2 cut, because the gate
  earns trust before a browser process is launched through it.
  build: fixed-argv capture per section 5 (headless default,
  grant-opted-in headful on stated need), url-pattern grant scope,
  provenance-recorded retention cleanup, audit entries, gate tests
  (section 11). prove: oz
  issues a 10-minute grant (`--verbs C --tools screenshot --urls
  standing --path <captures dir>`), tacitus captures a
  `*.casuconsulto.click` page (e.g. `tacitus.casuconsulto.click`)
  at mobile viewport and sees the png in the tool result; an
  off-pattern url refuses; the grant expires and
  the tool vanishes; no browser process or debugging port remains.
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
- screenshot (phase 2.5): absent from tools/list in R, under a C
  grant that does not name it, and under a named grant with no
  `urls`; present only when verb, tool, paths, and urls all line up.
- off-pattern url refuses and audits; redirect off-pattern aborts
  before capture; `file:` and credential-bearing urls refuse.
- standing preset (`--urls standing`): the apex
  (`https://casuconsulto.click/`), a subdomain url
  (`https://tacitus.casuconsulto.click/`, and a two-label preview
  host), and a localhost dev server (`http://localhost:<port>/`,
  `http://127.0.0.1:<port>/`) all match under a standing grant;
  lookalike hosts (`evilcasuconsulto.click`,
  `casuconsulto.click.evil.example`) and any other outside target
  refuse under a standing-only grant and capture only under a
  grant naming their patterns explicitly. the preset alone, with
  no grant opting into it, exposes no screenshot tool.
- output outside the grant paths refuses; existing output file
  refuses (no overwrite); viewport, full-page height, png size,
  delay, and rate caps all refuse over the limit.
- capture without confirm or reason refuses.
- profile isolation: a page that sets a cookie in one capture is
  unauthenticated in the next; the temporary profile directory is
  gone after capture, success or failure.
- the CDP port binds 127.0.0.1 only, is unreachable through serve,
  and no browser process survives the capture or its timeout.
- downloads attempted by the page produce no file; popup windows
  do not navigate the capture off-pattern.
- headful capture without the grant's `headful` opt-in refuses;
  with it but no `headful_reason` refuses; with both, the audit
  entry carries flag and stated need, and the window never takes
  focus or appears over oz's session.
- retention: agent-created captures past the retention bound are
  deleted by cleanup with an audit entry each, no D grant involved;
  a pre-existing file placed in the captures directory is never
  counted, overwritten, or deleted by cleanup.
- provenance laundering: overwrite-then-delete is refused at the
  overwrite (create-only, no overwrite in transient scope; U/D
  gating elsewhere), and no resulting file is deletable under the
  own-artifact rule. a capture modified externally after creation
  fails its provenance hash — ownership void, cleanup leaves it,
  deletion then requires a D grant. a capture swapped for a
  symlink/reparse point likewise voids ownership and is not
  followed or deleted by cleanup.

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

resolved Dec 14, 2026 (oz, ~12:22–12:26 CST) — all screenshot
calls; none remain open:

- screenshot headless vs headful: headless by default; headful
  permitted per-capture when a capture genuinely needs it, grant
  opt-in plus stated need in the audit entry (section 5). "if you
  need a [headful] session you can use one... depend on what you
  need."
- capture retention: captures are agent-owned transient artifacts
  (principle 9); retention cleanup deletes the agent's own captures
  past the bound without a D grant, audit-logged, provenance-
  checked. deleting anything pre-existing stays D. oz raised the
  provenance-laundering loophole in the same breath; closed in
  sections 5/6/13.
- screenshot standing allowlist contents (~12:23 CST, apex added
  ~12:26 CST): apex `casuconsulto.click` + `*.casuconsulto.click`
  + localhost dev servers, exactly, as the `--urls standing`
  preset (section 4). "yeah include the apex too because i don't
  see any reason why you shouldn't be able to do that." anything
  outside the preset is a case-by-case request to oz, approved by
  a grant naming the specific patterns. "if you need anything
  outside of that you can make a request to me and i'll approve
  them on a case by case basis. if necessary."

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
- **CDP is a master key, which is why the ambient design was
  declined.** the devtools protocol has no authentication: anything
  that can reach a browser's debugging port gets cookies, page
  contents, and script execution in every tab. leaving oz's real
  browser reachable that way — even tailnet-only, even "only while
  the laptop is up" — would hand tacitus (and anything that
  compromises tacitus's side) more power than every grant in this
  spec combined, permanently, with no expiry and no audit. the
  dedicated throwaway profile, loopback-only ephemeral port, and
  per-capture teardown in section 5 exist because of this risk; if
  a future change relaxes any of them, it reopens the declined
  design and needs oz's explicit ruling with this paragraph read
  back to him.
- **provenance laundering against the own-artifact rule.** oz
  named this one himself (Dec 14, 2026), right after granting the
  principle: overwrite a system file (`/etc/hosts`, `/etc/passwd` in
  his example; the windows equivalents here), claim the result as
  an agent-created transient artifact, delete it without a D grant.
  the closures are structural, in principle 9 and sections 5/6:
  ownership is provenance in the audit ledger, not path or name;
  creation in transient scope is create-only, so there is no
  overwrite to launder through, and overwriting anywhere else is
  U/D-gated and confers no ownership; outside transient scope
  nothing is ever a transient artifact; a file that no longer
  matches its provenance record (replaced, externally modified,
  symlink-swapped) has void ownership and falls back to D. the
  residual risk is a bug in provenance checking, which is why it
  has dedicated gate tests (section 11) rather than a comment.
- **screenshot fetches from oz's network position.** a granted
  localhost pattern can render local dev services, and any granted
  page's subresources load from wherever they point. the grant's
  `urls` scope, redirect rechecking, and audit entries are the
  mitigations. relatedly, a captured page is untrusted content
  tacitus will look at — text in a screenshot can carry the same
  prompt-injection payload as text in a file, with the same
  structural defense: it cannot issue itself a grant.
