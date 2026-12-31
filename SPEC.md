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

amended Dec 15, 2026: phase 1 installed on the Lenovo and proven end
to end through the connector (unauthenticated 401, exactly nine read
tools, health mode R, diagnose answered, denylist refusal, audit
chain verified). three first-install bugs were found and fixed the
same day: icacls grants ran before service registration, sc.exe
options passed as combined strings broke on the space in the virtual
account name, and the service code registered a control handler
without StartServiceCtrlDispatcher. the old tailnet's admin account
was unreachable, so the vm and Lenovo moved to a new tailnet with
https certificates enabled and serve tailnet-only. oz then
commissioned the phone approval transport spec (section 4, "phone
approval") ahead of phase 2 grants, so the grant build does not
bake in a local-only issuance assumption.

amended Dec 16, 2026 (later): phase 2b.2 signed self-update, oz
approved same day. the agent may replace its own binary, but only
with a release oz approved by passkey signature over the exact
version, url, and both sha256 hashes (zip and exe), under hard caps
the signature cannot override (section 4, "signed self-update").
`update_propose` joins the always-exposed tools (R is now 12);
`grant_status` reports both kinds by request id. one pending
request across grant and update, shared denial cooldown ladder and
rate limits, 15-minute expiry. apply is download-verify-stage-swap
with a detached helper supervising the restart and rolling back to
the previous binary if the new one does not prove health inside
the window. agent release v0.3.3-phase2b2. bootstrap: oz installs
this version once, elevated, by hand (installer sets the acls the
swap needs); every update after that can be phone-approved. drill
design: same-version reinstall first (propose v0.3.3-phase2b2
again with `rollback: true`, which the caps allow for equal/older
and the page labels as rollback/reinstall) — identical binary, full
pipeline proof, nothing to lose if it rolls back; the first real
version bump rides the proven path. proof level at spec time:
agent-core gate tests on the vm (caps, kind confusion both ways,
replay, hash mismatch no-swap, zip-slip, linux swap+restart+
rollback harness with a fake release server); the windows
rename-running-exe + service-restart mechanics are compile-checked
only until the Lenovo drill. relay push for update proposals and
the approval page update card are sibling slices. slice 3
(integration proof + release) done Dec 16, 2026:
`integration/phase2b2-proof.mjs` 56/56 (real binary + real page
logic headless + fake relay: caps, rollback-equal render/sign,
agent verify, apply-refusal on fake signed hashes with no swap,
replay, kind confusion both ways, shared denial cooldown; the
approved-apply success paths run as named go tests through the
internal fetcher seam, which no env/config/tool input can reach —
labeled in-file), phase2b proof still 50/50, release
v0.3.3-phase2b2 published with the slim zip. still owed: oz's
elevated bootstrap install and the same-version drill on the
Lenovo.

amended Dec 16, 2026: phase 2b.1 (agent slice; relay/page slices are
separate work in casu-mcp and the approve repo). v0.3.1-phase2b was
live-proven first (iphone passkey enrolled with local fingerprint
confirmation, narrow D grant approved from the phone, delete to trash
inside scope, outside-scope refusal), and the drill produced this fix
list. agent changes, all in section 4: (1) the flat 15-minute denial
cooldown is now a ladder — first signed denial 60s, repeated signed
denials inside a rolling hour escalate 5m then 15m cap, silence/expiry
and garbage/forged denials are free, a successful approval resets the
ladder; (2) the agent re-posts the pending proposal and any open
enrollment to the relay on every poll cycle (idempotent,
answer-preserving relay-side), so a relay restart that drops its
in-memory mailbox heals within one cycle instead of stranding the
request until expiry; (3) the enrollment fingerprint confirmation
re-prompts on non-yes input instead of cancelling the ceremony —
explicit no/cancel/quit cancels, 5 bounded attempts; (4) terminal qr
codes in the cli, stdlib-only go encoder (byte mode, ECC M, versions
1-10, half-block rendering): `approve enroll` prints a qr of the
enrollment url; (5) push notification subscribe codes:
`approve notify-code` (admin channel, like enroll) mints a one-time
code, posts only its hash + 10-minute expiry to the relay
(`POST /local-agent/relay/v1/push/code`), prints the code plus a qr of
`https://approve.casuconsulto.click/?notify=1` for the page to prompt
with; `approve notify-revoke` calls
`DELETE /local-agent/relay/v1/push/subscriptions`. relay unreachable =
fail closed, no code shown, error says the code is not valid; both
audited. agent release v0.3.2-phase2b1. proof level: gate tests on
the vm (ladder escalation/cap/window/reset, fake-relay state-drop
healing for proposal + enrollment, confirm prompt loop, qr decode
round-trip + segno matrix cross-check at build time, notify
hash-only/fail-closed) — the relay push routes and page subscribe
flow are the sibling slices, and nothing here was installed on the
Lenovo from the vm.

amended Dec 15, 2026 (later night): phase 2b slice 3 (integration
proof) is done. `integration/phase2b-proof.mjs` drives the real
linux binary end to end — enrollment ceremony through the real cli
(one-time code, attestation, test signature, fingerprint confirmed
locally), narrow D proposal approved through the approve page's real
app.js running headless under a DOM shim, delete inside scope to
trash, delete outside scope refused, exact replay and cross-proposal
replay refused, scope-edited-after-signing refused, signed
revoke-all collected on a grant_status cycle (tools vanish, mode R),
signed denial + 15-minute cooldown, audit chain verified (71
entries) — 50/50 checks. labels, honestly: the authenticator is a
generated ES256 keypair constructing real webauthn byte shapes
(attestation fmt none, origin https://approve.casuconsulto.click,
rpIdHash approve.casuconsulto.click, UP+UV, advancing sign counts),
NOT a phone passkey ceremony; the relay is a local fake implementing
the documented contract, NOT the prod relay; the page logic ran
headless, NOT a prod deploy and NOT a browser. one integration bug
found and fixed: the page hardcoded windows path normalization
(lowercase), so a linux agent's mixed-case canonical paths failed
page re-canonicalization and proposals refused to render
(fail-closed, but unusable; the future linux node would never have
approved). the agent now declares `path_normalization`
(windows|posix) in the proposal payload and the page mirrors it;
windows canonical bytes unchanged. agent release v0.3.1-phase2b.
still owed, in order: (1) approve page prod deploy to
approve.casuconsulto.click — blocked on oz's plain go-ahead (an
execution-risk flag on the slice 2 repo-creation step said do not
deploy that content without it; not overridden); (2) upgrade install
on the Lenovo to v0.3.1-phase2b, hash-verified; (3) relay key swap:
installer/config ensure prints the agent's relay key once, oz hands
it to tacitus, box .env LOCAL_AGENT_RELAY_KEY replaced + casu-mcp
restart + probe (until then the box placeholder key means the real
agent cannot use the mailbox); (4) enrollment ceremony on oz's
iphone with local fingerprint confirmation; (5) live drill: narrow
D grant on Downloads\la-drill approved from the phone away from the
laptop, delete to trash, outside refusal, signed revoke-all or
expiry, audit verify. no real passkey has enrolled or signed yet;
nothing in slice 3 changes that.

amended Dec 15, 2026 (night): phase 2b slice 2 (approval page +
relay) is built. relay: casu-mcp module (casu_mcp/relay.py) at
https://mcp.casuconsulto.click/local-agent/relay/v1/* — the agent's
default relay_base_url was already that host, so no agent code change
and no dist/release rebuild; v0.3.0-phase2b stands. agent routes take
the bearer relay key (LOCAL_AGENT_RELAY_KEY in the box .env, generated
once by casu-mcp deploy.sh, preserved across deploys); page routes are
unguessable-id + rate-limited + ttl/size-capped, cors pinned to the
approval origin, no listing; storage in-memory on purpose (restart
drops the mailbox = fail closed). deployed to the box and verified by
curl round-trips against the public url: proposal/enrollment/
revocation post-fetch-answer-collect-delete, wrong key 401, expired
refused. approval page: repo ozmos343/approve (~/workspace/vercel-apps/
approve), static, mobile-first, system fonts; renders from canonical
bytes with hash/challenge/re-canonicalization cross-checks, narrowing
ui re-canonicalizes and signs narrowed bytes, enrollment by link or
bare-page code lookup, signed revoke-all; canonical byte parity proven
against testdata/canonical-fixtures.json by node tests in the page
repo. key provisioning: the box-generated relay key is a placeholder —
at install-upgrade the agent generates its own key and prints it once;
that value replaces LOCAL_AGENT_RELAY_KEY in the box .env + casu-mcp
restart, and only then can the real agent use the mailbox. NOT yet
proven: page prod deploy to approve.casuconsulto.click (wildcard dns
already routes to vercel; project + domain + upload remain), and no
real phone passkey has enrolled or signed — curl round-trips are not
a webauthn ceremony. enrollment + first approval on oz's iphone, with
local fingerprint confirmation, is the remaining proof.

amended Dec 15, 2026 (later evening): phase 2b slice 1 (agent core)
is built: grant_propose/grant_status tools (R is now 11 tools: 9 reads
+ propose/status, which expose and issue nothing), hand-rolled CBOR +
webauthn verification (ES256/EdDSA/RS256, attestation fmt none +
packed self only), approvers.json pinned-key store, local enrollment
ceremony with one-time code + test signature + local fingerprint
confirmation, signed denial and signed revoke-all, narrowing subset
checks, relay client polling outbound only while a proposal is pending
or enrollment is open, canonical fixture vectors exported for slice 2
(testdata/canonical-fixtures.json), installer upgrade preserving
config/token/audit/approvers and generating the relay key, release
v0.3.0-phase2b. rpId decided: approve.casuconsulto.click (narrowest
binding; reasoning in section 4). proof level, honestly: gate tests on
the vm with generated passkey-shaped authenticators and a fake relay
implementing the documented contract, windows cross-compile + vet
clean. NOT yet proven: slice 2 (approval page + relay server) does not
exist yet, no real phone passkey has enrolled or signed, nothing was
installed or enrolled on the Lenovo from the vm, and the relay base
url default (https://mcp.casuconsulto.click) is a placeholder slice 2
finalizes. until slice 2 lands, phone approval cannot complete end to
end; proposals still work locally and expire unanswered, fail-closed.

amended Dec 15, 2026 (evening): oz approved the phone-approval
shape and commissioned phase 2a, file tools only — exec stays a
later cut (tacitus's lean, stated when oz chose). phase 2a is
built: memory-only grants, canonical grant encoding + hard caps,
local cli issuance over a loopback admin channel, dynamic
tools/list, C/U/D file tools with confirm+reason and pre-mutation
audit, trash delete, diagnose profile_root fix, installer upgrade
path. proof level, honestly: unit/integration tests on the vm
(24 tests, section 11 2a subset) plus a linux end-to-end smoke
through the real binary and cli; windows cross-compile and vet
clean. NOT yet proven: the live drill on the Lenovo (upgrade
install, oz issuing a grant locally, delete in a scratch dir,
expiry, audit arc), windows acl behavior of the admin token file,
and junction escapes on ntfs. those wait for oz at the machine;
nothing was installed on the Lenovo from the vm.

amended Dec 16, 2026 (evening): phase 3 exec cut, oz ruling relayed
from cloud-box chat: "we should just build the exec layer for the
local agent" — no routing around the gate with ssh or one-pastes.
first consumer is lora training on the Lenovo (65-119min cpu), so
exec is a job model, not a synchronous call. this supersedes the
earlier section 5 exec sketch (C+U+D plus shell form): exec is its
own proposal kind with program+argv allowlist entries, no shell
form at all in v1. slices 1-3 done Dec 16, 2026: agent core
(v0.4.0-phase3-exec), relay exec mailbox + push doorbell in
casu-mcp, approve-page exec card, and slice 3 integration proof +
release: `integration/phase3-exec-proof.mjs` 72/72 (real linux
binary + ES256 software authenticator + fake relay + real page
logic headless: caps, propose exposes nothing, exact card render,
approve exact scope, allowed job runs + output, disallowed
entry/slot/confirm/argv refusals, kind confusion both ways,
replay refused, signed revoke-all kills the running job, tools
vanish; labels in-file — not a phone ceremony, not prod relay/
page, not windows job-object kill), phase2b proof 50/50 and
phase2b2 proof 56/56 still green (tool counts updated to R=13;
2b2's newer-version fixture is now derived, not hardcoded).
one real bug found by the proof and fixed before release:
`/bin/sh` resolving to dash slipped the shell basename list —
posix shells (dash/ash/zsh/fish/ksh/mksh/csh/tcsh) now refuse,
and both the proposed name and the resolved target are checked
(section 5). release v0.4.0-phase3-exec published (slim zip, same
shape as 2b.2). live on the Lenovo Dec 16, 2026 via phone-approved
self-update from v0.3.3 (real version jump; no elevated paste
needed). first exec drill (ping.exe, int slot, cwd Downloads)
refused twice after phone approval: the page echoes the exec
object parsed from canonical bytes (windows paths lowercased,
forward slashes) and execFieldDiffs compared raw strings against
the pending grant's canonicalize() form (mixed case, backslashes),
so cwd+entries always differed on windows; posix proofs passed
because posix canonical form is the stored form. fixed in
v0.4.1-phase3-exec: field diffs compare canonical form
(canonicalExecEntries shared with canonical bytes), exact drill
payload pinned page+agent byte-identical. still owed: first exec
drill approved from the phone (job run/output/kill) proving
windows job-object tree kill on the Lenovo, after the v0.4.1
self-update.

amended Dec 17, 2026: exec proposal routing flips outbound.
exec proposals originate at the api as intents and the agent picks
them up; the inbound `exec_propose` MCP tool is legacy/internal
only. agent slice v0.4.2-phase3-exec (not installed on the Lenovo):
while the relay is configured the agent ambiently polls
`GET /local-agent/relay/v1/intents` every
`relay_intent_poll_seconds` (default 15s, config 1..3600), reads
FIFO exec intents `{intent_id, kind, request:{entries, cwd,
reason, max_job_seconds, max_concurrent, ttl_seconds},
created_at, expires_at, status}`, and claims at most one per
cycle, only when no proposal is pending — while a proposal is
pending the queue is left untouched. a claimed intent becomes the
pending exec proposal through the exact `exec_propose`
gate/hard-caps/canonical/nonce path (origin changes audit
attribution and outcome routing, never authority), then the agent
posts `POST /intents/{id}/claim` `{request_id, approval_url,
proposal_expires_at}`. invalid intents (unsupported kind, bad
timestamps, strict request parse, hard caps) complete
`POST /intents/{id}/complete` `{status:"refused", detail}`;
already-expired intents complete expired; transient gate state
(pending slot raced, denial cooldown, rate limit, approvers store
unreadable, audit unwritable) leaves the intent queued. the agent
tracks the intent by request_id (outcome retained by request_id
until the completion acks, so a later proposal cannot overwrite
it) and completes approved/denied/expired/refused on signed
approval, signed denial, proposal expiry, or refusal — a signed
revoke-all cancelling the pending proposal completes refused with
the revoke named. claim/complete retry the identical body until
2xx and must be idempotent relay-side for the same intent (and
request/status); a claimed intent unknown to a restarted agent
(proposals are memory-only) completes refused rather than
dangling. a run plan on the intent (`run:[{entry,args}]`, top
level or inside request) is never auto-run: the signed bytes
cover the allowlist and reason only, so approval issues the grant
and jobs start explicitly via `exec_start`; the approved
completion detail names the grant and says so. this supersedes
the earlier "no ambient polling" relay shape for exactly one
bounded purpose (intent pickup, which also collects revocations);
the fast pending/enrollment poll and caller-driven cycles are
unchanged, and there is still no inbound listener. proof level:
go gate tests against a fake relay (`relay_intents_test.go`);
api-side intents routes, release/install on the Lenovo, and a
live pickup drill are still owed. full contract in relay.go,
design in sections 4-5.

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
   or widens a grant. grants originate from oz: locally on the
   machine (cli / tray), through a signed phone approval (section 4),
   or through the phase-0 ssh channel while it exists. tacitus may
   *propose* a grant's exact scope; only oz's local action or oz's
   signature over that exact scope can issue it. if tacitus could
   grant itself write access, the gate would be theater.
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
   admin channel that is never exposed through serve. built shape
   (phase 2a): a second loopback tcp port (`admin_port`, default
   port+1; serve proxies only the mcp port) authenticated by an
   admin token file in the config directory, regenerated every
   service start. chosen over a named pipe with an acl because
   stdlib-only pipe acls are untestable from the vm and would fail
   first on the Lenovo, while the config-dir acl (SYSTEM,
   Administrators, service) is already proven by the phase 1
   install — so issuance requires an elevated window, and a random
   local process, another user, or oz's non-elevated processes
   cannot mint grants.
2. **tray app** (phase 3, optional): same operations with a visible
   indicator when a grant is live — oz should be able to *see* that
   his machine is writable right now.
3. **phase-0 ssh**: oz (or tacitus, on oz's explicit instruction in
   the current conversation) runs the local cli over ssh. this is
   how grants get issued before the tray exists, and the break-glass
   path after.

explicitly not a channel: the MCP endpoint itself as an *issuer*. no
tool issues, extends, or widens a grant, and there is no
"request elevation" flow that ends in tools appearing without oz.
phase 2 adds one narrow exception that is not issuance: a
*proposal* tool (below) that records an exact proposed scope for oz
to approve or deny elsewhere. a proposal exposes nothing, and the
asking still happens in the open, in chat, first. screenshot targets
outside the standing preset follow exactly this path — a
case-by-case request in chat, approved (or not) by oz issuing a
grant naming the patterns, locally or by signed phone approval.

### phone approval (specced Dec 15, 2026; phase 2b)

the problem: every issuance channel above assumes oz is at the
machine or can ssh to it. oz's actual pattern is a laptop that
spends most of its time closed, used sitting somewhere for a while,
no sim, phone in pocket. the useful case is narrower than "approve
from anywhere": the laptop is open and awake somewhere, oz has
stepped away from it, tacitus needs a narrow grant, and approval
has to reach oz's phone and come back in a form nobody else can
mint. a gated system whose approvals only work at the keyboard is
a lock oz opens for himself.

named plainly: phone approval solves authorization, not
availability. it does not wake a closed or sleeping laptop, and
nothing in this section pretends otherwise. wake behavior, lid
policy, and ac sleep settings are a separate availability question
with their own tradeoffs, not smuggled in here.

requirements, from the dec 15 commission:

- tacitus cannot mint, widen, extend, or replay an approval.
- someone standing at the open, unlocked laptop cannot approve.
  local presence is not approval; that is the whole point.
- a replayed, stale, or scope-edited approval is worthless.
- what oz sees on the phone is exactly what gets issued. no field
  can change between his tap and the agent's grant state.
- denial and timeout are denials, never silence that later becomes
  a grant. one pending request at a time.
- the transport is untrusted. chat, push, discord, casu-mcp, the
  tailnet: any of them may carry the request and the response, and
  none of them can forge either. if a channel can forge it, the
  channel is the issuer and the design has failed.

#### design: signed approval, untrusted transport

oz's phone holds a signing key. the agent holds only the enrolled
public key, pinned in config. an approval is a signature over the
canonical bytes of one exact grant proposal plus a single-use
nonce. everything else — notification, relay, storage — is
plumbing that can drop or delay messages but cannot create one.

the key is a passkey (webauthn) enrolled for an approval origin
under casuconsulto.click. passkeys are the right shape here: the
private key never leaves the phone's secure enclave / credential
manager, use requires oz's biometric or device pin, the signature
is bound to the origin so a lookalike page cannot harvest it, and
there is no shared secret for tacitus, the relay, or the laptop to
leak. a typed passcode or totp is explicitly declined: anything
oz can type, tacitus can be talked into asking for, a page can
phish, and a code seen once can be replayed inside its window.
a bearer approval link is declined for the same reason. a
casu-deck card on the laptop is declined: it approves from the
machine oz walked away from. muse's own approval cards are
declined as the issuance mechanism: their semantics belong to the
platform, the agent cannot verify what scope was shown, and the
gate must not depend on a surface tacitus itself can invoke.

flow:

1. tacitus asks oz in chat, in the open, with the exact scope it
   wants and why. no chat ask, no proposal. this is a social
   invariant the code cannot enforce and the audit makes visible:
   every proposal lands in the audit log with its reason.
2. the proposal reaches the agent: grant/update proposals through
   the inbound proposal tools (`grant_propose`/`update_propose`,
   below); exec proposals originate at the api as intents and the
   agent picks them up outbound from the relay (intent pickup,
   below; inbound `exec_propose` is legacy/internal only). the
   agent canonicalizes and validates
   it against hard caps, stores it as the single pending request
   with a fresh 128-bit nonce and a 15-minute expiry, audits it,
   and returns a request id. no tools appear. the proposal tool
   is rate-limited, refuses while another request is pending, and
   imposes a cooldown after a denial, so approval fatigue cannot
   be farmed by repetition.
3. the pending request is announced to oz's phone. transport is
   interchangeable and untrusted: a push or chat message carrying
   only the request id and a link to the approval page. the link
   is not a credential; opening it shows the proposal, approving
   requires the passkey.
4. the approval page renders the proposal from the same canonical
   bytes that will be hashed — verbs, paths, tools, urls, ttl,
   reason, node, expiry — in plain language, with destructive
   scope (D, exec, broad paths) visually loud. oz can approve,
   deny, or narrow the scope; narrowing produces a new canonical
   proposal that he signs, never an edit applied after signing.
   widening on the phone is not offered.
5. approving runs a webauthn assertion whose challenge is
   `sha256(canonical_proposal_bytes || nonce || node_id)`. the
   signed assertion travels back over any transport: posted to a
   relay the agent polls outbound, posted directly to the agent
   through serve if the phone is on the tailnet, or pasted by oz
   into chat as a last resort. the relay is a mailbox, not an
   authority; casu-mcp is the natural mailbox because the
   la.playa command channel already proves the polling shape, but
   the agent trusts nothing it reads there until the signature
   verifies.
6. the agent verifies: signature against the enrolled public key,
   challenge matches the pending proposal's canonical hash and
   nonce, nonce unused and unexpired, node id is this node, scope
   still inside hard caps. only then does the grant exist, with
   `issued_by: "oz-phone-passkey"`, the request id, and the
   assertion hash in the audit entry. the nonce is burned whether
   the answer was approve, deny, or garbage.
7. tacitus learns the outcome by polling the proposal's status or
   by tools/list changing. a denial is a normal result with oz's
   optional text, same contract as casu-deck cards.

rpId, decided in slice 1 (permanent once keys enroll, so recorded
here): `approve.casuconsulto.click`, the narrowest binding, NOT the
apex `casuconsulto.click`. webauthn lets an origin use an rpId that is
a registrable-domain suffix of itself, so with rpId = apex, any
subdomain of casuconsulto.click (hub, blog, a toy, a preview host)
could invoke the enrolled approval credentials and drive a signing
ceremony over attacker-chosen challenge bytes. with rpId =
approve.casuconsulto.click, only pages served from that exact host can
ever ask for these keys; no other subdomain can. the cost — the
approval page can never move hosts without re-enrolling every key —
is the correct trade for a trust root. origin is exactly
`https://approve.casuconsulto.click`, checked byte-for-byte in
clientDataJSON, UV flag required (biometric/pin, not mere presence).

built shape (slice 1), the parts the design left open:

- challenge derivation, one formula for every signed action:
  `sha256(canonical_action_bytes || nonce || node_id)`, base64url in
  clientDataJSON. approval canonical bytes are the phase 2a grant
  encoding. denial canonical bytes are
  `{"action":"deny","denial_text":...,"node_id":...,"request_id":...}`
  (sorted keys, text trimmed, max 512) — a denial is therefore as
  unforgeable as an approval, carries oz's optional text inside the
  signed bytes, and starts the denial cooldown ladder (below); a
  forged or wrong-key denial is garbage: it burns the nonce and
  starts nothing.
  revoke-all canonical bytes are
  `{"action":"revoke_all","issued_at":...,"node_id":...}` signed over
  a page-generated 128-bit nonce, accepted only inside a 5-minute
  freshness window with burned-nonce replay refusal. enrollment uses
  `{"action":"enroll",...}` for the attestation challenge and
  `{"action":"enroll_test",...}` for the test assertion. all byte
  forms are pinned in testdata/canonical-fixtures.json, generated by
  an independent implementation of the documented rules and recomputed
  by the agent's tests, so slice 2's page has exact bytes to match.
- narrowing subset rule, enforced agent-side: id, issued_by,
  issued_at, and reason must match the pending proposal exactly;
  verbs/tools/recursive_paths subsets (dropping a tool narrowing is
  widening); every signed path inside a pending path scope, rechecked
  after junction resolution; expires_at no later than pending (the
  grant clock starts at proposal, so approval delay eats ttl, never
  extends it); hard_delete cannot turn on; backups cannot turn off.
  the validated grant is what issues; the audit records both the
  signed canonical hash and the issued canonical hash.
- denial cooldown ladder (phase 2b.1, replacing the flat 15 minutes
  the live drill found too blunt — one accidental no locked tacitus
  out for a quarter hour): the first signed denial in a rolling hour
  cools proposals down for 60 seconds; repeated signed denials inside
  the window escalate to 5 minutes, then 15 minutes, and cap there.
  silence (proposal expiry) is free and never advances the ladder —
  oz not being there is not oz saying no. garbage and forged denials
  are free. a successful approval resets the ladder, and denials
  older than the window fall off, so a fresh no an hour later starts
  at 60s again. the denial result and audit carry the rung
  (cooldown_seconds, denials_in_window).
- proposal rate limit: at most 5 stored proposals per hour and at
  least 20 seconds between proposals, on top of one-pending and the
  denial cooldown. a message addressed to the pending request burns
  its nonce whatever it contains; a stale message for another request
  refuses without burning the live nonce, so replaying an old answer
  cannot kill a new proposal.
- enrollment hardening beyond the design sketch: the relay payload
  carries only the sha256 hash of the normalized one-time code (page
  lookup), never the code; the code itself arrives in the submission,
  which the relay therefore sees — so after attestation + test
  signature verify, the key still cannot approve until oz confirms
  the credential fingerprint in the local elevated cli. a relay that
  raced its own key in produces a fingerprint oz does not recognize,
  and his own submission then fails on the burned code, loudly.
  attestation fmt `none` and packed self-attestation only; packed
  with an x5c chain and every other fmt refuse by name (enrollment
  trust is the local ceremony, not vendor PKI). sign counts are
  tracked for clone detection (nonzero counter failing to advance
  refuses; platform passkeys reporting 0 forever are accepted).
- relay contract (slice 2 implements the server; full contract in
  relay.go): agent-authenticated (bearer relay key from config,
  generated by the installer/config ensure) POST proposal and
  enrollment payloads, GET signed responses by id, GET revocations by
  node, DELETE acknowledgements after processing. the agent polls
  outbound only: a fast cycle while a proposal is pending or
  enrollment is open, one caller-driven cycle on
  grant_propose/grant_status, and — since v0.4.2 — one ambient
  cycle every `relay_intent_poll_seconds` (default 15s) whenever
  the relay is configured, for api exec intent pickup (below),
  which also collects signed revocations; a revoke therefore waits
  at most one intent interval, and grants expire on their own
  clocks regardless. the agent re-posts the
  pending proposal and any open enrollment on every poll cycle
  (phase 2b.1): relay storage is in-memory on purpose (restart drops
  the mailbox = fail closed), and re-posting is what makes that
  survivable mid-proposal — the relay side must treat the re-post as
  idempotent and answer-preserving (storing the same request_id again
  never drops a signed response already collected for it). relay unreachable or
  unconfigured: proposals still work locally, status stays pending
  until expiry, failure audited once per error state, never fail-open.
  a paste fallback exists locally (`approve submit --file`, admin
  channel, identical verification).
- api intent pickup (v0.4.2, exec routing): exec proposals
  originate at the api, not from an inbound MCP caller. the agent
  ambiently GETs `/local-agent/relay/v1/intents` (contract in
  relay.go), FIFO by created_at, and claims at most one intent
  per cycle only when the single pending slot is free; while a
  proposal is pending the queue is left untouched (no validation,
  no refusals, no reordering). pickup is a proposal request, not
  an approval: the intent becomes pending through the identical
  gate/caps/canonical/nonce path as `exec_propose`, the claim
  posts `{request_id, approval_url, proposal_expires_at}`, and
  only oz's signature issues the grant. invalid/expired intents
  complete refused/expired with detail; transient gate state
  (cooldown, rate limit, approvers/audit trouble) leaves the
  intent queued. completion `{status, detail}` posts on signed
  approval/denial, proposal expiry, or refusal (revoke-all
  cancelling the proposal completes refused, revoke named),
  tracked by request_id with the outcome retained until the
  completion acks; claim/complete retry identical bodies until
  2xx and are idempotent relay-side. a run plan on the intent is
  never auto-run — it is outside the signed bytes; approval
  issues the grant, jobs start explicitly via `exec_start`, and
  the completion detail says so. inbound `exec_propose` stays
  exposed as the legacy/internal route only. relay unconfigured =
  no pickup; intents wait at the api, nothing fails open.

canonicalization is part of the security boundary, not formatting:
one deterministic byte encoding (sorted keys, normalized windows
paths — absolute, cleaned, case-folded for comparison, junction
targets resolved where the path exists), defined in code with
fixture tests, used identically by the agent, the approval page,
and the audit hash. if the page and the agent ever disagree about
the bytes, approvals fail closed and loudly, never approximately.

#### enrollment and revocation

- enrollment is a local ceremony, never remote: `local-agent
  approve enroll` in an elevated local window shows a one-time
  enrollment code and a terminal qr of the enrollment url (phase
  2b.1: stdlib-only go qr encoder, byte mode, ECC M, versions 1-10,
  half-block rendering with a 4-module quiet zone; polarity assumes
  a dark terminal background, the url is always printed in text
  beside it); oz opens the approval origin on the phone, enters it,
  registers the passkey; the agent pins the credential id and public
  key in config and proves the loop with a test signature over a
  harmless fixed challenge before the key can approve anything.
  the fingerprint confirmation re-prompts on non-yes input instead
  of cancelling the ceremony (phase 2b.1): only an explicit yes
  activates, explicit no/cancel/quit cancels, 5 bounded attempts,
  eof cancels. enrollment, like token generation, is a trust-root
  act that happens at the machine.
- more than one key may be enrolled (phone plus a backup), each
  named, each independently revocable. the audit names which key
  approved.
- revocation is local and immediate: `local-agent approve revoke
  <key-name>` in an elevated window, plus revoke-all for grants.
  a signed phone message can also revoke all live grants and
  cancel the pending request — revocation is safe to accept from
  the phone because it only ever narrows access. enrolling a new
  key from the phone alone is never accepted.
- a lost phone means: revoke its key locally, grants already
  issued still expire on their own clocks, nothing about the
  loss widens access. passkey sync across oz's own devices is
  his platform choice; the agent only ever sees public keys.

#### push notification subscribe codes (phase 2b.1)

a proposal only helps if oz notices it. the approval page subscribes
to web push and the relay sends the push when a proposal lands —
doorbell only: scope summary, expiry, approve link; the passkey
ceremony is unchanged and the push carries no authority. the design
question is how the page proves it may subscribe for this node.

choice: a one-time code minted in the local elevated cli
(`local-agent approve notify-code`, admin channel like enroll). the
agent generates the code (same alphabet and normalized-hash shape as
the enrollment code), posts only `{code_hash, expires_at}` (10
minutes) to the relay with the relay key, and prints the code plus a
qr of `https://approve.casuconsulto.click/?notify=1`; the page
prompts for the code and subscribes directly with the relay.
`local-agent approve notify-revoke` asks the relay to delete every
subscription (`DELETE .../push/subscriptions`). both are audited;
relay unreachable or unconfigured fails closed — no code is shown and
the error says the code is not valid, because an unregistered code oz
types into the page would fail there instead, confusingly.

why not a passkey-signed subscribe: the relay cannot verify passkeys
— it holds no approver keys, deliberately. the agent pins the keys;
handing the pinned-key store to the untrusted mailbox would make the
relay a verifier and widen what a relay compromise can do. routing
the signed subscribe through the agent instead would deliver the
push subscription (endpoint + keys: a standing capability to buzz
oz's phone) to the agent and tacitus's side of the wire. the code
pattern reuses enrollment's proven shape — hash at the relay, code
only in the elevated window and oz's hands, short expiry, single
purpose: the code can subscribe a phone to buzzes for 10 minutes and
nothing else. it cannot approve, deny, enroll, or read proposals.
the subscription itself never reaches the agent.

#### signed self-update (phase 2b.2, oz approved Dec 16, 2026)

the problem: every agent upgrade so far is oz at the laptop running
the installer elevated. that is the right bootstrap and the wrong
steady state — it makes tacitus's fixes wait on oz's physical
presence, and it trains exactly the "run this paste" habit the gate
exists to avoid. self-update is also the most dangerous capability
in this spec: a signed update is remote code execution by design.
the design therefore reuses the phone-approval machinery whole —
same pending slot, same nonce burn, same challenge formula, same
denial/cooldown/rate limits — and adds caps that bound what even a
valid signature can install: one github release asset of this repo,
hashes oz saw on the page, newer than running unless explicitly a
rollback.

flow: tacitus asks oz in chat first (version, changelog, why), then
`update_propose` (always exposed, exposes/issues nothing, like
`grant_propose`) with version, url, zip_sha256, exe_sha256,
changelog, optional rollback flag. the agent validates caps,
canonicalizes, stores as the single pending request (a grant
proposal and an update proposal can never be pending at once),
audits, posts to the relay like a grant proposal (kind `update` at the top
level and `proposal.kind: "update"` inside the proposal object,
which the relay cross-checks; grant proposals carry
`proposal.kind: "grant"`),
canonical bytes/hash, nonce, challenge, approval url, and the
summary fields version/url/hashes/changelog/current_version/
rollback for the page card; re-post healing covers it; web push is
the relay slice's). oz approves or denies on the phone. denial is
the existing signed denial referencing the request id — same
canonical bytes, same cooldown ladder. approval is a signed
message of kind `approval` carrying the exact update object in an
`update` field — symmetric with a grant approval's `proposal`
field; the canonical `action: "update"` inside the signed bytes is
the authority, the field is its echo. there
is no narrowing for updates (a different version or hash is a
different proposal, not an edit), so every signed field must equal
the pending proposal exactly, caps re-validate agent-side, and only
then does apply start. `grant_status` is the unified status tool
for both kinds (name kept; status carries `kind`).

canonical update bytes (contract with the relay/page slices, do
not deviate): compact json, keys sorted, no html escaping, every
field explicit — `action` ("update"), `changelog` (string, at most
500 chars), `current_version` (the running version the proposal
was made against), `exe_sha256` and `zip_sha256` (lowercase hex),
`expires_at` and `issued_at` (utc rfc3339; expiry is the 15-minute
proposal expiry), `id` (the request id), `issued_by`
("oz-phone-passkey"), `node_id`, `rollback` (bool), `url`,
`version`. challenge is the grant construction unchanged:
`sha256(canonical_bytes || nonce || node_id)`. a fixture vector
pins the bytes in testdata/canonical-fixtures.json, generated
independently of the go encoder; the page mirrors it.

hard caps, enforced at propose time and again on the signed object
(a valid signature over an out-of-policy update still refuses):

- url is exactly
  `https://github.com/ozmos343/local-agent/releases/download/<tag>/local-agent-windows-amd64.zip`
  with `<tag>` equal to `v<version>` or `<version>` — the url oz
  reads names the version oz reads, and no other host, repo, asset
  name, query, or fragment is proposable at all.
- version parses semver-ish (`x.y.z` with optional `-prerelease`)
  and is newer than the running version, unless `rollback: true`,
  in which case it must be equal or older (equal is the reinstall
  drill; the page warns loudly on any rollback-flagged proposal).
  a downgrade without the flag, or an upgrade with it, refuses.
- both hashes are exactly 64 lowercase hex chars. changelog is
  non-empty, at most 500 chars, no U+2028/U+2029 (canonical
  encoding parity, same as grant reasons).
- up to settings.max_signable signable requests at once across
  kinds (default 64, range 1..256; oz dec 30, 2026), each with
  15-minute expiry and a 128-bit single-use nonce burned on any
  answer addressed to that request (other signable proposals
  keep their nonces; signing one frees its spot immediately),
  shared proposal rate limits (5/hour, 20s gap) and the shared
  denial cooldown ladder. an update denial cools down grant
  proposals too, and vice versa: oz's no is oz's no.
- kind confusion is impossible by construction and tested both
  ways: a signed update answering a grant proposal refuses and
  issues no grant; a signed grant approval answering an update
  proposal refuses and downloads nothing; denial is the only kind
  that answers either (it only ever narrows); signed
  revoke-all/enroll/widen/extend never update anything. replay
  refuses: the nonce is gone after the first answer.

apply, on a verified signed update (async; the proposal is burned
either way, any failure is audited and no swap happens):

1. download https only, redirects only within github release hosts
   (`github.com`, `objects.githubusercontent.com`,
   `release-assets.githubusercontent.com`), at most 5 hops, zip at
   most 64MiB streamed to `updates/` under the config dir while
   hashing; zip sha256 must match the signed hash.
2. safe extract: at most 8 entries, names only from the expected
   set (`local-agent/local-agent.exe`, `local-agent/install.ps1`,
   `local-agent/README.md`, plus bare `install.ps1`/`README.md`
   and the `local-agent/` directory entry), exactly one exe entry,
   no absolute/`..`/backslash/symlink entries (zip-slip refuses the
   whole zip), only the exe is extracted, at most 64MiB, and its
   sha256 must match the signed exe hash. the release zip is
   therefore slim by contract: exe + installer + readme, nothing
   else rides along.
3. stage the verified exe in `updates/`, copy the running exe to
   `updates/previous-<version>.exe` (one rollback generation kept),
   write the pending-update marker (request id, from/to versions,
   hashes, paths, health window), audit `update_applying`, spawn
   the detached helper (a copy of the current exe in `updates/`,
   `update-helper` command), then swap and restart.
4. windows swap mechanics: a running exe cannot be overwritten or
   deleted, but it can be renamed. the agent renames its own exe
   to `local-agent.exe.old-<version>`, renames the staged exe into
   place, audits `update_swapped`, and exits nonzero; the service
   failure actions the installer already sets
   (`restart/5000/restart/15000/restart/60000`) start the new
   binary. the helper deliberately does not call the service
   control manager — the virtual service account has no scm rights
   and granting them would widen the account for one restart; the
   failure-action restart is the trigger, and the helper is the
   supervisor. if the agent dies mid-swap, the helper completes or
   undoes the rename pair once the old pid is gone.
5. health proof: the new binary, on serve, writes a boot-attempt
   marker (pid, version) and, once admin + mcp listeners are up, a
   boot-ok marker naming the request id, plus an
   `update_boot_ok` audit entry. the helper polls for boot-ok
   matching the request (required when from == to, the reinstall
   drill, where version alone proves nothing) or `healthz`
   reporting the new version, inside a 90-second window. success:
   helper records `last-update.json` as applied, clears the
   pending marker and staged files, keeps the previous copy.
   timeout or wrong version: helper renames the new exe aside to
   `updates/failed-<version>.exe`, renames the old exe back, kills
   the boot-attempt pid if one is running (the failure-action
   restart then brings the old binary up; a crash-looping new
   binary is swapped out from under the loop the same way),
   records rolled_back, and health-checks the old version's
   `healthz` — which works even when the rollback target predates
   this phase and writes no markers. `grant_status` after the
   restart answers applied/rolled_back from these marker files,
   since in-memory outcome does not survive the swap it describes.
6. linux/dev restart mode: the helper waits for the old pid to
   exit, swaps, execs the new binary with the recorded serve
   args, and rolls back the same way. this is the harness mode the
   vm tests prove end to end; windows is the production target and
   its rename+scm path is proven by the Lenovo drill, not claimed
   from linux.

service account permissions: the installer already grants
`NT SERVICE\local-agent` modify on the install dir (config, audit,
trash live there), which covers creating `updates/`, staging, and
renaming the exe — with one gap: the exe file's own acl. the
installer now also grants the service modify on `local-agent.exe`
explicitly and creates `updates/` with the same acl, so the swap
never depends on inheritance propagation to a file copied before
the dir acl was set. config.json stays read-only for the service;
update never touches config (and adds no config fields, so a
rollback target still parses the config — unknown fields refuse).
bootstrap is oz's one-time elevated install (v0.4.0-phase3-exec
carries 2b.2 and phase 3 exec together; the v0.3.3 paste is
superseded, do not install it first); until that lands, the
running binary has no update tool and nothing here is live.

break-glass, in order: the signed message can travel by hand —
`approve submit --file` (admin channel, identical verification)
accepts an update approval, so a dead relay does not strand an approved
update oz carries himself. if a swap ever bricks the service, the
previous binary is at `updates/previous-<version>.exe` and
`local-agent.exe.old-<version>` beside the exe; elevated copy back
plus `Start-Service` restores it, and re-running `install.ps1`
from a release zip remains the always-available manual upgrade.
none of these paths need tacitus, the relay, or the phone.

what this does not solve: github is now in the trust path for
availability and for the bytes — but not for authority: a
compromised repo or release can only offer bytes whose hashes
still have to match what oz signed, and tacitus proposing hashes
of a malicious release still needs oz to approve version +
changelog + hashes he can cross-check against the release page.
the residual risk is oz approving without reading, same as grants,
mitigated the same way: chat ask first, loud page card, audit.
code signing of the exe itself remains unsigned (no cert); the
hash pin is the integrity check, and it is stronger than a
signature oz never verifies.

#### hard caps the signature cannot override

a valid signature over an out-of-policy scope still refuses.
caps are agent-side and not negotiable by proposal, page, or
relay: ttl at or under the configured maximum; paths inside the
allow roots' parent scope and never the agent config/audit tree,
credential stores, or the whole profile; verbs and tools from
the known set, exec only when explicitly named; urls inside the
standing preset or named explicitly in the signed scope. this
bounds the blast radius of a coerced or fat-fingered approval to
"narrow and mortal," which is the grant design already.

#### what this does not solve

- a compromised phone with oz's biometric available to an
  attacker is oz, for approval purposes. that is the accepted
  root of trust, same as the elevated local window.
- approval fatigue is mitigated (bounded signable list
  (settings.max_signable, default 64), cooldown, loud
  destructive scope, chat ask first), not eliminated. if oz
  starts tapping approve without reading, the gate is social
  theater again; the audit at least makes that visible.
- the relay and notification path can censor or delay. denial by
  silence is the failure mode, which fails closed.
- availability: closed laptop, asleep laptop, dead network. the
  proposal expires in 15 minutes and tacitus asks again later, in
  chat, like a person.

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
- `grant_propose` / `grant_status` — phase 2b phone approval: propose
  an exact grant scope for oz to approve, narrow, or deny by passkey
  signature; poll its status. always exposed, not write tools, expose
  and issue nothing by themselves (section 4). `grant_status` is the
  unified status tool: it reports grant, update, exec, and ssh proposals
  alike by request id (the result carries `kind`). R was 12 tools
  from phase 2b.2, 13 from phase 3 (`exec_propose`), 14 from
  phase 3.5 (`ssh_propose`).
- `update_propose` — phase 2b.2 signed self-update: propose an exact
  release (version, github release url, zip + exe sha256, changelog,
  optional rollback flag) for oz to approve or deny by passkey
  signature. always exposed, exposes and issues nothing; shared
  signable list across kinds (settings.max_signable, default 64),
  shared cooldown/rate limits,
  15-minute expiry. ask oz in chat first (section 4).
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

### exec — program allowlist jobs (phase 3, oz ruling Dec 16, 2026)

generic command execution cannot be classified into C/U/D; a shell
can do all three. the earlier sketch (C+U+D grant plus optional
shell form) is superseded: that shape grants a general shell with
extra steps. instead exec is its own proposal kind (`kind:"exec"`,
signed approval carries an `exec` object; kind confusion with file
grants and updates refuses both ways) whose scope is a list of
exact program entries. resting R exposes none of the exec job
tools. routing (v0.4.2): exec proposals originate at the api as
intents and the agent picks them up outbound from the relay
(section 4, intent pickup); inbound `exec_propose` is always
exposed like the other proposal tools (R is 13 tools from phase
3) but is the legacy/internal route only, and
exposes/issues/runs nothing either way.

grant shape (canonical bytes fixture-pinned, every field explicit):

- `entries`: 1-8 entries, each `{program, args, env}`. `program`
  is an absolute path to an existing file, canonicalized at
  issuance. `args` is an argv template: each element is either a
  literal string (exact match, the default and preferred form) or
  a typed slot object — `{"slot":name,"kind":"enum","values":[...]}`,
  `{"slot":name,"kind":"int","min":n,"max":n}`, or
  `{"slot":name,"kind":"path","under":<dir>}` (value must
  canonicalize inside `under`, which must be inside the cwd scope).
  no free-string slot in v1: anything the caller can vary is
  enumerated, bounded, or path-confined, and oz sees the slot
  definition in the signed bytes. `env` is a list of environment
  variable NAMES the job may inherit from the agent process
  environment, on top of a small built-in set (systemroot, windir,
  temp, tmp, path, pathext, number_of_processors, os on windows;
  path, home, tmpdir, lang elsewhere). caller never supplies env
  values in v1 — no secret injection surface.
- `cwd`: one existing directory inside the allow roots (never the
  agent config/audit tree, credential stores, whole profile, or a
  volume root). every job runs there; no per-call cwd.
- `max_job_seconds`: per-job duration cap, hard maximum 14400 (4h).
  `max_concurrent`: 1-2. grant ttl (window in which new jobs may
  start) keeps the normal caps (default 30m, phone max 60m).
- `reason`, `id`, `issued_at/by`, `expires_at` as grants.

job model: `exec_start` (entry index + slot values + confirm +
reason) returns a job id immediately. `exec_status`, `exec_output`
(tail read, capped 64kb per call, offset paging), and `exec_kill`
are exposed under the same grant. a job authorized at start
survives grant expiry and runs to its `max_job_seconds` cap —
training runs longer than any sane grant ttl, and re-approving
mid-run helps no one; grant expiry stops new starts, and the exec
tools vanish from tools/list at expiry except that status/output/
kill for a still-running job remain exposed until it ends (oz and
tacitus must always be able to see and stop what is running).
signed revoke-all kills running jobs; local revoke-all likewise.
stdin is closed (no input surface). stdout+stderr merge to a log
file in the agent data dir, capped at 64mb (beyond that, output is
discarded and a truncation marker is recorded; the job is not
killed for being chatty). timeout at `max_job_seconds` kills the
process tree. audit: proposal, issuance, start (full argv, argv
hash, cwd, entry), exit (code, duration), kill, timeout, refusals
— full argv, no exceptions.

hard caps the signature cannot override: program exists and is
absolute; shell interpreters refused outright in v1 (cmd,
powershell, pwsh, bash, sh, wsl, cscript, wscript, mshta,
rundll32, regsvr32, and the posix shells dash/ash/zsh/fish/ksh/
mksh/csh/tcsh by basename — both the proposed name and the
resolved symlink/junction target are checked; /bin/sh resolving
to dash slipped the original list in the slice 3 proof and is
the reason dash is named); cwd as above; entries/slots/env
bounded; max_job_seconds <= 4h; concurrency <= 2. interpreters
that are legitimate programs (python, node, ruby, perl, php,
java) are allowed only as named entries with constrained args,
and the approve page red-banners them: an interpreter with a
script path arg is code execution of that script, and `-c`-style
args would be arbitrary code — literal args make that visible in
the signed scope, which is the point.

what exec does NOT confine, stated plainly on the approve page:
this is an allowlist boundary, not a sandbox. a running program
can do anything the service account can do — read/write outside
cwd, use the network, spawn children. windows job-object limits
(process count, memory) apply where feasible; there is no
filesystem or network confinement in v1. oz approves a program
plus exact argv, trusting that program; the gate makes the trust
explicit, narrow, mortal, and audited, it does not make an
untrusted program safe.

### ssh — temporary full shell (phase 3.5, oz ruling Dec 18, 2026)

the third rung. three rungs, preferential order for lenovo tasks
(oz Dec 18, 2026): file tools for simple work, exec allowlist for
repeatable work, ssh for sequential/multi-step work where the next
command depends on the last one's output. ssh is its own proposal
kind (`kind:"ssh"`, signed approval carries an `ssh` object; kind
confusion with grants/updates/exec refuses both ways).

honest scope, stated on the card in a red banner: **this is a full
user shell as oz.** no command parsing, no argv allowlist, no
filesystem confinement — scoping is ttl + purpose + audit + key
expiry, nothing else. anyone holding the temporary private key
during the window has oz's shell over the tailnet. oz approves
that, explicitly, per grant, or it does not happen.

grant shape (canonical bytes fixture-pinned, every field explicit,
alphabetical keys like exec): `action:"ssh"`, `cwd` (one existing
directory inside the allow roots, same caps as exec cwd; the
requested starting directory shown on the card — sshd cannot force
an initial cwd without a forced-command wrapper that would break
non-interactive commands and scp/sftp, so cwd is declared intent
audited with the grant, not enforced; the card says so),
`expires_at`, `id`, `issued_at`, `issued_by`, `node_id`,
`public_key` (one ed25519 public key, `ssh-ed25519 <base64>` form,
no comment), `reason` (the purpose, shown on the card),
`ttl_seconds`, `user` (the ssh login, from config, installer-
recorded). the key fingerprint (sha256, openssh form) is derived,
shown on the card, and cross-checked page-side and agent-side; it
is not a separate signed field because it is a pure function of
`public_key`.

key lifecycle:

- the caller generates an ephemeral ed25519 keypair per grant and
  proposes only the public key. the private key never transits
  the relay, the page, or the agent; it lives with the caller and
  is deleted at grant end. a standing key is never authorized by
  this mechanism — that is phase-0 break-glass, separate.
- on signed approval the agent appends one line to its managed
  authorized-keys file (`<config dir>/ssh/authorized_keys`, acl:
  service modify, oz read): options
  `expiry-time="<yyyymmddhhmmss>",from="100.64.0.0/10",no-agent-forwarding,no-port-forwarding,no-X11-forwarding`
  plus the public key and a comment carrying the grant id. tailnet
  source restriction and forwarding bans are transport hygiene,
  not shell confinement, and the card lists them. `expiry-time`
  makes sshd itself refuse the key after the window even if the
  agent is down.
- sshd integration is installer-owned, one-time elevated. proven
  broken on device 2026-12-21 (v0.5.0): windows sshd StrictModes
  refuses an authorized_keys writable by NT SERVICE\local-agent,
  sshd first-obtained AuthorizedKeysFile wins (a `Match User`
  block after the default `Match Group administrators` block is
  never consulted for admin users; v0.5.1 appended at end and the
  drill key was denied, manual move before it fixed signing), the
  trusted file inherits Authenticated Users RX from
  `%ProgramData%\ssh` on every sync rename (StrictModes refuses;
  installer-set acl does not survive rename), and StrictModes is
  invalid inside Match. AuthorizedKeysCommand is
  unsupported on windows openssh. route (v0.5.1, ordering/acl
  corrected v0.5.3): agent writes the
  managed file as above; a SYSTEM sync service
  (local-agent-ssh-sync, same exe, `ssh-sync` subcommand) polls it,
  validates every line strictly against the grant-line shape
  (expiry-time, from=tailnet, forwarding bans, ed25519, grant-id
  comment; anything else dropped), and copies valid lines
  atomically to a trusted file
  (`%ProgramData%\ssh\local-agent_authorized_keys`, acl SYSTEM +
  Administrators only, inheritance stripped, reapplied by sync on
  every write; acl failure removes the file, fail closed) that
  sshd reads. sync stop clears trusted file (fail closed).
  installer inserts marked `Match User <user>` block BEFORE the
  administrators block in sshd_config (appended at end only when
  no administrators block exists), naming
  oz's own keys, trusted file, administrators keys; oz's own
  authorized_keys untouched. sshd + sync autostart verified. if
  sshd, managed, or trusted file absent, `health` reports ssh
  unavailable and proposals refuse — agent never edits sshd_config
  at runtime and never writes oz's own authorized_keys. sync lag
  ~1s both directions; expiry-time bounds regardless.
- expiry: agent sweeper removes the grant's line at `expires_at`
  and kills live sessions (below). agent restart does not extend
  anything: grants are memory-only like all grants, and on startup
  the agent removes every line in the managed file (it owns the
  file; a line surviving restart would be a grant nobody approved
  in this boot). `expiry-time` bounds the damage if removal fails.
- revoke: `ssh_revoke` (confirm + reason) lets the caller end its
  own grant early without a passkey — narrowing never needs
  signing. signed revoke-all and local revoke-all also kill ssh
  grants. revoke removes the key line and kills sessions.
- session kill: the agent terminates sshd session processes for
  the grant user. attribution of a session to a specific grant is
  by key fingerprint in the openssh operational log where
  available; where attribution is unavailable, revoke/expiry kills
  all of the user's sshd sessions and the audit says so plainly —
  break-glass sessions included. that bluntness is named here so
  it is never a surprise mid-incident.

caps the signature cannot override: ttl default 60m, hard max
240m; cwd caps as exec; public key must parse as exactly one
ed25519 key; user must equal config; reason non-empty, bounded.
denial cooldown ladder — unchanged.

#### proposal queue + cap override (oz ruling Dec 23, 2026)

provenance: oz 2026-12-23 23:36 cst, exact: "a proposal queue
with the ability to override the cap and allow more if i want. by
default it won't but i can explicitly go to it and go through
some sort of process to allow doing it". trigger: two legitimate
ssh jobs collided under one-live-grant + one-pending-proposal.
defect amendment oz 2026-12-24: the cap override self-terminated
when the live ssh count fell back to the default 1, so a raise oz
signed for a duration vanished early and the next ssh proposal
blocked-on-cap. oz model, exact: "if i have already signed one,
it shouldn't be taking up a signable slot. it's already been
signed. it should be in a different slot and the signable slot
should be free" — signing moves signable -> live-grant and the
signable slot frees immediately for the next queued proposal.
uncap amendment oz 2026-12-30, exact: "i really think we should
just remove the cap on ssh grants lol.. or keep one but make it
unrealistically high" — the cap stays as a bound, set where
legitimate use never reaches it.
multisignable amendment oz 2026-12-30 22:14 cst, exact: "also
only one signable slot is a problem" + "after i sign something
it should free up its spot while it is running" — the single
signable slot becomes a bounded signable list; a signed grant
running under its own ttl never occupies a signable spot.

current rule:

- proposals queue fifo in the agent, max 64 queued + up to
  settings.max_signable signable at once across all kinds
  (queue max is settings.queue_max_queued, default 64, range
  1..256; max_signable default 64, range 1..256, configurable
  in the same centralized settings). each signable proposal
  carries its own nonce/challenge/expiry; an answer addressed
  to one burns only that nonce. promotion is strict fifo
  while signable spots remain and the head is not blocked
  (denial cooldown, ssh cap reservation, ssh unavailable); a
  blocked head blocks everything behind it, no agent
  reordering, no priority flags. queued proposals are not
  signable, carry no nonce/challenge, and expose/issue
  nothing. when a signable proposal resolves (approved,
  denied, expired, refused, coalesced) its spot frees
  immediately — signing moves it to a live grant running
  under its own ttl, never occupying the spot — and the
  queue head promotes into it with fresh nonce + 15-minute
  signable ttl; fan-out (deck + phone) fires at promotion,
  not at queue time, and the relay posts/polls every
  signable proposal plus a blocked queue head each cycle.
  other signable proposals are untouched by one resolving.
  queue wait does not consume signable ttl; queued entries
  expire after the configured queued ttl (default 4h);
  intent expiry extends to the queue wait once claimed
  blocked/queued — pickup deadline never kills a cap-blocked
  intent, and intent pickup claims multiple intents fifo per
  cycle (bounded; the shared proposal rate limit still paces
  presentation). denial cooldown applies at signing time as
  before: fresh proposals refuse at the gate and no queued
  proposal promotes during cooldown, but signable proposals
  already presented remain signable — the cooldown gates new
  asks reaching oz, it does not retroactively withdraw asks
  oz already holds (burning their nonces would punish
  unrelated proposals); oz can sign, deny, or revoke-all
  them explicitly, and a signed approval clears the cooldown
  as before. a queued proposal denied once signable follows
  the same ladder. cancel removes a queued entry; a
  coalesced notice drops any signable or queued duplicate;
  revoke-all cancels every signable and queued proposal.
  lowering max_signable below the current signable count
  demotes nobody; promotion pauses until the count falls
  below the bound. every queued entry carries
  blocked_reason + blocked_by {request_id, kind, purpose,
  expires_at} naming its immediate blocker: the
  earliest-expiring signable proposal when max_signable is
  full (signable-active), the entry ahead for the rest, or —
  head with a signable spot free — the earliest-expiring
  live ssh grant / signable ssh reservation at cap
  (request_id is that grant's or proposal's id) / the denied
  proposal behind a running cooldown (expires_at is the
  cooldown expiry). queue state carries signables[]
  (every signable proposal, promotion order), signable (the
  first, compat for pre-multisignable readers), and
  max_signable.
- ssh concurrency cap is a persistent configured setting,
  default 64 live grants — unrealistically high, effectively
  uncapped (oz dec 30 amendment above; supersedes oz dec 24
  "cap permanently 3" as the default). range 1..256,
  configurable in the infra panel — centralized settings:
  cap, ssh ttl default/max, proposal expiry, queue max
  (default 64, range 1..256), max_signable (default 64,
  range 1..256), queued ttl; passkey-session-gated writes,
  agent applies + audits + persists, no override ceremony
  for the standing numbers). the cap counts live grants
  plus signable ssh proposals: each signable ssh proposal
  reserves a cap slot, so promoting several ssh proposals
  at once can never over-admit past the cap when oz signs
  them all. cap override remains for raises past the
  configured cap. an ssh proposal reaching the head while
  live+signable-ssh is at the cap stays queued-head blocked
  (visible as blocked-on-cap, not signable) until a live
  grant ends, a signable ssh proposal resolves unapproved,
  or oz overrides. other kinds behind it wait fifo; oz may
  cancel the blocked entry to unblock.
- cap override is oz-initiated only, from the approve page
  queue view showing live grants (purpose, fingerprint, expiry)
  and queued proposals. oz selects one specific queued ssh
  proposal and passkey-signs a canonical `cap_override` object
  {action, id (override request id), admit_request_id,
  max_live_ssh (2..256), expires_at (<=4h), issued_at, node_id}.
  the agent verifies the approver signature, admits that one
  proposal to signable despite the cap, and raises the cap to
  max_live_ssh until the override's signed expiry — regardless
  of how the admitted proposal resolves (approved, denied,
  expired, cancelled) or how the live count moves. only signed
  expiry or revoke-all ends the raise; a fresh signed override
  may supersede a live one to raise the cap further.
  admission is not approval: the proposal still needs its own
  passkey signature over its exact scope, full-shell banner
  unchanged, and signing it moves it signable -> live grant,
  freeing its signable spot immediately. other signable
  proposals do not block admission — the override admits
  the specific blocked head beside them; max_signable still
  bounds the signable list (the override raises only the
  ssh cap, and its max_live_ssh must exceed live +
  signable-reserved ssh). no agent/api-initiated
  override, no silent flag, no standing raise past the signed
  expiry: expiry returns cap to the configured settings
  default automatically, existing grants run to their own
  expiry (override expiry never kills a live grant; an admitted-but-unapproved proposal demotes
  back to blocked head at expiry, nonce invalidated).
- concurrent grants: each grant own key line, fingerprint,
  expiry, audit arc. revoke is fingerprint-scoped: key line
  removal always scoped; session kill targets sessions
  attributed to that fingerprint in the openssh log
  (port-matched). where attribution is unavailable the session
  is left running and the audit says so plainly — blunt
  kill-all is reserved for signed/local revoke-all, which
  names that scope. expiry likewise scoped.
- visibility: approve page queue view (live grants, every
  signable proposal, queued with position + blocked reason,
  override process);
  deck fan-out carries queued/blocked state; history ledger
  records queued, admitted-by-override, override signed/expired
  events. audit: queue entry/exit, override issuance
  (admit id, max, expiry, approver), admission, cap return.
- card identity (spec approval-card-identity, oz 2026-12-26):
  relay computes a dedupe key over node + kind + normalized
  scope (volatile id/issued/expires stripped, ttl kept);
  identical pending proposals/intents coalesce as asked-again
  with ask_count, one fan-out, consequence line (yes/no/expiry/
  scope, template-generated) on deck + approve page, ledger
  carries key + count. a coalesced duplicate's mailbox gets an
  unsigned {kind:"coalesced"} notice naming the primary and
  its resolution; the agent drops the duplicate slot, audits
  proposal_coalesced, completes its intent as coalesced, and
  issues nothing from the notice — a signed approval binds to
  the primary's canonical+nonce and never transfers; writes
  never reuse a resolution, re-ask after resolution is a new
  card. unidentifiable scope never coalesces.

agent slice built Dec 23, 2026 (v0.6.0-phase36-queue; defect
fix v0.6.2-phase36-queue Dec 24, 2026 (blocked-head
queue_state derivation relay+page, approver ids in queue
view, intent expiry extends while blocked, persistent
settings cap default 3)): fifo queue max 8 queued + 1 signable
across kinds (queued: no nonce/challenge, 4h wait expiry,
promotion on resolve with fresh nonce + 15m signable ttl +
grant clock rebuilt at promotion, denial cooldown gates
promotion), ssh head blocked-on-cap at cap 1, canonical
cap_override {action, admit_request_id, expires_at, id,
issued_at, max_live_ssh 2..4, node_id} fixture-pinned
(cap_override_vectors; cancel_vectors for signed queued
cancel), approver webauthn verify like proposals, admission of
the blocked head only (fifo stands; override persists until
its signed expiry regardless of admitted resolution or live
count — admitted-unapproved demotes to blocked head at expiry,
nonce invalidated — revoke-all also ends it, fresh override
supersedes to raise further), concurrent ssh
grants map with fingerprint-scoped revoke/expiry (key line
scoped; session kill port-matched to fingerprint-attributed
connects, unattributed left running + audit plain; revoke-all
blunt, cancels signable + queue, ends override), relay
payloads embed queue state {max_live_ssh, live_ssh_grants:
[{id, purpose, fingerprint, expires_at, user}], signable:
{request_id, kind, purpose, expires_at}|null, queued:
[{request_id, kind, purpose, position, blocked_reason,
blocked_by:{request_id, kind, purpose, expires_at},
expires_at, fingerprint}], cap_override|null} under `queue`
(queued view carries the same blocked_reason/blocked_by)
(relay serves GET /page/queue/<node_id>); blocked head posts a
nonce-less blocked payload, override answer returns through
its response mailbox (page POST /page/cap-overrides {node_id,
message:{kind:"cap_override", cap_override, nonce,
assertion}}, challenge sha256(canonical || nonce || node_id));
`proposal_cancel` tool (R is 15) + signed proposal_cancel;
intent pickup claims into the queue (claim gains status/
queue_position/blocked_reason). uncap slice Dec 30, 2026
(v0.6.5-phase38-uncap): settings defaults max_live_ssh 3 -> 64
and queue_max_queued 8 -> 64, both validated 1..256, cap
override max_live_ssh ceiling 4 -> 256 (2..256).
multisignable slice Dec 30, 2026 (v0.6.6-phase39-multisignable):
settings.max_signable default 64 validated 1..256; signable
list across kinds, each proposal its own nonce/challenge/
expiry, strict fifo promotion while spots remain and the
head is unblocked, signing frees the spot immediately with
other signable proposals untouched; ssh cap counts live +
signable-ssh reservations; denial cooldown blocks new
promotions, existing signable proposals remain; cap
override admits the specific blocked head beside other
signable proposals (max_signable still bounds); coalesced
notice drops any signable/queued duplicate, revoke-all
cancels all signable + queued; queue state gains signables[]
+ max_signable (signable = first, compat); relay loop
posts/polls every signable proposal + the blocked head and
intent pickup claims multiple fifo per cycle (bounded,
rate limit still paces). proof: go gate tests
(queue_test.go, relay_intents_test.go) + full suite;
approve-page multi-card queue view and relay queue/override
routes are sibling slices, Lenovo install + live
multi-signable drill owed (not installed with live grants
outstanding).

audit: proposal, issuance (grant id, fingerprint, ttl, cwd,
purpose), key authorized/removed, revoke, expiry, session
connect/disconnect as observed from the openssh operational log
(user, source address, key fingerprint, timestamps) polled by the
agent during the grant window. honest limit: sshd does not log
commands in an interactive shell and this design does not pretend
otherwise — the audit proves who connected when with which key
for what stated purpose, not what they typed. shell history files
are oz's, are not read by the agent, and are not audit.

routing: proposals originate at the api (`local_ssh_propose` on
the casu-mcp local property, intent pickup like exec) or inbound
`ssh_propose` (always exposed, R is 14 tools from phase 3.5;
exposes/issues nothing). `grant_status` reports kind ssh.
`ssh_revoke` is exposed only while an ssh grant is live. deck
fan-out and history ledger carry kind ssh like the other kinds.

agent slice built Dec 18, 2026 (v0.5.0-phase35-ssh, not installed
on the Lenovo): canonical object + pinned approve fixture
byte-exact, proposal/approval/revoke/expiry/startup-clear,
relay intent pickup for kind ssh (request fields exactly
{public_key, cwd, reason, ttl_seconds}), session kill (windows
sshd session process trees, blunt all-user-sessions attribution
audited; linux /proc equivalent) and session audit polling
(wevtutil fixed argv / journalctl, fingerprint-attributed
connects, port-matched disconnects), installer sshd setup
(marked Match block, managed acl, sshd + local-agent autostart
set + verified), service_list start_type + name filters. config
gains ssh_user / ssh_managed_dir / ssh_sshd_path (installer
recorded; note older binaries reject unknown config fields, so
rollback past the installer run needs the ssh fields removed
from config first). proof level: go tests + integration ssh
segment (software authenticator, temp managed file). owed:
approve-page ssh card + casu-mcp intent route (parallel slices),
Lenovo elevated installer run, live connect/revoke/expiry drill.

### vault fill prompt — agent-owned local input (phase 4, oz ruling Dec 31, 2026)

provenance: oz, 2026-12-31: "filling in data generally is not
dangerous. exfiltrating is" (seed
`~/workspace/research-queue/items/credential-broker-steal.md`);
prompt ownership chosen same day: agent-owned prompt, casu-deck
only notifies. the in-chat vault widget fill keeps dying before
reaching vault; this is the local fill surface, browser fill link
stays phone fallback. ingestion of oz's own data is not the
attack surface; every control below binds where the data goes.

shape: a vault secret request (vault spec: signed manifest,
client-side encryption, ciphertext-only store) is delivered to
the agent as a prompt over the existing outbound relay poll (the
device check-in channel until unified-auth slice 3 lands; same
trust posture — relay is untrusted plumbing). prompt payload:
`{prompt_id, node_id, nonce, manifest_envelope:{manifest,
signature_b64, identity_pubkey_spki_b64}, fill_token}`. the
vault-signed manifest binds recipient public key, recipient,
purpose, declared fields, scope, suite, fill endpoint, and
expiry; the nonce + prompt_id bind this delivery, and the
one-time fill token is consumed by vault on fill. the agent
verifies before showing anything: identity key equals the
pinned `vault_identity_pubkey_spki_b64` config (unconfigured =
refuse, fail closed), ecdsa p-256 signature over canonical-json
manifest, suite exactly `RSA-OAEP-3072-SHA256+AES-256-GCM`,
fields well-formed (known kinds, no duplicates, bounded count
and lengths), expiry in the future and within a hard prompt
window, prompt_id/nonce never seen before (persisted seen-set;
replay refuses). a prompt that fails any check is refused and
audited by name; no window opens.

the input window is agent-owned: the same binary, `vault-prompt`
helper, running in oz's interactive session (the service runs
in session 0 and cannot show ui; installer registers a logon
task for the helper). the helper claims a verified pending
prompt from the service over a loopback-only prompt channel,
renders name/purpose/recipient/scope/fields plus plain-words
consequence ("sealed on this machine to <recipient>; only
<recipient> can open it; relay, deck, and tacitus see
ciphertext and metadata only; cancel sends nothing"), masked
inputs, cancel and submit. casu-deck receives a notification
only (`__vault_fill_prompt {id, title, purpose, expires_at}`
via relay fan-out): no fields, no values, no input surface, no
plaintext ever. deck rendering is deck lane; the contract is
notification-only by construction.

on submit the helper seals in-process exactly as the vault fill
page does: aes-256-gcm data key, canonical scope as aad,
payload `{"fields":{...}}`, data key wrapped rsa-oaep sha-256
to the manifest recipient key. only the ciphertext envelope
crosses back to the service, which posts it to the manifest
fill endpoint with the one-time token. plaintext exists only
in the helper's input controls and memory until sealing, then
is cleared; it never enters audit, logs, clipboard, relay,
deck, chat, or disk. audit records prompt id, request id,
name, recipient, outcome (filled/cancelled/expired/refused),
never values, tokens, or ciphertext. cancel and timeout are
first-class outcomes reported to the relay mailbox; cancel
sends nothing to vault. one prompt window at a time; further
prompts queue behind it with their expiries visible.

residual risk, named: a process already running in oz's
session can race the loopback claim or paint a fake window —
local-session malware is outside this gate, same as it is
outside the passkey ceremony's. what the design does close:
relay/deck/chat compromise cannot forge a prompt (vault
signature + pinned identity), cannot read values (sealed
in-process), and cannot redirect the seal (recipient key is
inside the signed manifest). reveal/export prompts are a
different, step-up-gated surface and are not this.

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
- updates: phase 2b.2 signed self-update (section 4): tacitus
  proposes a github release, oz approves version + url + both
  hashes by passkey, the agent downloads/verifies/swaps under the
  helper's supervision and rolls back on failed health. never
  silent, never unapproved, never from anywhere but this repo's
  releases. the manual path (release zip + elevated `install.ps1`,
  checksum-verified by hand) remains bootstrap and break-glass;
  oz's one-time elevated install of v0.4.0-phase3-exec (2b.2 +
  exec in one paste) sets the acls the swap needs. version is reported by `health` so tacitus can
  see drift.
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
- **phase 2a — grants + C_UD, local issuance.** grant state, local
  cli, dynamic tools/list, C/U/D file tools (exec deferred to its
  own later cut, oz Dec 15 2026), confirm+reason enforcement. prove the gate with tests
  (section 11) and a live drill: R mode tools/list has no writes;
  oz issues a 5-minute D grant scoped to a scratch dir; delete
  works there and refuses outside it; grant expires; tools vanish;
  audit shows the whole arc. the canonical grant encoding and hard
  caps from the phone-approval design land here, even though only
  the local cli issues, so 2b adds a signer, not a second grant
  shape.
- **phase 2b — phone approval.** slice 1 (agent core) built Dec 15,
  2026: proposal tools, pending-request state, passkey enrollment
  ceremony, signature verification, denial/cooldown, signed
  revoke-all, relay client against the documented contract, fixture
  vectors. slice 2 (approval page + relay server) built Dec 15, 2026
  night: relay live in casu-mcp and curl-verified, page repo
  ozmos343/approve with fixture byte-parity tests; page prod deploy
  and the real-passkey live prove below are still owed. proposal tool, pending-request
  state, passkey enrollment ceremony, approval page under
  casuconsulto.click, untrusted relay mailbox (casu-mcp polling
  shape), signature verification against pinned public keys,
  denial/cooldown, signed revoke-all. prove: oz approves a narrow
  grant from the phone while away from the laptop and the tools
  appear; a replayed assertion refuses; a scope-edited assertion
  refuses; an assertion from an unenrolled key refuses; denial
  and 15-minute timeout both leave R untouched; someone at the
  laptop with no phone key cannot approve; audit shows proposal,
  signature hash, key name, and outcome for every attempt.
- **phase 2b.1 — live-drill fixes.** agent slice built Dec 16, 2026
  (v0.3.2-phase2b1): denial cooldown ladder, relay re-post healing,
  enroll confirm re-prompt, terminal qr codes, push subscribe codes
  (section 4). relay push routes + page subscribe/pwa are sibling
  slices in casu-mcp and the approve repo; integration + Lenovo
  upgrade install follow.
- **phase 2b.2 — signed self-update.** oz approved Dec 16, 2026.
  agent slice: `update_propose` (R 11 -> 12), unified
  `grant_status`, update approvals (kind `approval` + `update`
  object), hard caps (pinned
  github release url, version monotonicity with explicit rollback
  flag, hash pins), download/verify/safe-extract, rename swap +
  detached helper + health-window rollback, boot-ok audit marker,
  canonical fixture vector, installer acl for the exe + `updates/`.
  relay push + approval page update card shipped as sibling
  slices; integration proof (56 checks) + release v0.3.3-phase2b2
  done Dec 16, 2026; oz bootstrap install + Lenovo drill follow.
  prove:
  same-version rollback-flagged reinstall drill on the Lenovo
  (identical binary, full pipeline), then the first real bump;
  hash-mismatch and denial leave the running binary untouched;
  audit shows proposal, signature, swap, boot-ok.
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
- **phase 3.5 — ssh grant.** oz ruling Dec 18, 2026 (section 5):
  temporary full shell, ephemeral key, passkey-signed purpose +
  ttl + cwd, managed authorized-keys file, expiry/revoke kills
  key and sessions, session audit from openssh log. prove: oz
  approves an ssh grant, tacitus connects over tailnet with the
  ephemeral key, expiry removes the key and drops the session,
  audit shows the arc, break-glass key untouched throughout.
- **phase 4 — vault fill prompt.** oz ruling Dec 31, 2026
  (section 5): signed vault manifest delivered over relay poll,
  agent-owned input window in oz's session, deck notification
  only, seal in-process to recipient, ciphertext to vault.
  prove: dummy request filled end to end, recipient decrypts,
  audit/relay/deck carry no plaintext, forged/replayed/expired
  prompts refuse with no window.
- **phase 5 — second node.** Arch side / MacBook instance, same
  spec, per-node token and policy. only if phase 1–3 earn it.

## 11. tests

the gate is the product; tests target it first.

- tools/list in R contains zero C/U/D tools and zero exec job tools
  (`exec_propose` is always exposed, 13 in R from phase 3;
  legacy/internal route — exec proposals originate as api intents
  picked up outbound, v0.4.2).
- api intent pickup (v0.4.2): FIFO claim only when no proposal is
  pending (pending leaves the queue untouched); invalid intent
  completes refused and the next in line claims; denial cooldown
  defers without refusing; signed approval/denial, proposal
  expiry, and forged-answer refusal each complete with
  status/detail; claim/complete posts retry identical bodies
  without creating a second proposal; a run plan on the intent
  never auto-runs a job on approval; ambient loop picks up
  without an inbound call, and unconfigured relay picks up
  nothing.
- calling an unexposed tool in R refuses and audits.
- grant with only U exposes U tools, not C or D; a file grant naming
  exec tools refuses as unknown, and an exec grant exposes no file
  tools (phase 3 exec is its own kind, superseding the C+U+D sketch).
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
- phone approval (phase 2b): proposal alone exposes no tools;
  second proposal while one is pending refuses; proposal after a
  denial inside the cooldown refuses.
- valid signature over the exact canonical proposal issues exactly
  that scope; any byte changed after signing (verb added, path
  widened, ttl extended, reason swapped) refuses.
- replayed assertion refuses (nonce burned on approve, deny, and
  garbage alike); expired proposal refuses even with a valid
  signature; assertion for another node id refuses.
- unenrolled key, revoked key, and wrong-origin assertion all
  refuse and audit. enrollment without the local one-time code
  refuses; a newly enrolled key cannot approve until its test
  signature verifies.
- hard caps bind the signature: over-max ttl, config/audit tree
  path, whole-profile path, and unnamed exec refuse even when
  validly signed.
- canonicalization fixtures: same proposal from agent and approval
  page produces identical bytes and hash, including windows path
  case, trailing separators, and junction targets.
- signed revoke-all from the phone kills live grants and the
  pending request; signed anything-else from the phone (enroll,
  widen, extend) refuses.
- signed self-update (phase 2b.2): off-pattern url (other host,
  repo, asset, query, tag not matching version), downgrade without
  rollback flag, upgrade with it, malformed hashes, over-long
  changelog all refuse at propose time and again when validly
  signed; kind confusion both ways (signed update answering a
  grant proposal issues no grant, signed grant approval answering
  an update proposal downloads nothing); replayed update approval
  refuses; denial of an update starts the shared cooldown.
- update apply: zip or exe hash mismatch, oversize zip/exe,
  off-allowlist redirect, unexpected zip entries, and zip-slip
  names all refuse with no swap and the proposal burned; linux
  harness swaps a test binary, restarts it, sees boot-ok; a new
  binary that never proves health is rolled back to the previous
  one and the old version answers healthz.
- exec (phase 3): allowed entry runs (linux); disallowed program
  (shell basename, symlink to shell, script extension, relative,
  missing), disallowed slot values (enum outside values, int out of
  range, path escaping `under`), cwd outside allow roots, entries/
  concurrency/duration over caps all refuse; timeout kills the tree;
  log cap truncates with marker and discard count; output tail +
  offset paging capped 64kb; concurrency cap refuses; job survives
  grant expiry with status/output/kill exposed and start vanished;
  local revoke, local revoke-all, and signed revoke-all kill running
  jobs; kind confusion grant/update/exec refuses both ways; replayed
  exec approval refuses; edited signed scope refuses; canonical exec
  fixtures pin the bytes (independent python cross-check).
- ssh (phase 3.5): canonical fixture byte-identical page/agent;
  kind confusion refuses both ways; non-ed25519/malformed key
  refuses; ttl over cap refuses; second live grant refuses;
  approval writes exactly one managed line with expiry-time +
  tailnet from + grant-id comment; expiry and revoke remove the
  line and kill sessions; startup clears managed file; signed
  scope edited (key/cwd/ttl/user) refuses; page-echo canonical
  form zero diffs on windows paths.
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
- grant ttl default and hard maximum: resolved for 2a at 30m
  default / 60m hard max, both config fields
  (`grant_default_ttl_seconds`, `grant_max_ttl_seconds`), caps
  enforced agent-side. oz can re-rule the numbers any time.
- allow roots default: resolved in the phase 1 build — explicit
  short list (downloads, documents, desktop), not the whole
  profile. grant path scopes must sit inside an allow root and
  never name the whole profile.
- service account: resolved in the phase 1 build — dedicated
  `NT SERVICE\local-agent` virtual account, modify on allow roots
  from phase 2a (write tools act there under grant), read-only
  config, modify on the config dir for audit/trash.
- exec: resolved Dec 15, 2026 — file tools first in 2a, exec as
  its own later cut after the gate has a live drill behind it.
- phone approval origin: resolved in slice 1 —
  `https://approve.casuconsulto.click`, rpId
  `approve.casuconsulto.click` (narrowest binding, section 4). chosen
  once and kept; renaming later means re-enrolling every key.
- phone approval notification transport: resolved Dec 16, 2026 —
  web push from the approval page (installable pwa, relay-sent on
  proposal, doorbell only), subscribe authorized by the local cli
  code (section 4, phase 2b.1). chat ask still happens first.
- proposal expiry and denial cooldown: expiry resolved in slice 1
  at 5 minutes, raised to 15 minutes dec 18, 2026 (oz missed two
  ssh proposals inside 5); the flat 15-minute denial cooldown was replaced in
  phase 2b.1 by the 60s/5m/15m-cap ladder (section 4), plus proposal
  rate limits (5/hour, 20s minimum gap).
- backup key: enroll a second key at the ceremony (another
  device, a hardware key) or accept local-only recovery if the
  phone is lost?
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
- **signed self-update is remote code execution by design.** the
  bounds are the caps: one pinned github release asset, hashes oz
  signed, monotonic version unless he explicitly approves a
  rollback, bounded signable list, cooldown after a no, helper
  rollback on failed health, full audit. a compromised github
  account still cannot install anything without oz's passkey over
  the exact hashes; tacitus cannot install anything at all without
  oz. what remains is oz approving a version whose changelog he
  did not read — social, mitigated by chat-ask-first and the loud
  page card, not eliminated.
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
