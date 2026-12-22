# local-agent — history / design notes

dated build/proof history moved out of the README in the newcomer
readme pass. the design record proper is `../SPEC.md`; current
behavior is described in the README. names: oz is the machine owner,
tacitus is his ai agent, the Lenovo is oz's windows laptop.

## spec phases (as recorded in the readme)

spec: [SPEC.md](SPEC.md) (v0, Dec 14, 2026, amended since). phase 0 is
ssh bootstrap over tailscale; phase 1 is the read-only agent (installed
and proven live on the Lenovo Dec 15, 2026); phase 2a adds grants and
C/U/D file tools with local issuance; phase 2b is phone approval:
slice 1 agent core (proposal tools, webauthn verification, enrollment
ceremony, relay client), slice 2 approval page + relay server, slice 3
integration proof.

## status history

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

## known limits (as recorded)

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
