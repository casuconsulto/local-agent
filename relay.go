package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// relay client (spec section 4, phase 2b slice 1; api intent pickup
// added Dec 17, 2026): the untrusted mailbox between the agent, oz's
// phone, and the api. the agent polls OUTBOUND only — no inbound
// listener, nothing for the relay (or anyone who compromises it) to
// reach into. two cadences: a fast cycle (2s) while a proposal is
// pending or an enrollment ceremony is open, and one ambient cycle
// every relay_intent_poll_seconds (default 15s) whenever the relay
// is configured, whose job is picking up api exec intents. exec
// proposals therefore ORIGINATE at the api as intents and the agent
// pulls them; the inbound exec_propose MCP tool is legacy/internal
// only. a one-shot cycle also runs on grant_propose/grant_status
// calls, which is how a signed revoke-all is picked up promptly;
// the ambient cycle collects revocations too, so a revoke waits at
// most one intent interval (grants still expire on their own
// clocks regardless).
//
// trust: none. every payload read from the relay goes through the same
// signature verification as a locally submitted message. the relay key
// authenticates the agent to the mailbox so strangers cannot read
// proposals or inject mailbox entries under this node's name; it is not
// an approval credential and leaking it mints nothing.
//
// relay interface contract (slice 2 builds the server + approval page):
//
//	base: config relay_base_url, default https://mcp.casuconsulto.click
//	auth: Authorization: Bearer <relay_key> on every agent request.
//	      page-side requests are the relay's own design (rate-limit and
//	      expire them; the agent verifies signatures regardless).
//	all bodies json, agent caps responses at 64KiB (1MiB for the
//	intent list), 5s timeout, no redirects followed.
//
//	POST   {base}/local-agent/relay/v1/proposals
//	       body: proposal view (kind grant|update|exec|ssh, request_id,
//	       queue state embedded (phase 3.6; multisignable phase 39):
//	       queue:{max_live_ssh, max_signable,
//	       live_ssh_grants:[{id, purpose, fingerprint, expires_at,
//	       user}], signables:[{request_id, kind, purpose,
//	       expires_at}], signable:{request_id, kind, purpose,
//	       expires_at}|null (first signable, compat), queued:[{request_id, kind, purpose, position,
//	       blocked_reason, blocked_by:{request_id, kind, purpose,
//	       expires_at}, expires_at, fingerprint}],
//	       cap_override|null} — the relay also serves this state
//	       at GET /page/queue/<node_id> for the approve page queue
//	       view. the agent posts EVERY signable proposal (up to
//	       settings.max_signable, default 64; each its own
//	       request_id mailbox, nonce, challenge, expiry) and,
//	       when the queue head is blocked (blocked-on-cap /
//	       denial-cooldown / ssh-unavailable) beside them, the
//	       blocked head too: status "blocked", signable false, blocked_
//	       reason, position, provisional proposal object, queue
//	       state, approver_credential_ids, expires_at = queue
//	       expiry, and NO nonce/challenge/canonical_bytes (not
//	       signable). oz's cap override returns as a signed
//	       message {kind:"cap_override", cap_override:{action,
//	       admit_request_id, expires_at, id, issued_at,
//	       max_live_ssh, node_id}, nonce, assertion} posted by
//	       the page to POST /page/cap-overrides {node_id,
//	       message} and delivered by the relay to the blocked
//	       head's proposal response mailbox below; challenge =
//	       sha256(canonical_cap_override_bytes || nonce ||
//	       node_id). a signed proposal_cancel {kind, request_id,
//	       issued_at, nonce, node_id, assertion} may arrive via
//	       the same response mailbox or the revocations mailbox.
//	       node_id, proposal, canonical_bytes, canonical_hash,
//	       nonce_b64url, challenge_b64url, expires_at, approval_url,
//	       rp_id, origin, path_normalization windows|posix — the
//	       canonical path form the page must mirror when
//	       re-canonicalizing grant proposals). kind update (phase
//	       2b.2) carries the signed update object under proposal
//	       plus flat summary fields (version, current_version, url,
//	       zip_sha256, exe_sha256, changelog, rollback) for the page
//	       card; proposal.kind inside the proposal object matches
//	       the top-level kind (relay validates, absent = grant).
//	       kind ssh (phase 3.5) carries the signed ssh
//	       full-shell object under BOTH ssh and proposal
//	       (proposal.kind = "ssh") plus flat summary fields (user,
//	       cwd, public_key, fingerprint, ttl_seconds, reason,
//	       grant_expires_at, full_shell, restrictions); a signed
//	       ssh approval is kind approval carrying an ssh object.
//	       kind exec (phase 3) carries the signed exec allowlist
//	       object under BOTH exec and proposal (proposal.kind =
//	       "exec") plus flat summary fields (cwd, entries,
//	       max_job_seconds, max_concurrent, reason,
//	       grant_expires_at); canonical bytes/hash/challenge and
//	       path_normalization as with grants. the relay treats all
//	       kinds identically — store,
//	       serve by request_id, collect the signed response — and
//	       web push on proposal is the relay's slice.
//	       2xx = stored. relay must expire the entry at expires_at
//	       (plus a small grace) and serve it to the approval page by
//	       request_id. the agent re-POSTs every signable proposal, the
//	       blocked head if any, and any open enrollment on
//	       EVERY poll cycle (phase 2b.1): the relay
//	       store is in-memory, so a relay restart mid-proposal used to
//	       strand the request until expiry; re-posting heals it within
//	       one cycle. relay-side the re-post must be idempotent and
//	       answer-preserving: storing the same request_id again must
//	       not drop or overwrite a signed response already collected
//	       for it.
//	GET    {base}/local-agent/relay/v1/proposals/{request_id}/response
//	       404 = no answer yet. 200 = signedMessage json
//	       (kind approval|denial; an update approval is kind
//	       approval carrying an update object, an exec approval
//	       kind approval carrying an exec object, symmetric with
//	       a grant approval's proposal object — the canonical
//	       action ("update"/"exec") inside the signed bytes is
//	       the authority; denial is unchanged and answers any
//	       proposal kind). agent DELETEs the same url after
//	       processing, success or refusal; the nonce is burned either
//	       way, so redelivery is harmless but pointless.
//	       one unsigned exception (approval-card-identity,
//	       dec 26 2026): when this proposal was a duplicate of
//	       a question already asked, the relay may instead
//	       return a coalesced notice {kind:"coalesced",
//	       request_id, primary_request_id, resolution,
//	       dedupe_key, ask_count, detail} in this mailbox. it
//	       is NOT a signed answer and is never processed as
//	       one: no grant issues from it, no denial cooldown
//	       starts from it, whatever resolution names (approved
//	       / denied / expired / still pending on the primary).
//	       the agent drops the duplicate signable/queued slot,
//	       audits it plainly, completes any linked intent as
//	       coalesced, and promotes the next queued proposal.
//	       narrowing only, so an untrusted relay forging one
//	       can at worst drop a proposal (it could already
//	       drop/delay the mailbox) — it can never approve.
//	       queued proposals' response mailboxes are polled for
//	       this notice too (a duplicate usually queues behind
//	       its primary); anything else found there is left in
//	       place until that proposal becomes signable/head.
//	POST   {base}/local-agent/relay/v1/enrollments
//	       body: enrollment payload (enrollment_id, node_id, key_name,
//	       code_hash (hex sha256 of the normalized one-time code, for
//	       page lookup; the code itself is never posted by the agent),
//	       attest_challenge_b64url, test_challenge_b64url, rp_id,
//	       origin, user_id_b64url, user_name, expires_at)
//	GET    {base}/local-agent/relay/v1/enrollments/{enrollment_id}/response
//	       404 = nothing yet. 200 = signedMessage kind enrollment.
//	       agent DELETEs after processing.
//	GET    {base}/local-agent/relay/v1/revocations?node_id={node}
//	       200 = {"revocations":[{"id":"...","message":signedMessage
//	       kind revoke_all}]}. page posts revocations to the relay by
//	       whatever page-side route slice 2 designs; agent DELETEs
//	       {base}/local-agent/relay/v1/revocations/{id} after
//	       processing each one.
//	POST   {base}/local-agent/relay/v1/push/code
//	       body: {code_hash, expires_at} — registers a one-time
//	       push-subscribe code hash (phase 2b.1, notify.go). the page
//	       presents the code itself to the relay (page-side route,
//	       relay's design: rate-limit, single use, expire at
//	       expires_at) and subscribes there. the subscription never
//	       reaches the agent; the relay sends web push on proposal.
//	DELETE {base}/local-agent/relay/v1/push/subscriptions
//	       revoke every push subscription for this node.
//	GET    {base}/local-agent/relay/v1/intents
//	       ambient pickup, every relay_intent_poll_seconds (default
//	       15s) while the relay is configured. 200 =
//	       {"intents":[{intent_id, kind:"exec", request:{entries,
//	       cwd, reason, max_job_seconds, max_concurrent,
//	       ttl_seconds}, created_at, expires_at, status, run?}]}
//	       kind "ssh" intents (phase 3.5) carry request
//	       {public_key, cwd, reason, ttl_seconds} exactly and
//	       claim/complete identically through proposeSSH.
//	       (a bare json array of the same objects is also accepted).
//	       FIFO by created_at. the agent claims multiple intents
//	       per cycle (bounded, fifo; phase 39), each into the
//	       signable list or the proposal queue (up to
//	       settings.max_signable signable, default 64, +
//	       queue_max_queued queued, default 64) even while
//	       other proposals are signable; only a full queue, denial
//	       cooldown, or rate limit leaves intents at the api.
//	       claim body gains status (pending|queued|blocked),
//	       queue_position, blocked_reason; proposal_expires_at
//	       is the signable expiry, or the 4h queue expiry while
//	       queued/blocked. 404 =
//	       no intent route / no queue; treated as empty so an older
//	       relay does not poison the error state.
//	POST   {base}/local-agent/relay/v1/intents/{intent_id}/claim
//	       body: {request_id, approval_url, proposal_expires_at}.
//	       sent after the intent became a signable-or-queued proposal
//	       through the exact proposeExec gate/caps/canonical/nonce
//	       path. relay-side claim must be idempotent for the same
//	       intent_id + request_id: the agent retries the identical
//	       body until a 2xx lands, and never creates a second
//	       proposal for a tracked intent.
//	POST   {base}/local-agent/relay/v1/intents/{intent_id}/complete
//	       body: {status, detail} with status approved | denied |
//	       expired | refused | coalesced (the proposal was a
//	       duplicate folded into a primary; detail names it and
//	       its resolution — the primary's own outcome, if it
//	       has an intent, completes separately). sent for an
//	       invalid/expired intent without a proposal
//	       (refused/expired + detail), and after
//	       a claimed proposal resolves: signed approval, signed
//	       denial, proposal expiry, refusal (garbage/forged answer,
//	       nonce burned), or signed revoke-all cancelling it
//	       (refused + detail naming the revoke). idempotent for the
//	       same intent_id + status; the agent retries until 2xx.
//	       an intent may carry a run plan (run:[{entry,args}] at
//	       the top level or inside request): the agent does NOT
//	       auto-run it. the signed bytes cover the allowlist and
//	       reason only, not a run plan, so approval issues the
//	       grant and jobs still start explicitly via exec_start;
//	       the completion detail says so when a run plan was
//	       present.
//
// if the relay is unreachable or unconfigured (no relay_key), proposals
// still work locally: status stays pending until expiry, the failure is
// audited once per error state, and nothing fails open.

const relayPathPrefix = "/local-agent/relay/v1"

type relayClient struct {
	agent    *agent
	base     string
	key      string
	http     *http.Client
	interval time.Duration // fast cycle while pending/enrolling
	// intentInterval is the ambient api-intent pickup cadence
	// (config relay_intent_poll_seconds, default 15s).
	intentInterval time.Duration

	mu             sync.Mutex
	running        bool // fast poller
	ambientRunning bool
	ambientStop    chan struct{}
	ambientDone    chan struct{}
	lastCycle      time.Time
	lastIntentPoll time.Time
	lastErr        string
	cycleMu        sync.Mutex

	// tracked intents by intent_id: claimed proposals awaiting an
	// outcome, claim/completion posts awaiting a 2xx, and deferred
	// pickups (for once-per-reason audit). only touched inside
	// cycle() (cycleMu-serialized) plus tests.
	intentsMu sync.Mutex
	intents   map[string]*trackedIntent
}

func newRelayClient(a *agent) *relayClient {
	if a.cfg.RelayKey == "" || a.cfg.RelayBaseURL == "" {
		return nil
	}
	intentInterval := time.Duration(a.cfg.RelayIntentPollSeconds) * time.Second
	if intentInterval <= 0 {
		intentInterval = 15 * time.Second
	}
	return &relayClient{
		agent: a, base: strings.TrimRight(a.cfg.RelayBaseURL, "/"), key: a.cfg.RelayKey,
		interval: 2 * time.Second, intentInterval: intentInterval,
		intents: map[string]*trackedIntent{},
		http: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return errors.New("relay redirect refused")
			},
		},
	}
}

// startRelayAmbient starts the ambient intent-pickup loop when the
// relay is configured and returns its stop function. called once
// from serve; a no-op (with a no-op stop) when unconfigured, so
// proposals then originate only from the legacy inbound tools and
// expire locally, fail-closed.
func (a *agent) startRelayAmbient() func() {
	if a.relay == nil {
		return func() {}
	}
	return a.relay.startAmbient()
}

func (r *relayClient) startAmbient() func() {
	r.mu.Lock()
	if r.ambientRunning {
		done := r.ambientDone
		r.mu.Unlock()
		return func() { <-done }
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	r.ambientStop, r.ambientDone = stop, done
	r.ambientRunning = true
	r.mu.Unlock()
	go r.ambientLoop(stop, done)
	return func() {
		r.mu.Lock()
		if r.ambientStop == stop {
			close(stop)
			r.ambientStop = nil
		}
		r.mu.Unlock()
		<-done
	}
}

// ambientLoop is the one ambient poll: an immediate cycle at boot
// (a queued intent should not wait a full interval after a restart),
// then one cycle per intentInterval. cycle() itself throttles the
// intent GET to the same interval, so fast/caller-driven cycles in
// between only retry claim/completion posts and collect answers.
func (r *relayClient) ambientLoop(stop, done chan struct{}) {
	defer func() {
		r.mu.Lock()
		r.ambientRunning = false
		r.mu.Unlock()
		close(done)
	}()
	r.cycle()
	ticker := time.NewTicker(r.intentInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			r.cycle()
		}
	}
}

// kickRelay starts the poller if it is not running. called with the
// approve lock held, so it must never block or take that lock itself.
func (a *agent) kickRelay() {
	if a.relay == nil {
		return
	}
	a.relay.mu.Lock()
	if a.relay.running {
		a.relay.mu.Unlock()
		return
	}
	a.relay.running = true
	a.relay.mu.Unlock()
	go a.relay.pollLoop()
}

func (r *relayClient) pollLoop() {
	for {
		r.cycle()
		if r.agent.relayNeedsPolling() {
			time.Sleep(r.interval)
			// resolved while sleeping (admin paste, expiry):
			// do not run one more ambient cycle.
			if r.agent.relayNeedsPolling() {
				continue
			}
		}
		r.mu.Lock()
		r.running = false
		r.mu.Unlock()
		// a proposal may have landed between the check and the
		// flag flip; recheck once before actually stopping.
		if r.agent.relayNeedsPolling() {
			r.mu.Lock()
			if !r.running {
				r.running = true
				r.mu.Unlock()
				continue
			}
			r.mu.Unlock()
		}
		return
	}
}

// pollRelayOnce runs one caller-driven cycle (grant_propose/grant_status),
// rate-limited so status polling cannot hammer the relay.
func (a *agent) pollRelayOnce() {
	if a.relay == nil {
		return
	}
	a.relay.mu.Lock()
	if time.Since(a.relay.lastCycle) < a.relay.interval {
		a.relay.mu.Unlock()
		return
	}
	a.relay.mu.Unlock()
	a.relay.cycle()
}

// relayNeedsPolling reports whether any proposal is signable,
// a queue head is blocked, or an enrollment ceremony is open.
// this is the fast poller's condition; the ambient intent
// loop runs regardless (startAmbient).
func (a *agent) relayNeedsPolling() bool {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	a.promoteQueueLocked(now)
	if len(s.signables) > 0 {
		return true
	}
	if len(s.queue) > 0 {
		// blocked/queued head: cap_override / signed cancel /
		// coalesced answers land in response mailboxes; poll
		// fast so oz's override admits promptly.
		return true
	}
	if s.enrollment != nil && s.enrollment.state == "open" && now.Before(s.enrollment.expiresAt) {
		return true
	}
	return false
}

// relayProposalWork is one proposal mailbox this cycle must
// (re-)post and poll: every signable proposal, plus the
// blocked queue head when one is held by cap reservation /
// cooldown / ssh availability.
type relayProposalWork struct {
	id      string
	payload map[string]any
	blocked bool
}

type relayWork struct {
	proposals []relayProposalWork
	// queuedResponseIDs are the queued proposals behind the
	// signable/blocked-head ones: their response mailboxes are
	// polled for coalesced notices only (see contract above),
	// so a duplicate queued behind its primary drops promptly
	// instead of occupying its slot until promotion.
	queuedResponseIDs []string
	enrollmentPayload map[string]any
	enrollmentID      string
}

// snapshotRelayWork captures what this cycle must (re-)post and poll.
// payloads are rebuilt every cycle on purpose (phase 2b.1): re-posting
// every signable proposal / the blocked head / open enrollment each
// cycle is what heals a relay restart that dropped its in-memory
// mailbox mid-flight. each payload is a few hundred bytes every poll
// interval, only while something is signable/blocked — cheaper than
// a stranded proposal.
func (a *agent) snapshotRelayWork() relayWork {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	a.promoteQueueLocked(now)
	var w relayWork
	posted := map[string]bool{}
	for _, p := range s.signables {
		w.proposals = append(w.proposals, relayProposalWork{
			id: p.requestID, payload: a.proposalViewLocked(p),
		})
		posted[p.requestID] = true
	}
	if len(s.queue) > 0 {
		if reason, _ := a.blockedForLocked(0, now); reason == blockedOnCap ||
			reason == blockedOnCooldown || reason == blockedSSHUnavail {
			// blocked head payload, beside any signable
			// proposals: queue state for the page queue view
			// (relay also serves it at GET /page/queue/<node>),
			// and the response mailbox oz's cap_override
			// answer returns through. no nonce: not signable.
			head := s.queue[0]
			w.proposals = append(w.proposals, relayProposalWork{
				id: head.requestID, payload: a.blockedProposalPayloadLocked(head, now),
				blocked: true,
			})
			posted[head.requestID] = true
		}
	}
	for _, p := range s.queue {
		if !posted[p.requestID] {
			w.queuedResponseIDs = append(w.queuedResponseIDs, p.requestID)
		}
	}
	if s.enrollment != nil && s.enrollment.state == "open" && now.Before(s.enrollment.expiresAt) {
		w.enrollmentID = s.enrollment.id
		w.enrollmentPayload = a.enrollmentRelayPayloadLocked()
	}
	return w
}

// noteError audits relay failures on state change only, so a down relay
// writes one audit entry, not one per poll tick.
func (r *relayClient) noteError(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	r.mu.Lock()
	changed := msg != r.lastErr
	r.lastErr = msg
	r.mu.Unlock()
	if !changed {
		return
	}
	if err != nil {
		r.agent.audit.append(auditEntry{
			Event: "relay_error", Caller: "local-agent", Result: "error",
			Reason: "relay unreachable or refusing; proposals stay local and expire unanswered: " + msg,
		})
	} else {
		r.agent.audit.append(auditEntry{
			Event: "relay_recovered", Caller: "local-agent", Result: "ok",
			Reason: "relay reachable again",
		})
	}
}

func (r *relayClient) do(method, path string, body any) (int, []byte, error) {
	return r.doLimit(method, path, body, 64<<10)
}

func (r *relayClient) doLimit(method, path string, body any, limit int64) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, r.base+path, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+r.key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, data, nil
}

// postPollProposal re-posts one signable/blocked-head
// payload and polls its response mailbox once.
func (r *relayClient) postPollProposal(pw relayProposalWork, note func(error)) {
	a := r.agent
	// re-post every cycle: idempotent, answer-preserving relay-side;
	// heals a relay restart that dropped the mailbox (phase 2b.1).
	status, _, err := r.do(http.MethodPost, relayPathPrefix+"/proposals", pw.payload)
	if err != nil {
		note(fmt.Errorf("post proposal %s: %w", pw.id, err))
	} else if status/100 != 2 {
		note(fmt.Errorf("post proposal %s: relay http %d", pw.id, status))
	}
	path := relayPathPrefix + "/proposals/" + url.PathEscape(pw.id) + "/response"
	status, data, err := r.do(http.MethodGet, path, nil)
	switch {
	case err != nil:
		note(fmt.Errorf("get proposal response %s: %w", pw.id, err))
	case status == http.StatusNotFound:
		// no answer yet; the normal case
	case status/100 != 2:
		note(fmt.Errorf("get proposal response %s: relay http %d", pw.id, status))
	default:
		// an unsigned coalesced notice is not a signed
		// answer: peek at kind first so it can never reach
		// processSignedMessage (where it would refuse as an
		// unknown kind and strand the duplicate proposal).
		var probe struct {
			Kind string `json:"kind"`
		}
		var msg signedMessage
		if json.Unmarshal(data, &probe) == nil && probe.Kind == "coalesced" {
			a.handleCoalescedData(data, pw.id)
		} else if err := json.Unmarshal(data, &msg); err != nil {
			a.audit.append(auditEntry{
				Event: "approval_refused", Caller: "phone-unverified", Result: "refused",
				Reason: "relay proposal response is not a signed message: " + err.Error(),
				Args:   map[string]any{"source": "relay", "request_id": pw.id},
			})
		} else {
			if msg.RequestID == "" {
				msg.RequestID = pw.id
			}
			// verification inside; refusal is a normal outcome
			// here, already audited by processSignedMessage.
			a.processSignedMessage(msg, "relay")
		}
		r.do(http.MethodDelete, path, nil) // ack, best effort
	}
}

func (r *relayClient) cycle() {
	if !r.cycleMu.TryLock() {
		return
	}
	defer r.cycleMu.Unlock()
	r.mu.Lock()
	r.lastCycle = time.Now()
	r.mu.Unlock()
	a := r.agent
	r.syncSettings()
	work := a.snapshotRelayWork()
	var firstErr error
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	// post + poll EVERY signable proposal and the blocked
	// head. an answer resolving one frees its spot and
	// promotes fifo; re-snapshot and post/poll newly promoted
	// proposals in the same cycle, so a freed spot's next
	// card reaches the page without waiting a poll interval.
	// each pass processes at least one unseen request_id and
	// ids are bounded by signable+queued, so this terminates.
	seen := map[string]bool{}
	for pass := 0; ; pass++ {
		var fresh []relayProposalWork
		for _, pw := range work.proposals {
			if !seen[pw.id] {
				seen[pw.id] = true
				fresh = append(fresh, pw)
			}
		}
		if len(fresh) == 0 || pass > 1024 {
			break
		}
		for _, pw := range fresh {
			r.postPollProposal(pw, note)
		}
		if pass == 0 {
			// queued duplicates: poll their mailboxes for
			// coalesced notices only. runs after the main
			// mailboxes so a drop there promoting a queued
			// duplicate is still caught this cycle.
			r.pollQueuedCoalesced(work.queuedResponseIDs, note)
		}
		work = a.snapshotRelayWork()
	}
	if work.enrollmentPayload != nil {
		// re-post every cycle, same healing contract as proposals.
		status, _, err := r.do(http.MethodPost, relayPathPrefix+"/enrollments", work.enrollmentPayload)
		if err != nil {
			note(fmt.Errorf("post enrollment: %w", err))
		} else if status/100 != 2 {
			note(fmt.Errorf("post enrollment: relay http %d", status))
		}
	}
	if work.enrollmentID != "" {
		path := relayPathPrefix + "/enrollments/" + url.PathEscape(work.enrollmentID) + "/response"
		status, data, err := r.do(http.MethodGet, path, nil)
		switch {
		case err != nil:
			note(fmt.Errorf("get enrollment response: %w", err))
		case status == http.StatusNotFound:
		case status/100 != 2:
			note(fmt.Errorf("get enrollment response: relay http %d", status))
		default:
			var msg signedMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				a.audit.append(auditEntry{
					Event: "enroll_refused", Caller: "phone-unverified", Result: "refused",
					Reason: "relay enrollment response is not a signed message: " + err.Error(),
					Args:   map[string]any{"source": "relay", "enrollment_id": work.enrollmentID},
				})
			} else {
				if msg.EnrollmentID == "" {
					msg.EnrollmentID = work.enrollmentID
				}
				a.processSignedMessage(msg, "relay")
			}
			r.do(http.MethodDelete, path, nil)
		}
	}
	// revocations ride along on any cycle: pending/enrollment polling,
	// caller-driven propose/status cycles, and the ambient intent
	// cycle (so a signed revoke lands within one intent interval
	// even when nothing is pending).
	{
		path := relayPathPrefix + "/revocations?node_id=" + url.QueryEscape(a.cfg.NodeName)
		status, data, err := r.do(http.MethodGet, path, nil)
		switch {
		case err != nil:
			note(fmt.Errorf("get revocations: %w", err))
		case status == http.StatusNotFound:
		case status/100 != 2:
			note(fmt.Errorf("get revocations: relay http %d", status))
		default:
			var envelope struct {
				Revocations []struct {
					ID      string        `json:"id"`
					Message signedMessage `json:"message"`
				} `json:"revocations"`
			}
			if err := json.Unmarshal(data, &envelope); err != nil {
				note(fmt.Errorf("revocations payload does not parse: %w", err))
			} else {
				for i, rev := range envelope.Revocations {
					if i >= 16 {
						break // bounded work per cycle; the rest wait
					}
					a.processSignedMessage(rev.Message, "relay")
					if rev.ID != "" {
						r.do(http.MethodDelete, relayPathPrefix+"/revocations/"+url.PathEscape(rev.ID), nil)
					}
				}
			}
		}
	}
	// api intents last: signed answers and revocations collected
	// above resolve tracked intents in this same cycle, and a fresh
	// pickup then sees the true signable list.
	r.processIntents(note)
	r.processVaultPrompts(note)
	r.noteError(firstErr)
}

// --- coalesced duplicate notices (unsigned, narrowing only) ---

// coalescedNotice is the relay's unsigned word that a proposal
// was a duplicate of a question already asked and folded into
// the primary request. resolution names the primary's state
// (approved | denied | expired | pending | …) as information
// only: the handling is identical whatever it says — drop the
// duplicate slot, issue nothing, start no cooldown, re-ask
// nothing. the primary's own signed answer (if it is ours)
// arrives through its own mailbox and is the only thing that
// can issue or deny.
type coalescedNotice struct {
	Kind             string `json:"kind"`
	RequestID        string `json:"request_id"`
	PrimaryRequestID string `json:"primary_request_id"`
	Resolution       string `json:"resolution"`
	DedupeKey        string `json:"dedupe_key"`
	AskCount         int    `json:"ask_count"`
	Detail           string `json:"detail"`
}

// handleCoalescedData parses one coalesced notice body from a
// proposal response mailbox and applies it. extra fields (an
// assertion, a proposal object, anything signed-looking) are
// ignored by construction: the notice struct has nowhere to
// put them, and nothing here verifies or issues. a body that
// does not parse as a notice is refused and audited; the caller
// DELETE-acks either way so it is not re-audited every cycle.
func (a *agent) handleCoalescedData(data []byte, mailboxID string) bool {
	var notice coalescedNotice
	if err := json.Unmarshal(data, &notice); err != nil {
		a.audit.append(auditEntry{
			Event: "proposal_coalesced_refused", Caller: "relay", Result: "refused",
			Reason: "relay coalesced notice does not parse: " + err.Error(),
			Args:   map[string]any{"source": "relay", "request_id": mailboxID},
		})
		return false
	}
	return a.processCoalescedNotice(notice, mailboxID)
}

// pollQueuedCoalesced checks queued proposals' response
// mailboxes for coalesced notices. anything else found there
// (a signed answer cannot exist for a queued proposal — no
// nonce was ever minted) is left in place, unjudged, until
// that proposal becomes the signable/blocked head and its
// mailbox is read by the main path.
func (r *relayClient) pollQueuedCoalesced(ids []string, note func(error)) {
	for _, id := range ids {
		path := relayPathPrefix + "/proposals/" + url.PathEscape(id) + "/response"
		status, data, err := r.do(http.MethodGet, path, nil)
		switch {
		case err != nil:
			note(fmt.Errorf("get queued proposal response: %w", err))
		case status == http.StatusNotFound:
			// no notice; the normal case
		case status/100 != 2:
			note(fmt.Errorf("get queued proposal response: relay http %d", status))
		default:
			var probe struct {
				Kind string `json:"kind"`
			}
			if json.Unmarshal(data, &probe) != nil || probe.Kind != "coalesced" {
				continue
			}
			r.agent.handleCoalescedData(data, id)
			r.do(http.MethodDelete, path, nil) // ack, best effort
		}
	}
}

func capNoticeText(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}

// processCoalescedNotice drops the duplicate proposal named by
// an unsigned relay notice from its signable/queued slot
// (any signable proposal, not just the first; other signable
// proposals keep their spots),
// records a coalesced outcome (which completes any linked
// intent as coalesced on this cycle's intent pass), audits it
// plainly, and promotes the next queued proposal. returns true
// when a slot was dropped. a malformed notice (request_id not
// matching its mailbox, no distinct primary named, negative
// ask_count) drops nothing: without a named primary the
// question would be lost, not coalesced. a notice for an
// unknown or already-resolved proposal also drops nothing and
// never overwrites the recorded outcome — a late notice cannot
// un-approve or un-deny anything.
func (a *agent) processCoalescedNotice(notice coalescedNotice, mailboxID string) bool {
	refuse := func(reason string) bool {
		a.audit.append(auditEntry{
			Event: "proposal_coalesced_refused", Caller: "relay", Result: "refused",
			Reason: reason,
			Args: map[string]any{
				"source": "relay", "request_id": mailboxID,
				"primary_request_id": notice.PrimaryRequestID,
			},
		})
		return false
	}
	if notice.Kind != "coalesced" {
		return refuse(fmt.Sprintf("coalesced notice kind %q is not coalesced", notice.Kind))
	}
	if notice.RequestID != "" && notice.RequestID != mailboxID {
		return refuse(fmt.Sprintf("coalesced notice names request %q but arrived in %q's mailbox; dropping neither",
			notice.RequestID, mailboxID))
	}
	if !validIntentID(notice.PrimaryRequestID) || notice.PrimaryRequestID == mailboxID {
		return refuse(fmt.Sprintf("coalesced notice for %q names no distinct primary request (%q); proposal left in place",
			mailboxID, notice.PrimaryRequestID))
	}
	if notice.AskCount < 0 {
		return refuse(fmt.Sprintf("coalesced notice for %q carries negative ask_count %d; proposal left in place",
			mailboxID, notice.AskCount))
	}
	resolution := capNoticeText(notice.Resolution, 64)
	dedupeKey := capNoticeText(notice.DedupeKey, 128)
	detail := capNoticeText(notice.Detail, 512)

	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	a.promoteQueueLocked(now)
	var dropped *pendingProposal
	wasSignable := false
	queuePosition := 0
	if p := s.signableByID(mailboxID); p != nil {
		dropped, wasSignable = p, true
		s.removeSignable(p)
	} else {
		for i, p := range s.queue {
			if p.requestID == mailboxID {
				dropped, queuePosition = p, i+1
				s.queue = append(s.queue[:i], s.queue[i+1:]...)
				break
			}
		}
	}
	if dropped == nil {
		a.audit.append(auditEntry{
			Event: "proposal_coalesced", Caller: "relay", Result: "ok",
			Reason: fmt.Sprintf("coalesced notice for %s into primary %s (primary resolution: %s), but no pending/queued proposal matches; nothing dropped, recorded outcome stands",
				mailboxID, notice.PrimaryRequestID, resolution),
			Args: map[string]any{
				"source": "relay", "request_id": mailboxID,
				"primary_request_id": notice.PrimaryRequestID,
				"resolution":         resolution, "dedupe_key": dedupeKey,
				"ask_count": notice.AskCount, "dropped": false,
			},
		})
		return false
	}
	outcomeDetail := fmt.Sprintf("duplicate proposal coalesced into primary %s (primary resolution: %s, ask_count %d); dropped without issuing anything — unsigned relay notice, not an approval",
		notice.PrimaryRequestID, resolution, notice.AskCount)
	if detail != "" {
		outcomeDetail += ": " + detail
	}
	s.setOutcomeLocked(&proposalOutcome{
		requestID: dropped.requestID, status: "coalesced", kind: dropped.kind,
		version: dropped.version(), detail: outcomeDetail,
		intentID: dropped.intentID, canonicalHash: dropped.canonicalHash(),
		at: now,
	})
	a.audit.append(auditEntry{
		Event: "proposal_coalesced", Caller: "relay", Result: "ok",
		Reason: outcomeDetail + ": " + dropped.title(),
		Args: map[string]any{
			"source": "relay", "kind": dropped.kind,
			"request_id":         dropped.requestID,
			"primary_request_id": notice.PrimaryRequestID,
			"resolution":         resolution, "dedupe_key": dedupeKey,
			"ask_count": notice.AskCount, "dropped": true,
			"was_signable": wasSignable, "queue_position": queuePosition,
			"intent_id": dropped.intentID,
		},
	})
	// next queued proposal promotes now (or becomes the blocked
	// head); the poller posts/polls it on the next cycle.
	a.promoteQueueLocked(now)
	a.kickRelay()
	return true
}

// --- api exec intent pickup (outbound) ---
//
// exec proposals originate at the api as intents; this agent pulls
// them. the trust shape is unchanged: an intent is only a request
// to propose. it becomes a signable-or-queued proposal through the
// exact proposeExec gate/caps/canonical/nonce path, and only oz's
// passkey signature over that allowlist issues anything. the relay
// key authenticates pickup/claim/complete; it cannot approve.

// relayIntent is one queued api intent as read from the relay.
// request stays raw until strict parsing so unknown fields refuse
// instead of being silently dropped. run is detected, never run:
// no signed bytes cover a run plan (see contract above).
type relayIntent struct {
	IntentID  string          `json:"intent_id"`
	Kind      string          `json:"kind"`
	Request   json.RawMessage `json:"request"`
	Run       json.RawMessage `json:"run,omitempty"`
	CreatedAt string          `json:"created_at"`
	ExpiresAt string          `json:"expires_at"`
	Status    string          `json:"status"`

	createdAt time.Time
	expiresAt time.Time
	timesErr  error
}

// trackedIntent is the agent-side memory of one intent across
// cycles: the proposal it became (by request_id), claim/completion
// posts still awaiting a 2xx, and deferred-pickup audit state.
// memory-only like proposals: a restart loses pending proposals,
// and a claimed intent the restarted agent no longer knows is
// completed refused rather than left dangling.
type trackedIntent struct {
	intentID          string
	kind              string // exec | ssh
	requestID         string
	approvalURL       string
	proposalExpiresAt time.Time
	claimPending      bool
	claimStatus       string // pending | queued | blocked at claim time
	queuePosition     int
	blockedReason     string
	blockedBy         any
	queueExpiresAt    time.Time
	completionPending bool
	completionStatus  string
	completionDetail  string
	runPresent        bool
	deferredReason    string
}

func (r *relayClient) trackIntent(intentID string) *trackedIntent {
	r.intentsMu.Lock()
	defer r.intentsMu.Unlock()
	if r.intents == nil {
		r.intents = map[string]*trackedIntent{}
	}
	t := r.intents[intentID]
	if t == nil {
		t = &trackedIntent{intentID: intentID}
		r.intents[intentID] = t
	}
	return t
}

func (r *relayClient) trackedIntent(intentID string) *trackedIntent {
	r.intentsMu.Lock()
	defer r.intentsMu.Unlock()
	return r.intents[intentID]
}

func (r *relayClient) untrackIntent(intentID string) {
	r.intentsMu.Lock()
	defer r.intentsMu.Unlock()
	delete(r.intents, intentID)
}

func (r *relayClient) trackedIntents() []*trackedIntent {
	r.intentsMu.Lock()
	defer r.intentsMu.Unlock()
	out := make([]*trackedIntent, 0, len(r.intents))
	for _, t := range r.intents {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].intentID < out[j].intentID })
	return out
}

// attemptIntentClaim posts (or retries) the claim for a tracked
// intent. identical body every retry; relay-side idempotent.
func (r *relayClient) attemptIntentClaim(t *trackedIntent, note func(error)) bool {
	path := relayPathPrefix + "/intents/" + url.PathEscape(t.intentID) + "/claim"
	// omit zero queue fields: a signable claim has no queue
	// position/wait, and sending 0 + zero-time wedged every
	// claim at relay 400 (oz dec 24, intents read unclaimed
	// with no approval_url while grants were already live).
	body := map[string]any{
		"request_id":          t.requestID,
		"approval_url":        t.approvalURL,
		"proposal_expires_at": t.proposalExpiresAt.UTC().Format(time.RFC3339),
		"status":              t.claimStatus,
		"queue_state":         map[string]string{"blocked": "blocked-on-cap", "queued": "queued", "pending": "admitted"}[t.claimStatus],
		"blocked_by":          t.blockedBy,
		"node_id":             r.agent.cfg.NodeName,
	}
	if t.queuePosition >= 1 {
		body["queue_position"] = t.queuePosition
	}
	if t.blockedReason != "" {
		body["blocked_reason"] = t.blockedReason
	}
	if !t.queueExpiresAt.IsZero() {
		body["queue_expires_at"] = t.queueExpiresAt.UTC().Format(time.RFC3339)
	}
	status, _, err := r.do(http.MethodPost, path, body)
	if err != nil {
		note(fmt.Errorf("claim intent %s: %w", t.intentID, err))
		return false
	}
	if status/100 != 2 {
		note(fmt.Errorf("claim intent %s: relay http %d", t.intentID, status))
		return false
	}
	t.claimPending = false
	r.agent.audit.append(auditEntry{
		Event: "intent_claimed", Caller: "api-intent", Result: "ok",
		Reason: "api " + t.kind + " intent claimed as pending proposal " + t.requestID,
		Args: map[string]any{
			"intent_id": t.intentID, "request_id": t.requestID,
			"approval_url":        t.approvalURL,
			"proposal_expires_at": t.proposalExpiresAt.UTC().Format(time.RFC3339),
			"run_plan_present":    t.runPresent,
		},
	})
	return true
}

// attemptIntentComplete posts (or retries) the completion for a
// tracked intent. on 2xx the tracker and the retained proposal
// outcome are dropped; until then both survive for the retry.
func (r *relayClient) attemptIntentComplete(t *trackedIntent, note func(error)) bool {
	path := relayPathPrefix + "/intents/" + url.PathEscape(t.intentID) + "/complete"
	detail := t.completionDetail
	if len(detail) > 1024 {
		detail = detail[:1024]
	}
	status, _, err := r.do(http.MethodPost, path, map[string]any{
		"status": t.completionStatus,
		"detail": detail,
	})
	if err != nil {
		note(fmt.Errorf("complete intent %s: %w", t.intentID, err))
		return false
	}
	if status/100 != 2 {
		note(fmt.Errorf("complete intent %s: relay http %d", t.intentID, status))
		return false
	}
	r.agent.audit.append(auditEntry{
		Event: "intent_completed", Caller: "api-intent", Result: "ok",
		Reason: "api " + t.kind + " intent completed " + t.completionStatus + ": " + detail,
		Args: map[string]any{
			"intent_id": t.intentID, "request_id": t.requestID,
			"status": t.completionStatus, "run_plan_present": t.runPresent,
		},
	})
	if t.requestID != "" {
		r.agent.forgetIntentOutcome(t.requestID)
	}
	r.untrackIntent(t.intentID)
	return true
}

// completeIntent records a terminal status/detail on the tracker
// and attempts the completion post now; failure leaves it pending
// for the next cycle's retry, never re-decided.
func (r *relayClient) completeIntent(t *trackedIntent, status, detail string, note func(error)) bool {
	t.completionPending = true
	t.completionStatus = status
	t.completionDetail = detail
	t.claimPending = false
	return r.attemptIntentComplete(t, note)
}

// intentCompletionForOutcome maps a resolved proposal outcome to
// the intent completion status/detail. revoked maps to refused
// (the completion enum is approved|denied|expired|refused) with
// the detail naming the revoke.
func intentCompletionForOutcome(o *proposalOutcome, runPresent bool) (string, string) {
	switch o.status {
	case "approved":
		detail := o.detail
		if detail == "" {
			detail = "exec grant issued " + o.grantID
		}
		detail += fmt.Sprintf("; request_id=%s; grant_id=%s; canonical_hash=%s",
			o.requestID, o.grantID, o.canonicalHash)
		if runPresent {
			detail += "; run plan present but not auto-run: the signed approval covers the allowlist and reason only, start jobs explicitly via exec_start under the issued grant"
		}
		return "approved", detail
	case "denied":
		detail := "denied by oz"
		if o.denialText != "" {
			detail += ": " + o.denialText
		}
		return "denied", detail
	case "expired":
		detail := o.detail
		if detail == "" {
			detail = "proposal expired unanswered"
		}
		return "expired", detail
	case "coalesced":
		// duplicate folded into a primary (unsigned relay
		// notice): the intent completes as coalesced whatever
		// the primary's resolution was — never as approved
		// (this proposal issued nothing) and never as denied
		// (oz did not say no to this ask; the primary carries
		// the question and its own outcome).
		detail := o.detail
		if detail == "" {
			detail = "duplicate proposal coalesced into a primary request; superseded"
		}
		return "coalesced", detail
	case "revoked", "cancelled":
		detail := o.detail
		if detail == "" {
			detail = "pending proposal cancelled by signed revoke-all"
		}
		return "refused", detail
	case "refused":
		detail := o.detail
		if detail == "" {
			detail = "signed answer refused; nonce burned"
		}
		return "refused", detail
	default:
		return "refused", fmt.Sprintf("proposal resolved with status %s: %s", o.status, o.detail)
	}
}

// retryTrackedIntents drives claim/completion retries and outcome
// completion for intents already picked up. runs every cycle, so
// an approval collected by the fast poller completes in that same
// cycle; the ambient cycle is the backstop.
func (r *relayClient) retryTrackedIntents(note func(error)) {
	for _, t := range r.trackedIntents() {
		if t.completionPending {
			r.attemptIntentComplete(t, note)
			continue
		}
		if t.claimPending {
			// a failed claim retries next cycle, but never
			// wedges completion: a resolved proposal completes
			// even while its claim keeps failing (dec 24 claim
			// 400s hid approved grants behind queued intents).
			r.attemptIntentClaim(t, note)
		}
		if t.requestID == "" {
			continue // deferred pickup only; the queue scan re-attempts
		}
		if o := r.agent.intentProposalOutcome(t.requestID); o != nil {
			status, detail := intentCompletionForOutcome(o, t.runPresent)
			r.completeIntent(t, status, detail, note)
			continue
		}
		// no outcome and the proposal window has passed: the
		// outcome should have been retained, so this is only a
		// backstop against a pruned/lost record. complete expired
		// rather than dangling claimed forever.
		if !t.proposalExpiresAt.IsZero() && !r.agent.approve.now().Before(t.proposalExpiresAt) {
			switch r.agent.proposalStatus(t.requestID)["status"] {
			case "pending", "queued", "blocked":
				continue
			}
			r.completeIntent(t, "expired", "proposal expired unanswered", note)
		}
	}
}

// parseRelayIntents accepts {"intents":[...]} (the contract shape)
// or a bare array. timestamps are parsed here; a bad timestamp is
// carried on the intent and refused in FIFO place, not silently
// reordered around.
func parseRelayIntents(data []byte) ([]relayIntent, error) {
	trimmed := bytes.TrimSpace(data)
	var intents []relayIntent
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &intents); err != nil {
			return nil, err
		}
	} else {
		var envelope struct {
			Intents []relayIntent `json:"intents"`
			Items   []relayIntent `json:"items"`
		}
		if err := json.Unmarshal(trimmed, &envelope); err != nil {
			return nil, err
		}
		intents = envelope.Intents
		if intents == nil {
			intents = envelope.Items
		}
		if intents == nil {
			return nil, errors.New("intents payload has no intents array")
		}
	}
	if len(intents) > 1024 {
		intents = intents[:1024]
	}
	allCreated := true
	for i := range intents {
		created, err := time.Parse(time.RFC3339Nano, intents[i].CreatedAt)
		if err != nil {
			allCreated = false
			intents[i].timesErr = fmt.Errorf("intent created_at %q does not parse", intents[i].CreatedAt)
		} else {
			intents[i].createdAt = created
		}
		expires, err := time.Parse(time.RFC3339Nano, intents[i].ExpiresAt)
		if err != nil {
			if intents[i].timesErr == nil {
				intents[i].timesErr = fmt.Errorf("intent expires_at %q does not parse", intents[i].ExpiresAt)
			}
		} else {
			intents[i].expiresAt = expires
		}
	}
	// FIFO by created_at when every timestamp parses; otherwise the
	// relay's order stands and the malformed intent refuses in place.
	if allCreated {
		sort.SliceStable(intents, func(i, j int) bool {
			return intents[i].createdAt.Before(intents[j].createdAt)
		})
	}
	return intents, nil
}

func rawRunPresent(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "[]" && s != "{}"
}

// parseIntentRequest strictly parses the intent's exec request
// (unknown fields refuse, same decoder as exec_propose). a run
// plan inside request is detected and stripped before parsing —
// detected for the completion detail, never executed.
func parseIntentRequest(raw json.RawMessage) (execRequest, bool, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return execRequest{}, false, errors.New("intent request is missing")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return execRequest{}, false, fmt.Errorf("intent request is not an object: %w", err)
	}
	runPresent := rawRunPresent(fields["run"])
	delete(fields, "run")
	data, err := json.Marshal(fields)
	if err != nil {
		return execRequest{}, runPresent, err
	}
	req, err := parseExecRequestJSON(data)
	if err != nil {
		return execRequest{}, runPresent, fmt.Errorf("intent request invalid: %w", err)
	}
	return req, runPresent, nil
}

// parseIntentSSHRequest strictly parses an ssh intent's request
// ({public_key, cwd, reason, ttl_seconds} exactly; unknown fields
// refuse, same decoder as ssh_propose). no run plan exists for
// ssh: approval authorizes the key, sessions are the caller's.
func parseIntentSSHRequest(raw json.RawMessage) (sshRequest, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return sshRequest{}, errors.New("intent request is missing")
	}
	req, err := parseSSHRequestJSON(raw)
	if err != nil {
		return sshRequest{}, fmt.Errorf("intent request invalid: %w", err)
	}
	return req, nil
}

func validIntentID(id string) bool {
	if id == "" || len(id) > 256 {
		return false
	}
	return !strings.ContainsAny(id, "\x00\r\n")
}

// processIntents is the pickup half of a relay cycle: retry
// tracked claim/completions, then (at most once per intent
// interval) read the queue and claim multiple intents fifo
// (bounded per cycle), each into the signable list or the
// proposal queue. other signable proposals do not stop
// claiming; a full queue, denial cooldown, or the proposal
// rate limit defers the fifo head (and everything behind it)
// to a later cycle.
func (r *relayClient) processIntents(note func(error)) {
	r.retryTrackedIntents(note)

	r.mu.Lock()
	due := r.lastIntentPoll.IsZero() || time.Since(r.lastIntentPoll) >= r.intentInterval
	if due {
		r.lastIntentPoll = time.Now()
	}
	r.mu.Unlock()
	if !due {
		return
	}
	status, data, err := r.doLimit(http.MethodGet, relayPathPrefix+"/intents", nil, 1<<20)
	switch {
	case err != nil:
		note(fmt.Errorf("get intents: %w", err))
		return
	case status == http.StatusNotFound:
		return // no intent route on this relay yet; empty queue
	case status/100 != 2:
		note(fmt.Errorf("get intents: relay http %d", status))
		return
	}
	intents, err := parseRelayIntents(data)
	if err != nil {
		note(fmt.Errorf("intents payload does not parse: %w", err))
		return
	}

	seen := map[string]bool{}
	scannedAll := true
	terminal := 0 // bounded terminal completions per cycle
	claimed := 0  // bounded claims per cycle; fifo continues next cycle
	for _, intent := range intents {
		if terminal >= 16 {
			scannedAll = false
			break
		}
		if !validIntentID(intent.IntentID) {
			// no id, no claim/complete address: skip it rather
			// than wedge the whole queue behind a malformed entry.
			note(errors.New("get intents: intent with missing/oversized intent_id skipped"))
			continue
		}
		seen[intent.IntentID] = true
		tracked := r.trackedIntent(intent.IntentID)
		if tracked != nil && (tracked.requestID != "" || tracked.completionPending) {
			continue // already picked up; retries ran above
		}
		switch strings.ToLower(strings.TrimSpace(intent.Status)) {
		case "approved", "denied", "expired", "refused", "completed", "cancelled", "canceled", "coalesced", "superseded":
			if tracked != nil {
				r.untrackIntent(intent.IntentID) // deferred record, now moot
			}
			continue
		case "claimed":
			// claimed but unknown here: this process holds no
			// signable/queued proposal for it (restart lost it, proposals
			// are memory-only). complete refused so the api does
			// not dangle; a fresh intent can re-propose.
			t := r.trackIntent(intent.IntentID)
			t.runPresent = rawRunPresent(intent.Run)
			detail := "agent has no pending proposal for this claimed intent (restart or lost state); refusing so it does not dangle"
			r.agent.audit.append(auditEntry{
				Event: "intent_refused", Caller: "api-intent", Result: "refused",
				Reason: detail, Args: map[string]any{"intent_id": intent.IntentID},
			})
			r.completeIntent(t, "refused", detail, note)
			terminal++
			continue
		case "", "queued", "pending", "ready":
			// eligible; handled below
		default:
			// unknown status: leave it and everything behind it
			// queued (FIFO), audit once per status value.
			t := r.trackIntent(intent.IntentID)
			reason := fmt.Sprintf("intent status %q unknown; left queued", intent.Status)
			if t.deferredReason != reason {
				t.deferredReason = reason
				r.agent.audit.append(auditEntry{
					Event: "intent_pickup_deferred", Caller: "api-intent", Result: "ok",
					Reason: reason, Args: map[string]any{"intent_id": intent.IntentID},
				})
			}
			scannedAll = false
			goto prune
		}

		// eligible head: claims into the proposal queue (phase
		// 3.6) even while another proposal is signable; only a
		// full queue (queue_max_queued, default 64) leaves intents at the api.
		if r.agent.proposalQueueFull() {
			t := r.trackIntent(intent.IntentID)
			reason := fmt.Sprintf("proposal queue full (%d queued); intent left at the api", r.agent.cfg.Settings.QueueMaxQueued)
			if t.deferredReason != reason {
				t.deferredReason = reason
				r.agent.audit.append(auditEntry{
					Event: "intent_pickup_deferred", Caller: "api-intent", Result: "ok",
					Reason: reason, Args: map[string]any{"intent_id": intent.IntentID},
				})
			}
			scannedAll = false
			goto prune
		}
		intentKind := strings.TrimSpace(intent.Kind)
		if intentKind != "exec" && intentKind != "ssh" {
			t := r.trackIntent(intent.IntentID)
			detail := fmt.Sprintf("unsupported intent kind %q; only exec and ssh intents are picked up", intent.Kind)
			r.agent.audit.append(auditEntry{
				Event: "intent_refused", Caller: "api-intent", Result: "refused",
				Reason: detail, Args: map[string]any{"intent_id": intent.IntentID, "kind": intent.Kind},
			})
			r.completeIntent(t, "refused", detail, note)
			terminal++
			continue
		}
		if intent.timesErr != nil {
			t := r.trackIntent(intent.IntentID)
			r.agent.audit.append(auditEntry{
				Event: "intent_refused", Caller: "api-intent", Result: "refused",
				Reason: intent.timesErr.Error(), Args: map[string]any{"intent_id": intent.IntentID},
			})
			r.completeIntent(t, "refused", intent.timesErr.Error(), note)
			terminal++
			continue
		}
		if !r.agent.approve.now().Before(intent.expiresAt) {
			t := r.trackIntent(intent.IntentID)
			t.runPresent = rawRunPresent(intent.Run)
			detail := "intent expired before pickup at " + intent.expiresAt.UTC().Format(time.RFC3339)
			r.agent.audit.append(auditEntry{
				Event: "intent_expired", Caller: "api-intent", Result: "ok",
				Reason: detail, Args: map[string]any{"intent_id": intent.IntentID},
			})
			r.completeIntent(t, "expired", detail, note)
			terminal++
			continue
		}
		var view map[string]any
		var err error
		runPresent := rawRunPresent(intent.Run)
		if intentKind == "ssh" {
			var req sshRequest
			req, err = parseIntentSSHRequest(intent.Request)
			if err != nil {
				t := r.trackIntent(intent.IntentID)
				t.kind = intentKind
				r.agent.audit.append(auditEntry{
					Event: "intent_refused", Caller: "api-intent", Result: "refused",
					Reason: err.Error(), Args: map[string]any{"intent_id": intent.IntentID, "kind": intentKind},
				})
				r.completeIntent(t, "refused", err.Error(), note)
				terminal++
				continue
			}
			view, err = r.agent.proposeSSHOrigin(req, intent.IntentID)
		} else {
			var req execRequest
			var runInRequest bool
			req, runInRequest, err = parseIntentRequest(intent.Request)
			runPresent = runInRequest || runPresent
			if err != nil {
				t := r.trackIntent(intent.IntentID)
				t.kind = intentKind
				t.runPresent = runPresent
				r.agent.audit.append(auditEntry{
					Event: "intent_refused", Caller: "api-intent", Result: "refused",
					Reason: err.Error(), Args: map[string]any{"intent_id": intent.IntentID},
				})
				r.completeIntent(t, "refused", err.Error(), note)
				terminal++
				continue
			}
			view, err = r.agent.proposeExecOrigin(req, intent.IntentID)
		}
		if err != nil {
			var attempt *proposalAttemptError
			if errors.As(err, &attempt) && attempt.transient {
				// queue full raced, cooldown, rate limit,
				// approvers/audit trouble: leave queued, audit
				// once per reason, stop at the FIFO head.
				t := r.trackIntent(intent.IntentID)
				t.kind = intentKind
				t.runPresent = runPresent
				if t.deferredReason != err.Error() {
					t.deferredReason = err.Error()
					r.agent.audit.append(auditEntry{
						Event: "intent_pickup_deferred", Caller: "api-intent", Result: "ok",
						Reason: "intent left queued: " + err.Error(),
						Args:   map[string]any{"intent_id": intent.IntentID},
					})
				}
				scannedAll = false
				goto prune
			}
			// hard caps / validation: permanently refused.
			t := r.trackIntent(intent.IntentID)
			t.kind = intentKind
			t.runPresent = runPresent
			r.completeIntent(t, "refused", err.Error(), note)
			terminal++
			continue
		}
		// claimed locally: track by request_id before any post, so
		// a failed claim/completion retries against this exact
		// proposal and never creates a second one.
		t := r.trackIntent(intent.IntentID)
		t.kind = intentKind
		t.requestID, _ = view["request_id"].(string)
		t.approvalURL, _ = view["approval_url"].(string)
		t.claimStatus, _ = view["status"].(string)
		if pos, ok := view["position"].(int); ok {
			t.queuePosition = pos
		}
		t.blockedReason, _ = view["blocked_reason"].(string)
		t.blockedBy = view["blocked_by"]
		if qe, ok := view["queued_expires_at"].(string); ok {
			t.queueExpiresAt, _ = time.Parse(time.RFC3339, qe)
		}
		if expires, ok := view["expires_at"].(string); ok {
			t.proposalExpiresAt, _ = time.Parse(time.RFC3339, expires)
		} else if expires, ok := view["queued_expires_at"].(string); ok {
			t.proposalExpiresAt, _ = time.Parse(time.RFC3339, expires)
		}
		t.runPresent = runPresent
		t.deferredReason = ""
		t.claimPending = true
		// post every signable/blocked payload now so the
		// approval_url the claim announces already resolves at
		// the relay; the fast poller re-posts every cycle if
		// one fails.
		for _, pw := range r.agent.snapshotRelayWork().proposals {
			status, _, err := r.do(http.MethodPost, relayPathPrefix+"/proposals", pw.payload)
			if err != nil {
				note(fmt.Errorf("post proposal %s: %w", pw.id, err))
			} else if status/100 != 2 {
				note(fmt.Errorf("post proposal %s: relay http %d", pw.id, status))
			}
		}
		r.attemptIntentClaim(t, note)
		// claim multiple intents per cycle, fifo: keep going
		// while the queue/gate allows; the bound only caps
		// work per cycle, the rest claim next cycle.
		claimed++
		if claimed >= 16 {
			scannedAll = false
			goto prune
		}
	}
prune:
	if scannedAll {
		// deferred-only trackers for intents the relay no longer
		// lists are moot; claimed/completion trackers are kept
		// until their posts ack, listed or not.
		for _, t := range r.trackedIntents() {
			if t.requestID == "" && !t.completionPending && !seen[t.intentID] {
				r.untrackIntent(t.intentID)
			}
		}
	}
}

// syncSettings pulls persistent operator settings (oz dec 24,
// infra panel) from the relay, applies + audits + persists on
// change. relay is untrusted for authority: values are bounded
// by agentSettings.validate, and the write endpoint is
// passkey-session gated relay-side.
func (r *relayClient) syncSettings() {
	a := r.agent
	status, data, err := r.do(http.MethodGet,
		relayPathPrefix+"/settings/"+url.PathEscape(a.cfg.NodeName), nil)
	if err != nil || status/100 != 2 {
		return
	}
	var body struct {
		Settings  agentSettings `json:"settings"`
		UpdatedAt string        `json:"updated_at"`
	}
	if json.Unmarshal(data, &body) != nil {
		return
	}
	body.Settings.UpdatedAt = body.UpdatedAt
	body.Settings.applyDefaults()
	if body.Settings.validate() != nil || body.Settings == a.cfg.Settings {
		return
	}
	a.cfg.Settings = body.Settings
	a.audit.append(auditEntry{
		Event: "settings_applied", Caller: "infra-panel", Result: "ok",
		Reason: fmt.Sprintf("persistent settings applied: max_live_ssh %d, max_signable %d, queue_max_queued %d",
			body.Settings.MaxLiveSSH, body.Settings.MaxSignable, body.Settings.QueueMaxQueued),
		Args: map[string]any{"settings": body.Settings},
	})
	a.promoteQueue()
}
