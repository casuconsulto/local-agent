package main

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// proposal queue + ssh cap override (spec section 5, oz ruling
// Dec 23, 2026): proposals queue fifo in the agent, max 64 queued
// (settings.queue_max_queued default, oz Dec 30, 2026) + 1 signable
// across all kinds. the 1 signable slot stays: one proposal at a
// time carries a nonce/challenge, however high the caps go.
// queued proposals are not signable: no nonce, no challenge, expose/issue nothing. when
// the signable proposal resolves, the queue head is promoted —
// fresh nonce, fresh 15-minute signable ttl, grant clock rebuilt
// at promotion so queue wait consumes neither — and fan-out
// (relay post / push doorbell) fires then, not at queue time.
// queued entries expire after 4h waiting. cancel removes a
// queued entry (caller tool, or oz's signed cancel from the
// page; narrowing never needs the proposal's own ceremony).
//
// ssh concurrency cap is the persistent settings.max_live_ssh,
// default 64 live grants (oz Dec 30, 2026: "i really think we
// should just remove the cap on ssh grants lol.. or keep one but
// make it unrealistically high") — a bound that exists so runaway
// issuance still trips something, set where legitimate use never
// reaches it. an ssh proposal reaching the head while the cap is full stays queued-head
// blocked-on-cap (visible, not signable) until a live grant ends
// or oz overrides. other kinds behind it wait fifo; oz may
// cancel the blocked entry to unblock.
//
// cap override is oz-initiated only, from the approve page queue
// view: oz selects the blocked head ssh proposal and passkey-
// signs a canonical cap_override object {action, admit_request_id,
// expires_at, id, issued_at, max_live_ssh (2..256), node_id}
// (alphabetical keys, fixture-pinned in
// testdata/canonical-fixtures.json cap_override_vectors). the
// agent verifies the approver signature like any proposal,
// admits that one proposal to signable despite the cap, and
// raises the cap to max_live_ssh until the override's signed
// expiry (oz defect ruling Dec 24, 2026: the raise oz signed
// for a duration lasts that duration — it does not end when
// the admitted proposal resolves, approved or not, nor when
// the live count falls back to the default cap; only expiry
// or revoke-all ends it, and a fresh signed override may
// supersede a live one to raise the cap further). admission
// is not approval: the proposal still needs its own passkey
// signature over its exact scope, and signing it moves it
// signable -> live grant, freeing the signable slot for the
// next queued proposal immediately. no agent/api-initiated
// override, no standing raise past the signed expiry: expiry
// returns the cap to the configured settings default
// automatically and never kills a live grant; an
// admitted-but-unapproved proposal whose override lapses demotes back to blocked head (nonce invalidated).
//
// denial cooldown applies at signing time: a fresh proposal
// during cooldown still refuses at the gate (as before), and a
// queued head does not promote into signable until the cooldown
// ends (blocked_reason "denial-cooldown").

const (
	queueMaxQueued     = 64 // settings default; live bound is settings.queue_max_queued
	queuedProposalTTL  = 4 * time.Hour
	sshCapDefault      = 1 // zero-config fallback only; settings default is 64
	capOverrideMaxLive = 256
	capOverrideMaxTTL  = 4 * time.Hour
	// capOverrideFreshness bounds issued_at age: the page builds
	// the object at tap time, so a stale signed override
	// delivered late (relay replay, answer posted while another
	// proposal was signable) refuses instead of admitting
	// something oz signed in a different queue state.
	capOverrideFreshness = 15 * time.Minute
)

// blocked reasons, stable strings for the page/deck contract.
const (
	blockedOnCap       = "blocked-on-cap"
	blockedOnCooldown  = "denial-cooldown"
	blockedSSHUnavail  = "ssh-unavailable"
	blockedSignable    = "signable-active"
	blockedQueuedAhead = "queued-ahead"
)

// capOverride is the exact object oz signs. kind "cap_override"
// is the signed-message discriminator, excluded from canonical
// bytes; action="cap_override" inside the bytes is the
// authority, same discipline as ssh/exec/update.
type capOverride struct {
	Kind           string    `json:"kind,omitempty"`
	Action         string    `json:"action"` // always "cap_override"
	AdmitRequestID string    `json:"admit_request_id"`
	ExpiresAt      time.Time `json:"expires_at"`
	ID             string    `json:"id"` // override request id, page-generated
	IssuedAt       time.Time `json:"issued_at"`
	MaxLiveSSH     int       `json:"max_live_ssh"` // 2..256
	NodeID         string    `json:"node_id"`
}

func (o *capOverride) canonicalBytes() []byte {
	return []byte(fmt.Sprintf(
		`{"action":%s,"admit_request_id":%s,"expires_at":%s,"id":%s,"issued_at":%s,"max_live_ssh":%d,"node_id":%s}`,
		jsonString(o.Action), jsonString(o.AdmitRequestID),
		jsonString(o.ExpiresAt.UTC().Format(time.RFC3339)),
		jsonString(o.ID),
		jsonString(o.IssuedAt.UTC().Format(time.RFC3339)),
		o.MaxLiveSSH, jsonString(o.NodeID)))
}

// cancelCanonicalBytes is oz's signed queued-proposal cancel
// (page queue view). like revoke-all it only narrows, so it is
// accepted from the phone with a page-generated nonce and a
// freshness window; it can remove a queued entry, never the
// signable one (that is denial / revoke-all territory).
func cancelCanonicalBytes(requestID, nodeID string, issuedAt time.Time) []byte {
	return []byte(fmt.Sprintf(`{"action":"cancel_proposal","issued_at":%s,"node_id":%s,"request_id":%s}`,
		jsonString(issuedAt.UTC().Format(time.RFC3339)), jsonString(nodeID), jsonString(requestID)))
}

// capOverrideState is a live, verified override. it lives
// until its signed expiry or revoke-all, regardless of how
// the admitted proposal resolves or how the live count moves
// (oz defect ruling Dec 24, 2026).
type capOverrideState struct {
	override *capOverride
	keyName  string
}

// blockedBy names the thing a queued proposal is waiting on:
// the signable proposal, the entry ahead of it, the
// earliest-expiring live ssh grant at cap, or the denied
// proposal whose cooldown is running. requestID/expiresAt are
// nil only when no such entity exists (ssh unavailable, or a
// cooldown with no recorded denial).
type blockedBy struct {
	requestID *string
	kind      string
	purpose   string
	expiresAt *time.Time
}

func (b *blockedBy) view() map[string]any {
	if b == nil {
		return nil
	}
	var reqID, expires any
	if b.requestID != nil {
		reqID = *b.requestID
	}
	if b.expiresAt != nil {
		expires = b.expiresAt.UTC().Format(time.RFC3339)
	}
	return map[string]any{
		"request_id": reqID,
		"kind":       b.kind,
		"purpose":    b.purpose,
		"expires_at": expires,
	}
}

func proposalBlocker(p *pendingProposal, expiresAt time.Time) *blockedBy {
	id := p.requestID
	return &blockedBy{requestID: &id, kind: p.kind, purpose: p.purpose(), expiresAt: &expiresAt}
}

// title is the one-line queue-view label for a proposal.
func (p *pendingProposal) title() string {
	switch p.kind {
	case "update":
		return p.update.summary()
	case "exec":
		return p.exec.summary()
	case "ssh":
		return p.ssh.summary()
	}
	return fmt.Sprintf("grant %s %s: %s", strings.Join(p.grant.Verbs, ""),
		strings.Join(p.grant.Paths, ","), p.grant.Reason)
}

// effectiveSSHCapLocked is the live-grant cap right now: the
// override's max while an override is live, else the configured
// settings cap (default 64).
// caller holds approve.mu; override expiry is swept by
// sweepOverrideLocked before this is trusted for promotion.
func (a *agent) effectiveSSHCapLocked(now time.Time) int {
	return a.sshEffectiveCap(now)
}

// purpose is the human reason oz reads in the queue view.
func (p *pendingProposal) purpose() string {
	switch p.kind {
	case "update":
		return p.update.Changelog
	case "exec":
		return p.exec.Reason
	case "ssh":
		return p.ssh.Reason
	}
	return p.grant.Reason
}

func (p *pendingProposal) fingerprintOrNil() any {
	if p.kind == "ssh" {
		return p.ssh.fingerprint()
	}
	return nil
}

// queueStateLocked is the queue state embedded in proposal
// payloads (approve-page contract, live Dec 23, 2026; the relay
// also serves it at GET /page/queue/<node_id>):
//
//	{max_live_ssh, live_ssh_grants:[{id, purpose, fingerprint,
//	 expires_at, user}], signable:{request_id, kind, purpose,
//	 expires_at}|null, queued:[{request_id, kind, purpose,
//	 position, blocked_reason, blocked_by:{request_id, kind,
//	 purpose, expires_at}, expires_at, fingerprint}],
//	 cap_override|null}
//
// queued expires_at is the 4h queue-wait expiry; fingerprint
// is null for non-ssh. every queued entry carries a
// blocked_reason and a blocked_by naming its immediate
// blocker (oz Dec 24, 2026): the signable proposal for the
// head, the entry ahead for the rest, or — head with no
// signable active — the earliest-expiring live ssh grant at
// cap / the denied proposal behind a running cooldown.
// cap_override, when live, is the signed override object.
// caller holds approve.mu.
func (a *agent) queueStateLocked(now time.Time) map[string]any {
	s := a.approve
	live := []map[string]any{}
	for _, g := range a.liveSSHGrants() {
		live = append(live, map[string]any{
			"id":          g.ID,
			"purpose":     g.Reason,
			"fingerprint": g.fingerprint(),
			"expires_at":  g.ExpiresAt.UTC().Format(time.RFC3339),
			"user":        g.User,
		})
	}
	var signable any
	if s.pending != nil {
		signable = map[string]any{
			"request_id": s.pending.requestID,
			"kind":       s.pending.kind,
			"purpose":    s.pending.purpose(),
			"expires_at": s.pending.expiresAt.UTC().Format(time.RFC3339),
		}
	}
	queued := []map[string]any{}
	for i, p := range s.queue {
		reason, by := a.blockedForLocked(i, now)
		var reasonView any
		if reason != "" {
			reasonView = reason
		}
		var byView any
		if by != nil {
			byView = by.view()
		}
		state := "queued"
		if i == 0 && s.pending == nil && reason == blockedOnCap {
			state = blockedOnCap
		}
		queued = append(queued, map[string]any{
			"queue_state":    state,
			"status":         state,
			"request_id":     p.requestID,
			"kind":           p.kind,
			"purpose":        p.purpose(),
			"position":       i + 1,
			"blocked_reason": reasonView,
			"blocked_by":     byView,
			"expires_at":     p.queueExpiresAt.UTC().Format(time.RFC3339),
			"fingerprint":    p.fingerprintOrNil(),
		})
	}
	var override any
	if s.override != nil && now.Before(s.override.override.ExpiresAt) {
		ov := s.override.override
		override = map[string]any{
			"action":           ov.Action,
			"admit_request_id": ov.AdmitRequestID,
			"expires_at":       ov.ExpiresAt.UTC().Format(time.RFC3339),
			"id":               ov.ID,
			"issued_at":        ov.IssuedAt.UTC().Format(time.RFC3339),
			"max_live_ssh":     ov.MaxLiveSSH,
			"node_id":          ov.NodeID,
		}
	}
	return map[string]any{
		"approver_credential_ids": s.approverCredentialIDsLocked(),
		"max_live_ssh":            a.effectiveSSHCapLocked(now),
		"live_ssh_grants":         live,
		"signable":                signable,
		"queued":                  queued,
		"cap_override":            override,
	}
}

// headBlockedReasonLocked names why the queue head cannot become
// signable right now, or "" if it can. caller holds approve.mu
// and has already established no signable proposal is active.
func (a *agent) headBlockedReasonLocked(p *pendingProposal, now time.Time) string {
	s := a.approve
	if now.Before(s.cooldownUntil) {
		return blockedOnCooldown
	}
	if p.kind == "ssh" {
		if ok, _ := a.sshAvailability(); !ok {
			return blockedSSHUnavail
		}
		if len(a.liveSSHGrants()) >= a.effectiveSSHCapLocked(now) {
			return blockedOnCap
		}
	}
	return ""
}

// blockedForLocked names why queue[i] cannot become signable
// right now and what it is waiting on. the head waits on the
// signable proposal, or (none signable) on the cap / cooldown
// / ssh availability; every later entry waits on the entry
// ahead of it, so the chain names each immediate blocker.
// ("", nil) only for a head nothing blocks, which
// promoteQueueLocked promotes before any view is built.
// caller holds approve.mu.
func (a *agent) blockedForLocked(i int, now time.Time) (string, *blockedBy) {
	s := a.approve
	if i > 0 {
		ahead := s.queue[i-1]
		return blockedQueuedAhead, proposalBlocker(ahead, ahead.queueExpiresAt)
	}
	if s.pending != nil {
		return blockedSignable, proposalBlocker(s.pending, s.pending.expiresAt)
	}
	head := s.queue[0]
	switch a.headBlockedReasonLocked(head, now) {
	case blockedOnCooldown:
		if s.cooldownBy != nil {
			by := *s.cooldownBy
			expires := s.cooldownUntil
			by.expiresAt = &expires
			return blockedOnCooldown, &by
		}
		expires := s.cooldownUntil
		return blockedOnCooldown, &blockedBy{
			kind: blockedOnCooldown, purpose: "denial cooldown", expiresAt: &expires,
		}
	case blockedOnCap:
		var earliest *sshGrant
		for _, g := range a.liveSSHGrants() {
			if earliest == nil || g.ExpiresAt.Before(earliest.ExpiresAt) {
				earliest = g
			}
		}
		if earliest == nil {
			return blockedOnCap, &blockedBy{kind: "ssh", purpose: "live ssh grants at cap"}
		}
		id, expires := earliest.ID, earliest.ExpiresAt
		return blockedOnCap, &blockedBy{
			requestID: &id, kind: "ssh", purpose: earliest.Reason, expiresAt: &expires,
		}
	case blockedSSHUnavail:
		_, why := a.sshAvailability()
		if why == "" {
			why = "ssh unavailable"
		}
		return blockedSSHUnavail, &blockedBy{kind: "ssh", purpose: why}
	}
	return "", nil
}

// enqueueLocked stores a validated proposal: signable
// immediately if the slot is free, the queue is empty, and
// nothing blocks it; otherwise fifo-queued (no nonce). returns
// the caller-facing view. audit of proposal_created is the
// caller's (kind-specific args); this audits queue entry /
// promotion. caller holds approve.mu.
func (a *agent) enqueueLocked(p *pendingProposal, now time.Time) (map[string]any, error) {
	s := a.approve
	p.queuedAt = now
	p.queueExpiresAt = now.Add(time.Duration(a.cfg.Settings.QueuedTTLSeconds) * time.Second)
	if s.pending == nil && len(s.queue) == 0 && a.headBlockedReasonLocked(p, now) == "" {
		if err := a.promoteLocked(p, now); err != nil {
			return nil, err
		}
		s.pending = p
		a.kickRelay()
		return a.proposalViewLocked(p), nil
	}
	if len(s.queue) >= a.cfg.Settings.QueueMaxQueued {
		return nil, fmt.Errorf("proposal queue full: %d queued + %d signable; cancel a queued proposal or wait for one to resolve",
			len(s.queue), boolToInt(s.pending != nil))
	}
	s.queue = append(s.queue, p)
	position := len(s.queue)
	reason := ""
	if position == 1 && s.pending == nil {
		reason = a.headBlockedReasonLocked(p, now)
	}
	a.audit.append(auditEntry{
		Event: "proposal_queued", Caller: "local-agent", Result: "ok",
		Reason: fmt.Sprintf("proposal queued at position %d: %s", position, p.title()),
		Args: map[string]any{
			"kind": p.kind, "request_id": p.requestID, "position": position,
			"blocked_reason":    reason,
			"queued_expires_at": p.queueExpiresAt.UTC().Format(time.RFC3339),
		},
	})
	a.kickRelay()
	return a.queuedViewLocked(p, now), nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// queuedViewLocked is what a propose call returns when the
// proposal queued instead of becoming signable: status queued
// (or blocked for a head that cannot promote), position,
// blocked_reason + blocked_by naming its immediate blocker
// (same contract as queueStateLocked's queued entries),
// queue/live/cap state — and deliberately no nonce,
// challenge, or canonical bytes: a queued proposal is not
// signable and its grant clock has not started.
func (a *agent) queuedViewLocked(p *pendingProposal, now time.Time) map[string]any {
	s := a.approve
	position := 0
	for i, q := range s.queue {
		if q == p {
			position = i + 1
		}
	}
	reason := ""
	var by *blockedBy
	if position > 0 {
		reason, by = a.blockedForLocked(position-1, now)
	}
	status := "queued"
	if position == 1 && s.pending == nil && reason != "" {
		status = "blocked"
	}
	var byView any
	if by != nil {
		byView = by.view()
	}
	queueState := status
	if status == "blocked" {
		queueState = "blocked-on-cap"
	}
	view := map[string]any{
		"status":                  status,
		"queue_state":             queueState,
		"queue_position":          position,
		"kind":                    p.kind,
		"request_id":              p.requestID,
		"node_id":                 a.cfg.NodeName,
		"title":                   p.title(),
		"position":                position,
		"blocked_reason":          reason,
		"blocked_by":              byView,
		"queued_at":               p.queuedAt.UTC().Format(time.RFC3339),
		"queued_expires_at":       p.queueExpiresAt.UTC().Format(time.RFC3339),
		"approval_url":            approvalOrigin + "/?request=" + p.requestID,
		"rp_id":                   approvalRPID,
		"origin":                  approvalOrigin,
		"path_normalization":      pathNormalization(),
		"approver_credential_ids": s.approverCredentialIDsLocked(),
		"queue":                   a.queueStateLocked(now),
	}
	if p.intentID != "" {
		view["intent_id"] = p.intentID
		view["source"] = "api-intent"
	}
	return view
}

// promoteLocked makes p signable: grant clock rebuilt at
// promotion (queue wait consumes neither grant ttl nor signable
// ttl), fresh 128-bit nonce, fresh 15-minute signable expiry.
// revalidation runs here too: caps bind at signing time, and a
// scope that went invalid while queued (path removed, version
// superseded) refuses at promotion instead of reaching oz.
// caller holds approve.mu; p is not yet in s.pending.
func (a *agent) promoteLocked(p *pendingProposal, now time.Time) error {
	if err := a.rebuildProposalLocked(p, now); err != nil {
		return err
	}
	nonce, err := randomBytes(16)
	if err != nil {
		return err
	}
	p.nonce = nonce
	p.expiresAt = now.Add(time.Duration(a.cfg.Settings.ProposalExpirySeconds) * time.Second)
	if p.kind == "update" {
		p.expiresAt = p.update.ExpiresAt
	}
	waited := now.Sub(p.queuedAt)
	if waited < 0 {
		waited = 0
	}
	a.audit.append(auditEntry{
		Event: "proposal_promoted", Caller: "local-agent", Result: "ok",
		Reason: "proposal signable: " + p.title(),
		Args: map[string]any{
			"kind": p.kind, "request_id": p.requestID,
			"canonical_hash":      p.canonicalHash(),
			"queued_seconds":      int64(waited.Seconds()),
			"proposal_expires_at": p.expiresAt.UTC().Format(time.RFC3339),
		},
	})
	return nil
}

// rebuildProposalLocked re-runs hard caps from the stored
// request at promotion time, preserving ids. the object oz
// eventually signs is this rebuilt one; nothing was signable
// before, so no signed bytes change under anyone.
func (a *agent) rebuildProposalLocked(p *pendingProposal, now time.Time) error {
	switch p.kind {
	case "grant":
		g, err := a.caps.validateAndBuild(*p.grantReq, "oz-phone-passkey", now)
		if err != nil {
			return fmt.Errorf("queued grant proposal refused by hard caps at promotion: %w", err)
		}
		g.ID = p.grant.ID
		p.grant = g
	case "exec":
		g, err := a.caps.validateAndBuildExec(*p.execReq, "oz-phone-passkey", a.cfg.NodeName, now)
		if err != nil {
			return fmt.Errorf("queued exec proposal refused by hard caps at promotion: %w", err)
		}
		g.ID = p.exec.ID
		p.exec = g
	case "ssh":
		g, err := a.caps.validateAndBuildSSH(*p.sshReq, "oz-phone-passkey", a.cfg.NodeName, a.cfg.SSHUser, now)
		if err != nil {
			return fmt.Errorf("queued ssh proposal refused by hard caps at promotion: %w", err)
		}
		g.ID = p.ssh.ID
		p.ssh = g
	case "update":
		req := *p.updateReq
		if err := validateUpdateRequest(req, a.currentVersion); err != nil {
			return fmt.Errorf("queued update proposal refused by hard caps at promotion: %w", err)
		}
		issued := now.UTC().Truncate(time.Second)
		p.update = &updateProposal{
			Kind: "update", Action: "update", Changelog: req.Changelog,
			CurrentVersion: a.currentVersion, ExeSHA256: req.ExeSHA256,
			ExpiresAt: issued.Add(time.Duration(a.cfg.Settings.ProposalExpirySeconds) * time.Second), ID: p.requestID,
			IssuedAt: issued, IssuedBy: "oz-phone-passkey",
			NodeID: a.cfg.NodeName, Rollback: req.Rollback,
			URL: req.URL, Version: req.Version, ZipSHA256: req.ZipSHA256,
		}
	}
	return nil
}

// expireQueueLocked drops queued entries past their 4h wait.
// expiry is silence, not denial: no cooldown, no ladder.
// caller holds approve.mu.
func (a *agent) expireQueueLocked(now time.Time) {
	s := a.approve
	kept := s.queue[:0]
	for _, p := range s.queue {
		if now.Before(p.queueExpiresAt) {
			kept = append(kept, p)
			continue
		}
		s.setOutcomeLocked(&proposalOutcome{
			requestID: p.requestID, status: "expired", kind: p.kind, version: p.version(),
			detail:   "queued proposal expired after 4h waiting unanswered",
			intentID: p.intentID, canonicalHash: p.canonicalHash(), at: now,
		})
		a.audit.append(auditEntry{
			Event: "proposal_expired", Caller: "local-agent", Result: "ok",
			Reason: "queued proposal expired after 4h waiting: " + p.title(),
			Args: map[string]any{
				"kind": p.kind, "request_id": p.requestID, "queued": true,
				"canonical_hash": p.canonicalHash(),
			},
		})
	}
	// clear the tail so dropped proposals are not retained.
	for i := len(kept); i < len(s.queue); i++ {
		s.queue[i] = nil
	}
	s.queue = kept
}

// sweepOverrideLocked ends a lapsed override: cap returns to
// the default, audited. an admitted proposal still signable
// and unapproved demotes back to blocked queue head with its
// nonce invalidated — admission lapsed with the override, and
// signing it now would issue past the restored cap. live
// grants are never killed by override expiry. caller holds
// approve.mu.
func (a *agent) sweepOverrideLocked(now time.Time) {
	s := a.approve
	if s.override == nil || now.Before(s.override.override.ExpiresAt) {
		return
	}
	ov := s.override
	s.override = nil
	a.clearSSHCapOverride()
	a.audit.append(auditEntry{
		Event: "cap_override_expired", Caller: "local-agent", Result: "ok",
		Reason: fmt.Sprintf("ssh cap override %s expired; cap returns to %d (live grants run to their own expiry)",
			ov.override.ID, a.configuredSSHCap()),
		Args: map[string]any{
			"override_id": ov.override.ID, "admit_request_id": ov.override.AdmitRequestID,
			"max_live_ssh": ov.override.MaxLiveSSH, "key_name": ov.keyName,
		},
	})
	if s.pending != nil && s.pending.requestID == ov.override.AdmitRequestID {
		p := s.pending
		s.pending = nil
		p.nonce = nil
		p.expiresAt = time.Time{}
		// fresh queue wait from demotion: oz already spent
		// attention on this one; the 4h clock restarts rather
		// than expiring it under him.
		p.queuedAt = now
		p.queueExpiresAt = now.Add(time.Duration(a.cfg.Settings.QueuedTTLSeconds) * time.Second)
		s.queue = append([]*pendingProposal{p}, s.queue...)
		a.audit.append(auditEntry{
			Event: "proposal_demoted", Caller: "local-agent", Result: "ok",
			Reason: "admitted ssh proposal demoted to blocked queue head: cap override expired before approval: " + p.title(),
			Args: map[string]any{
				"kind": p.kind, "request_id": p.requestID,
				"override_id": ov.override.ID, "blocked_reason": blockedOnCap,
			},
		})
	}
}

// promoteQueueLocked is the queue engine, run whenever state
// changes (resolve, expiry, cancel, ssh grant end, override
// sweep, relay cycle, status poll): expire queued entries,
// sweep the override, expire a lapsed signable proposal, then
// promote the head if nothing blocks it. a head that fails
// promotion caps resolves refused and the next head is tried —
// fifo order is preserved, a dead entry does not wedge the
// queue. caller holds approve.mu.
func (a *agent) promoteQueueLocked(now time.Time) {
	s := a.approve
	a.expireSSHIfNeeded(now)
	a.sweepOverrideLocked(now)
	a.expireQueueLocked(now)
	a.expireSignableLocked(now)
	for s.pending == nil && len(s.queue) > 0 {
		head := s.queue[0]
		if a.headBlockedReasonLocked(head, now) != "" {
			return
		}
		s.queue = s.queue[1:]
		if err := a.promoteLocked(head, now); err != nil {
			s.setOutcomeLocked(&proposalOutcome{
				requestID: head.requestID, status: "refused", kind: head.kind,
				version: head.version(), detail: err.Error(),
				intentID: head.intentID, canonicalHash: head.canonicalHash(), at: now,
			})
			a.audit.append(auditEntry{
				Event: "proposal_refused", Caller: "local-agent", Result: "refused",
				Reason: err.Error(),
				Args: map[string]any{
					"kind": head.kind, "request_id": head.requestID, "promotion": true,
				},
			})
			continue
		}
		s.pending = head
		a.kickRelay()
		return
	}
}

// promoteQueue is promoteQueueLocked for callers not holding
// the approve lock (ssh grant end, sweeper).
func (a *agent) promoteQueue() {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	a.promoteQueueLocked(s.now())
}

// cancelQueuedLocked removes one queued entry by request id.
// the signable proposal is not cancellable here (denial /
// revoke-all own that). returns the cancelled proposal or nil.
// caller holds approve.mu.
func (a *agent) cancelQueuedLocked(requestID, caller, reason string, now time.Time) *pendingProposal {
	s := a.approve
	for i, p := range s.queue {
		if p.requestID != requestID {
			continue
		}
		s.queue = append(s.queue[:i], s.queue[i+1:]...)
		s.setOutcomeLocked(&proposalOutcome{
			requestID: p.requestID, status: "cancelled", kind: p.kind, version: p.version(),
			detail: reason, intentID: p.intentID,
			canonicalHash: p.canonicalHash(), at: now,
		})
		a.audit.append(auditEntry{
			Event: "proposal_cancelled", Caller: caller, Result: "ok",
			Reason: reason + ": " + p.title(),
			Args: map[string]any{
				"kind": p.kind, "request_id": p.requestID, "position": i + 1,
			},
		})
		return p
	}
	return nil
}

// cancelQueuedProposal is the proposal_cancel tool: the caller
// withdraws its own queued proposal. narrowing only; confirm +
// reason like other mutations of state oz can see.
func (a *agent) cancelQueuedProposal(requestID, reason string) (map[string]any, error) {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	a.promoteQueueLocked(now)
	if s.pending != nil && s.pending.requestID == requestID {
		return nil, errors.New("proposal is signable, not queued; it resolves by oz's approval/denial, expiry, or revoke-all, not caller cancel")
	}
	p := a.cancelQueuedLocked(requestID, a.cfg.TokenID, "cancelled by caller: "+reason, now)
	if p == nil {
		return nil, fmt.Errorf("no queued proposal %q", requestID)
	}
	a.promoteQueueLocked(now)
	a.kickRelay()
	return map[string]any{
		"status": "cancelled", "kind": p.kind, "request_id": p.requestID,
		"queue": a.queueStateLocked(now),
	}, nil
}

// processSignedCancel accepts oz's signed queued cancel from
// the page queue view (revocations mailbox or admin paste).
// freshness + burned nonce like revoke-all.
func (a *agent) processSignedCancel(msg signedMessage, source string) (map[string]any, error) {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	refuse := func(err error) (map[string]any, error) {
		a.audit.append(auditEntry{
			Event: "approval_refused", Caller: "phone-unverified", Result: "refused",
			Reason: "signed proposal cancel refused: " + err.Error(),
			Args:   map[string]any{"source": source, "kind": msg.Kind, "request_id": msg.RequestID},
		})
		return nil, err
	}
	if msg.NodeID != a.cfg.NodeName {
		return refuse(fmt.Errorf("cancel for node %q, this node is %q", msg.NodeID, a.cfg.NodeName))
	}
	if msg.RequestID == "" {
		return refuse(errors.New("cancel carries no request_id"))
	}
	issuedAt, err := time.Parse(time.RFC3339, msg.IssuedAt)
	if err != nil {
		return refuse(fmt.Errorf("cancel issued_at %q does not parse", msg.IssuedAt))
	}
	if issuedAt.Before(now.Add(-revokeFreshness)) || issuedAt.After(now.Add(revokeFreshness)) {
		return refuse(fmt.Errorf("cancel issued_at %s outside the %s freshness window", msg.IssuedAt, revokeFreshness))
	}
	nonce, err := b64urlDecode(msg.Nonce)
	if err != nil || len(nonce) != 16 {
		return refuse(errors.New("cancel nonce must be base64url 128-bit"))
	}
	if _, burned := s.burnedNonces[msg.Nonce]; burned {
		return refuse(errors.New("cancel nonce already burned (replay)"))
	}
	if msg.Assertion == nil {
		return refuse(errors.New("cancel carries no assertion"))
	}
	ap, err := s.lookupApproverLocked(msg.Assertion.CredentialID)
	if err != nil {
		return refuse(err)
	}
	canonical := cancelCanonicalBytes(msg.RequestID, a.cfg.NodeName, issuedAt)
	challenge := challengeFor(canonical, nonce, a.cfg.NodeName)
	count, err := verifyAssertion(ap.Key, *msg.Assertion, challenge)
	if err != nil {
		return refuse(fmt.Errorf("cancel signature refused: %w", err))
	}
	if err := a.checkSignCountLocked(ap, count); err != nil {
		return refuse(err)
	}
	s.burnedNonces[msg.Nonce] = now
	a.promoteQueueLocked(now)
	if s.pending != nil && s.pending.requestID == msg.RequestID {
		return refuse(errors.New("proposal is signable, not queued; deny it or revoke-all instead"))
	}
	p := a.cancelQueuedLocked(msg.RequestID, "oz-phone-passkey", "cancelled by oz from the queue view", now)
	if p == nil {
		return refuse(fmt.Errorf("no queued proposal %q", msg.RequestID))
	}
	a.promoteQueueLocked(now)
	a.kickRelay()
	return map[string]any{
		"status": "cancelled", "kind": p.kind, "request_id": p.requestID, "key_name": ap.Name,
		"queue": a.queueStateLocked(now),
	}, nil
}

// processCapOverride verifies oz's signed cap_override answer
// (posted like a proposal response, kind "cap_override",
// carrying the cap_override object + page nonce + assertion)
// and, on success, raises the cap and admits the blocked head
// ssh proposal to signable. admission is not approval.
func (a *agent) processCapOverride(msg signedMessage, source string) (map[string]any, error) {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	refuse := func(err error) (map[string]any, error) {
		a.audit.append(auditEntry{
			Event: "cap_override_refused", Caller: "phone-unverified", Result: "refused",
			Reason: err.Error(),
			Args:   map[string]any{"source": source, "kind": msg.Kind, "request_id": msg.RequestID},
		})
		return nil, err
	}
	ov := msg.CapOverride
	if ov == nil {
		return refuse(errors.New("cap_override answer carries no cap_override object"))
	}
	if msg.Proposal != nil || msg.Update != nil || msg.Exec != nil || msg.SSH != nil {
		return refuse(errors.New("cap_override also carries an approval object; ambiguous kinds refuse"))
	}
	if msg.RequestID != "" && msg.RequestID != ov.AdmitRequestID {
		return refuse(fmt.Errorf("cap_override request_id %q does not match admit_request_id %q", msg.RequestID, ov.AdmitRequestID))
	}
	if ov.Action != "cap_override" {
		return refuse(fmt.Errorf("cap_override action %q is not cap_override", ov.Action))
	}
	if ov.NodeID != a.cfg.NodeName {
		return refuse(fmt.Errorf("cap_override for node %q, this node is %q", ov.NodeID, a.cfg.NodeName))
	}
	if ov.ID == "" || len(ov.ID) > 128 {
		return refuse(errors.New("cap_override id required (max 128 chars)"))
	}
	if ov.AdmitRequestID == "" {
		return refuse(errors.New("cap_override admit_request_id required"))
	}
	if ov.MaxLiveSSH < 2 || ov.MaxLiveSSH > capOverrideMaxLive {
		return refuse(fmt.Errorf("cap_override max_live_ssh %d out of range (2..%d)", ov.MaxLiveSSH, capOverrideMaxLive))
	}
	issued := ov.IssuedAt.UTC().Truncate(time.Second)
	expires := ov.ExpiresAt.UTC().Truncate(time.Second)
	if !expires.After(issued) || expires.Sub(issued) > capOverrideMaxTTL {
		return refuse(fmt.Errorf("cap_override expires_at must be after issued_at and within %s", capOverrideMaxTTL))
	}
	if issued.After(now.Add(revokeFreshness)) {
		return refuse(errors.New("cap_override issued_at is in the future"))
	}
	if now.Sub(issued) > capOverrideFreshness {
		return refuse(fmt.Errorf("cap_override issued_at %s is stale (freshness %s); sign a fresh override from the current queue view",
			issued.Format(time.RFC3339), capOverrideFreshness))
	}
	if !expires.After(now) {
		return refuse(errors.New("cap_override already expired"))
	}
	nonce, err := b64urlDecode(msg.Nonce)
	if err != nil || len(nonce) != 16 {
		return refuse(errors.New("cap_override nonce must be base64url 128-bit"))
	}
	if s.burnedOverrideIDs == nil {
		s.burnedOverrideIDs = map[string]time.Time{}
	}
	for id, at := range s.burnedOverrideIDs {
		if now.Sub(at) > capOverrideMaxTTL+capOverrideFreshness {
			delete(s.burnedOverrideIDs, id)
		}
	}
	if _, burned := s.burnedOverrideIDs[ov.ID]; burned {
		return refuse(fmt.Errorf("cap_override id %q already used (replay)", ov.ID))
	}
	if msg.Assertion == nil {
		return refuse(errors.New("cap_override carries no assertion"))
	}
	ap, err := s.lookupApproverLocked(msg.Assertion.CredentialID)
	if err != nil {
		return refuse(err)
	}
	canonical := ov.canonicalBytes()
	challenge := challengeFor(canonical, nonce, a.cfg.NodeName)
	count, err := verifyAssertion(ap.Key, *msg.Assertion, challenge)
	if err != nil {
		return refuse(fmt.Errorf("cap_override signature refused: %w", err))
	}
	if err := a.checkSignCountLocked(ap, count); err != nil {
		return refuse(err)
	}
	// signature verified: the override id burns whatever the
	// queue state verdict, so a signed override cannot be
	// replayed into a later queue state.
	s.burnedOverrideIDs[ov.ID] = now
	a.promoteQueueLocked(now)
	supersedes := ""
	if s.override != nil {
		// a fresh override may supersede a live one only to
		// raise the cap further for another specific blocked
		// proposal (oz Dec 24, 2026). a still-signable admitted
		// proposal refuses below on the signable slot, so no
		// separate admitted-state gate is needed.
		if ov.MaxLiveSSH <= s.override.override.MaxLiveSSH {
			return refuse(fmt.Errorf("ssh cap override %s is already live until %s (max_live_ssh %d); a new override must raise the cap further",
				s.override.override.ID, s.override.override.ExpiresAt.UTC().Format(time.RFC3339), s.override.override.MaxLiveSSH))
		}
		supersedes = s.override.override.ID
	}
	if s.pending != nil {
		return refuse(fmt.Errorf("%s proposal %s is signable; cap override admits only the blocked queue head when no proposal is signable",
			s.pending.kind, s.pending.requestID))
	}
	if len(s.queue) == 0 || s.queue[0].requestID != ov.AdmitRequestID {
		return refuse(fmt.Errorf("cap_override admits %q, which is not the queue head; fifo order stands (cancel entries ahead of it to unblock)",
			ov.AdmitRequestID))
	}
	head := s.queue[0]
	if head.kind != "ssh" {
		return refuse(fmt.Errorf("cap_override admits a %s proposal; only ssh proposals are cap-blocked", head.kind))
	}
	if reason := a.headBlockedReasonLocked(head, now); reason != blockedOnCap {
		if reason == "" {
			return refuse(errors.New("queue head is not blocked on the ssh cap; no override needed"))
		}
		return refuse(fmt.Errorf("queue head is blocked (%s), not on the ssh cap; cap override does not admit it", reason))
	}
	if ov.MaxLiveSSH <= len(a.liveSSHGrants()) {
		return refuse(fmt.Errorf("cap_override max_live_ssh %d does not exceed the %d live ssh grants; it would admit nothing",
			ov.MaxLiveSSH, len(a.liveSSHGrants())))
	}
	signed := *ov
	signed.IssuedAt = issued
	signed.ExpiresAt = expires
	s.override = &capOverrideState{override: &signed, keyName: ap.Name}
	a.setSSHCapOverride(signed.MaxLiveSSH, signed.ExpiresAt)
	a.audit.append(auditEntry{
		Event: "cap_override_issued", Caller: "oz-phone-passkey", Result: "ok",
		Reason: fmt.Sprintf("oz signed ssh cap override: admit %s, max_live_ssh %d until %s (admission is not approval; the proposal still needs its own signature)",
			ov.AdmitRequestID, ov.MaxLiveSSH, expires.Format(time.RFC3339)),
		Args: map[string]any{
			"source": source, "override_id": ov.ID,
			"admit_request_id": ov.AdmitRequestID, "max_live_ssh": ov.MaxLiveSSH,
			"expires_at": expires.Format(time.RFC3339), "key_name": ap.Name,
			"supersedes":     supersedes,
			"assertion_hash": assertionHash(*msg.Assertion),
		},
	})
	a.promoteQueueLocked(now)
	if s.pending == nil || s.pending.requestID != ov.AdmitRequestID {
		// promotion refused the head (caps); the signed raise
		// still stands until its expiry. report that plainly.
		return map[string]any{
			"status": "override_admission_failed", "kind": "cap_override",
			"override_id": ov.ID, "admit_request_id": ov.AdmitRequestID,
			"key_name": ap.Name, "queue": a.queueStateLocked(now),
		}, nil
	}
	a.audit.append(auditEntry{
		Event: "proposal_admitted_by_override", Caller: "oz-phone-passkey", Result: "ok",
		Reason: "ssh proposal admitted to signable by cap override " + ov.ID + ": " + head.title(),
		Args: map[string]any{
			"kind": "ssh", "request_id": head.requestID, "override_id": ov.ID,
			"max_live_ssh": ov.MaxLiveSSH, "key_name": ap.Name,
		},
	})
	a.kickRelay()
	view := a.proposalViewLocked(s.pending)
	view["status"] = "admitted"
	view["override_id"] = ov.ID
	view["key_name"] = ap.Name
	return view, nil
}

// cancelAllProposalsLocked cancels the signable proposal and
// every queued entry (revoke-all): a revoke that left a queue
// to promote and buzz oz a minute later would not be a revoke.
// also ends any cap override. caller holds approve.mu.
func (a *agent) cancelAllProposalsLocked(caller, reason string, now time.Time) []string {
	s := a.approve
	cancelled := []string{}
	if s.pending != nil {
		p := s.pending
		s.pending = nil
		cancelled = append(cancelled, p.requestID)
		s.setOutcomeLocked(&proposalOutcome{
			requestID: p.requestID, status: "revoked", kind: p.kind, version: p.version(),
			detail: reason, intentID: p.intentID,
			canonicalHash: p.canonicalHash(), at: now,
		})
		a.audit.append(auditEntry{
			Event: "proposal_cancelled", Caller: caller, Result: "ok",
			Reason: reason + ": " + p.title(),
			Args:   map[string]any{"kind": p.kind, "request_id": p.requestID, "signable": true},
		})
	}
	queued := s.queue
	s.queue = nil
	for i, p := range queued {
		cancelled = append(cancelled, p.requestID)
		s.setOutcomeLocked(&proposalOutcome{
			requestID: p.requestID, status: "revoked", kind: p.kind, version: p.version(),
			detail: reason, intentID: p.intentID,
			canonicalHash: p.canonicalHash(), at: now,
		})
		a.audit.append(auditEntry{
			Event: "proposal_cancelled", Caller: caller, Result: "ok",
			Reason: reason + ": " + p.title(),
			Args:   map[string]any{"kind": p.kind, "request_id": p.requestID, "position": i + 1},
		})
	}
	if s.override != nil {
		ov := s.override
		s.override = nil
		a.clearSSHCapOverride()
		a.audit.append(auditEntry{
			Event: "cap_returned", Caller: caller, Result: "ok",
			Reason: fmt.Sprintf("ssh cap returns to %d: revoke-all ended override %s", a.configuredSSHCap(), ov.override.ID),
			Args: map[string]any{
				"override_id": ov.override.ID, "admit_request_id": ov.override.AdmitRequestID,
				"max_live_ssh": ov.override.MaxLiveSSH, "key_name": ov.keyName,
			},
		})
	}
	return cancelled
}

// blockedProposalPayloadLocked is the relay payload for a
// blocked queue head (no signable proposal): status blocked,
// the provisional proposal object for the page card, embedded
// queue state, approver ids for the override ceremony — and
// deliberately no nonce/challenge/canonical bytes, because a
// blocked proposal is not signable. expires_at is the queue
// expiry so the relay mailbox lives as long as the entry does.
// oz's cap_override answer returns through this request's
// response mailbox (page POST /page/cap-overrides, relay
// delivers the message here); a signed proposal_cancel may
// arrive the same way or via the revocations mailbox.
// caller holds approve.mu.
func (a *agent) blockedProposalPayloadLocked(p *pendingProposal, now time.Time) map[string]any {
	view := a.queuedViewLocked(p, now)
	view["expires_at"] = p.queueExpiresAt.UTC().Format(time.RFC3339)
	view["signable"] = false
	switch p.kind {
	case "grant":
		view["proposal"] = p.grant
	case "update":
		view["proposal"] = p.update
	case "exec":
		view["proposal"] = p.exec
		view["exec"] = p.exec
	case "ssh":
		view["proposal"] = p.ssh
		view["ssh"] = p.ssh
		view["user"] = p.ssh.User
		view["cwd"] = p.ssh.Cwd
		view["public_key"] = p.ssh.PublicKey
		view["fingerprint"] = p.ssh.fingerprint()
		view["ttl_seconds"] = p.ssh.TTLSeconds
		view["reason"] = p.ssh.Reason
		view["full_shell"] = true
	}
	return view
}
