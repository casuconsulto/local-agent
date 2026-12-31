package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// phone approval agent core (spec section 4, phase 2b slice 1). tacitus
// proposes an exact grant scope through grant_propose; oz approves,
// narrows, or denies it on the phone with a passkey signature; the agent
// verifies the signature itself against pinned public keys and only then
// issues. the relay that carries proposals and assertions is an untrusted
// mailbox (relay.go): it can drop or delay, never forge.
//
// invariants enforced here, not by the page or the relay:
//   - up to settings.max_signable signable requests at once
//     (default 64, range 1..256; oz dec 30, 2026: "also only
//     one signable slot is a problem" + "after i sign
//     something it should free up its spot while it is
//     running"), each with its own 15-minute expiry (oz dec
//     18, was 5: missed proposals) and 128-bit single-use
//     nonce/challenge. signing one removes only that proposal
//     from the signable list — its spot frees immediately for
//     fifo promotion while the signed grant runs, and every
//     other signable proposal keeps its nonce. a nonce burns
//     on approve, deny, and garbage alike (a message addressed
//     to that request consumes it whatever it contains), so a
//     replayed or scope-edited assertion is worthless; an
//     answer addressed to no signable request burns nothing.
//   - denial cooldown ladder after a signed denial (60s, then 5m, then
//     15m cap on repeated signed denials inside an hour; phase 2b.1);
//     proposals rate-limited. approval fatigue cannot be farmed by
//     repetition, and one fat-fingered no does not lock tacitus out
//     for a quarter hour.
//   - hard caps bind the signature: a validly signed out-of-policy scope
//     still refuses, because caps re-validate the signed scope agent-side.
//   - narrowing only: the signed scope must be a strict subset of the
//     pending proposal (verbs, tools, paths, recursive paths, ttl,
//     hard_delete, backups). widening, enrolling, and extending by signed
//     phone message refuse; signed revoke-all is accepted because it only
//     ever narrows access.
//   - denial is a normal, unforgeable result: a signed denial carries
//     oz's optional text and starts the cooldown; an unsigned or
//     wrong-key "denial" is garbage and starts nothing.
//   - enrollment is a local ceremony: elevated cli, one-time code, test
//     signature, then local confirmation of the credential fingerprint
//     before the key can approve anything. never remote.
//
// challenge derivation, one formula for every signed action:
//   challenge = sha256(canonical_action_bytes || nonce || node_id)
// where canonical_action_bytes is the grant canonical encoding for an
// approval (grant.go) and the small sorted-key encodings below for
// denial / revoke-all / enrollment. the challenge is base64url in
// clientDataJSON, per webauthn. fixture vectors pinning every byte form
// live in testdata/canonical-fixtures.json for the slice 2 approval page.

const (
	proposalExpiry     = 15 * time.Minute // oz dec 18, was 5
	enrollmentExpiry   = 5 * time.Minute
	revokeFreshness    = 5 * time.Minute
	proposalRateMax    = 5 // stored proposals per hour
	proposalRateWindow = time.Hour
	proposalMinGap     = 20 * time.Second
	enrollMaxAttempts  = 5
)

// denial cooldown ladder (phase 2b.1, spec section 4): the first signed
// denial in a rolling hour cools proposals down for 60s — long enough
// that tacitus cannot immediately re-ask, short enough that one no (or
// one fat finger) is not a 15-minute lockout. repeated signed denials
// inside the window escalate 5m, then 15m, and cap there. silence
// (proposal expiry) and garbage/forged denials never touch the ladder:
// only oz's verified no counts. a successful approval resets it, and
// denials older than the window fall off, so a fresh no an hour later
// starts at 60s again.
var denialCooldownLadder = []time.Duration{
	60 * time.Second,
	5 * time.Minute,
	15 * time.Minute, // cap: 4th and later denials in the window stay here
}

const denialLadderWindow = time.Hour

// denialCooldownFor returns the cooldown for the nth signed denial
// inside the window (n >= 1).
func denialCooldownFor(n int) time.Duration {
	if n < 1 {
		n = 1
	}
	if n > len(denialCooldownLadder) {
		n = len(denialCooldownLadder)
	}
	return denialCooldownLadder[n-1]
}

// canonical action encodings: sorted keys, every field explicit, same
// discipline as grant canonicalBytes. the action field is the domain
// separation between ceremonies sharing the challenge formula.

func denialCanonicalBytes(requestID, nodeID, denialText string) []byte {
	return []byte(fmt.Sprintf(`{"action":"deny","denial_text":%s,"node_id":%s,"request_id":%s}`,
		jsonString(denialText), jsonString(nodeID), jsonString(requestID)))
}

func revokeCanonicalBytes(nodeID string, issuedAt time.Time) []byte {
	return []byte(fmt.Sprintf(`{"action":"revoke_all","issued_at":%s,"node_id":%s}`,
		jsonString(issuedAt.UTC().Format(time.RFC3339)), jsonString(nodeID)))
}

// enrollCanonicalBytes covers both enrollment ceremonies: action
// "enroll" for the attestation challenge, "enroll_test" for the test
// assertion challenge. distinct actions, distinct challenges, same nonce.
func enrollCanonicalBytes(action, enrollmentID, nodeID string) []byte {
	return []byte(fmt.Sprintf(`{"action":%s,"enrollment_id":%s,"node_id":%s}`,
		jsonString(action), jsonString(enrollmentID), jsonString(nodeID)))
}

func challengeFor(canonical, nonce []byte, nodeID string) []byte {
	h := sha256.New()
	h.Write(canonical)
	h.Write(nonce)
	h.Write([]byte(nodeID))
	return h.Sum(nil)
}

// --- approvers store ---

// approver is one pinned passkey: credential id + public key + name.
// status active keys can approve; revoked keys are tombstoned so the
// audit and `approve list` keep the name's history explicit.
type approver struct {
	Name         string   `json:"name"`
	CredentialID string   `json:"credential_id"` // base64url
	Key          *coseKey `json:"public_key"`
	SignCount    uint32   `json:"sign_count"`
	EnrolledAt   string   `json:"enrolled_at"`
	Status       string   `json:"status"` // active | revoked
}

func (ap *approver) fingerprint() string {
	cred, _ := b64urlDecode(ap.CredentialID)
	keyJSON, _ := json.Marshal(ap.Key)
	sum := sha256.Sum256(append(cred, keyJSON...))
	h := hex.EncodeToString(sum[:8])
	return h[0:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:16]
}

type approversFile struct {
	Version   int         `json:"version"`
	Approvers []*approver `json:"approvers"`
}

func approversPath(cfg *config) string {
	return filepath.Join(cfg.configDir, "approvers.json")
}

// loadApprovers reads the pinned-key store. a missing file is an empty
// store (no key enrolled yet, phone approval simply cannot succeed); a
// corrupt file is an error the caller must fail closed on.
func loadApprovers(path string) ([]*approver, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f approversFile
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse approvers.json: %w", err)
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("approvers.json version %d, want 1", f.Version)
	}
	for _, ap := range f.Approvers {
		if ap.Name == "" || ap.CredentialID == "" || ap.Key == nil {
			return nil, errors.New("approvers.json: entry missing name, credential_id, or public_key")
		}
		if ap.Status != "active" && ap.Status != "revoked" {
			return nil, fmt.Errorf("approvers.json: approver %q status %q", ap.Name, ap.Status)
		}
		if _, err := ap.Key.publicKey(); err != nil {
			return nil, fmt.Errorf("approvers.json: approver %q: %w", ap.Name, err)
		}
		if _, err := b64urlDecode(ap.CredentialID); err != nil {
			return nil, fmt.Errorf("approvers.json: approver %q credential_id: %w", ap.Name, err)
		}
	}
	return f.Approvers, nil
}

// saveApprovers writes the store atomically, 0600, in the config dir
// whose ACL (SYSTEM, Administrators, service) is the same one protecting
// config and audit. the service owns this file; the cli reaches it only
// through the admin channel.
func saveApprovers(path string, approvers []*approver) error {
	if approvers == nil {
		approvers = []*approver{}
	}
	data, err := json.MarshalIndent(approversFile{Version: 1, Approvers: approvers}, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// --- proposal / enrollment state ---

type pendingProposal struct {
	requestID string
	kind      string // "grant" | "update" | "exec" | "ssh" (phase 3.5)
	grant     *grant // provisional: issued only if oz signs this scope (or a narrowing)
	update    *updateProposal
	exec      *execGrant
	ssh       *sshGrant
	// stored requests, rebuilt at promotion so queue wait
	// consumes neither grant ttl nor signable ttl (queue.go).
	grantReq  *grantRequest
	updateReq *updateRequest
	execReq   *execRequest
	sshReq    *sshRequest
	// nonce/expiresAt exist only while signable. a queued
	// proposal carries neither (queue.go).
	nonce          []byte
	expiresAt      time.Time
	queuedAt       time.Time
	queueExpiresAt time.Time
	// intentID is set when this proposal originated as an api exec
	// intent picked up outbound from the relay (relay.go), empty for
	// inbound proposal tools. it is routing bookkeeping only: it is
	// not in the canonical bytes and confers no authority.
	intentID string
}

// canonicalBytes/Hash and summary dispatch on kind so expiry, denial,
// burn, and revoke paths treat both proposal kinds identically; the
// kind-specific verification lives in applyApprovalLocked /
// applySignedUpdateLocked and never crosses over.
func (p *pendingProposal) canonicalBytes() []byte {
	switch p.kind {
	case "update":
		return p.update.canonicalBytes()
	case "exec":
		return p.exec.canonicalBytes()
	case "ssh":
		return p.ssh.canonicalBytes()
	}
	return p.grant.canonicalBytes()
}

func (p *pendingProposal) canonicalHash() string {
	sum := sha256.Sum256(p.canonicalBytes())
	return hex.EncodeToString(sum[:])
}

func (p *pendingProposal) summary() string {
	switch p.kind {
	case "update":
		return p.update.summary()
	case "exec":
		return p.exec.summary()
	case "ssh":
		return p.ssh.summary()
	}
	return p.grant.Reason
}

func (p *pendingProposal) version() string {
	if p.kind == "update" {
		return p.update.Version
	}
	return ""
}

type proposalOutcome struct {
	requestID     string
	status        string // approved | denied | expired | refused | revoked | cancelled | coalesced | update_failed
	kind          string // grant | update | exec | ssh
	version       string // update only
	detail        string // outcome detail: refusal reason, grant id, update apply state
	denialText    string
	grantID       string
	keyName       string
	canonicalHash string
	intentID      string // api intent origin, when the proposal came from one
	at            time.Time
}

type enrollmentSession struct {
	id          string
	name        string
	code        string // normalized one-time code
	nonce       []byte
	expiresAt   time.Time
	state       string // open | test_verified
	attempts    int
	credential  []byte
	key         *coseKey
	signCount   uint32
	fingerprint string
}

type approveState struct {
	mu                sync.Mutex
	now               func() time.Time
	signables         []*pendingProposal // signable proposals across kinds, promotion order, bounded by settings.max_signable (default 64); each carries its own nonce/challenge/expiry
	queue             []*pendingProposal // fifo, settings-bounded (default 64), no nonces (queue.go)
	override          *capOverrideState  // live ssh cap override, if any
	burnedOverrideIDs map[string]time.Time
	outcome           *proposalOutcome
	outcomes          map[string]*proposalOutcome // by request_id, bounded
	cooldownUntil     time.Time
	cooldownBy        *blockedBy  // denied proposal behind cooldownUntil, for blocked_by
	denialTimes       []time.Time // signed denials inside denialLadderWindow
	proposeTimes      []time.Time
	enrollment        *enrollmentSession
	approvers         []*approver
	approversPath     string
	loadErr           error
	burnedNonces      map[string]time.Time // revoke-all nonces, freshness-pruned
	// intentOutcomes retains outcomes for api-intent proposals by
	// request_id until the relay completion is acked, so a later
	// proposal overwriting the single latest-outcome slot cannot
	// strand an intent completion. pruned to a bounded size.
	intentOutcomes map[string]*proposalOutcome
}

func newApproveState(cfg *config) *approveState {
	s := &approveState{
		now:           time.Now,
		approversPath: approversPath(cfg),
		burnedNonces:  map[string]time.Time{},
	}
	if cfg.configDir != "" {
		s.approvers, s.loadErr = loadApprovers(s.approversPath)
	}
	return s
}

// maxSignable is the signable-list bound right now
// (settings.max_signable, default 64, validated 1..256; the
// fallback covers a zero-value config that never applied
// defaults).
func (a *agent) maxSignable() int {
	if a.cfg.Settings.MaxSignable < 1 {
		return 64
	}
	return a.cfg.Settings.MaxSignable
}

// firstSignable is the earliest-promoted signable proposal, or
// nil. queue state's compat `signable` field and status with
// no request_id name this one; `signables` carries them all.
// caller holds s.mu (tests read it directly like the old
// single pending slot).
func (s *approveState) firstSignable() *pendingProposal {
	if len(s.signables) == 0 {
		return nil
	}
	return s.signables[0]
}

func (s *approveState) signableByID(requestID string) *pendingProposal {
	for _, p := range s.signables {
		if p.requestID == requestID {
			return p
		}
	}
	return nil
}

// removeSignable drops p from the signable list, freeing its
// spot. every other signable proposal is untouched: its
// nonce, challenge, and expiry stand.
func (s *approveState) removeSignable(p *pendingProposal) bool {
	for i, q := range s.signables {
		if q == p {
			s.signables = append(s.signables[:i], s.signables[i+1:]...)
			return true
		}
	}
	return false
}

// signableSSHCount counts signable ssh proposals. each one
// reserves a slot against the live ssh cap (queue.go): a
// signable ssh proposal oz may sign at any moment must not be
// over-admitted past the cap by promoting another ssh
// proposal beside it.
func (s *approveState) signableSSHCount() int {
	n := 0
	for _, p := range s.signables {
		if p.kind == "ssh" {
			n++
		}
	}
	return n
}

func (s *approveState) findApprover(credentialID string) *approver {
	for _, ap := range s.approvers {
		if ap.CredentialID == credentialID {
			return ap
		}
	}
	return nil
}

func (s *approveState) activeApprovers() int {
	n := 0
	for _, ap := range s.approvers {
		if ap.Status == "active" {
			n++
		}
	}
	return n
}

// approverCredentialIDsLocked lists active approver credential
// ids for proposal/enrollment relay payloads. credential ids
// are not secret (the approve login challenge returns its
// registry's ids the same way); naming them lets the page pass
// allowCredentials so the authenticator offers only enrolled
// approvers for signing. without it, the approve login
// passkey — same rp, server-side registry (casu-mcp
// passkeys.json), signs nothing — is offered too, and signing
// with it is refused here as unenrolled, burning the proposal
// (dec 18 2026 ssh incident). empty slice, never nil: the page
// distinguishes "no approvers enrolled" (refuse pre-ceremony
// with the enrollment path) from an old agent that omits the
// field entirely. caller holds s.mu (proposal views do).
func (s *approveState) approverCredentialIDsLocked() []string {
	ids := []string{}
	for _, ap := range s.approvers {
		if ap.Status == "active" {
			ids = append(ids, ap.CredentialID)
		}
	}
	return ids
}

// setOutcomeLocked records the latest proposal outcome and, for
// api-intent proposals, retains it by request_id until the relay
// completion lands (relay.go forgets it then).
func (s *approveState) setOutcomeLocked(o *proposalOutcome) {
	s.outcome = o
	if s.outcomes == nil {
		s.outcomes = map[string]*proposalOutcome{}
	}
	s.outcomes[o.requestID] = o
	for len(s.outcomes) > 128 {
		var oldestID string
		var oldestAt time.Time
		for id, kept := range s.outcomes {
			if oldestID == "" || kept.at.Before(oldestAt) {
				oldestID, oldestAt = id, kept.at
			}
		}
		delete(s.outcomes, oldestID)
	}
	if o.intentID == "" {
		return
	}
	if s.intentOutcomes == nil {
		s.intentOutcomes = map[string]*proposalOutcome{}
	}
	s.intentOutcomes[o.requestID] = o
	// bounded retention: completions normally ack within one relay
	// cycle; this only bounds a relay that stays down.
	for len(s.intentOutcomes) > 128 {
		var oldestID string
		var oldestAt time.Time
		for id, kept := range s.intentOutcomes {
			if oldestID == "" || kept.at.Before(oldestAt) {
				oldestID, oldestAt = id, kept.at
			}
		}
		delete(s.intentOutcomes, oldestID)
	}
}

// intentProposalOutcome returns the retained outcome for an
// api-intent request, expiring lapsed signable proposals first so a
// lapsed intent proposal reports expired without waiting for a
// status poll. nil while still pending (or unknown).
func (a *agent) intentProposalOutcome(requestID string) *proposalOutcome {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	a.promoteQueueLocked(s.now())
	if o := s.intentOutcomes[requestID]; o != nil {
		cp := *o
		return &cp
	}
	if s.outcome != nil && s.outcome.requestID == requestID && s.outcome.intentID != "" {
		cp := *s.outcome
		return &cp
	}
	return nil
}

// forgetIntentOutcome drops the retained outcome after the relay
// acks the intent completion.
func (a *agent) forgetIntentOutcome(requestID string) {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.intentOutcomes, requestID)
}

// proposalQueueFull reports whether a new proposal could not
// even queue (queue_max_queued reached; a signable proposal does not block
// queueing). intent pickup leaves intents at the api while the
// queue is full, and claims into the queue otherwise.
func (a *agent) proposalQueueFull() bool {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	a.promoteQueueLocked(s.now())
	return len(s.queue) >= a.cfg.Settings.QueueMaxQueued
}

// expireSignablesLocked records every lapsed signable
// proposal as expired, freeing each spot. expiry is a denial
// by silence: R stays untouched, no cooldown (oz never said
// no; he just was not there). promotion into the freed spots
// is promoteQueueLocked's job (queue.go).
func (a *agent) expireSignablesLocked(now time.Time) {
	s := a.approve
	kept := s.signables[:0]
	var lapsed []*pendingProposal
	for _, p := range s.signables {
		if now.Before(p.expiresAt) {
			kept = append(kept, p)
		} else {
			lapsed = append(lapsed, p)
		}
	}
	for i := len(kept); i < len(s.signables); i++ {
		s.signables[i] = nil
	}
	s.signables = kept
	for _, p := range lapsed {
		s.setOutcomeLocked(&proposalOutcome{
			requestID: p.requestID, status: "expired", kind: p.kind, version: p.version(),
			detail: "proposal expired unanswered", intentID: p.intentID,
			canonicalHash: p.canonicalHash(), at: now,
		})
		a.audit.append(auditEntry{
			Event: "proposal_expired", Caller: "local-agent", Result: "ok",
			Reason: "proposal expired unanswered: " + p.summary(),
			Args:   map[string]any{"kind": p.kind, "request_id": p.requestID, "canonical_hash": p.canonicalHash()},
		})
	}
}

func randomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	_, err := rand.Read(buf)
	return buf, err
}

func newRequestID(now time.Time) (string, error) {
	buf, err := randomBytes(6)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("req-%s-%s", now.UTC().Format("20060102-150405"), hex.EncodeToString(buf)), nil
}

// proposeGrant is the grant_propose tool: validate against hard caps,
// canonicalize with the phase 2a encoding, store as a signable-or-queued
// request, audit, announce via relay. it exposes nothing and issues
// nothing; only oz's signature over this exact scope (or a narrowing of
// it) can turn it into a grant.
// proposeGateLocked is the shared gate for grant and update
// proposals (phase 2b.2): approvers store readable, denial cooldown, proposal rate limits. the
// caller audits refusals with its kind-specific args. expire runs
// here so lapsed signables never block a fresh proposal.
func (a *agent) proposeGateLocked(now time.Time) error {
	s := a.approve
	a.promoteQueueLocked(now)
	if s.loadErr != nil {
		return fmt.Errorf("approvers store unreadable (%v); phone approval fails closed", s.loadErr)
	}
	if len(s.queue) >= a.cfg.Settings.QueueMaxQueued {
		return fmt.Errorf("proposal queue full: %d queued + %d signable across grant, update, exec, and ssh; cancel a queued proposal or wait",
			len(s.queue), len(s.signables))
	}
	if now.Before(s.cooldownUntil) {
		return fmt.Errorf("denial cooldown until %s; oz said no, ask again later",
			s.cooldownUntil.UTC().Format(time.RFC3339))
	}
	kept := s.proposeTimes[:0]
	for _, t := range s.proposeTimes {
		if now.Sub(t) < proposalRateWindow {
			kept = append(kept, t)
		}
	}
	s.proposeTimes = kept
	if len(s.proposeTimes) >= proposalRateMax {
		return fmt.Errorf("proposal rate limit: %d proposals in the last hour", proposalRateMax)
	}
	if n := len(s.proposeTimes); n > 0 && now.Sub(s.proposeTimes[n-1]) < proposalMinGap {
		return fmt.Errorf("proposal rate limit: wait %s between proposals", proposalMinGap)
	}
	return nil
}

func (a *agent) proposeGrant(req grantRequest) (map[string]any, error) {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	refuse := func(err error) (map[string]any, error) {
		a.audit.append(auditEntry{
			Event: "proposal_refused", Caller: a.cfg.TokenID, Result: "refused",
			Reason: err.Error(),
			Args:   map[string]any{"kind": "grant", "verbs": strings.Join(req.Verbs, ""), "paths": strings.Join(req.Paths, ",")},
		})
		return nil, err
	}
	if err := a.proposeGateLocked(now); err != nil {
		return refuse(err)
	}
	g, err := a.caps.validateAndBuild(req, "oz-phone-passkey", now)
	if err != nil {
		return refuse(fmt.Errorf("proposal refused by hard caps: %w", err))
	}
	requestID, err := newRequestID(now)
	if err != nil {
		return refuse(err)
	}
	reqCopy := req
	p := &pendingProposal{
		requestID: requestID, kind: "grant", grant: g, grantReq: &reqCopy,
	}
	if err := a.audit.append(auditEntry{
		Event: "proposal_created", Caller: a.cfg.TokenID, Result: "ok",
		Reason: g.Reason,
		Args: map[string]any{
			"kind": "grant", "request_id": requestID, "canonical_hash": g.canonicalHash(),
			"verbs": strings.Join(g.Verbs, ""), "paths": strings.Join(g.Paths, ","),
		},
	}); err != nil {
		return nil, errors.New("audit log unwritable; proposal refused (fail closed)")
	}
	view, err := a.enqueueLocked(p, now)
	if err != nil {
		return refuse(err)
	}
	s.proposeTimes = append(s.proposeTimes, now)
	return view, nil
}

// proposalViewLocked is what grant_propose returns and the relay payload
// carries: everything the approval page needs to render the exact scope
// and compute the challenge, nothing that can mint approval by itself.
func (a *agent) proposalViewLocked(p *pendingProposal) map[string]any {
	var view map[string]any
	switch p.kind {
	case "update":
		view = a.updateProposalViewLocked(p)
	case "exec":
		view = a.execProposalViewLocked(p)
	case "ssh":
		view = a.sshProposalViewLocked(p)
	default:
		view = a.grantProposalViewLocked(p)
	}
	// queue state rides every signable payload (phase 3.6): the
	// approve page queue view renders live ssh grants, queued
	// proposals with position + blocked reason, and the cap
	// (with override expiry) from these three fields.
	now := a.approve.now()
	view["title"] = p.title()
	view["signable"] = true
	view["queue"] = a.queueStateLocked(now)
	return view
}

func (a *agent) grantProposalViewLocked(p *pendingProposal) map[string]any {
	canonical := p.grant.canonicalBytes()
	return map[string]any{
		"status":             "pending",
		"kind":               "grant",
		"request_id":         p.requestID,
		"node_id":            a.cfg.NodeName,
		"proposal":           p.grant,
		"canonical_bytes":    string(canonical),
		"canonical_hash":     p.grant.canonicalHash(),
		"nonce_b64url":       b64urlEncode(p.nonce),
		"challenge_b64url":   b64urlEncode(challengeFor(canonical, p.nonce, a.cfg.NodeName)),
		"expires_at":         p.expiresAt.UTC().Format(time.RFC3339),
		"approval_url":       approvalOrigin + "/?request=" + p.requestID,
		"rp_id":              approvalRPID,
		"origin":             approvalOrigin,
		"path_normalization": pathNormalization(),
		// active approvers only: page allowCredentials, so the
		// approve login passkey is never offered for signing.
		"approver_credential_ids": a.approve.approverCredentialIDsLocked(),
	}
}

// proposalStatus is the grant_status tool: unified across grant and
// update proposals (phase 2b.2; the name is kept). update outcomes
// that survive the restart they cause (applied / rolled_back) are
// answered from the marker files in updates/ when memory has no
// outcome for the request id.
func (a *agent) proposalStatus(requestID string) map[string]any {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	a.promoteQueueLocked(now)
	queueState := func(out map[string]any) map[string]any {
		out["queue"] = a.queueStateLocked(now)
		return out
	}
	// any signable proposal by id; no id names the first
	// signable (compat), else the queue head / latest outcome
	// below.
	signable := s.firstSignable()
	if requestID != "" {
		signable = s.signableByID(requestID)
	}
	if signable != nil {
		out := map[string]any{
			"status":         "pending",
			"signable":       true,
			"kind":           signable.kind,
			"request_id":     signable.requestID,
			"title":          signable.title(),
			"canonical_hash": signable.canonicalHash(),
			"expires_at":     signable.expiresAt.UTC().Format(time.RFC3339),
			"approval_url":   approvalOrigin + "/?request=" + signable.requestID,
		}
		if signable.kind == "update" {
			out["version"] = signable.update.Version
			out["current_version"] = signable.update.CurrentVersion
			out["rollback"] = signable.update.Rollback
		}
		if signable.kind == "exec" {
			out["grant_id"] = signable.exec.ID
			out["cwd"] = signable.exec.Cwd
			out["grant_expires_at"] = signable.exec.ExpiresAt.UTC().Format(time.RFC3339)
		}
		if signable.kind == "ssh" {
			out["grant_id"] = signable.ssh.ID
			out["cwd"] = signable.ssh.Cwd
			out["user"] = signable.ssh.User
			out["fingerprint"] = signable.ssh.fingerprint()
			out["grant_expires_at"] = signable.ssh.ExpiresAt.UTC().Format(time.RFC3339)
		}
		if signable.intentID != "" {
			out["intent_id"] = signable.intentID
			out["source"] = "api-intent"
		}
		return queueState(out)
	}
	for i, q := range s.queue {
		if requestID == "" || requestID == q.requestID {
			return queueState(a.queuedViewLocked(q, now))
		}
		_ = i
	}
	outcome := s.outcome
	if requestID != "" {
		outcome = s.outcomes[requestID]
	}
	if outcome != nil && (requestID == "" || requestID == outcome.requestID) {
		out := map[string]any{
			"status":         outcome.status,
			"kind":           outcome.kind,
			"request_id":     outcome.requestID,
			"canonical_hash": outcome.canonicalHash,
			"at":             outcome.at.UTC().Format(time.RFC3339),
		}
		if outcome.version != "" {
			out["version"] = outcome.version
		}
		if outcome.detail != "" {
			out["detail"] = outcome.detail
		}
		if outcome.denialText != "" {
			out["denial_text"] = outcome.denialText
		}
		if outcome.grantID != "" {
			out["grant_id"] = outcome.grantID
		}
		if outcome.keyName != "" {
			out["key_name"] = outcome.keyName
		}
		if outcome.intentID != "" {
			out["intent_id"] = outcome.intentID
			out["source"] = "api-intent"
		}
		// an approved update that has since swapped and restarted is
		// answered by the markers even if this process still holds
		// the pre-swap outcome (it cannot after a real swap; the
		// marker check also covers the helper finishing first).
		if outcome.kind == "update" && outcome.status == "approved" {
			if m := a.updateMarkerStatus(outcome.requestID); m != nil {
				for k, v := range m {
					out[k] = v
				}
			}
		}
		return queueState(out)
	}
	if requestID != "" {
		if m := a.updateMarkerStatus(requestID); m != nil {
			return queueState(m)
		}
	}
	return queueState(map[string]any{"status": "unknown", "request_id": requestID})
}

// --- signed messages ---

// signedMessage is the envelope that travels over the untrusted relay
// (or the local admin channel as a paste fallback). kind selects the
// ceremony; only approval, denial, revoke_all, and enrollment (inside a
// locally opened session) are ever accepted. signed enroll/widen/extend
// outside those shapes refuse by name.
type signedMessage struct {
	Kind          string          `json:"kind"`
	RequestID     string          `json:"request_id,omitempty"`
	Proposal      *grant          `json:"proposal,omitempty"`     // approval: the signed scope
	Update        *updateProposal `json:"update,omitempty"`       // update: the signed release
	Exec          *execGrant      `json:"exec,omitempty"`         // exec approval: the signed allowlist
	SSH           *sshGrant       `json:"ssh,omitempty"`          // ssh approval: the signed full-shell scope (phase 3.5)
	CapOverride   *capOverride    `json:"cap_override,omitempty"` // cap_override: the signed override object (phase 3.6)
	DenialText    string          `json:"denial_text,omitempty"`  // denial: oz's optional text
	IssuedAt      string          `json:"issued_at,omitempty"`    // revoke_all / proposal_cancel
	Nonce         string          `json:"nonce,omitempty"`        // revoke_all / cap_override / proposal_cancel, base64url 128-bit
	NodeID        string          `json:"node_id,omitempty"`      // revoke_all / proposal_cancel / enrollment echo
	EnrollmentID  string          `json:"enrollment_id,omitempty"`
	Code          string          `json:"code,omitempty"` // enrollment one-time code
	Attestation   *attestation    `json:"attestation,omitempty"`
	TestAssertion *assertion      `json:"test_assertion,omitempty"`
	Assertion     *assertion      `json:"assertion,omitempty"`
}

// processSignedMessage verifies and applies one signed message. source
// is "relay" or "admin", recorded in audit; trust does not depend on it.
func (a *agent) processSignedMessage(msg signedMessage, source string) (map[string]any, error) {
	switch msg.Kind {
	case "approval", "denial":
		return a.processProposalAnswer(msg, source)
	case "cap_override":
		return a.processCapOverride(msg, source)
	case "proposal_cancel":
		return a.processSignedCancel(msg, source)
	case "revoke_all":
		return a.processSignedRevokeAll(msg, source)
	case "enrollment":
		return a.processEnrollment(msg, source)
	case "enroll", "widen", "extend", "issue":
		a.audit.append(auditEntry{
			Event: "approval_refused", Caller: "phone-unverified", Result: "refused",
			Reason: fmt.Sprintf("signed %q via phone refused: the phone can approve a pending proposal, approve a pending update, deny either, or revoke all; it can never enroll, widen, extend, or issue", msg.Kind),
			Args:   map[string]any{"source": source, "kind": msg.Kind},
		})
		return nil, fmt.Errorf("signed %q via phone refused", msg.Kind)
	default:
		a.audit.append(auditEntry{
			Event: "approval_refused", Caller: "phone-unverified", Result: "refused",
			Reason: fmt.Sprintf("unknown signed message kind %q", msg.Kind),
			Args:   map[string]any{"source": source, "kind": msg.Kind},
		})
		return nil, fmt.Errorf("unknown signed message kind %q", msg.Kind)
	}
}

// lookupApproverLocked resolves an assertion's credential to an active
// enrolled key, refusing unenrolled and revoked keys by name.
func (s *approveState) lookupApproverLocked(credentialID string) (*approver, error) {
	if s.loadErr != nil {
		return nil, fmt.Errorf("approvers store unreadable (%v); failing closed", s.loadErr)
	}
	ap := s.findApprover(credentialID)
	if ap == nil {
		// name the registry and the enroll path: the dec 18
		// 2026 ssh refusal was an approve login passkey (casu-mcp
		// passkeys.json, saved through the approve page) signing
		// a proposal — right refusal, useless message.
		return nil, errors.New("assertion from an unenrolled key refused: " +
			"this credential is not a local-agent approver (not in " +
			"approvers.json on the laptop). an approve login passkey " +
			"(server-side registry, deck cards) cannot sign " +
			"proposals. enroll this authenticator as an approver: " +
			"run `local-agent approve enroll --name <name>` in an " +
			"elevated window on the laptop, enter the one-time code " +
			"at approve.casuconsulto.click, confirm the fingerprint " +
			"in the cli, then re-propose")
	}
	if ap.Status != "active" {
		return nil, fmt.Errorf("assertion from revoked approver key %q refused: "+
			"re-enroll it with `local-agent approve enroll --name <name>` "+
			"in an elevated window on the laptop, then re-propose", ap.Name)
	}
	return ap, nil
}

// checkSignCountLocked is clone detection: platform passkeys often
// report 0 forever (accepted), but a nonzero counter that fails to
// advance means a cloned authenticator and refuses.
func (a *agent) checkSignCountLocked(ap *approver, count uint32) error {
	if count != 0 && ap.SignCount != 0 && count <= ap.SignCount {
		return fmt.Errorf("sign count %d did not advance past %d for key %q; possible cloned authenticator, refused", count, ap.SignCount, ap.Name)
	}
	if count > ap.SignCount {
		ap.SignCount = count
		if err := saveApprovers(a.approve.approversPath, a.approve.approvers); err != nil {
			a.audit.append(auditEntry{
				Event: "approvers_save_failed", Caller: "local-agent", Result: "error",
				Reason: "sign count for " + ap.Name + " not persisted: " + err.Error(),
			})
		}
	}
	return nil
}

// processProposalAnswer wraps the answer ceremony: whatever the
// verdict, resolving one signable proposal frees its spot and
// promotes fifo into it (subject to denial cooldown / ssh cap
// reservation) before the lock drops, so signing moves that
// proposal signable -> live grant and its spot is reusable
// while the grant runs (oz Dec 24 + Dec 30, 2026); other
// signable proposals remain signable with their own nonces.
// a cap override is untouched by resolution: it lives until
// its signed expiry or revoke-all (queue.go).
func (a *agent) processProposalAnswer(msg signedMessage, source string) (map[string]any, error) {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	result, err := a.processProposalAnswerLocked(msg, source)
	now := s.now()
	a.promoteQueueLocked(now)
	if result != nil {
		result["queue"] = a.queueStateLocked(now)
	}
	return result, err
}

func (a *agent) processProposalAnswerLocked(msg signedMessage, source string) (map[string]any, error) {
	s := a.approve
	now := s.now()
	a.promoteQueueLocked(now)
	refuseUnburned := func(err error) (map[string]any, error) {
		a.audit.append(auditEntry{
			Event: "approval_refused", Caller: "phone-unverified", Result: "refused",
			Reason: err.Error(),
			Args:   map[string]any{"source": source, "kind": msg.Kind, "request_id": msg.RequestID},
		})
		return nil, err
	}
	p := s.signableByID(msg.RequestID)
	if p == nil {
		// replay after burn, answer to an expired/queued/unknown
		// request, or noise: no signable proposal carries that
		// request_id, so there is no nonce to spend and no other
		// signable proposal's nonce burns for it.
		return refuseUnburned(fmt.Errorf("no signable proposal %q; assertion refused without burning any signable nonce (replayed, expired, queued, or unsolicited)", msg.RequestID))
	}
	// addressed to a signable request: that proposal leaves the
	// signable list now (its spot frees whatever the verdict)
	// and its nonce burns whatever happens next — approve,
	// deny, or garbage (spec section 4). other signable
	// proposals stay, nonces intact.
	s.removeSignable(p)
	burn := func(status string, err error) (map[string]any, error) {
		s.setOutcomeLocked(&proposalOutcome{
			requestID: p.requestID, status: status, kind: p.kind, version: p.version(),
			detail: err.Error(), intentID: p.intentID,
			canonicalHash: p.canonicalHash(), at: now,
		})
		a.audit.append(auditEntry{
			Event: "approval_refused", Caller: "phone-unverified", Result: "refused",
			Reason: err.Error() + " (nonce burned)",
			Args: map[string]any{
				"source": source, "kind": msg.Kind, "pending_kind": p.kind, "request_id": p.requestID,
				"canonical_hash": p.canonicalHash(),
			},
		})
		return nil, err
	}
	if msg.Assertion == nil {
		return burn("refused", errors.New("signed message carries no assertion"))
	}
	ap, err := s.lookupApproverLocked(msg.Assertion.CredentialID)
	if err != nil {
		return burn("refused", err)
	}
	// kind confusion is impossible. the wire shape is symmetric
	// (slice 2 page contract): kind "approval" carrying a proposal
	// object answers a grant proposal; carrying an update object
	// answers an update proposal; carrying an exec object answers
	// an exec proposal (phase 3). the canonical action inside the
	// signed bytes ("update" / "exec") is the authority, the field
	// is its echo. denial answers any kind (it only narrows) and
	// carries no approval object. a crossed or ambiguous answer
	// burns the nonce like any other garbage addressed to the
	// request, and issues/downloads/runs nothing.
	switch msg.Kind {
	case "denial":
		if msg.Proposal != nil || msg.Update != nil || msg.Exec != nil || msg.SSH != nil || msg.CapOverride != nil {
			return burn("refused", errors.New("denial also carries an approval object; ambiguous kinds refuse"))
		}
		return a.applyDenialLocked(msg, p, ap, source, now, burn)
	case "approval":
		objects := 0
		for _, present := range []bool{msg.Proposal != nil, msg.Update != nil, msg.Exec != nil, msg.SSH != nil, msg.CapOverride != nil} {
			if present {
				objects++
			}
		}
		switch {
		case objects > 1:
			return burn("refused", errors.New("approval carries more than one of grant proposal / update / exec / ssh objects; ambiguous kinds refuse"))
		case msg.SSH != nil:
			if p.kind != "ssh" {
				return burn("refused", fmt.Errorf("signed ssh approval cannot answer a %s proposal; nothing issued, no key authorized", p.kind))
			}
			return a.applySignedSSHLocked(msg, p, ap, source, now, burn)
		case msg.Exec != nil:
			if p.kind != "exec" {
				return burn("refused", fmt.Errorf("signed exec approval cannot answer a %s proposal; nothing issued, nothing started", p.kind))
			}
			return a.applySignedExecLocked(msg, p, ap, source, now, burn)
		case msg.Update != nil:
			if p.kind != "update" {
				return burn("refused", fmt.Errorf("signed update approval cannot answer a %s proposal; nothing issued, nothing started", p.kind))
			}
			return a.applySignedUpdateLocked(msg, p, ap, source, now, burn)
		case msg.Proposal != nil:
			if p.kind != "grant" {
				return burn("refused", fmt.Errorf("signed grant approval cannot answer a %s proposal; nothing issued, nothing started", p.kind))
			}
			return a.applyApprovalLocked(msg, p, ap, source, now, burn)
		default:
			return burn("refused", errors.New("approval carries no grant proposal, update, exec, or ssh object"))
		}
	}
	return burn("refused", fmt.Errorf("unknown proposal answer kind %q", msg.Kind))
}

func (a *agent) applyDenialLocked(msg signedMessage, p *pendingProposal, ap *approver, source string, now time.Time, burn func(string, error) (map[string]any, error)) (map[string]any, error) {
	s := a.approve
	text := strings.TrimSpace(msg.DenialText)
	if len(text) > 512 {
		return burn("refused", errors.New("denial text too long (max 512)"))
	}
	if strings.ContainsAny(text, "\u2028\u2029") {
		return burn("refused", errors.New("denial text contains U+2028/U+2029, which canonical encoding cannot represent identically across agent and approval page"))
	}
	canonical := denialCanonicalBytes(p.requestID, a.cfg.NodeName, text)
	challenge := challengeFor(canonical, p.nonce, a.cfg.NodeName)
	count, err := verifyAssertion(ap.Key, *msg.Assertion, challenge)
	if err != nil {
		return burn("refused", fmt.Errorf("denial signature refused: %w", err))
	}
	if err := a.checkSignCountLocked(ap, count); err != nil {
		return burn("refused", err)
	}
	s.setOutcomeLocked(&proposalOutcome{
		requestID: p.requestID, status: "denied", kind: p.kind, version: p.version(), denialText: text,
		detail: "denied by oz", intentID: p.intentID,
		keyName: ap.Name, canonicalHash: p.canonicalHash(), at: now,
	})
	// ladder: count this signed denial against the rolling window.
	kept := s.denialTimes[:0]
	for _, t := range s.denialTimes {
		if now.Sub(t) < denialLadderWindow {
			kept = append(kept, t)
		}
	}
	s.denialTimes = append(kept, now)
	cooldown := denialCooldownFor(len(s.denialTimes))
	s.cooldownUntil = now.Add(cooldown)
	s.cooldownBy = proposalBlocker(p, s.cooldownUntil)
	a.audit.append(auditEntry{
		Event: "proposal_denied", Caller: "oz-phone-passkey", Result: "ok",
		Reason: "oz denied proposal: " + p.summary(),
		Args: map[string]any{
			"source": source, "kind": p.kind, "request_id": p.requestID, "key_name": ap.Name,
			"canonical_hash": p.canonicalHash(), "assertion_hash": assertionHash(*msg.Assertion),
			"denial_text": text, "cooldown_until": s.cooldownUntil.UTC().Format(time.RFC3339),
			"cooldown_seconds": int64(cooldown.Seconds()), "denials_in_window": len(s.denialTimes),
		},
	})
	return map[string]any{
		"status": "denied", "kind": p.kind, "request_id": p.requestID, "denial_text": text, "key_name": ap.Name,
		"cooldown_until": s.cooldownUntil.UTC().Format(time.RFC3339), "cooldown_seconds": int64(cooldown.Seconds()),
	}, nil
}

// subsetViolations reports every way signed scope exceeds the pending
// proposal. narrowing is the only edit the phone may make; identity
// fields (id, issued_by, issued_at, reason) must match exactly, so the
// reason oz read is the reason that lands in the audit.
func subsetViolations(signed, pending *grant, now time.Time) []string {
	var out []string
	if signed.ID != pending.ID {
		out = append(out, "grant id differs from pending proposal")
	}
	if signed.IssuedBy != "oz-phone-passkey" {
		out = append(out, fmt.Sprintf("issued_by %q is not oz-phone-passkey", signed.IssuedBy))
	}
	if !signed.IssuedAt.UTC().Truncate(time.Second).Equal(pending.IssuedAt.UTC().Truncate(time.Second)) {
		out = append(out, "issued_at differs from pending proposal")
	}
	if signed.Reason != pending.Reason {
		out = append(out, "reason differs from pending proposal")
	}
	if signed.ExpiresAt.After(pending.ExpiresAt) {
		out = append(out, "expires_at extends past pending proposal (ttl widening)")
	}
	if !signed.ExpiresAt.After(now) {
		out = append(out, "signed scope already expired")
	}
	for _, v := range signed.Verbs {
		if !pending.hasVerb(v) {
			out = append(out, fmt.Sprintf("verb %s not in pending proposal", v))
		}
	}
	if len(signed.Verbs) == 0 {
		out = append(out, "signed scope names no verbs")
	}
	// tools: pending with no tool narrowing means every tool of its
	// verbs; a signed narrowing may name any subset of those. pending
	// with narrowing bounds the signed set to a subset of it.
	for _, t := range signed.Tools {
		if !pending.coversTool(t) {
			out = append(out, fmt.Sprintf("tool %s not covered by pending proposal", t))
		}
	}
	if len(pending.Tools) > 0 && len(signed.Tools) == 0 {
		out = append(out, "signed scope drops the pending tool narrowing (widening)")
	}
	if len(signed.Paths) == 0 {
		out = append(out, "signed scope names no paths")
	}
	for _, path := range signed.Paths {
		inside := false
		for _, root := range pending.Paths {
			if within(root, path) {
				inside = true
			}
		}
		if !inside {
			out = append(out, fmt.Sprintf("path %q is outside the pending path scopes", path))
		}
	}
	for _, rp := range signed.RecursivePaths {
		found := false
		for _, root := range pending.RecursivePaths {
			if normalizeForCompare(root) == normalizeForCompare(rp) {
				found = true
			}
		}
		if !found {
			out = append(out, fmt.Sprintf("recursive path %q not in pending proposal", rp))
		}
	}
	if signed.HardDelete && !pending.HardDelete {
		out = append(out, "hard_delete turned on (widening)")
	}
	if pending.Backups && !signed.Backups {
		out = append(out, "backups turned off (widening: file_write would keep no backup)")
	}
	if signed.Headful || len(signed.URLs) > 0 {
		out = append(out, "urls/headful scope is not issuable in this phase")
	}
	return out
}

func (a *agent) applyApprovalLocked(msg signedMessage, p *pendingProposal, ap *approver, source string, now time.Time, burn func(string, error) (map[string]any, error)) (map[string]any, error) {
	s := a.approve
	if msg.Proposal == nil {
		return burn("refused", errors.New("approval carries no signed proposal scope"))
	}
	if msg.Update != nil || msg.Exec != nil || msg.SSH != nil || msg.CapOverride != nil {
		return burn("refused", errors.New("grant approval also carries an update/exec/ssh object; ambiguous kinds refuse"))
	}
	signed := msg.Proposal
	if violations := subsetViolations(signed, p.grant, now); len(violations) > 0 {
		return burn("refused", fmt.Errorf("signed scope is not a narrowing of the pending proposal: %s", strings.Join(violations, "; ")))
	}
	// hard caps bind the signature: re-validate the signed scope from
	// scratch. this also resolves junctions in narrowed paths; the
	// validated grant is what issues, and it must still sit inside the
	// pending scopes after resolution.
	ttl := signed.ExpiresAt.Sub(signed.IssuedAt)
	backups := signed.Backups
	req := grantRequest{
		Verbs: signed.Verbs, Paths: signed.Paths, Tools: signed.Tools,
		HardDelete: signed.HardDelete, Backups: &backups,
		RecursivePaths: signed.RecursivePaths,
		TTLSeconds:     int64(ttl.Seconds()), Reason: signed.Reason,
	}
	validated, err := a.caps.validateAndBuild(req, "oz-phone-passkey", p.grant.IssuedAt)
	if err != nil {
		return burn("refused", fmt.Errorf("signed scope refused by hard caps: %w", err))
	}
	validated.ID = p.grant.ID
	if violations := subsetViolations(validated, p.grant, now); len(violations) > 0 {
		return burn("refused", fmt.Errorf("validated scope escapes the pending proposal after path resolution: %s", strings.Join(violations, "; ")))
	}
	// the signature binds the canonical bytes of the scope as signed;
	// any byte changed after signing (verb, path, ttl, reason, node via
	// the challenge) fails here.
	canonical := signed.canonicalBytes()
	challenge := challengeFor(canonical, p.nonce, a.cfg.NodeName)
	count, err := verifyAssertion(ap.Key, *msg.Assertion, challenge)
	if err != nil {
		return burn("refused", fmt.Errorf("approval signature refused: %w", err))
	}
	if err := a.checkSignCountLocked(ap, count); err != nil {
		return burn("refused", err)
	}
	a.auditExpired(a.grants.issue(validated))
	if err := a.audit.append(auditEntry{
		Event: "grant_issued", GrantID: validated.ID, Caller: "oz-phone-passkey",
		Result: "ok", Reason: validated.Reason,
		Args: map[string]any{
			"source": source, "request_id": p.requestID, "key_name": ap.Name,
			"canonical_hash": validated.canonicalHash(), "signed_canonical_hash": fmt.Sprintf("%x", sha256.Sum256(canonical)),
			"assertion_hash": assertionHash(*msg.Assertion),
			"verbs":          strings.Join(validated.Verbs, ""), "paths": strings.Join(validated.Paths, ","),
			"expires_at": validated.ExpiresAt.UTC().Format(time.RFC3339), "hard_delete": validated.HardDelete,
		},
	}); err != nil {
		a.grants.revoke(validated.ID)
		return burn("refused", errors.New("audit log unwritable; grant refused (fail closed)"))
	}
	// a successful approval resets the denial ladder: oz saying yes is
	// the clearest signal the earlier noes are not a pattern to punish.
	s.denialTimes = nil
	s.cooldownUntil = time.Time{}
	s.setOutcomeLocked(&proposalOutcome{
		requestID: p.requestID, status: "approved", kind: "grant", grantID: validated.ID,
		detail: "grant issued " + validated.ID, intentID: p.intentID,
		keyName: ap.Name, canonicalHash: validated.canonicalHash(), at: now,
	})
	return map[string]any{
		"status": "approved", "kind": "grant", "request_id": p.requestID,
		"grant_id": validated.ID, "key_name": ap.Name,
		"canonical_hash": validated.canonicalHash(),
		"expires_at":     validated.ExpiresAt.UTC().Format(time.RFC3339),
	}, nil
}

// processSignedRevokeAll accepts the one signed phone message that only
// narrows: kill every live grant and the pending request. freshness
// window + burned-nonce set bound replay; a replayed revoke inside its
// window still only narrows, and after the window it refuses.
func (a *agent) processSignedRevokeAll(msg signedMessage, source string) (map[string]any, error) {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	refuse := func(err error) (map[string]any, error) {
		a.audit.append(auditEntry{
			Event: "approval_refused", Caller: "phone-unverified", Result: "refused",
			Reason: "signed revoke-all refused: " + err.Error(),
			Args:   map[string]any{"source": source, "kind": msg.Kind},
		})
		return nil, err
	}
	if msg.NodeID != a.cfg.NodeName {
		return refuse(fmt.Errorf("revoke-all for node %q, this node is %q", msg.NodeID, a.cfg.NodeName))
	}
	issuedAt, err := time.Parse(time.RFC3339, msg.IssuedAt)
	if err != nil {
		return refuse(fmt.Errorf("revoke-all issued_at %q does not parse", msg.IssuedAt))
	}
	if issuedAt.Before(now.Add(-revokeFreshness)) || issuedAt.After(now.Add(revokeFreshness)) {
		return refuse(fmt.Errorf("revoke-all issued_at %s outside the %s freshness window", msg.IssuedAt, revokeFreshness))
	}
	nonce, err := b64urlDecode(msg.Nonce)
	if err != nil || len(nonce) != 16 {
		return refuse(errors.New("revoke-all nonce must be base64url 128-bit"))
	}
	for k, at := range s.burnedNonces {
		if now.Sub(at) > 2*revokeFreshness {
			delete(s.burnedNonces, k)
		}
	}
	if _, burned := s.burnedNonces[msg.Nonce]; burned {
		return refuse(errors.New("revoke-all nonce already burned (replay)"))
	}
	if msg.Assertion == nil {
		return refuse(errors.New("revoke-all carries no assertion"))
	}
	ap, err := s.lookupApproverLocked(msg.Assertion.CredentialID)
	if err != nil {
		return refuse(err)
	}
	canonical := revokeCanonicalBytes(a.cfg.NodeName, issuedAt)
	challenge := challengeFor(canonical, nonce, a.cfg.NodeName)
	count, err := verifyAssertion(ap.Key, *msg.Assertion, challenge)
	if err != nil {
		return refuse(fmt.Errorf("revoke-all signature refused: %w", err))
	}
	if err := a.checkSignCountLocked(ap, count); err != nil {
		return refuse(err)
	}
	s.burnedNonces[msg.Nonce] = now
	revoked, expired := a.grants.revokeAll()
	a.auditExpired(expired)
	ids := []string{}
	for _, g := range revoked {
		ids = append(ids, g.ID)
	}
	// phase 3: revoke-all also revokes every exec grant and kills
	// every running exec job; a revoke that left a training run
	// alive would not be a revoke.
	execRevoked, execExpired := a.exec.revokeAll()
	a.auditExecExpired(execExpired)
	execIDs := []string{}
	for _, g := range execRevoked {
		execIDs = append(execIDs, g.ID)
	}
	killedJobs := a.killAllExecJobs("revoke_all", "oz-phone-passkey")
	// phase 3.5/3.6: revoke-all ends every live ssh grant
	// bluntly (key lines removed, all sshd sessions killed,
	// audit names that scope), cancels the signable proposal
	// and the whole queue, and ends any cap override.
	sshRevokedIDs := a.endAllSSHGrants("revoked", "oz-phone-passkey", "signed revoke-all from phone (blunt: all sshd sessions)")
	sshRevokedID := strings.Join(sshRevokedIDs, ",")
	cancelledIDs := a.cancelAllProposalsLocked("oz-phone-passkey", "proposal cancelled by signed revoke-all", now)
	cancelled := strings.Join(cancelledIDs, ",")
	a.audit.append(auditEntry{
		Event: "grant_revoke_all", Caller: "oz-phone-passkey", Result: "ok",
		Reason: "signed revoke-all from phone",
		Args: map[string]any{
			"source": source, "key_name": ap.Name, "revoked": strings.Join(ids, ","),
			"revoked_exec": strings.Join(execIDs, ","), "killed_exec_jobs": strings.Join(killedJobs, ","),
			"revoked_ssh":       sshRevokedID,
			"cancelled_request": cancelled, "assertion_hash": assertionHash(*msg.Assertion),
		},
	})
	return map[string]any{"status": "revoked_all", "revoked": ids, "revoked_exec": execIDs, "killed_exec_jobs": killedJobs, "revoked_ssh": sshRevokedID, "revoked_ssh_ids": sshRevokedIDs, "cancelled_request": cancelled, "cancelled_requests": cancelledIDs, "key_name": ap.Name, "queue": a.queueStateLocked(now)}, nil
}

// --- enrollment ceremony ---

const enrollCodeAlphabet = "abcdefghjkmnpqrstuvwxyz23456789" // 31 chars, no lookalikes

func newEnrollCode() (string, error) {
	buf, err := randomBytes(10)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for i, c := range buf {
		if i == 5 {
			b.WriteByte('-')
		}
		b.WriteByte(enrollCodeAlphabet[int(c)%len(enrollCodeAlphabet)])
	}
	return b.String(), nil
}

func normalizeEnrollCode(code string) string {
	code = strings.ToLower(strings.TrimSpace(code))
	code = strings.ReplaceAll(code, "-", "")
	code = strings.ReplaceAll(code, " ", "")
	return code
}

func enrollCodeHash(normalized string) string {
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

// enrollmentInfo is what the local cli sees over the admin channel. the
// code appears here and nowhere else agent-side: the relay payload
// carries only its hash (for page lookup), never the code.
type enrollmentInfo struct {
	EnrollmentID string `json:"enrollment_id"`
	Name         string `json:"name"`
	Code         string `json:"code,omitempty"`
	State        string `json:"state"`
	ExpiresAt    string `json:"expires_at"`
	Fingerprint  string `json:"fingerprint,omitempty"`
	ApprovalURL  string `json:"approval_url"`
}

// startEnrollment opens the local ceremony. called only from the admin
// channel (elevated local cli): enrollment is a trust-root act at the
// machine, never remote.
func (a *agent) startEnrollment(name string) (*enrollmentInfo, error) {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return nil, errors.New("approver name required (max 64 chars)")
	}
	if s.loadErr != nil {
		return nil, fmt.Errorf("approvers store unreadable (%v); failing closed", s.loadErr)
	}
	for _, ap := range s.approvers {
		if ap.Name == name && ap.Status == "active" {
			return nil, fmt.Errorf("approver %q is already enrolled and active; revoke it first to re-enroll", name)
		}
	}
	if s.enrollment != nil && now.Before(s.enrollment.expiresAt) {
		return nil, fmt.Errorf("enrollment %s for %q is already open until %s", s.enrollment.id, s.enrollment.name, s.enrollment.expiresAt.UTC().Format(time.RFC3339))
	}
	code, err := newEnrollCode()
	if err != nil {
		return nil, err
	}
	nonce, err := randomBytes(16)
	if err != nil {
		return nil, err
	}
	idBuf, err := randomBytes(6)
	if err != nil {
		return nil, err
	}
	s.enrollment = &enrollmentSession{
		id: "enroll-" + hex.EncodeToString(idBuf), name: name,
		code: normalizeEnrollCode(code), nonce: nonce,
		expiresAt: now.Add(enrollmentExpiry), state: "open",
	}
	if err := a.audit.append(auditEntry{
		Event: "enroll_started", Caller: "oz-local-cli", Result: "ok",
		Reason: "enrollment ceremony opened for approver " + name,
		Args:   map[string]any{"enrollment_id": s.enrollment.id, "name": name, "expires_at": s.enrollment.expiresAt.UTC().Format(time.RFC3339)},
	}); err != nil {
		s.enrollment = nil
		return nil, errors.New("audit log unwritable; enrollment refused (fail closed)")
	}
	a.kickRelay()
	return &enrollmentInfo{
		EnrollmentID: s.enrollment.id, Name: name, Code: code, State: "open",
		ExpiresAt:   s.enrollment.expiresAt.UTC().Format(time.RFC3339),
		ApprovalURL: approvalOrigin + "/?enroll=" + s.enrollment.id,
	}, nil
}

func (a *agent) enrollmentStatus() *enrollmentInfo {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enrollment == nil {
		return &enrollmentInfo{State: "none"}
	}
	e := s.enrollment
	state := e.state
	if s.now().After(e.expiresAt) && state == "open" {
		state = "expired"
	}
	return &enrollmentInfo{
		EnrollmentID: e.id, Name: e.name, State: state,
		ExpiresAt: e.expiresAt.UTC().Format(time.RFC3339), Fingerprint: e.fingerprint,
		ApprovalURL: approvalOrigin + "/?enroll=" + e.id,
	}
}

func (a *agent) cancelEnrollment() {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enrollment != nil {
		a.audit.append(auditEntry{
			Event: "enroll_cancelled", Caller: "oz-local-cli", Result: "ok",
			Reason: "enrollment ceremony cancelled for " + s.enrollment.name,
			Args:   map[string]any{"enrollment_id": s.enrollment.id},
		})
		s.enrollment = nil
	}
}

// processEnrollment handles the phone's enrollment submission: one-time
// code + attestation + test assertion. all three must verify before the
// session reaches test_verified, and even then the key cannot approve
// until oz confirms the fingerprint locally (confirmEnrollment). the
// relay sees the code in this submission, which is exactly why local
// confirmation exists: a relay that raced its own key in produces a
// fingerprint oz does not recognize, and his own submission then fails
// on the burned code, loudly.
func (a *agent) processEnrollment(msg signedMessage, source string) (map[string]any, error) {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	refuse := func(err error) (map[string]any, error) {
		a.audit.append(auditEntry{
			Event: "enroll_refused", Caller: "phone-unverified", Result: "refused",
			Reason: err.Error(),
			Args:   map[string]any{"source": source, "enrollment_id": msg.EnrollmentID},
		})
		return nil, err
	}
	e := s.enrollment
	if e == nil || e.state != "open" {
		return refuse(errors.New("no open enrollment session; enrollment submission refused"))
	}
	if msg.EnrollmentID != e.id {
		return refuse(fmt.Errorf("enrollment submission for %q does not match open session %q", msg.EnrollmentID, e.id))
	}
	if now.After(e.expiresAt) {
		s.enrollment = nil
		return refuse(errors.New("enrollment session expired; start a new ceremony locally"))
	}
	if subtle.ConstantTimeCompare([]byte(normalizeEnrollCode(msg.Code)), []byte(e.code)) != 1 {
		e.attempts++
		if e.attempts >= enrollMaxAttempts {
			s.enrollment = nil
			return refuse(errors.New("enrollment code wrong too many times; session burned, start a new ceremony locally"))
		}
		return refuse(errors.New("enrollment code wrong"))
	}
	if msg.Attestation == nil || msg.TestAssertion == nil {
		return refuse(errors.New("enrollment submission needs attestation and test_assertion"))
	}
	attestChallenge := challengeFor(enrollCanonicalBytes("enroll", e.id, a.cfg.NodeName), e.nonce, a.cfg.NodeName)
	credID, key, _, err := verifyAttestation(*msg.Attestation, attestChallenge)
	if err != nil {
		return refuse(fmt.Errorf("enrollment attestation refused: %w", err))
	}
	if msg.TestAssertion.CredentialID != b64urlEncode(credID) {
		return refuse(errors.New("test assertion credential does not match attested credential"))
	}
	if existing := s.findApprover(b64urlEncode(credID)); existing != nil && existing.Status == "active" {
		return refuse(fmt.Errorf("credential already enrolled as %q", existing.Name))
	}
	testChallenge := challengeFor(enrollCanonicalBytes("enroll_test", e.id, a.cfg.NodeName), e.nonce, a.cfg.NodeName)
	count, err := verifyAssertion(key, *msg.TestAssertion, testChallenge)
	if err != nil {
		return refuse(fmt.Errorf("enrollment test signature refused: %w", err))
	}
	e.state = "test_verified"
	e.credential, e.key, e.signCount = credID, key, count
	probe := &approver{CredentialID: b64urlEncode(credID), Key: key}
	e.fingerprint = probe.fingerprint()
	a.audit.append(auditEntry{
		Event: "enroll_test_verified", Caller: "oz-phone-passkey", Result: "ok",
		Reason: "enrollment attestation + test signature verified for " + e.name + "; awaiting local fingerprint confirmation",
		Args: map[string]any{
			"source": source, "enrollment_id": e.id, "name": e.name,
			"fingerprint": e.fingerprint, "alg": key.Alg,
		},
	})
	return map[string]any{
		"status": "test_verified", "enrollment_id": e.id,
		"fingerprint": e.fingerprint,
		"next":        "confirm the fingerprint in the local cli to activate this key",
	}, nil
}

// confirmEnrollment is the local half of the ceremony: oz saw the
// fingerprint in the elevated cli and confirmed it is his phone. only
// now does the key enter approvers.json as active.
func (a *agent) confirmEnrollment() (*approver, error) {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.enrollment
	if e == nil || e.state != "test_verified" {
		return nil, errors.New("no test-verified enrollment awaiting confirmation")
	}
	ap := &approver{
		Name: e.name, CredentialID: b64urlEncode(e.credential), Key: e.key,
		SignCount: e.signCount, EnrolledAt: s.now().UTC().Format(time.RFC3339),
		Status: "active",
	}
	// replace a revoked entry of the same name; refuse a live duplicate
	// credential under another name (checked at submission, recheck here).
	next := []*approver{}
	for _, existing := range s.approvers {
		if existing.Name == ap.Name && existing.Status == "revoked" {
			continue
		}
		if existing.CredentialID == ap.CredentialID && existing.Status == "active" {
			return nil, fmt.Errorf("credential already enrolled as %q", existing.Name)
		}
		next = append(next, existing)
	}
	next = append(next, ap)
	sort.Slice(next, func(i, j int) bool { return next[i].Name < next[j].Name })
	if err := saveApprovers(s.approversPath, next); err != nil {
		return nil, fmt.Errorf("write approvers.json: %w", err)
	}
	s.approvers = next
	s.enrollment = nil
	a.audit.append(auditEntry{
		Event: "approver_enrolled", Caller: "oz-local-cli", Result: "ok",
		Reason: "approver key enrolled and locally confirmed: " + ap.Name,
		Args:   map[string]any{"name": ap.Name, "fingerprint": ap.fingerprint(), "alg": ap.Key.Alg},
	})
	return ap, nil
}

// revokeApprover is local and immediate (admin channel only).
func (a *agent) revokeApprover(name string) error {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ap := range s.approvers {
		if ap.Name == name && ap.Status == "active" {
			ap.Status = "revoked"
			if err := saveApprovers(s.approversPath, s.approvers); err != nil {
				ap.Status = "active"
				return fmt.Errorf("write approvers.json: %w", err)
			}
			a.audit.append(auditEntry{
				Event: "approver_revoked", Caller: "oz-local-cli", Result: "ok",
				Reason: "approver key revoked locally: " + name,
				Args:   map[string]any{"name": name, "fingerprint": ap.fingerprint()},
			})
			return nil
		}
	}
	return fmt.Errorf("no active approver %q", name)
}

type approverSummary struct {
	Name         string `json:"name"`
	CredentialID string `json:"credential_id"`
	Alg          int64  `json:"alg"`
	Status       string `json:"status"`
	EnrolledAt   string `json:"enrolled_at"`
	Fingerprint  string `json:"fingerprint"`
}

func (a *agent) listApprovers() []approverSummary {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []approverSummary{}
	for _, ap := range s.approvers {
		out = append(out, approverSummary{
			Name: ap.Name, CredentialID: ap.CredentialID, Alg: ap.Key.Alg,
			Status: ap.Status, EnrolledAt: ap.EnrolledAt, Fingerprint: ap.fingerprint(),
		})
	}
	return out
}

// enrollmentRelayPayload is what the agent posts to the relay while a
// ceremony is open: challenges and ceremony parameters for the page,
// code hash only (lookup), never the code.
func (a *agent) enrollmentRelayPayload() map[string]any {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	return a.enrollmentRelayPayloadLocked()
}

// enrollmentRelayPayloadLocked is enrollmentRelayPayload with the
// approve lock already held (relay work snapshot).
func (a *agent) enrollmentRelayPayloadLocked() map[string]any {
	e := a.approve.enrollment
	if e == nil || e.state != "open" {
		return nil
	}
	userID := sha256.Sum256([]byte("local-agent:" + a.cfg.NodeName))
	return map[string]any{
		"enrollment_id":           e.id,
		"node_id":                 a.cfg.NodeName,
		"key_name":                e.name,
		"code_hash":               enrollCodeHash(e.code),
		"attest_challenge_b64url": b64urlEncode(challengeFor(enrollCanonicalBytes("enroll", e.id, a.cfg.NodeName), e.nonce, a.cfg.NodeName)),
		"test_challenge_b64url":   b64urlEncode(challengeFor(enrollCanonicalBytes("enroll_test", e.id, a.cfg.NodeName), e.nonce, a.cfg.NodeName)),
		"rp_id":                   approvalRPID,
		"origin":                  approvalOrigin,
		// page excludeCredentials: never re-create an enrolled
		// approver credential during a new ceremony.
		"approver_credential_ids": a.approve.approverCredentialIDsLocked(),
		"user_id_b64url":          b64urlEncode(userID[:16]),
		"user_name":               "oz@" + a.cfg.NodeName,
		"expires_at":              e.expiresAt.UTC().Format(time.RFC3339),
	}
}
