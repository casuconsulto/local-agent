package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// relay client (spec section 4, phase 2b slice 1): the untrusted mailbox
// between the agent and oz's phone. the agent polls OUTBOUND only, and
// only while a proposal is pending or an enrollment ceremony is open —
// no ambient polling, no inbound listener, nothing for the relay (or
// anyone who compromises it) to reach into. a one-shot cycle also runs
// on grant_propose/grant_status calls, which is how a signed revoke-all
// is picked up when nothing is pending; between those moments a revoke
// waits at the relay, which fails closed (grants still expire on their
// own clocks).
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
//	all bodies json, agent caps responses at 64KiB, 5s timeout, no
//	redirects followed.
//
//	POST   {base}/local-agent/relay/v1/proposals
//	       body: proposal view (kind grant|update|exec, request_id,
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
//	       request_id. the agent re-POSTs the pending proposal (and any
//	       open enrollment) on EVERY poll cycle (phase 2b.1): the relay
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
	interval time.Duration

	mu        sync.Mutex
	running   bool
	lastCycle time.Time
	lastErr   string
	cycleMu   sync.Mutex
}

func newRelayClient(a *agent) *relayClient {
	if a.cfg.RelayKey == "" || a.cfg.RelayBaseURL == "" {
		return nil
	}
	return &relayClient{
		agent: a, base: strings.TrimRight(a.cfg.RelayBaseURL, "/"), key: a.cfg.RelayKey,
		interval: 2 * time.Second,
		http: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return errors.New("relay redirect refused")
			},
		},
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
		if !r.agent.relayNeedsPolling() {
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
		time.Sleep(r.interval)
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

// relayNeedsPolling reports whether a proposal is pending or an
// enrollment ceremony is open. this is the entire polling condition.
func (a *agent) relayNeedsPolling() bool {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.pending != nil && now.Before(s.pending.expiresAt) {
		return true
	}
	if s.enrollment != nil && s.enrollment.state == "open" && now.Before(s.enrollment.expiresAt) {
		return true
	}
	return false
}

type relayWork struct {
	proposalPayload   map[string]any
	proposalID        string
	enrollmentPayload map[string]any
	enrollmentID      string
}

// snapshotRelayWork captures what this cycle must (re-)post and poll.
// payloads are rebuilt every cycle on purpose (phase 2b.1): re-posting
// the pending proposal / open enrollment each cycle is what heals a
// relay restart that dropped its in-memory mailbox mid-flight. the
// payload is a few hundred bytes every poll interval, only while
// something is pending — cheaper than a stranded proposal.
func (a *agent) snapshotRelayWork() relayWork {
	s := a.approve
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	a.expirePendingLocked(now)
	var w relayWork
	if s.pending != nil {
		w.proposalID = s.pending.requestID
		w.proposalPayload = a.proposalViewLocked(s.pending)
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
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, data, nil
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
	work := a.snapshotRelayWork()
	var firstErr error
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if work.proposalPayload != nil {
		// re-post every cycle: idempotent, answer-preserving relay-side;
		// heals a relay restart that dropped the mailbox (phase 2b.1).
		status, _, err := r.do(http.MethodPost, relayPathPrefix+"/proposals", work.proposalPayload)
		if err != nil {
			note(fmt.Errorf("post proposal: %w", err))
		} else if status/100 != 2 {
			note(fmt.Errorf("post proposal: relay http %d", status))
		}
	}
	if work.proposalID != "" {
		path := relayPathPrefix + "/proposals/" + url.PathEscape(work.proposalID) + "/response"
		status, data, err := r.do(http.MethodGet, path, nil)
		switch {
		case err != nil:
			note(fmt.Errorf("get proposal response: %w", err))
		case status == http.StatusNotFound:
			// no answer yet; the normal case
		case status/100 != 2:
			note(fmt.Errorf("get proposal response: relay http %d", status))
		default:
			var msg signedMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				a.audit.append(auditEntry{
					Event: "approval_refused", Caller: "phone-unverified", Result: "refused",
					Reason: "relay proposal response is not a signed message: " + err.Error(),
					Args:   map[string]any{"source": "relay", "request_id": work.proposalID},
				})
			} else {
				if msg.RequestID == "" {
					msg.RequestID = work.proposalID
				}
				// verification inside; refusal is a normal outcome
				// here, already audited by processSignedMessage.
				a.processSignedMessage(msg, "relay")
			}
			r.do(http.MethodDelete, path, nil) // ack, best effort
		}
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
	// revocations ride along on any cycle: pending/enrollment polling
	// and caller-driven propose/status cycles. never ambient.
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
	r.noteError(firstErr)
}
