package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// api exec intent pickup tests: the fake relay implements the
// intents contract (list/claim/complete) plus the proposal mailbox
// the claimed proposal is announced through. authenticator is
// generated keys; nothing touches a real phone, api, or laptop.

type intentFakeRelay struct {
	mu          sync.Mutex
	intents     []map[string]any
	claims      map[string][]map[string]any
	completions map[string][]map[string]any
	proposals   map[string]map[string]any
	responses   map[string]signedMessage
	// rawResponses serve unsigned mailbox bodies verbatim
	// (coalesced notices), checked before signed responses.
	rawResponses   map[string]json.RawMessage
	authHeaders    []string
	intentGets     int
	claimStatus    int // forced http status for claim; 0 = behave
	completeStatus int
}

func newIntentFakeRelay() *intentFakeRelay {
	return &intentFakeRelay{
		claims:       map[string][]map[string]any{},
		completions:  map[string][]map[string]any{},
		proposals:    map[string]map[string]any{},
		responses:    map[string]signedMessage{},
		rawResponses: map[string]json.RawMessage{},
	}
}

func (f *intentFakeRelay) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.authHeaders = append(f.authHeaders, r.Header.Get("Authorization"))
		path := strings.TrimPrefix(r.URL.Path, relayPathPrefix)
		parts := strings.Split(strings.Trim(path, "/"), "/")
		switch {
		case r.Method == http.MethodGet && path == "/intents":
			f.intentGets++
			json.NewEncoder(w).Encode(map[string]any{"intents": f.intents})
		case r.Method == http.MethodPost && len(parts) == 3 && parts[0] == "intents" && parts[2] == "claim":
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			f.claims[parts[1]] = append(f.claims[parts[1]], body)
			if f.claimStatus != 0 {
				w.WriteHeader(f.claimStatus)
				return
			}
			for _, intent := range f.intents {
				if intent["intent_id"] == parts[1] {
					intent["status"] = "claimed"
				}
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && len(parts) == 3 && parts[0] == "intents" && parts[2] == "complete":
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			f.completions[parts[1]] = append(f.completions[parts[1]], body)
			if f.completeStatus != 0 {
				w.WriteHeader(f.completeStatus)
				return
			}
			for _, intent := range f.intents {
				if intent["intent_id"] == parts[1] {
					intent["status"] = body["status"]
				}
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && path == "/proposals":
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			f.proposals[body["request_id"].(string)] = body
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && len(parts) == 3 && parts[0] == "proposals" && parts[2] == "response":
			if raw, ok := f.rawResponses[parts[1]]; ok {
				w.Write(raw)
			} else if msg, ok := f.responses[parts[1]]; ok {
				json.NewEncoder(w).Encode(msg)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		case r.Method == http.MethodDelete && len(parts) == 3 && parts[0] == "proposals":
			delete(f.responses, parts[1])
			delete(f.rawResponses, parts[1])
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && path == "/revocations":
			json.NewEncoder(w).Encode(map[string]any{"revocations": []any{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func (f *intentFakeRelay) addIntent(intent map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.intents = append(f.intents, intent)
}

func (f *intentFakeRelay) claimAttempts(intentID string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any{}, f.claims[intentID]...)
}

func (f *intentFakeRelay) completionAttempts(intentID string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any{}, f.completions[intentID]...)
}

func (f *intentFakeRelay) gets() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.intentGets
}

func intentPayload(id string, req execRequest, created, expires time.Time) map[string]any {
	data, _ := json.Marshal(req)
	var request map[string]any
	json.Unmarshal(data, &request)
	return map[string]any{
		"intent_id":  id,
		"kind":       "exec",
		"request":    request,
		"created_at": created.UTC().Format(time.RFC3339),
		"expires_at": expires.UTC().Format(time.RFC3339),
		"status":     "queued",
	}
}

// newIntentRig enrolls a key before attaching the relay, then
// drives cycles by hand: fast interval parked at an hour, intent
// interval 0 so every manual cycle reads the queue.
func newIntentRig(t *testing.T, fake *intentFakeRelay) (*testRig, string, *testAuthenticator) {
	t.Helper()
	rig, script := execRig(t)
	pythonProgramPath = pythonProgram(t)
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")
	srv := httptest.NewServer(fake.handler())
	t.Cleanup(srv.Close)
	rig.agent.cfg.RelayBaseURL = srv.URL
	rig.agent.cfg.RelayKey = "relay_testkey"
	rig.agent.relay = newRelayClient(rig.agent)
	rig.agent.relay.interval = time.Hour
	rig.agent.relay.intentInterval = 0
	return rig, script, auth
}

func driveIntentCycles(t *testing.T, rig *testRig, what string, cond func() bool) {
	t.Helper()
	waitFor(t, what, func() bool {
		rig.agent.relay.cycle()
		return cond()
	})
}

func countAuditEvent(entries []auditEntry, event string) int {
	n := 0
	for _, e := range entries {
		if e.Event == event {
			n++
		}
	}
	return n
}

func TestRelayIntentClaimApproveCompleteNoAutoRun(t *testing.T) {
	fake := newIntentFakeRelay()
	rig, script, auth := newIntentRig(t, fake)
	now := time.Now()
	intent := intentPayload("intent-approve", probeRequest(rig, script), now, now.Add(10*time.Minute))
	intent["run"] = []any{map[string]any{"entry": 0, "args": map[string]any{"mode": "fast"}}}
	fake.addIntent(intent)

	driveIntentCycles(t, rig, "intent claimed", func() bool {
		return len(fake.claimAttempts("intent-approve")) >= 1
	})
	claims := fake.claimAttempts("intent-approve")
	claim := claims[len(claims)-1]
	requestID, _ := claim["request_id"].(string)
	if requestID == "" || claim["approval_url"] != approvalOrigin+"/?request="+requestID ||
		claim["proposal_expires_at"] == "" {
		t.Fatalf("claim body: %v", claim)
	}
	// signable claim carries no queue position/wait: zero
	// values wedged relay claims at 400 (oz dec 24).
	if _, ok := claim["queue_position"]; ok {
		t.Fatalf("signable claim queue_position present: %v", claim)
	}
	if _, ok := claim["queue_expires_at"]; ok {
		t.Fatalf("signable claim queue_expires_at present: %v", claim)
	}
	pending := rig.agent.approve.firstSignable()
	if pending == nil || pending.requestID != requestID || pending.intentID != "intent-approve" {
		t.Fatalf("pending after claim: %+v", pending)
	}
	if st := rig.agent.proposalStatus(requestID); st["status"] != "pending" ||
		st["intent_id"] != "intent-approve" || st["source"] != "api-intent" {
		t.Fatalf("proposal status: %v", st)
	}
	fake.mu.Lock()
	posted := fake.proposals[requestID]
	fake.mu.Unlock()
	if posted == nil || posted["intent_id"] != "intent-approve" || posted["kind"] != "exec" {
		t.Fatalf("proposal payload at relay: %v", posted)
	}
	if grants, _ := rig.agent.exec.list(); len(grants) != 0 {
		t.Fatal("intent pickup issued an exec grant before approval")
	}
	if names := rig.toolNames(t); names["exec_start"] {
		t.Fatal("intent pickup exposed exec_start before approval")
	}

	signed := cloneExecGrant(pending.exec)
	fake.mu.Lock()
	fake.responses[requestID] = execMessage(t, rig, auth, signed)
	fake.mu.Unlock()
	driveIntentCycles(t, rig, "intent completed approved", func() bool {
		return len(fake.completionAttempts("intent-approve")) >= 1
	})
	completions := fake.completionAttempts("intent-approve")
	done := completions[len(completions)-1]
	if done["status"] != "approved" {
		t.Fatalf("completion: %v", done)
	}
	detail, _ := done["detail"].(string)
	if !strings.Contains(detail, signed.ID) || !strings.Contains(detail, "run plan present but not auto-run") {
		t.Fatalf("approved detail does not name grant / run-plan refusal: %q", detail)
	}
	if grants, _ := rig.agent.exec.list(); len(grants) != 1 {
		t.Fatalf("exec grants after approval: %d", len(grants))
	}
	if rig.agent.exec.runningJobs() != 0 {
		t.Fatal("run plan auto-ran a job after approval")
	}
	if rig.agent.relay.trackedIntent("intent-approve") != nil {
		t.Fatal("tracker retained after completion ack")
	}
	fake.mu.Lock()
	for _, h := range fake.authHeaders {
		if h != "Bearer relay_testkey" {
			t.Fatalf("relay request without relay key: %q", h)
		}
	}
	fake.mu.Unlock()
	if !hasAuditEvent(auditEvents(t, rig), "intent_claimed") ||
		!hasAuditEvent(auditEvents(t, rig), "intent_completed") {
		t.Fatal("intent claim/completion not audited")
	}
}

func TestRelayIntentFIFOInvalidPendingDenialCooldown(t *testing.T) {
	fake := newIntentFakeRelay()
	rig, script, auth := newIntentRig(t, fake)
	cur := time.Now().Truncate(time.Second)
	rig.agent.approve.now = func() time.Time { return cur }

	invalid := probeRequest(rig, script)
	invalid.Cwd = rig.outside
	invalid.Reason = "invalid cwd"
	second := probeRequest(rig, script)
	second.Reason = "second"
	third := probeRequest(rig, script)
	third.Reason = "third"
	fake.addIntent(intentPayload("intent-invalid", invalid, cur, cur.Add(15*time.Minute)))
	fake.addIntent(intentPayload("intent-second", second, cur.Add(time.Second), cur.Add(15*time.Minute)))
	fake.addIntent(intentPayload("intent-third", third, cur.Add(2*time.Second), cur.Add(15*time.Minute)))

	driveIntentCycles(t, rig, "invalid refused and second claimed", func() bool {
		return len(fake.completionAttempts("intent-invalid")) >= 1 &&
			len(fake.claimAttempts("intent-second")) >= 1
	})
	if got := fake.completionAttempts("intent-invalid")[0]; got["status"] != "refused" ||
		!strings.Contains(got["detail"].(string), "exec cwd") {
		t.Fatalf("invalid completion: %v", got)
	}
	if len(fake.claimAttempts("intent-invalid")) != 0 {
		t.Fatal("invalid intent was claimed")
	}
	if len(fake.claimAttempts("intent-third")) != 0 {
		t.Fatal("third intent claimed while second pending (fifo / rate-limit deferral broken; rig pins max_signable=1)")
	}

	// another cycle while second is pending leaves third queued and
	// does not re-claim second.
	gets := fake.gets()
	driveIntentCycles(t, rig, "cycle while pending", func() bool { return fake.gets() >= gets+2 })
	if len(fake.claimAttempts("intent-third")) != 0 {
		t.Fatal("third claimed while a proposal was pending")
	}
	if n := len(fake.claimAttempts("intent-second")); n != 1 {
		t.Fatalf("second claim attempts = %d, want 1", n)
	}

	// signed denial completes second; the denial cooldown then
	// defers third (left queued, not refused).
	pending := rig.agent.approve.firstSignable()
	fake.mu.Lock()
	fake.responses[pending.requestID] = denialMessage(t, rig, auth, "not tonight")
	fake.mu.Unlock()
	driveIntentCycles(t, rig, "second completed denied", func() bool {
		return len(fake.completionAttempts("intent-second")) >= 1
	})
	if got := fake.completionAttempts("intent-second")[0]; got["status"] != "denied" ||
		!strings.Contains(got["detail"].(string), "not tonight") {
		t.Fatalf("denial completion: %v", got)
	}
	gets = fake.gets()
	driveIntentCycles(t, rig, "cycle inside denial cooldown", func() bool { return fake.gets() >= gets+2 })
	if len(fake.claimAttempts("intent-third")) != 0 {
		t.Fatal("third claimed inside denial cooldown")
	}
	if len(fake.completionAttempts("intent-third")) != 0 {
		t.Fatal("third refused instead of left queued during cooldown")
	}
	if !hasAuditEvent(auditEvents(t, rig), "intent_pickup_deferred") {
		t.Fatal("cooldown deferral not audited")
	}

	cur = cur.Add(61 * time.Second)
	driveIntentCycles(t, rig, "third claimed after cooldown", func() bool {
		return len(fake.claimAttempts("intent-third")) >= 1
	})
	if rig.agent.approve.firstSignable() == nil || rig.agent.approve.firstSignable().intentID != "intent-third" {
		t.Fatalf("pending after cooldown: %+v", rig.agent.approve.firstSignable())
	}
}

func TestRelayIntentQueuedAndProposalExpiry(t *testing.T) {
	fake := newIntentFakeRelay()
	rig, script, _ := newIntentRig(t, fake)
	cur := time.Now().Truncate(time.Second)
	rig.agent.approve.now = func() time.Time { return cur }

	fake.addIntent(intentPayload("intent-stale", probeRequest(rig, script),
		cur.Add(-10*time.Minute), cur.Add(-time.Minute)))
	fake.addIntent(intentPayload("intent-live", probeRequest(rig, script),
		cur, cur.Add(15*time.Minute)))
	driveIntentCycles(t, rig, "stale expired and live claimed", func() bool {
		return len(fake.completionAttempts("intent-stale")) >= 1 &&
			len(fake.claimAttempts("intent-live")) >= 1
	})
	if got := fake.completionAttempts("intent-stale")[0]; got["status"] != "expired" {
		t.Fatalf("stale completion: %v", got)
	}
	if len(fake.claimAttempts("intent-stale")) != 0 {
		t.Fatal("expired queued intent was claimed")
	}

	cur = cur.Add(proposalExpiry + time.Second)
	driveIntentCycles(t, rig, "live completed expired", func() bool {
		return len(fake.completionAttempts("intent-live")) >= 1
	})
	if got := fake.completionAttempts("intent-live")[0]; got["status"] != "expired" {
		t.Fatalf("proposal expiry completion: %v", got)
	}
	if rig.agent.approve.firstSignable() != nil {
		t.Fatal("pending proposal survived expiry")
	}
	// no duplicate completion on later cycles: tracker is gone and
	// the relay now lists the intent as expired (terminal).
	gets := fake.gets()
	driveIntentCycles(t, rig, "cycle after expiry completion", func() bool { return fake.gets() >= gets+2 })
	if n := len(fake.completionAttempts("intent-live")); n != 1 {
		t.Fatalf("live completion attempts = %d, want 1", n)
	}
}

func TestRelayIntentRefusalCompletion(t *testing.T) {
	fake := newIntentFakeRelay()
	rig, script, _ := newIntentRig(t, fake)
	stranger := newTestAuthenticator(t, coseAlgES256)
	now := time.Now()
	fake.addIntent(intentPayload("intent-forged", probeRequest(rig, script), now, now.Add(10*time.Minute)))
	driveIntentCycles(t, rig, "intent claimed", func() bool {
		return len(fake.claimAttempts("intent-forged")) >= 1
	})
	pending := rig.agent.approve.firstSignable()
	fake.mu.Lock()
	fake.responses[pending.requestID] = denialMessage(t, rig, stranger, "fake no")
	fake.mu.Unlock()
	driveIntentCycles(t, rig, "intent completed refused", func() bool {
		return len(fake.completionAttempts("intent-forged")) >= 1
	})
	got := fake.completionAttempts("intent-forged")[0]
	if got["status"] != "refused" || !strings.Contains(got["detail"].(string), "unenrolled") {
		t.Fatalf("refusal completion: %v", got)
	}
	if grants, _ := rig.agent.exec.list(); len(grants) != 0 {
		t.Fatal("forged answer issued an exec grant")
	}
}

func TestRelayIntentClaimAndCompleteRetry(t *testing.T) {
	fake := newIntentFakeRelay()
	rig, script, auth := newIntentRig(t, fake)
	now := time.Now()
	fake.claimStatus = 500
	fake.addIntent(intentPayload("intent-retry", probeRequest(rig, script), now, now.Add(10*time.Minute)))
	driveIntentCycles(t, rig, "claim attempted against 500", func() bool {
		return len(fake.claimAttempts("intent-retry")) >= 1 && rig.agent.approve.firstSignable() != nil
	})
	requestID := rig.agent.approve.firstSignable().requestID
	if tr := rig.agent.relay.trackedIntent("intent-retry"); tr == nil || !tr.claimPending {
		t.Fatalf("tracker after failed claim: %+v", tr)
	}
	fake.mu.Lock()
	fake.claimStatus = 0
	fake.mu.Unlock()
	driveIntentCycles(t, rig, "claim retry landed", func() bool {
		tr := rig.agent.relay.trackedIntent("intent-retry")
		return tr != nil && !tr.claimPending
	})
	for _, claim := range fake.claimAttempts("intent-retry") {
		if claim["request_id"] != requestID {
			t.Fatalf("claim retry changed request_id: %v, want %s", claim, requestID)
		}
	}
	if n := countAuditEvent(auditEvents(t, rig), "proposal_created"); n != 1 {
		t.Fatalf("proposal_created audits = %d, want exactly 1 (no duplicate proposal)", n)
	}

	fake.mu.Lock()
	fake.completeStatus = 500
	fake.responses[requestID] = denialMessage(t, rig, auth, "no")
	fake.mu.Unlock()
	driveIntentCycles(t, rig, "completion attempted against 500", func() bool {
		return len(fake.completionAttempts("intent-retry")) >= 1
	})
	if tr := rig.agent.relay.trackedIntent("intent-retry"); tr == nil || !tr.completionPending {
		t.Fatalf("tracker after failed completion: %+v", tr)
	}
	fake.mu.Lock()
	fake.completeStatus = 0
	fake.mu.Unlock()
	driveIntentCycles(t, rig, "completion retry landed", func() bool {
		return rig.agent.relay.trackedIntent("intent-retry") == nil
	})
	for _, done := range fake.completionAttempts("intent-retry") {
		if done["status"] != "denied" {
			t.Fatalf("completion retry changed status: %v", done)
		}
	}
}

func TestRelayIntentPendingInboundLeavesQueued(t *testing.T) {
	fake := newIntentFakeRelay()
	rig, script, _ := newIntentRig(t, fake)
	cur := time.Now().Truncate(time.Second)
	rig.agent.approve.now = func() time.Time { return cur }
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "inbound first"})
	// intent pickup window must outlive the 15-minute proposal
	// expiry the clock jumps past below (default intent ttl is 60m)
	fake.addIntent(intentPayload("intent-waiting", probeRequest(rig, script), cur, cur.Add(60*time.Minute)))
	gets := fake.gets()
	driveIntentCycles(t, rig, "cycles while inbound pending", func() bool { return fake.gets() >= gets+2 })
	if len(fake.claimAttempts("intent-waiting")) != 0 {
		t.Fatal("intent claimed while an inbound proposal was pending")
	}
	cur = cur.Add(proposalExpiry + time.Second)
	driveIntentCycles(t, rig, "intent claimed after inbound expiry", func() bool {
		return len(fake.claimAttempts("intent-waiting")) >= 1
	})
}

func TestRelayIntentAmbientPickupAndConfig(t *testing.T) {
	cfg := &config{}
	cfg.applyDefaults()
	if cfg.RelayIntentPollSeconds != 15 {
		t.Fatalf("default relay_intent_poll_seconds = %d, want 15", cfg.RelayIntentPollSeconds)
	}
	if err := cfg.validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
	cfg.RelayIntentPollSeconds = -1
	if err := cfg.validate(); err == nil {
		t.Fatal("negative relay_intent_poll_seconds accepted")
	}
	cfg.RelayIntentPollSeconds = 3601
	if err := cfg.validate(); err == nil {
		t.Fatal("oversized relay_intent_poll_seconds accepted")
	}

	// unconfigured relay: ambient start is a no-op.
	bare := newTestRig(t)
	if bare.agent.relay != nil {
		t.Fatal("bare rig unexpectedly has a relay")
	}
	bare.agent.startRelayAmbient()()

	fake := newIntentFakeRelay()
	rig, script, _ := newIntentRig(t, fake)
	rig.agent.relay.intentInterval = 10 * time.Millisecond
	now := time.Now()
	fake.addIntent(intentPayload("intent-ambient", probeRequest(rig, script), now, now.Add(10*time.Minute)))
	stop := rig.agent.startRelayAmbient()
	waitFor(t, "ambient pickup claimed intent", func() bool {
		return len(fake.claimAttempts("intent-ambient")) >= 1
	})
	stop()
	stop() // idempotent
}

func TestParseRelayIntentsShapes(t *testing.T) {
	envelope := []byte(`{"intents":[
		{"intent_id":"b","kind":"exec","request":{},"created_at":"2026-12-17T10:00:02Z","expires_at":"2026-12-17T10:10:00Z","status":"queued"},
		{"intent_id":"a","kind":"exec","request":{},"created_at":"2026-12-17T10:00:01Z","expires_at":"2026-12-17T10:10:00Z","status":"queued"}
	]}`)
	intents, err := parseRelayIntents(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 2 || intents[0].IntentID != "a" || intents[1].IntentID != "b" {
		t.Fatalf("fifo order: %+v", intents)
	}
	bare := []byte(`[{"intent_id":"x","kind":"exec","request":{},"created_at":"2026-12-17T10:00:01Z","expires_at":"2026-12-17T10:10:00Z","status":"queued"}]`)
	if intents, err = parseRelayIntents(bare); err != nil || len(intents) != 1 {
		t.Fatalf("bare array: %v %v", intents, err)
	}
	if _, err = parseRelayIntents([]byte(`{"nope":[]}`)); err == nil {
		t.Fatal("payload without intents array accepted")
	}
	badTime := []byte(`{"intents":[{"intent_id":"x","kind":"exec","request":{},"created_at":"soon","expires_at":"2026-12-17T10:10:00Z","status":"queued"}]}`)
	intents, err = parseRelayIntents(badTime)
	if err != nil || len(intents) != 1 || intents[0].timesErr == nil {
		t.Fatalf("bad timestamp not carried: %v %v", intents, err)
	}

	// run inside request: detected + stripped, strict parse of the rest.
	req, runPresent, err := parseIntentRequest(json.RawMessage(
		`{"entries":[],"cwd":"/tmp","reason":"x","run":[{"entry":0}]}`))
	if err != nil || !runPresent || req.Reason != "x" {
		t.Fatalf("run-in-request parse: %+v run=%v err=%v", req, runPresent, err)
	}
	if _, _, err = parseIntentRequest(json.RawMessage(
		`{"entries":[],"cwd":"/tmp","reason":"x","surprise":true}`)); err == nil {
		t.Fatal("unknown request field accepted")
	}
}

// multisignable intent pickup (oz Dec 30, 2026): multiple
// intents claim into the signable list (the proposal rate
// limit still paces presentation, so cycles reset it here),
// every signable proposal is posted to the relay, and
// signing one leaves the others signable.
func TestRelayIntentClaimMultipleSignable(t *testing.T) {
	fake := newIntentFakeRelay()
	rig, script, auth := newIntentRig(t, fake)
	rig.agent.cfg.Settings.MaxSignable = 4
	now := time.Now()
	ids := []string{"intent-multi-1", "intent-multi-2", "intent-multi-3"}
	for i, id := range ids {
		req := probeRequest(rig, script)
		req.Reason = id
		fake.addIntent(intentPayload(id, req, now.Add(time.Duration(i)*time.Second), now.Add(15*time.Minute)))
	}
	for range ids {
		resetProposalRate(rig)
		rig.agent.relay.cycle()
	}
	requestIDs := map[string]string{}
	for _, id := range ids {
		claims := fake.claimAttempts(id)
		if len(claims) != 1 {
			t.Fatalf("%s claim attempts = %d, want 1", id, len(claims))
		}
		if claims[0]["status"] != "pending" {
			t.Fatalf("%s claim status: %v", id, claims[0])
		}
		requestIDs[id], _ = claims[0]["request_id"].(string)
		if rig.agent.approve.signableByID(requestIDs[id]) == nil {
			t.Fatalf("%s not signable after claim", id)
		}
	}
	if got := len(rig.agent.approve.signables); got != 3 {
		t.Fatalf("signables = %d, want 3", got)
	}
	fake.mu.Lock()
	for _, id := range ids {
		if fake.proposals[requestIDs[id]] == nil {
			t.Fatalf("%s proposal not posted to relay", id)
		}
	}
	fake.mu.Unlock()

	// sign the middle one through its mailbox; the other two
	// remain signable and only the middle intent completes.
	middle := rig.agent.approve.signableByID(requestIDs["intent-multi-2"])
	signed := cloneExecGrant(middle.exec)
	fake.mu.Lock()
	fake.responses[middle.requestID] = execMessage(t, rig, auth, signed)
	fake.mu.Unlock()
	rig.agent.relay.cycle()
	if got := fake.completionAttempts("intent-multi-2"); len(got) != 1 || got[0]["status"] != "approved" {
		t.Fatalf("middle completion: %v", got)
	}
	for _, id := range []string{"intent-multi-1", "intent-multi-3"} {
		if rig.agent.approve.signableByID(requestIDs[id]) == nil {
			t.Fatalf("%s disturbed by signing the middle intent", id)
		}
		if len(fake.completionAttempts(id)) != 0 {
			t.Fatalf("%s completed without an answer", id)
		}
	}
}
