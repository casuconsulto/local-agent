package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const version = "0.6.6-phase39-multisignable"

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// rateLimiter is a simple token bucket. the agent binds loopback and is
// reached through tailscale serve, so all callers share one source address;
// a global bucket is the honest shape.
type rateLimiter struct {
	mu       sync.Mutex
	tokens   float64
	capacity float64
	refill   float64 // tokens per second
	last     time.Time
}

func newRateLimiter(perMinute int) *rateLimiter {
	capacity := float64(perMinute) / 4
	if capacity < 10 {
		capacity = 10
	}
	return &rateLimiter{
		tokens: capacity, capacity: capacity,
		refill: float64(perMinute) / 60, last: time.Now(),
	}
}

func (r *rateLimiter) allow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	r.tokens += now.Sub(r.last).Seconds() * r.refill
	if r.tokens > r.capacity {
		r.tokens = r.capacity
	}
	r.last = now
	if r.tokens < 1 {
		return false
	}
	r.tokens--
	return true
}

type server struct {
	agent   *agent
	limiter *rateLimiter
	sem     chan struct{}
}

func newServer(a *agent) *server {
	return &server{
		agent:   a,
		limiter: newRateLimiter(a.cfg.RateLimitPerMinute),
		sem:     make(chan struct{}, 8),
	}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/mcp", s.handleMCP)
	return mux
}

func (s *server) httpServer() *http.Server {
	return &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", s.agent.cfg.Port),
		Handler:           s.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

// handleHealthz is the one unauthenticated surface: liveness only, no
// paths, no contents, no tool access. spec principle 6 keeps health
// answering even when everything else fails closed.
func (s *server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"status": "ok", "version": version, "mode": s.agent.mode(), "node": s.agent.cfg.NodeName,
	})
}

func (s *server) authorized(r *http.Request) bool {
	cfg := s.agent.cfg
	if cfg.TokenHash == "" {
		return false // no token configured: nobody is authorized, ever
	}
	header := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || token == "" {
		return false
	}
	got := hashToken(token)
	return subtle.ConstantTimeCompare([]byte(got), []byte(cfg.TokenHash)) == 1
}

func (s *server) audit(e auditEntry) error {
	if e.Caller == "" {
		e.Caller = s.agent.cfg.TokenID
	}
	return s.agent.audit.append(e)
}

func writeRPC(w http.ResponseWriter, status int, resp rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(resp)
}

func (s *server) handleMCP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.Method != http.MethodPost {
		// streamable http allows a GET sse stream; phase 1 is
		// request/response only, so say so plainly.
		s.audit(auditEntry{Event: "http", Result: "refused", Reason: "method " + r.Method + " not allowed", Caller: "unauthenticated"})
		http.Error(w, "method not allowed: POST only", http.StatusMethodNotAllowed)
		return
	}
	if !s.limiter.allow() {
		s.audit(auditEntry{Event: "http", Result: "refused", Reason: "rate limited", Caller: "unauthenticated"})
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	if !s.authorized(r) {
		s.audit(auditEntry{Event: "auth", Result: "refused", Reason: "missing or wrong bearer token", Caller: "unauthenticated"})
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		s.audit(auditEntry{Event: "http", Result: "refused", Reason: "too many concurrent calls"})
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.agent.cfg.MaxRequestBytes)
	var req rpcRequest
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&req); err != nil {
		s.audit(auditEntry{Event: "http", Result: "refused", Reason: "malformed json-rpc request"})
		writeRPC(w, http.StatusBadRequest, rpcResponse{
			JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"},
		})
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		s.audit(auditEntry{Event: "http", Result: "refused", Reason: "invalid json-rpc envelope"})
		writeRPC(w, http.StatusBadRequest, rpcResponse{
			JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32600, Message: "invalid request"},
		})
		return
	}

	// notifications carry no id and get no body
	if strings.HasPrefix(req.Method, "notifications/") {
		s.audit(auditEntry{Event: "http", Tool: req.Method, Result: "ok", DurationMS: time.Since(start).Milliseconds()})
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(req.Params, &params)
		proto := params.ProtocolVersion
		if proto == "" {
			proto = "2025-03-26"
		}
		result := map[string]any{
			"protocolVersion": proto,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "local-agent", "version": version},
			"instructions":    "gated local agent: read-only (R) by default. write tools appear in tools/list only while a live grant covers them. grants are issued by oz locally, or by oz's passkey signature over an exact scope proposed with grant_propose; agent self-updates likewise need oz's passkey signature over an exact release proposed with update_propose; exec is a program-allowlist job model (no shell) under its own grant kind: exec proposals originate as api intents that the agent picks up outbound from the relay (exec_propose here is the legacy/internal route only), job tools exec_start/exec_status/exec_output/exec_kill only under a live exec grant (status/output/kill while a job runs past expiry); ssh is a temporary full-shell grant kind: ssh proposals originate as api intents picked up outbound (ssh_propose here is the same gate), one ephemeral ed25519 key authorized for the config ssh_user with ttl/purpose/audit as the scope, ssh_revoke only while live. ask oz in chat first, exact scope; poll grant_status for any kind. this endpoint cannot issue, extend, or widen grants itself, and cannot update the agent itself.",
		}
		s.respondAudited(w, req, "initialize", nil, result, nil, start)
	case "ping":
		s.respondAudited(w, req, "ping", nil, map[string]any{}, nil, start)
	case "tools/list":
		s.respondAudited(w, req, "tools/list", nil, map[string]any{"tools": s.agent.listTools()}, nil, start)
	case "tools/call":
		s.handleToolCall(w, r, req, start)
	default:
		s.audit(auditEntry{Event: "http", Tool: req.Method, Result: "refused", Reason: "unknown method"})
		writeRPC(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0", ID: req.ID,
			Error: &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		})
	}
}

// respondAudited writes the audit entry before the result leaves the
// process: if the audit write fails, the result is withheld (fail closed).
func (s *server) respondAudited(w http.ResponseWriter, req rpcRequest, tool string, args map[string]any, result any, callErr error, start time.Time) {
	s.respondAuditedMeta(w, req, tool, args, result, callErr, start, nil)
}

func (s *server) respondAuditedMeta(w http.ResponseWriter, req rpcRequest, tool string, args map[string]any, result any, callErr error, start time.Time, meta *callMeta) {
	verb, grantID := "R", ""
	if meta != nil {
		verb, grantID = meta.verb, meta.grantID
	}
	entry := auditEntry{
		Event: "tool_call", Tool: tool, Verb: verb, GrantID: grantID, Args: summarizeArgs(args),
		DurationMS: time.Since(start).Milliseconds(),
	}
	if callErr != nil {
		entry.Result = "refused"
		entry.Reason = callErr.Error()
	} else {
		entry.Result = "ok"
	}
	if err := s.audit(entry); err != nil {
		writeRPC(w, http.StatusInternalServerError, rpcResponse{
			JSONRPC: "2.0", ID: req.ID,
			Error: &rpcError{Code: -32603, Message: "audit log unwritable; refusing (fail closed)"},
		})
		return
	}
	writeRPC(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result})
}

func (s *server) handleToolCall(w http.ResponseWriter, r *http.Request, req rpcRequest, start time.Time) {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
		s.audit(auditEntry{Event: "tool_call", Result: "refused", Reason: "malformed tools/call params"})
		writeRPC(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0", ID: req.ID,
			Error: &rpcError{Code: -32602, Message: "invalid params: name is required"},
		})
		return
	}
	if params.Arguments == nil {
		params.Arguments = map[string]any{}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	result, meta, callErr := s.agent.callTool(ctx, params.Name, params.Arguments)
	if callErr != nil {
		// tool-level refusal: mcp isError result, not a protocol error,
		// so the caller reads the reason and the audit shows the refusal.
		errResult := map[string]any{
			"content": []map[string]any{{"type": "text", "text": callErr.Error()}},
			"isError": true,
		}
		s.respondAuditedMeta(w, req, params.Name, params.Arguments, errResult, callErr, start, meta)
		return
	}
	data, err := json.Marshal(result)
	if err != nil {
		s.respondAuditedMeta(w, req, params.Name, params.Arguments, nil, err, start, meta)
		return
	}
	okResult := map[string]any{
		"content":           []map[string]any{{"type": "text", "text": string(data)}},
		"structuredContent": result,
		"isError":           false,
	}
	s.respondAuditedMeta(w, req, params.Name, params.Arguments, okResult, nil, start, meta)
}

// summarizeArgs keeps paths and small scalars for the audit log, truncates
// long strings, and drops anything nested. write-tool content is recorded
// as a byte count only: contents never land in the audit log.
func summarizeArgs(args map[string]any) map[string]any {
	if len(args) == 0 {
		return nil
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		if k == "content" {
			// file contents never land in the audit log; size only
			if str, ok := v.(string); ok {
				out[k] = fmt.Sprintf("<%d bytes>", len(str))
			} else {
				out[k] = "<content>"
			}
			continue
		}
		switch t := v.(type) {
		case string:
			if len(t) > 512 {
				t = t[:512] + "..."
			}
			out[k] = t
		case float64, bool:
			out[k] = t
		default:
			out[k] = fmt.Sprintf("<%T>", v)
		}
	}
	return out
}

// listenLoopback binds 127.0.0.1 only. tailscale serve is the only way in.
func listenLoopback(port int) (net.Listener, error) {
	return net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
}
