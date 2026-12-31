package main

// vault fill prompt (spec section 5, phase 4, oz Dec 31 2026):
// agent-owned local input window for vault secret requests.
// filling in oz's own data is not the attack surface; exfil is,
// so every check binds where the data goes: vault-signed
// manifest (recipient key/purpose/fields/scope/expiry inside
// the signature), pinned vault identity, replay seen-set, seal
// in the helper process, ciphertext only crosses loopback to
// the service, service posts ciphertext to vault. deck gets a
// relay fan-out notification only and never sees fields/values.
//
// the service runs in session 0 and cannot show ui, so the
// window is the same binary (`vault-prompt` helper) in oz's
// interactive session, claiming verified prompts over a
// loopback-only channel. plaintext exists only in the helper.

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const vaultSuite = "RSA-OAEP-3072-SHA256+AES-256-GCM"

type vaultField struct {
	Name     string `json:"name"`
	Label    string `json:"label"`
	Kind     string `json:"kind"`
	Required bool   `json:"required"`
}

type vaultManifest struct {
	RequestID          string          `json:"request_id"`
	Name               string          `json:"name"`
	Purpose            string          `json:"purpose"`
	Fields             []vaultField    `json:"fields"`
	Scope              json.RawMessage `json:"scope"`
	Recipient          string          `json:"recipient"`
	RecipientPubkeyB64 string          `json:"recipient_pubkey_spki_b64"`
	Suite              string          `json:"suite"`
	FillEndpoint       string          `json:"fill_endpoint"`
	CancelEndpoint     string          `json:"cancel_endpoint,omitempty"`
	ExpiresAt          int64           `json:"expires_at"`
	TemplateVersion    int             `json:"template_version"`
	SigFormat          string          `json:"sig_format"`
	raw                json.RawMessage
	scopeCanonical     string
	recipientPub       *rsa.PublicKey
}

type vaultManifestEnvelope struct {
	Manifest          json.RawMessage `json:"manifest"`
	SignatureB64      string          `json:"signature_b64"`
	IdentityPubkeyB64 string          `json:"identity_pubkey_spki_b64"`
}

type vaultPromptPayload struct {
	PromptID         string                `json:"prompt_id"`
	NodeID           string                `json:"node_id"`
	Nonce            string                `json:"nonce"`
	ManifestEnvelope vaultManifestEnvelope `json:"manifest_envelope"`
	FillToken        string                `json:"fill_token"`
	ExpiresAt        string                `json:"expires_at,omitempty"`
}

type vaultPrompt struct {
	id          string
	nonce       string
	manifest    *vaultManifest
	fillToken   string
	expiresAt   time.Time
	claimSecret string
	claimed     bool
}

type vaultResultPending struct {
	promptID string
	outcome  string
	detail   string
}

type vaultFillState struct {
	mu      sync.Mutex
	pending []*vaultPrompt
	results []vaultResultPending
	seen    map[string]int64 // prompt_id|nonce -> expiry unix
	loaded  bool
	channel bool
}

func newVaultFillState() *vaultFillState {
	return &vaultFillState{seen: map[string]int64{}}
}

func vaultConsequence(recipient string) string {
	return fmt.Sprintf("sealed on this machine to %s; only %s can open it; relay, deck, and tacitus see ciphertext and metadata only; cancel sends nothing", recipient, recipient)
}

// canonicalJSON mirrors vault app.js canonical(): sorted keys,
// compact separators, JSON.stringify string escaping (no html
// escaping). numbers ride as their literal text; manifest
// numbers are integers, where js and go agree.
func canonicalJSON(raw json.RawMessage) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", err
	}
	var b strings.Builder
	if err := writeCanonical(&b, v); err != nil {
		return "", err
	}
	return b.String(), nil
}

func writeCanonical(b *strings.Builder, v any) error {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		b.WriteString(t.String())
	case string:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(t); err != nil {
			return err
		}
		b.Write(bytes.TrimRight(buf.Bytes(), "\n"))
	case []any:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, k); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := writeCanonical(b, t[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("canonical json: unsupported %T", v)
	}
	return nil
}

var vaultFieldNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
var vaultIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

// verifyVaultManifest checks the signed manifest against the
// pinned vault identity and every bound the window relies on.
// any failure refuses the prompt; no window opens.
func verifyVaultManifest(cfg *config, env vaultManifestEnvelope, now time.Time) (*vaultManifest, error) {
	if cfg.VaultIdentityPubkeyB64 == "" {
		return nil, errors.New("vault identity not pinned in config (vault_identity_pubkey_spki_b64 empty)")
	}
	if env.IdentityPubkeyB64 != cfg.VaultIdentityPubkeyB64 {
		return nil, errors.New("manifest identity key does not match pinned vault identity")
	}
	pinDER, err := base64.StdEncoding.DecodeString(cfg.VaultIdentityPubkeyB64)
	if err != nil {
		return nil, fmt.Errorf("pinned vault identity does not decode: %w", err)
	}
	pinAny, err := x509.ParsePKIXPublicKey(pinDER)
	if err != nil {
		return nil, fmt.Errorf("pinned vault identity does not parse: %w", err)
	}
	pin, ok := pinAny.(*ecdsa.PublicKey)
	if !ok || pin.Curve.Params().Name != "P-256" {
		return nil, errors.New("pinned vault identity is not ecdsa p-256")
	}
	var m vaultManifest
	dec := json.NewDecoder(bytes.NewReader(env.Manifest))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest does not parse: %w", err)
	}
	m.raw = append(json.RawMessage(nil), env.Manifest...)
	canon, err := canonicalJSON(env.Manifest)
	if err != nil {
		return nil, fmt.Errorf("manifest canonical form: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(env.SignatureB64)
	if err != nil {
		return nil, errors.New("manifest signature does not decode")
	}
	digest := sha256.Sum256([]byte(canon))
	if !ecdsa.VerifyASN1(pin, digest[:], sig) {
		return nil, errors.New("manifest signature mismatch")
	}
	if m.Suite != vaultSuite {
		return nil, fmt.Errorf("unknown suite %q", m.Suite)
	}
	if m.SigFormat != "" && m.SigFormat != "ecdsa-der" {
		return nil, fmt.Errorf("unknown sig_format %q", m.SigFormat)
	}
	if !vaultIDRe.MatchString(m.RequestID) {
		return nil, errors.New("manifest request_id malformed")
	}
	if m.FillEndpoint != "/api/requests/"+m.RequestID+"/fill" {
		return nil, errors.New("manifest fill_endpoint does not match request_id")
	}
	if strings.TrimSpace(m.Name) == "" || len(m.Name) > 200 ||
		len(m.Purpose) > 500 || strings.TrimSpace(m.Recipient) == "" || len(m.Recipient) > 200 {
		return nil, errors.New("manifest name/purpose/recipient out of bounds")
	}
	expires := time.Unix(m.ExpiresAt, 0)
	if !expires.After(now) {
		return nil, errors.New("manifest expired")
	}
	if expires.After(now.Add(73 * time.Hour)) {
		return nil, errors.New("manifest expiry beyond 72h prompt window")
	}
	if len(m.Fields) < 1 || len(m.Fields) > 16 {
		return nil, errors.New("manifest fields count out of bounds (1..16)")
	}
	seenFields := map[string]bool{}
	for _, f := range m.Fields {
		if !vaultFieldNameRe.MatchString(f.Name) || seenFields[f.Name] {
			return nil, fmt.Errorf("manifest field name %q malformed or duplicate", f.Name)
		}
		seenFields[f.Name] = true
		switch f.Kind {
		case "secret", "text", "single-line", "multiline", "textarea":
		default:
			return nil, fmt.Errorf("manifest field %q unknown kind %q", f.Name, f.Kind)
		}
		if len(f.Label) > 200 {
			return nil, fmt.Errorf("manifest field %q label too long", f.Name)
		}
	}
	if len(m.Scope) == 0 {
		return nil, errors.New("manifest scope missing")
	}
	scopeCanon, err := canonicalJSON(m.Scope)
	if err != nil || scopeCanon == "{}" || scopeCanon == "null" {
		return nil, errors.New("manifest scope empty or malformed")
	}
	m.scopeCanonical = scopeCanon
	pubDER, err := base64.StdEncoding.DecodeString(m.RecipientPubkeyB64)
	if err != nil {
		return nil, errors.New("recipient public key does not decode")
	}
	pubAny, err := x509.ParsePKIXPublicKey(pubDER)
	if err != nil {
		return nil, errors.New("recipient public key does not parse")
	}
	pub, ok := pubAny.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("recipient public key is not rsa")
	}
	if pub.N.BitLen() < 3072 {
		return nil, fmt.Errorf("recipient rsa key %d bits, suite requires >=3072", pub.N.BitLen())
	}
	m.recipientPub = pub
	return &m, nil
}

type vaultSealed struct {
	CiphertextB64 string `json:"ciphertext_b64"`
	IVB64         string `json:"iv_b64"`
	WrappedKeyB64 string `json:"wrapped_key_b64"`
}

// sealVaultFields mirrors the vault fill page exactly:
// aes-256-gcm, canonical scope as aad, {"fields":{...}}
// payload, data key rsa-oaep sha-256 to the recipient.
func sealVaultFields(m *vaultManifest, values map[string]string) (*vaultSealed, error) {
	for _, f := range m.Fields {
		if f.Required && strings.TrimSpace(values[f.Name]) == "" {
			return nil, fmt.Errorf("field %q is required", f.Name)
		}
		if len(values[f.Name]) > 65536 {
			return nil, fmt.Errorf("field %q too large", f.Name)
		}
	}
	fields := map[string]string{}
	for _, f := range m.Fields {
		fields[f.Name] = values[f.Name]
	}
	plain, err := json.Marshal(map[string]any{"fields": fields})
	if err != nil {
		return nil, err
	}
	defer func() {
		for i := range plain {
			plain[i] = 0
		}
	}()
	dataKey := make([]byte, 32)
	if _, err := rand.Read(dataKey); err != nil {
		return nil, err
	}
	defer func() {
		for i := range dataKey {
			dataKey[i] = 0
		}
	}()
	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, iv, plain, []byte(m.scopeCanonical))
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, m.recipientPub, dataKey, nil)
	if err != nil {
		return nil, err
	}
	return &vaultSealed{
		CiphertextB64: base64.StdEncoding.EncodeToString(ct),
		IVB64:         base64.StdEncoding.EncodeToString(iv),
		WrappedKeyB64: base64.StdEncoding.EncodeToString(wrapped),
	}, nil
}

// --- seen-set (replay refusal, persisted) ---

func (a *agent) vaultSeenPath() string {
	return filepath.Join(a.cfg.configDir, "vault-prompts-seen.json")
}

func (a *agent) loadVaultSeenLocked() {
	if a.vault.loaded {
		return
	}
	a.vault.loaded = true
	if a.cfg.configDir == "" {
		return
	}
	data, err := os.ReadFile(a.vaultSeenPath())
	if err != nil {
		return
	}
	var seen map[string]int64
	if json.Unmarshal(data, &seen) == nil && seen != nil {
		a.vault.seen = seen
	}
}

func (a *agent) saveVaultSeenLocked(now time.Time) {
	for k, exp := range a.vault.seen {
		if exp < now.Unix() {
			delete(a.vault.seen, k)
		}
	}
	if a.cfg.configDir == "" {
		return
	}
	data, err := json.Marshal(a.vault.seen)
	if err != nil {
		return
	}
	tmp := a.vaultSeenPath() + ".tmp"
	if os.WriteFile(tmp, data, 0o600) == nil {
		os.Rename(tmp, a.vaultSeenPath())
	}
}

// ingestVaultPrompt verifies one relay-delivered prompt and
// queues it, or refuses it. outcome "" means queued.
func (a *agent) ingestVaultPrompt(p vaultPromptPayload, now time.Time) (string, string) {
	if !vaultIDRe.MatchString(p.PromptID) || len(p.Nonce) < 16 || len(p.Nonce) > 128 ||
		p.FillToken == "" || len(p.FillToken) > 256 {
		return "refused", "prompt envelope malformed"
	}
	if p.NodeID != "" && p.NodeID != a.cfg.NodeName {
		return "refused", "prompt addressed to another node"
	}
	m, err := verifyVaultManifest(a.cfg, p.ManifestEnvelope, now)
	if err != nil {
		a.auditVault(p.PromptID, "", "", "", "refused", err.Error())
		return "refused", err.Error()
	}
	a.vault.mu.Lock()
	defer a.vault.mu.Unlock()
	a.loadVaultSeenLocked()
	for _, q := range a.vault.pending {
		if q.id == p.PromptID {
			return "", "" // already queued; relay re-list is not a replay
		}
	}
	key := p.PromptID + "|" + p.Nonce
	if _, dup := a.vault.seen[key]; dup {
		a.auditVault(p.PromptID, m.RequestID, m.Name, m.Recipient, "refused", "replayed prompt_id/nonce")
		return "refused", "replayed prompt_id/nonce"
	}
	a.vault.seen[key] = m.ExpiresAt
	a.saveVaultSeenLocked(now)
	a.vault.pending = append(a.vault.pending, &vaultPrompt{
		id: p.PromptID, nonce: p.Nonce, manifest: m,
		fillToken: p.FillToken, expiresAt: time.Unix(m.ExpiresAt, 0),
	})
	a.auditVault(p.PromptID, m.RequestID, m.Name, m.Recipient, "queued", "")
	return "", ""
}

func (a *agent) auditVault(promptID, requestID, name, recipient, outcome, detail string) {
	result := "ok"
	if outcome == "refused" {
		result = "refused"
	}
	args := map[string]any{
		"prompt_id": promptID, "request_id": requestID,
		"name": name, "recipient": recipient, "outcome": outcome,
	}
	a.audit.append(auditEntry{
		Event: "vault_fill_prompt", Caller: "local-agent",
		Result: result, Reason: detail, Args: args,
	})
}

func (a *agent) queueVaultResult(promptID, outcome, detail string) {
	a.vault.mu.Lock()
	defer a.vault.mu.Unlock()
	for _, r := range a.vault.results {
		if r.promptID == promptID {
			return
		}
	}
	a.vault.results = append(a.vault.results,
		vaultResultPending{promptID: promptID, outcome: outcome, detail: detail})
}

// expireVaultPrompts drops pending prompts past expiry,
// queueing expired results. called every relay cycle.
func (a *agent) expireVaultPrompts(now time.Time) {
	a.vault.mu.Lock()
	var kept []*vaultPrompt
	var expired []*vaultPrompt
	for _, p := range a.vault.pending {
		if now.After(p.expiresAt) {
			expired = append(expired, p)
		} else {
			kept = append(kept, p)
		}
	}
	a.vault.pending = kept
	a.vault.mu.Unlock()
	for _, p := range expired {
		a.auditVault(p.id, p.manifest.RequestID, p.manifest.Name, p.manifest.Recipient, "expired", "")
		a.queueVaultResult(p.id, "expired", "")
	}
}

func (a *agent) vaultPendingCount() int {
	a.vault.mu.Lock()
	defer a.vault.mu.Unlock()
	return len(a.vault.pending)
}

// --- relay pickup + result reporting ---

// processVaultPrompts runs in the ambient relay cycle: post
// queued results first (terminal truth), then pull prompts.
func (r *relayClient) processVaultPrompts(note func(error)) {
	a := r.agent
	a.expireVaultPrompts(time.Now())
	a.vault.mu.Lock()
	results := append([]vaultResultPending(nil), a.vault.results...)
	a.vault.mu.Unlock()
	for _, res := range results {
		path := relayPathPrefix + "/vault-prompts/" + url.PathEscape(res.promptID) + "/result"
		status, _, err := r.do(http.MethodPost, path, map[string]any{
			"outcome": res.outcome, "detail": capNoticeText(res.detail, 200),
		})
		if err != nil {
			note(fmt.Errorf("post vault prompt result: %w", err))
			continue
		}
		if status/100 == 2 || status == http.StatusNotFound {
			a.vault.mu.Lock()
			for i, q := range a.vault.results {
				if q.promptID == res.promptID {
					a.vault.results = append(a.vault.results[:i], a.vault.results[i+1:]...)
					break
				}
			}
			a.vault.mu.Unlock()
		} else {
			note(fmt.Errorf("post vault prompt result: relay http %d", status))
		}
	}
	path := relayPathPrefix + "/vault-prompts?node_id=" + url.QueryEscape(a.cfg.NodeName)
	status, data, err := r.doLimit(http.MethodGet, path, nil, 1<<20)
	if err != nil {
		note(fmt.Errorf("get vault prompts: %w", err))
		return
	}
	if status == http.StatusNotFound {
		return // relay without the mailbox yet; nothing to do
	}
	if status/100 != 2 {
		note(fmt.Errorf("get vault prompts: relay http %d", status))
		return
	}
	var envelope struct {
		Prompts []vaultPromptPayload `json:"prompts"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		note(fmt.Errorf("vault prompts payload does not parse: %w", err))
		return
	}
	for i, p := range envelope.Prompts {
		if i >= 16 {
			break
		}
		if outcome, detail := a.ingestVaultPrompt(p, time.Now()); outcome != "" {
			a.queueVaultResult(p.PromptID, outcome, detail)
		}
	}
}

// --- loopback prompt channel (service <-> helper) ---

type vaultClaimRequest struct {
	Op            string `json:"op"` // claim | result
	PromptID      string `json:"prompt_id,omitempty"`
	ClaimSecret   string `json:"claim_secret,omitempty"`
	Outcome       string `json:"outcome,omitempty"` // filled | cancelled
	CiphertextB64 string `json:"ciphertext_b64,omitempty"`
	IVB64         string `json:"iv_b64,omitempty"`
	WrappedKeyB64 string `json:"wrapped_key_b64,omitempty"`
}

type vaultClaimResponse struct {
	OK          bool            `json:"ok"`
	Error       string          `json:"error,omitempty"`
	PromptID    string          `json:"prompt_id,omitempty"`
	Nonce       string          `json:"nonce,omitempty"`
	Manifest    json.RawMessage `json:"manifest,omitempty"`
	Consequence string          `json:"consequence,omitempty"`
	ClaimSecret string          `json:"claim_secret,omitempty"`
	ExpiresAt   int64           `json:"expires_at,omitempty"`
}

func startVaultPromptChannel(a *agent) error {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", a.cfg.VaultPromptPort))
	if err != nil {
		return err
	}
	a.cfg.VaultPromptPort = ln.Addr().(*net.TCPAddr).Port
	a.vault.mu.Lock()
	a.vault.channel = true
	a.vault.mu.Unlock()
	limiter := newRateLimiter(120)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleVaultPromptConn(a, conn, limiter)
		}
	}()
	return nil
}

func handleVaultPromptConn(a *agent, conn net.Conn, limiter *rateLimiter) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	write := func(resp vaultClaimResponse) {
		data, _ := json.Marshal(resp)
		conn.Write(append(data, '\n'))
	}
	if !limiter.allow() {
		write(vaultClaimResponse{Error: "rate limited"})
		return
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 256<<10)).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	var req vaultClaimRequest
	if err := json.Unmarshal(line, &req); err != nil {
		write(vaultClaimResponse{Error: "bad json"})
		return
	}
	switch req.Op {
	case "claim":
		write(a.claimVaultPrompt(time.Now()))
	case "result":
		write(a.completeVaultPrompt(req, time.Now()))
	default:
		write(vaultClaimResponse{Error: "unknown op"})
	}
}

// claimVaultPrompt hands the oldest unclaimed verified prompt
// to one helper claim. the manifest is not secret; values
// never travel this channel, only the sealed envelope back.
func (a *agent) claimVaultPrompt(now time.Time) vaultClaimResponse {
	a.expireVaultPrompts(now)
	a.vault.mu.Lock()
	defer a.vault.mu.Unlock()
	for _, p := range a.vault.pending {
		if p.claimed {
			continue
		}
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return vaultClaimResponse{Error: "claim secret generation failed"}
		}
		p.claimSecret = hex.EncodeToString(buf)
		p.claimed = true
		return vaultClaimResponse{
			OK: true, PromptID: p.id, Nonce: p.nonce,
			Manifest:    p.manifest.raw,
			Consequence: vaultConsequence(p.manifest.Recipient),
			ClaimSecret: p.claimSecret, ExpiresAt: p.manifest.ExpiresAt,
		}
	}
	return vaultClaimResponse{Error: "none pending"}
}

func (a *agent) completeVaultPrompt(req vaultClaimRequest, now time.Time) vaultClaimResponse {
	a.vault.mu.Lock()
	var p *vaultPrompt
	idx := -1
	for i, q := range a.vault.pending {
		if q.id == req.PromptID {
			p, idx = q, i
			break
		}
	}
	if p == nil || !p.claimed ||
		subtle.ConstantTimeCompare([]byte(req.ClaimSecret), []byte(p.claimSecret)) != 1 {
		a.vault.mu.Unlock()
		return vaultClaimResponse{Error: "unknown prompt or bad claim secret"}
	}
	if now.After(p.expiresAt) {
		a.vault.pending = append(a.vault.pending[:idx], a.vault.pending[idx+1:]...)
		a.vault.mu.Unlock()
		a.auditVault(p.id, p.manifest.RequestID, p.manifest.Name, p.manifest.Recipient, "expired", "")
		a.queueVaultResult(p.id, "expired", "")
		return vaultClaimResponse{Error: "prompt expired"}
	}
	// remove first: claim secret is one-time whatever happens next
	a.vault.pending = append(a.vault.pending[:idx], a.vault.pending[idx+1:]...)
	a.vault.mu.Unlock()

	switch req.Outcome {
	case "cancelled":
		a.auditVault(p.id, p.manifest.RequestID, p.manifest.Name, p.manifest.Recipient, "cancelled", "")
		a.queueVaultResult(p.id, "cancelled", "")
		return vaultClaimResponse{OK: true}
	case "filled":
		if req.CiphertextB64 == "" || req.IVB64 == "" || req.WrappedKeyB64 == "" ||
			len(req.CiphertextB64) > 512<<10 {
			a.auditVault(p.id, p.manifest.RequestID, p.manifest.Name, p.manifest.Recipient, "refused", "sealed envelope missing or oversized")
			a.queueVaultResult(p.id, "refused", "sealed envelope missing or oversized")
			return vaultClaimResponse{Error: "sealed envelope missing or oversized"}
		}
		if err := a.postVaultFill(p, req); err != nil {
			a.auditVault(p.id, p.manifest.RequestID, p.manifest.Name, p.manifest.Recipient, "refused", "vault fill post failed: "+err.Error())
			a.queueVaultResult(p.id, "refused", "vault fill post failed")
			return vaultClaimResponse{Error: "vault fill post failed: " + err.Error()}
		}
		a.auditVault(p.id, p.manifest.RequestID, p.manifest.Name, p.manifest.Recipient, "filled", "")
		a.queueVaultResult(p.id, "filled", "")
		return vaultClaimResponse{OK: true}
	default:
		return vaultClaimResponse{Error: "outcome must be filled or cancelled"}
	}
}

// postVaultFill sends ciphertext only to the manifest fill
// endpoint. the fill token rides the header, never a log.
func (a *agent) postVaultFill(p *vaultPrompt, req vaultClaimRequest) error {
	var scope any
	dec := json.NewDecoder(bytes.NewReader(p.manifest.Scope))
	dec.UseNumber()
	if err := dec.Decode(&scope); err != nil {
		return fmt.Errorf("scope does not decode: %w", err)
	}
	body, err := json.Marshal(map[string]any{
		"ciphertext_b64":  req.CiphertextB64,
		"iv_b64":          req.IVB64,
		"wrapped_key_b64": req.WrappedKeyB64,
		"scope":           scope,
	})
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequest(http.MethodPost,
		strings.TrimRight(a.cfg.VaultBaseURL, "/")+p.manifest.FillEndpoint,
		bytes.NewReader(body))
	if err != nil {
		return err
	}
	httpReq.Header.Set("content-type", "application/json")
	httpReq.Header.Set("x-fill-token", p.fillToken)
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("vault http %d", resp.StatusCode)
	}
	return nil
}

// --- helper (oz session) ---

func vaultPromptRPC(port int, req vaultClaimRequest) (*vaultClaimResponse, error) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	data, _ := json.Marshal(req)
	if _, err := conn.Write(append(data, '\n')); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 1<<20)).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return nil, err
	}
	var resp vaultClaimResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// cmdVaultPrompt is the agent-owned input surface. it holds
// plaintext only in its own controls/memory until sealing.
func cmdVaultPrompt(args []string) error {
	once, console := false, false
	port := 47834
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--once":
			once = true
		case "--console":
			console = true
		case "--port":
			if i+1 >= len(args) {
				return errors.New("--port needs a value")
			}
			i++
			n, err := strconv.Atoi(args[i])
			if err != nil || n < 1 || n > 65535 {
				return errors.New("--port out of range")
			}
			port = n
		default:
			return fmt.Errorf("unknown vault-prompt flag %q", args[i])
		}
	}
	for {
		claim, err := vaultPromptRPC(port, vaultClaimRequest{Op: "claim"})
		if err != nil {
			if once {
				return fmt.Errorf("prompt channel unreachable: %w", err)
			}
			time.Sleep(5 * time.Second)
			continue
		}
		if !claim.OK {
			if once {
				return errors.New("no vault prompt pending")
			}
			time.Sleep(2 * time.Second)
			continue
		}
		if err := runVaultPromptClaim(port, claim, console); err != nil {
			fmt.Fprintln(os.Stderr, "vault-prompt:", err)
			if once {
				return err
			}
		}
		if once {
			return nil
		}
	}
}

func runVaultPromptClaim(port int, claim *vaultClaimResponse, console bool) error {
	var m vaultManifest
	if err := json.Unmarshal(claim.Manifest, &m); err != nil {
		return fmt.Errorf("claimed manifest does not parse: %w", err)
	}
	m.raw = claim.Manifest
	scopeCanon, err := canonicalJSON(m.Scope)
	if err != nil {
		return err
	}
	m.scopeCanonical = scopeCanon
	pubDER, err := base64.StdEncoding.DecodeString(m.RecipientPubkeyB64)
	if err != nil {
		return errors.New("recipient public key does not decode")
	}
	pubAny, err := x509.ParsePKIXPublicKey(pubDER)
	if err != nil {
		return errors.New("recipient public key does not parse")
	}
	pub, ok := pubAny.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() < 3072 {
		return errors.New("recipient public key is not rsa >=3072")
	}
	m.recipientPub = pub

	var values map[string]string
	var submitted bool
	if console {
		values, submitted, err = consoleVaultPrompt(&m, claim.Consequence)
	} else {
		values, submitted, err = showVaultPromptWindow(&m, claim.Consequence)
	}
	if err != nil {
		// window failure = cancel, never a silent hang
		vaultPromptRPC(port, vaultClaimRequest{
			Op: "result", PromptID: claim.PromptID,
			ClaimSecret: claim.ClaimSecret, Outcome: "cancelled",
		})
		return err
	}
	defer func() {
		for k := range values {
			values[k] = ""
		}
	}()
	if !submitted {
		resp, err := vaultPromptRPC(port, vaultClaimRequest{
			Op: "result", PromptID: claim.PromptID,
			ClaimSecret: claim.ClaimSecret, Outcome: "cancelled",
		})
		if err != nil {
			return err
		}
		if !resp.OK {
			return errors.New(resp.Error)
		}
		return nil
	}
	sealed, err := sealVaultFields(&m, values)
	if err != nil {
		vaultPromptRPC(port, vaultClaimRequest{
			Op: "result", PromptID: claim.PromptID,
			ClaimSecret: claim.ClaimSecret, Outcome: "cancelled",
		})
		return err
	}
	resp, err := vaultPromptRPC(port, vaultClaimRequest{
		Op: "result", PromptID: claim.PromptID,
		ClaimSecret: claim.ClaimSecret, Outcome: "filled",
		CiphertextB64: sealed.CiphertextB64, IVB64: sealed.IVB64,
		WrappedKeyB64: sealed.WrappedKeyB64,
	})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	return nil
}

// consoleVaultPrompt is the non-windows / dummy-e2e surface:
// same claim/seal/result path, terminal input. multiline
// fields end at a line containing only ".".
func consoleVaultPrompt(m *vaultManifest, consequence string) (map[string]string, bool, error) {
	fmt.Printf("vault fill: %s\npurpose: %s\nrecipient: %s\nscope: %s\n%s\n",
		m.Name, m.Purpose, m.Recipient, m.scopeCanonical, consequence)
	fmt.Println("enter values; empty required field cancels.")
	reader := bufio.NewReader(os.Stdin)
	values := map[string]string{}
	for _, f := range m.Fields {
		label := f.Label
		if label == "" {
			label = f.Name
		}
		if f.Kind == "multiline" || f.Kind == "textarea" {
			fmt.Printf("%s (end with a line containing only .):\n", label)
			var lines []string
			for {
				line, err := reader.ReadString('\n')
				line = strings.TrimRight(line, "\r\n")
				if line == "." {
					break
				}
				lines = append(lines, line)
				if err != nil {
					break
				}
			}
			values[f.Name] = strings.Join(lines, "\n")
		} else {
			fmt.Printf("%s: ", label)
			line, _ := reader.ReadString('\n')
			values[f.Name] = strings.TrimRight(line, "\r\n")
		}
		if f.Required && strings.TrimSpace(values[f.Name]) == "" {
			return values, false, nil
		}
	}
	return values, true, nil
}
