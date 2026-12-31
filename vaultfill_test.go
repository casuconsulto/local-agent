package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type vaultFixture struct {
	identity    *ecdsa.PrivateKey
	identityB64 string
	recipient   *rsa.PrivateKey
	manifest    map[string]any
	envelope    vaultManifestEnvelope
}

func newVaultFixture(t *testing.T) *vaultFixture {
	t.Helper()
	identity, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	idDER, err := x509.MarshalPKIXPublicKey(&identity.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	recDER, err := x509.MarshalPKIXPublicKey(&recipient.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f := &vaultFixture{
		identity: identity, recipient: recipient,
		identityB64: base64.StdEncoding.EncodeToString(idDER),
		manifest: map[string]any{
			"request_id": "req123", "name": "dummy.test",
			"purpose": "prove local fill",
			"fields": []any{
				map[string]any{"name": "api_key", "label": "API key", "kind": "secret", "required": true},
				map[string]any{"name": "note", "label": "Note", "kind": "text", "required": false},
			},
			"scope":                     map[string]any{"service": "dummy", "env": "test"},
			"recipient":                 "dummy-recipient",
			"recipient_pubkey_spki_b64": base64.StdEncoding.EncodeToString(recDER),
			"suite":                     vaultSuite, "fill_endpoint": "/api/requests/req123/fill",
			"cancel_endpoint":  "/api/requests/req123/cancel",
			"expires_at":       time.Now().Add(time.Hour).Unix(),
			"template_version": 1, "sig_format": "ecdsa-der",
		},
	}
	f.sign(t)
	return f
}

func (f *vaultFixture) sign(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	canon, err := canonicalJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(canon))
	sig, err := ecdsa.SignASN1(rand.Reader, f.identity, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	f.envelope = vaultManifestEnvelope{
		Manifest: raw, SignatureB64: base64.StdEncoding.EncodeToString(sig),
		IdentityPubkeyB64: f.identityB64,
	}
}

func (f *vaultFixture) cfg() *config {
	return &config{VaultIdentityPubkeyB64: f.identityB64}
}

func TestVaultCanonicalParity(t *testing.T) {
	got, err := canonicalJSON(json.RawMessage(`{"b":1,"a":{"d":[true,null,"x<y"],"c":"s"}}`))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":{"c":"s","d":[true,null,"x<y"]},"b":1}`
	if got != want {
		t.Fatalf("canonical = %s, want %s", got, want)
	}
}

func TestVaultManifestVerify(t *testing.T) {
	f := newVaultFixture(t)
	m, err := verifyVaultManifest(f.cfg(), f.envelope, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if m.Recipient != "dummy-recipient" || len(m.Fields) != 2 {
		t.Fatalf("manifest = %+v", m)
	}
	// forged: tamper purpose after signing
	var tampered map[string]any
	json.Unmarshal(f.envelope.Manifest, &tampered)
	tampered["purpose"] = "evil"
	raw, _ := json.Marshal(tampered)
	env := f.envelope
	env.Manifest = raw
	if _, err := verifyVaultManifest(f.cfg(), env, time.Now()); err == nil {
		t.Fatal("tampered manifest verified")
	}
	// wrong pin
	if _, err := verifyVaultManifest(&config{}, f.envelope, time.Now()); err == nil {
		t.Fatal("unpinned identity verified")
	}
	// expired
	f.manifest["expires_at"] = time.Now().Add(-time.Minute).Unix()
	f.sign(t)
	if _, err := verifyVaultManifest(f.cfg(), f.envelope, time.Now()); err == nil {
		t.Fatal("expired manifest verified")
	}
	// unknown suite (validly signed)
	f.manifest["expires_at"] = time.Now().Add(time.Hour).Unix()
	f.manifest["suite"] = "ROT13"
	f.sign(t)
	if _, err := verifyVaultManifest(f.cfg(), f.envelope, time.Now()); err == nil {
		t.Fatal("unknown suite verified")
	}
}

func TestVaultSealRoundtrip(t *testing.T) {
	f := newVaultFixture(t)
	m, err := verifyVaultManifest(f.cfg(), f.envelope, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealVaultFields(m, map[string]string{"api_key": "dummy-secret-value", "note": "hi"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed.CiphertextB64, "dummy") {
		t.Fatal("ciphertext carries plaintext")
	}
	wrapped, _ := base64.StdEncoding.DecodeString(sealed.WrappedKeyB64)
	dataKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, f.recipient, wrapped, nil)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(dataKey)
	gcm, _ := cipher.NewGCM(block)
	iv, _ := base64.StdEncoding.DecodeString(sealed.IVB64)
	ct, _ := base64.StdEncoding.DecodeString(sealed.CiphertextB64)
	plain, err := gcm.Open(nil, iv, ct, []byte(m.scopeCanonical))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(plain), "dummy-secret-value") {
		t.Fatalf("decrypted = %s", plain)
	}
	// scope aad mismatch fails
	if _, err := gcm.Open(nil, iv, ct, []byte(`{"env":"prod","service":"dummy"}`)); err == nil {
		t.Fatal("aad mismatch decrypted")
	}
	// required empty refuses
	if _, err := sealVaultFields(m, map[string]string{"api_key": ""}); err == nil {
		t.Fatal("empty required sealed")
	}
}

func TestVaultPromptFlowFilledAndCancel(t *testing.T) {
	rig := newTestRig(t)
	f := newVaultFixture(t)
	var fillBody []byte
	var fillToken string
	vaultSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fillBody, _ = io.ReadAll(r.Body)
		fillToken = r.Header.Get("x-fill-token")
		w.Header().Set("content-type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	}))
	defer vaultSrv.Close()
	rig.agent.cfg.VaultIdentityPubkeyB64 = f.identityB64
	rig.agent.cfg.VaultBaseURL = vaultSrv.URL

	payload := vaultPromptPayload{
		PromptID: "vp-1", NodeID: "test-node", Nonce: "nonce-0123456789abcdef",
		ManifestEnvelope: f.envelope, FillToken: "fill-token-secret",
	}
	if outcome, detail := rig.agent.ingestVaultPrompt(payload, time.Now()); outcome != "" {
		t.Fatalf("ingest refused: %s %s", outcome, detail)
	}
	claim := rig.agent.claimVaultPrompt(time.Now())
	if !claim.OK {
		t.Fatalf("claim: %+v", claim)
	}
	if !strings.Contains(claim.Consequence, "only dummy-recipient can open it") {
		t.Fatalf("consequence = %q", claim.Consequence)
	}
	// second claim: one window at a time, nothing else pending
	if again := rig.agent.claimVaultPrompt(time.Now()); again.OK {
		t.Fatal("double claim succeeded")
	}
	m, err := verifyVaultManifest(f.cfg(), f.envelope, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealVaultFields(m, map[string]string{"api_key": "dummy-secret-value"})
	if err != nil {
		t.Fatal(err)
	}
	// bad claim secret refuses, prompt survives
	bad := rig.agent.completeVaultPrompt(vaultClaimRequest{
		Op: "result", PromptID: "vp-1", ClaimSecret: "wrong", Outcome: "filled",
		CiphertextB64: sealed.CiphertextB64, IVB64: sealed.IVB64, WrappedKeyB64: sealed.WrappedKeyB64,
	}, time.Now())
	if bad.OK {
		t.Fatal("bad claim secret completed")
	}
	resp := rig.agent.completeVaultPrompt(vaultClaimRequest{
		Op: "result", PromptID: "vp-1", ClaimSecret: claim.ClaimSecret, Outcome: "filled",
		CiphertextB64: sealed.CiphertextB64, IVB64: sealed.IVB64, WrappedKeyB64: sealed.WrappedKeyB64,
	}, time.Now())
	if !resp.OK {
		t.Fatalf("complete: %+v", resp)
	}
	if fillToken != "fill-token-secret" {
		t.Fatal("fill token header missing")
	}
	if strings.Contains(string(fillBody), "dummy-secret-value") {
		t.Fatal("plaintext reached vault post")
	}
	// replay of same prompt_id/nonce refuses
	if outcome, _ := rig.agent.ingestVaultPrompt(payload, time.Now()); outcome != "refused" {
		t.Fatalf("replay outcome = %q", outcome)
	}
	// cancel path sends nothing to vault
	payload2 := payload
	payload2.PromptID = "vp-2"
	payload2.Nonce = "nonce-fedcba9876543210"
	if outcome, detail := rig.agent.ingestVaultPrompt(payload2, time.Now()); outcome != "" {
		t.Fatalf("ingest2 refused: %s %s", outcome, detail)
	}
	claim2 := rig.agent.claimVaultPrompt(time.Now())
	fillBody = nil
	resp = rig.agent.completeVaultPrompt(vaultClaimRequest{
		Op: "result", PromptID: "vp-2", ClaimSecret: claim2.ClaimSecret, Outcome: "cancelled",
	}, time.Now())
	if !resp.OK {
		t.Fatalf("cancel: %+v", resp)
	}
	if fillBody != nil {
		t.Fatal("cancel posted to vault")
	}
	// audit carries no plaintext, token, or ciphertext
	auditData, err := os.ReadFile(rig.audit)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"dummy-secret-value", "fill-token-secret", sealed.CiphertextB64} {
		if strings.Contains(string(auditData), secret) {
			t.Fatalf("audit leaks %q", secret)
		}
	}
	if !strings.Contains(string(auditData), "vault_fill_prompt") {
		t.Fatal("audit missing vault events")
	}
	// results queued for relay: filled + cancelled (replay
	// refusal queues in the relay cycle, not ingest)
	rig.agent.vault.mu.Lock()
	n := len(rig.agent.vault.results)
	rig.agent.vault.mu.Unlock()
	if n != 2 {
		t.Fatalf("queued results = %d, want 2", n)
	}
}
