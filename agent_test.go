package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type testRig struct {
	agent   *agent
	server  *httptest.Server
	token   string
	root    string // allow root
	outside string
	audit   string
}

func newTestRig(t *testing.T) *testRig {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "allowed")
	outside := filepath.Join(base, "outside")
	configDir := filepath.Join(base, "config")
	for _, d := range []string{root, outside, configDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	token, id, hash, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config{
		Port: 47832, NodeName: "test-node", TokenID: id, TokenHash: hash,
		AllowRoots: []string{root},
	}
	cfg.configDir = configDir
	cfg.configPath = filepath.Join(configDir, "config.json")
	cfg.applyDefaults()
	cfg.Settings.MaxLiveSSH = 1     // cap mechanics tests; production default 64
	cfg.Settings.QueueMaxQueued = 8 // queue-full mechanics tests; production default 64
	cfg.Settings.MaxSignable = 1    // queue/promotion mechanics tests; production default 64 (multisignable tests raise it)
	cfg.AuditPath = filepath.Join(configDir, "audit.jsonl")
	policy, err := newPathPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := openAuditLog(cfg.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(audit.close)
	a := newAgent(cfg, policy, audit)
	srv := httptest.NewServer(newServer(a).handler())
	t.Cleanup(srv.Close)
	return &testRig{agent: a, server: srv, token: token, root: root, outside: outside, audit: cfg.AuditPath}
}

func (r *testRig) rpc(t *testing.T, token, method string, params any) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": method, "params": params,
	})
	req, err := http.NewRequest(http.MethodPost, r.server.URL+"/mcp", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (r *testRig) callTool(t *testing.T, name string, args map[string]any) map[string]any {
	t.Helper()
	status, resp := r.rpc(t, r.token, "tools/call", map[string]any{"name": name, "arguments": args})
	if status != http.StatusOK {
		t.Fatalf("tools/call %s: http %d: %v", name, status, resp)
	}
	result, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("tools/call %s: no result in %v", name, resp)
	}
	return result
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestToolsListHasZeroWriteTools(t *testing.T) {
	rig := newTestRig(t)
	status, resp := rig.rpc(t, rig.token, "tools/list", nil)
	if status != http.StatusOK {
		t.Fatalf("tools/list http %d", status)
	}
	tools := resp["result"].(map[string]any)["tools"].([]any)
	// R mode: 9 reads + grant_propose/grant_status/proposal_cancel/
	// update_propose/exec_propose/ssh_propose (phases
	// 2b/2b.2/3/3.5/3.6; a proposal exposes and issues nothing).
	// zero write tools.
	want := map[string]bool{
		"health": true, "system_info": true, "disk_usage": true,
		"dir_list": true, "file_read": true, "file_stat": true,
		"process_list": true, "service_list": true, "diagnose": true,
		"grant_propose": true, "grant_status": true, "proposal_cancel": true, "update_propose": true,
		"exec_propose": true, "ssh_propose": true,
	}
	if len(tools) != len(want) {
		t.Fatalf("tools/list has %d tools, want %d", len(tools), len(want))
	}
	for _, raw := range tools {
		name := raw.(map[string]any)["name"].(string)
		if !want[name] {
			t.Fatalf("unexpected tool exposed in R mode: %s", name)
		}
	}
	for _, banned := range []string{"file_create", "dir_create", "file_write", "file_move", "file_copy", "file_delete", "dir_delete", "exec", "exec_start", "exec_status", "exec_output", "exec_kill", "grant", "ssh", "ssh_revoke"} {
		result := rig.callTool(t, banned, map[string]any{})
		if result["isError"] != true {
			t.Fatalf("calling unexposed tool %s did not refuse: %v", banned, result)
		}
	}
}

func TestUnauthenticatedRefuses(t *testing.T) {
	rig := newTestRig(t)
	for _, token := range []string{"", "wrong-token", rig.token + "x"} {
		status, _ := rig.rpc(t, token, "tools/list", nil)
		if status != http.StatusUnauthorized {
			t.Fatalf("token %q: http %d, want 401", token, status)
		}
	}
	// healthz is the one unauthenticated surface, and it carries no data
	resp, err := http.Get(rig.server.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz http %d", resp.StatusCode)
	}
	var health map[string]any
	json.NewDecoder(resp.Body).Decode(&health)
	if health["mode"] != "R" {
		t.Fatalf("healthz mode = %v, want R", health["mode"])
	}
}

func TestDenylistReadRefuses(t *testing.T) {
	rig := newTestRig(t)
	denied := []string{
		filepath.Join(rig.root, ".env"),
		filepath.Join(rig.root, ".env.local"),
		filepath.Join(rig.root, ".ssh", "id_ed25519"),
		filepath.Join(rig.root, ".gnupg", "private-keys-v1.d", "x.key"),
		filepath.Join(rig.root, "api_token.txt"),
		filepath.Join(rig.root, "client_secret.json"),
		filepath.Join(rig.root, "cert.pem"),
		filepath.Join(rig.root, "Google", "Chrome", "User Data", "Default", "Cookies"),
		filepath.Join(rig.root, "Mozilla", "Firefox", "Profiles", "abc.default", "logins.json"),
	}
	for _, p := range denied {
		writeFile(t, p, "should never be read")
		result := rig.callTool(t, "file_read", map[string]any{"path": p})
		if result["isError"] != true {
			t.Fatalf("denylisted path %s was readable: %v", p, result)
		}
	}
	// the agent's own config/audit tree refuses even though audit lives there
	result := rig.callTool(t, "file_read", map[string]any{"path": rig.audit})
	if result["isError"] != true {
		t.Fatalf("audit log was readable through the agent: %v", result)
	}
}

func TestAllowRootEscapeRefuses(t *testing.T) {
	rig := newTestRig(t)
	secret := filepath.Join(rig.outside, "secret.txt")
	writeFile(t, secret, "outside")
	writeFile(t, filepath.Join(rig.root, "ok.txt"), "inside")

	escapes := []string{
		secret,
		filepath.Join(rig.root, "..", "outside", "secret.txt"),
		filepath.Join(rig.root, "sub", "..", "..", "outside", "secret.txt"),
		"relative/path.txt",
	}
	for _, p := range escapes {
		result := rig.callTool(t, "file_read", map[string]any{"path": p})
		if result["isError"] != true {
			t.Fatalf("escape path %s was readable: %v", p, result)
		}
	}

	// symlink inside the allow root pointing out must not smuggle access
	link := filepath.Join(rig.root, "link-out")
	if err := os.Symlink(rig.outside, link); err == nil {
		result := rig.callTool(t, "file_read", map[string]any{"path": filepath.Join(link, "secret.txt")})
		if result["isError"] != true {
			t.Fatalf("symlink escape was readable: %v", result)
		}
		result = rig.callTool(t, "dir_list", map[string]any{"path": link})
		if result["isError"] != true {
			t.Fatalf("symlink dir escape was listable: %v", result)
		}
	} else if runtime.GOOS != "windows" {
		t.Fatalf("symlink setup failed: %v", err)
	}

	// and the plain inside read still works
	result := rig.callTool(t, "file_read", map[string]any{"path": filepath.Join(rig.root, "ok.txt")})
	if result["isError"] == true {
		t.Fatalf("legitimate read refused: %v", result)
	}
}

func TestFileReadCapsAndBinaryRefusal(t *testing.T) {
	rig := newTestRig(t)
	big := filepath.Join(rig.root, "big.txt")
	writeFile(t, big, strings.Repeat("a", 10000))
	result := rig.callTool(t, "file_read", map[string]any{"path": big, "max_bytes": float64(100)})
	structured := result["structuredContent"].(map[string]any)
	if got := len(structured["content"].(string)); got != 100 {
		t.Fatalf("capped read returned %d bytes, want 100", got)
	}
	if structured["truncated"] != true {
		t.Fatal("capped read did not report truncated")
	}
	// asking for more than the config cap refuses
	result = rig.callTool(t, "file_read", map[string]any{"path": big, "max_bytes": float64(1 << 30)})
	if result["isError"] != true {
		t.Fatalf("over-cap max_bytes accepted: %v", result)
	}
	// binary refuses with metadata, not content
	bin := filepath.Join(rig.root, "blob.bin")
	if err := os.WriteFile(bin, []byte{0x7f, 'E', 'L', 'F', 0, 1, 2, 3}, 0o644); err != nil {
		t.Fatal(err)
	}
	result = rig.callTool(t, "file_read", map[string]any{"path": bin})
	if result["isError"] != true {
		t.Fatalf("binary file was returned as text: %v", result)
	}
	text := result["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, "binary") {
		t.Fatalf("binary refusal does not say so: %q", text)
	}
}

func TestAuditChainVerifiesAfterMixedSession(t *testing.T) {
	rig := newTestRig(t)
	writeFile(t, filepath.Join(rig.root, "ok.txt"), "inside")
	rig.rpc(t, "", "tools/list", nil) // unauth, audited
	rig.rpc(t, rig.token, "initialize", map[string]any{"protocolVersion": "2025-03-26"})
	rig.callTool(t, "health", map[string]any{})
	rig.callTool(t, "file_read", map[string]any{"path": filepath.Join(rig.root, "ok.txt")})
	rig.callTool(t, "file_read", map[string]any{"path": filepath.Join(rig.root, ".env")}) // refused, audited
	rig.callTool(t, "exec", map[string]any{})                                             // unexposed, audited

	n, err := verifyAuditFile(rig.audit)
	if err != nil {
		t.Fatalf("audit chain does not verify: %v", err)
	}
	if n < 6 {
		t.Fatalf("only %d audit entries for a 6-call session", n)
	}
	entries, err := readAuditEntries(rig.audit)
	if err != nil {
		t.Fatal(err)
	}
	var refused, ok int
	for _, e := range entries {
		switch e.Result {
		case "refused":
			refused++
		case "ok":
			ok++
		}
		// file contents must never appear in the audit log
		if strings.Contains(e.Reason, "inside") {
			t.Fatal("file content leaked into audit log")
		}
	}
	if refused < 3 || ok < 3 {
		t.Fatalf("audit mix wrong: %d ok, %d refused", ok, refused)
	}

	// tampering breaks verification
	data, _ := os.ReadFile(rig.audit)
	tampered := bytes.Replace(data, []byte(`"result":"ok"`), []byte(`"result":"no"`), 1)
	tamperPath := filepath.Join(t.TempDir(), "audit.jsonl")
	os.WriteFile(tamperPath, tampered, 0o600)
	if _, err := verifyAuditFile(tamperPath); err == nil {
		t.Fatal("tampered audit chain verified clean")
	}
}

func TestAuditFailureRefuses(t *testing.T) {
	rig := newTestRig(t)
	writeFile(t, filepath.Join(rig.root, "ok.txt"), "inside")
	rig.agent.audit.close() // simulate unwritable audit log
	status, resp := rig.rpc(t, rig.token, "tools/call", map[string]any{
		"name": "file_read", "arguments": map[string]any{"path": filepath.Join(rig.root, "ok.txt")},
	})
	if status != http.StatusInternalServerError {
		t.Fatalf("audit failure: http %d, want 500 (fail closed)", status)
	}
	raw, _ := json.Marshal(resp)
	if strings.Contains(string(raw), "inside") {
		t.Fatal("file content disclosed despite audit failure")
	}
}

func TestDirListPagingAndDiskUsage(t *testing.T) {
	rig := newTestRig(t)
	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		writeFile(t, filepath.Join(rig.root, name), "x")
	}
	writeFile(t, filepath.Join(rig.root, "sub", "deep.txt"), strings.Repeat("y", 500))
	result := rig.callTool(t, "dir_list", map[string]any{"path": rig.root, "limit": float64(2)})
	structured := result["structuredContent"].(map[string]any)
	if structured["total"].(float64) != 4 || len(structured["entries"].([]any)) != 2 {
		t.Fatalf("paging wrong: %v", structured)
	}
	result = rig.callTool(t, "disk_usage", map[string]any{"path": rig.root})
	structured = result["structuredContent"].(map[string]any)
	children := structured["children"].([]any)
	if len(children) != 4 {
		t.Fatalf("disk_usage children = %d, want 4", len(children))
	}
	first := children[0].(map[string]any)
	if first["name"] != "sub" {
		t.Fatalf("largest child first: got %v, want sub", first["name"])
	}
	result = rig.callTool(t, "disk_usage", map[string]any{})
	if result["isError"] == true {
		t.Fatalf("volume disk_usage refused: %v", result)
	}
}

func TestDiagnoseCatalogIsFixed(t *testing.T) {
	rig := newTestRig(t)
	result := rig.callTool(t, "diagnose", map[string]any{"name": "rm -rf /"})
	if result["isError"] != true {
		t.Fatalf("non-catalog diagnostic accepted: %v", result)
	}
	result = rig.callTool(t, "diagnose", map[string]any{"name": "disk_suspects"})
	if result["isError"] == true {
		t.Fatalf("disk_suspects refused: %v", result)
	}
	writeFile(t, filepath.Join(rig.root, "recent.bin"), strings.Repeat("z", 2048))
	result = rig.callTool(t, "diagnose", map[string]any{
		"name": "recent_large_files", "days": float64(1), "min_bytes": float64(1024),
	})
	structured := result["structuredContent"].(map[string]any)
	if len(structured["files"].([]any)) != 1 {
		t.Fatalf("recent_large_files found %v, want the one file", structured["files"])
	}
}

func TestRateLimit(t *testing.T) {
	rig := newTestRig(t)
	rig.agent.cfg.RateLimitPerMinute = 60
	// rebuild server with a tight bucket
	srv := httptest.NewServer(newServer(rig.agent).handler())
	defer srv.Close()
	limited := false
	for i := 0; i < 40; i++ {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Authorization", "Bearer "+rig.token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("rate limiter never engaged")
	}
}

func TestTokenStoredAsHashOnly(t *testing.T) {
	rig := newTestRig(t)
	if rig.agent.cfg.TokenHash == rig.token || strings.Contains(rig.agent.cfg.TokenHash, rig.token) {
		t.Fatal("config holds the token itself")
	}
	if len(rig.agent.cfg.TokenHash) != 64 {
		t.Fatal("token hash is not sha256 hex")
	}
}

func TestCallToolDirectGate(t *testing.T) {
	rig := newTestRig(t)
	ctx := context.Background()
	if _, _, err := rig.agent.callTool(ctx, "file_delete", map[string]any{"path": rig.root}); err == nil {
		t.Fatal("file_delete callable in phase 1")
	}
	if _, _, err := rig.agent.callTool(ctx, "health", map[string]any{"surprise": true}); err == nil {
		t.Fatal("unknown argument accepted")
	}
}
