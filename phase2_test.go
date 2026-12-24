package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// phase 2a gate tests (spec section 11, the 2a subset). the gate is the
// product; these target it first.

func (r *testRig) issue(t *testing.T, req grantRequest) *grant {
	t.Helper()
	if req.Reason == "" {
		req.Reason = "test grant"
	}
	g, err := r.agent.caps.validateAndBuild(req, "oz-local-cli", time.Now())
	if err != nil {
		t.Fatalf("issue %+v: %v", req, err)
	}
	r.agent.grants.issue(g)
	return g
}

func (r *testRig) toolNames(t *testing.T) map[string]bool {
	t.Helper()
	status, resp := r.rpc(t, r.token, "tools/list", nil)
	if status != 200 {
		t.Fatalf("tools/list http %d", status)
	}
	out := map[string]bool{}
	for _, raw := range resp["result"].(map[string]any)["tools"].([]any) {
		out[raw.(map[string]any)["name"].(string)] = true
	}
	return out
}

func mutation(path string) map[string]any {
	return map[string]any{"path": path, "confirm": true, "reason": "test mutation"}
}

func TestCanonicalGrantFixture(t *testing.T) {
	issued := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	g := &grant{
		ID: "grant-20261215-120000-abc123", Verbs: []string{"D", "U"},
		Paths:          []string{"c:/users/oz/downloads", "c:/users/oz/desktop"},
		Tools:          []string{"file_write", "file_delete"},
		URLs:           []string{},
		Backups:        true,
		RecursivePaths: []string{},
		IssuedBy:       "oz-local-cli",
		IssuedAt:       issued, ExpiresAt: issued.Add(30 * time.Minute),
		Reason: "disk cleanup",
	}
	want := `{"backups":true,"expires_at":"2026-12-15T12:30:00Z","hard_delete":false,"headful":false,"id":"grant-20261215-120000-abc123","issued_at":"2026-12-15T12:00:00Z","issued_by":"oz-local-cli","paths":["c:/users/oz/desktop","c:/users/oz/downloads"],"reason":"disk cleanup","recursive_paths":[],"tools":["file_delete","file_write"],"urls":[],"verbs":["U","D"]}`
	if got := string(g.canonicalBytes()); got != want {
		t.Fatalf("canonical bytes drifted:\n got %s\nwant %s", got, want)
	}
	// any scope edit changes the hash: verb added, path widened, ttl
	// extended, reason swapped (the 2b signature binds exactly this)
	base := g.canonicalHash()
	for name, mutate := range map[string]func(*grant){
		"verb added":   func(x *grant) { x.Verbs = []string{"C", "U", "D"} },
		"path widened": func(x *grant) { x.Paths = []string{"c:/users/oz"} },
		"ttl extended": func(x *grant) { x.ExpiresAt = x.ExpiresAt.Add(time.Hour) },
		"reason swap":  func(x *grant) { x.Reason = "other" },
		"hard delete":  func(x *grant) { x.HardDelete = true },
	} {
		clone := *g
		mutate(&clone)
		if clone.canonicalHash() == base {
			t.Fatalf("%s did not change the canonical hash", name)
		}
	}
	// windows path normalization fixtures (pure function, any os)
	for in, wantPath := range map[string]string{
		`C:\Users\OZ\Downloads\`:           "c:/users/oz/downloads",
		"c:/users/oz/downloads":            "c:/users/oz/downloads",
		`C:\Users\oz\.\Downloads`:          "c:/users/oz/downloads",
		`C:\Users\oz\Desktop\..\Downloads`: "c:/users/oz/downloads",
		`C:\`:                              "c:/",
		`\\NAS\Share\Dir\`:                 "//nas/share/dir",
	} {
		if got := normalizeCanonicalPath(in, true); got != wantPath {
			t.Fatalf("normalizeCanonicalPath(%q) = %q, want %q", in, got, wantPath)
		}
	}
	// case-variant comparison on windows semantics
	if !withinFold(`C:\Users\oz\Downloads`, `c:\users\OZ\downloads\file.txt`, true) {
		t.Fatal("windows case-variant path not caught as within")
	}
	if withinFold(`C:\Users\oz\Downloads`, `C:\Users\oz\DownloadsEvil\file.txt`, true) {
		t.Fatal("sibling prefix wrongly within")
	}
}

func TestGrantHardCaps(t *testing.T) {
	rig := newTestRig(t)
	sub := filepath.Join(rig.root, "sub")
	os.MkdirAll(sub, 0o755)
	sshDir := filepath.Join(rig.root, ".ssh")
	os.MkdirAll(sshDir, 0o755)
	file := filepath.Join(rig.root, "file.txt")
	writeFile(t, file, "x")

	refuse := map[string]grantRequest{
		"ttl over max":       {Verbs: []string{"U"}, Paths: []string{sub}, TTLSeconds: 3601},
		"ttl negative":       {Verbs: []string{"U"}, Paths: []string{sub}, TTLSeconds: -5},
		"unknown verb":       {Verbs: []string{"X"}, Paths: []string{sub}},
		"no verbs":           {Paths: []string{sub}},
		"exec tool":          {Verbs: []string{"C", "U", "D"}, Paths: []string{sub}, Tools: []string{"exec"}},
		"screenshot tool":    {Verbs: []string{"C"}, Paths: []string{sub}, Tools: []string{"screenshot"}},
		"tool verb mismatch": {Verbs: []string{"U"}, Paths: []string{sub}, Tools: []string{"file_delete"}},
		"read tool named":    {Verbs: []string{"U"}, Paths: []string{sub}, Tools: []string{"file_read"}},
		"no paths":           {Verbs: []string{"U"}},
		"nonexistent path":   {Verbs: []string{"U"}, Paths: []string{filepath.Join(rig.root, "nope")}},
		"file as path":       {Verbs: []string{"U"}, Paths: []string{file}},
		"outside allow":      {Verbs: []string{"U"}, Paths: []string{rig.outside}},
		"config tree":        {Verbs: []string{"U"}, Paths: []string{rig.agent.cfg.configDir}},
		"denylisted tree":    {Verbs: []string{"U"}, Paths: []string{sshDir}},
		"volume root":        {Verbs: []string{"U"}, Paths: []string{string(filepath.Separator)}},
		"urls in 2a":         {Verbs: []string{"C"}, Paths: []string{sub}, URLs: []string{"https://casuconsulto.click"}},
		"headful in 2a":      {Verbs: []string{"C"}, Paths: []string{sub}, Headful: true},
		"hard delete no D":   {Verbs: []string{"U"}, Paths: []string{sub}, HardDelete: true},
		"recursive not exact": {Verbs: []string{"D"}, Paths: []string{sub},
			RecursivePaths: []string{rig.root}},
		"empty reason": {Verbs: []string{"U"}, Paths: []string{sub}, Reason: " "},
	}
	for name, req := range refuse {
		if req.Reason == "" {
			req.Reason = "cap test"
		}
		if _, err := rig.agent.caps.validateAndBuild(req, "oz-local-cli", time.Now()); err == nil {
			t.Fatalf("hard cap %q did not refuse", name)
		}
	}
	if _, err := rig.agent.caps.validateAndBuild(
		grantRequest{Verbs: []string{"U"}, Paths: []string{sub}, Reason: "x"},
		"tacitus", time.Now()); err == nil {
		t.Fatal("unknown issuer accepted")
	}
	// whole profile refuses even when it is inside an allow root
	rig.agent.caps.profileRoot = rig.root
	if _, err := rig.agent.caps.validateAndBuild(
		grantRequest{Verbs: []string{"U"}, Paths: []string{rig.root}, Reason: "x"},
		"oz-local-cli", time.Now()); err == nil {
		t.Fatal("whole-profile grant accepted")
	}
	rig.agent.caps.profileRoot = ""
	// defaults: 30m ttl, backups on; max 60m accepted
	g := rig.issue(t, grantRequest{Verbs: []string{"U"}, Paths: []string{sub}})
	if got := g.ExpiresAt.Sub(g.IssuedAt); got != 30*time.Minute {
		t.Fatalf("default ttl = %s, want 30m", got)
	}
	if !g.Backups {
		t.Fatal("backups default off")
	}
	g = rig.issue(t, grantRequest{Verbs: []string{"U"}, Paths: []string{sub}, TTLSeconds: 3600})
	if got := g.ExpiresAt.Sub(g.IssuedAt); got != time.Hour {
		t.Fatalf("max ttl = %s, want 1h", got)
	}
}

func TestDynamicToolsListVerbSeparation(t *testing.T) {
	rig := newTestRig(t)
	if names := rig.toolNames(t); len(names) != 15 {
		t.Fatalf("R mode lists %d tools, want 15 (9 reads + propose/status/proposal_cancel/update_propose/exec_propose/ssh_propose)", len(names))
	}
	g := rig.issue(t, grantRequest{Verbs: []string{"U"}, Paths: []string{rig.root}})
	names := rig.toolNames(t)
	for _, want := range []string{"file_write", "file_move", "file_copy"} {
		if !names[want] {
			t.Fatalf("U grant does not expose %s", want)
		}
	}
	for _, banned := range []string{"file_create", "dir_create", "file_delete", "dir_delete", "exec"} {
		if names[banned] {
			t.Fatalf("U grant exposes %s", banned)
		}
	}
	if result := rig.callTool(t, "file_delete", mutation(filepath.Join(rig.root, "x.txt"))); result["isError"] != true {
		t.Fatal("file_delete callable under U-only grant")
	}
	// tool narrowing: D grant naming only file_delete
	rig.agent.grants.revoke(g.ID)
	rig.issue(t, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Tools: []string{"file_delete"}})
	names = rig.toolNames(t)
	if !names["file_delete"] || names["dir_delete"] {
		t.Fatalf("tool narrowing wrong: %v", names)
	}
	// health reports grant mode without scope details
	result := rig.callTool(t, "health", map[string]any{})
	structured := result["structuredContent"].(map[string]any)
	if structured["mode"] != "R+grant" || structured["live_grants"].(float64) != 1 {
		t.Fatalf("health under grant: %v", structured)
	}
	// revoke-all returns to R
	rig.agent.grants.revokeAll()
	if names := rig.toolNames(t); len(names) != 15 {
		t.Fatalf("after revoke-all lists %d tools, want 15", len(names))
	}
}

func TestExpiryAndRestartToR(t *testing.T) {
	rig := newTestRig(t)
	base := time.Now()
	rig.agent.grants.now = func() time.Time { return base }
	rig.issue(t, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 300})
	if names := rig.toolNames(t); !names["file_delete"] {
		t.Fatal("live grant does not expose file_delete")
	}
	// clock passes expiry: tools vanish, calls refuse, expiry audits
	rig.agent.grants.now = func() time.Time { return base.Add(6 * time.Minute) }
	if names := rig.toolNames(t); len(names) != 15 {
		t.Fatalf("expired grant still exposes tools: %v", names)
	}
	if result := rig.callTool(t, "file_delete", mutation(filepath.Join(rig.root, "x.txt"))); result["isError"] != true {
		t.Fatal("expired grant still authorizes")
	}
	entries, err := readAuditEntries(rig.audit)
	if err != nil {
		t.Fatal(err)
	}
	foundExpiry := false
	for _, e := range entries {
		if e.Event == "grant_expired" {
			foundExpiry = true
		}
	}
	if !foundExpiry {
		t.Fatal("grant expiry not audited")
	}
	// restart: a fresh agent over the same config/audit is in R
	rig.agent.grants.now = time.Now
	rig.issue(t, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}})
	restarted := newAgent(rig.agent.cfg, rig.agent.policy, rig.agent.audit)
	if got := len(restarted.listTools()); got != 15 {
		t.Fatalf("restarted agent lists %d tools, want 15 (R)", got)
	}
	if restarted.mode() != "R" {
		t.Fatal("restarted agent not in R mode")
	}
}

func TestWriteToolsHappyPath(t *testing.T) {
	rig := newTestRig(t)
	rig.issue(t, grantRequest{Verbs: []string{"C", "U", "D"}, Paths: []string{rig.root}})

	// create + create-only
	p := filepath.Join(rig.root, "note.txt")
	args := mutation(p)
	args["content"] = "hello"
	if result := rig.callTool(t, "file_create", args); result["isError"] == true {
		t.Fatalf("file_create refused: %v", result)
	}
	if result := rig.callTool(t, "file_create", args); result["isError"] != true {
		t.Fatal("file_create overwrote an existing file")
	}
	// dir create
	d := filepath.Join(rig.root, "newdir")
	if result := rig.callTool(t, "dir_create", mutation(d)); result["isError"] == true {
		t.Fatalf("dir_create refused: %v", result)
	}
	if result := rig.callTool(t, "dir_create", mutation(d)); result["isError"] != true {
		t.Fatal("dir_create accepted an existing dir")
	}
	// write with backup
	args = mutation(p)
	args["content"] = "hello v2"
	result := rig.callTool(t, "file_write", args)
	if result["isError"] == true {
		t.Fatalf("file_write refused: %v", result)
	}
	backup := result["structuredContent"].(map[string]any)["backup_path"].(string)
	if data, err := os.ReadFile(backup); err != nil || string(data) != "hello" {
		t.Fatalf("backup content = %q, %v; want hello", data, err)
	}
	if data, _ := os.ReadFile(p); string(data) != "hello v2" {
		t.Fatalf("written content = %q", data)
	}
	// copy + move
	cp := filepath.Join(rig.root, "copy.txt")
	result = rig.callTool(t, "file_copy", map[string]any{
		"source_path": p, "dest_path": cp, "confirm": true, "reason": "test copy"})
	if result["isError"] == true {
		t.Fatalf("file_copy refused: %v", result)
	}
	mv := filepath.Join(rig.root, "moved.txt")
	result = rig.callTool(t, "file_move", map[string]any{
		"source_path": cp, "dest_path": mv, "confirm": true, "reason": "test move"})
	if result["isError"] == true {
		t.Fatalf("file_move refused: %v", result)
	}
	if _, err := os.Stat(cp); !os.IsNotExist(err) {
		t.Fatal("moved source still exists")
	}
	// delete to trash, with provenance metadata
	result = rig.callTool(t, "file_delete", mutation(mv))
	if result["isError"] == true {
		t.Fatalf("file_delete refused: %v", result)
	}
	trashPath := result["structuredContent"].(map[string]any)["trash_path"].(string)
	if data, err := os.ReadFile(trashPath); err != nil || string(data) != "hello v2" {
		t.Fatalf("trash content = %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(trashPath), "trash-meta.txt")); err != nil {
		t.Fatal("trash metadata sidecar missing")
	}
	if _, err := os.Stat(mv); !os.IsNotExist(err) {
		t.Fatal("deleted file still at original path")
	}
	// empty dir delete, then recursive exact-path delete
	if result := rig.callTool(t, "dir_delete", mutation(d)); result["isError"] == true {
		t.Fatalf("empty dir_delete refused: %v", result)
	}
	tree := filepath.Join(rig.root, "tree")
	writeFile(t, filepath.Join(tree, "a", "b.txt"), "deep")
	args = mutation(tree)
	args["recursive"] = true
	if result := rig.callTool(t, "dir_delete", args); result["isError"] != true {
		t.Fatal("recursive delete without exact-path grant accepted")
	}
	rig.issue(t, grantRequest{Verbs: []string{"D"}, Paths: []string{tree}, RecursivePaths: []string{tree}})
	result = rig.callTool(t, "dir_delete", args)
	if result["isError"] == true {
		t.Fatalf("recursive exact-path delete refused: %v", result)
	}
	if _, err := os.Stat(tree); !os.IsNotExist(err) {
		t.Fatal("recursively deleted tree still exists")
	}
}

func TestMutationGateRefusals(t *testing.T) {
	rig := newTestRig(t)
	sub := filepath.Join(rig.root, "sub")
	os.MkdirAll(sub, 0o755)
	rig.issue(t, grantRequest{Verbs: []string{"C", "U", "D"}, Paths: []string{sub}})
	writeFile(t, filepath.Join(sub, "ok.txt"), "inside")
	writeFile(t, filepath.Join(rig.root, "outside-grant.txt"), "in root, out of grant")
	writeFile(t, filepath.Join(rig.outside, "secret.txt"), "outside")

	refuse := map[string]struct {
		tool string
		args map[string]any
	}{
		"no confirm": {"file_delete", map[string]any{"path": filepath.Join(sub, "ok.txt"), "reason": "x"}},
		"confirm false": {"file_delete", map[string]any{
			"path": filepath.Join(sub, "ok.txt"), "confirm": false, "reason": "x"}},
		"empty reason": {"file_delete", map[string]any{
			"path": filepath.Join(sub, "ok.txt"), "confirm": true, "reason": " "}},
		"outside grant path": {"file_delete", mutation(filepath.Join(rig.root, "outside-grant.txt"))},
		"outside allow root": {"file_delete", mutation(filepath.Join(rig.outside, "secret.txt"))},
		"dotdot escape":      {"file_delete", mutation(filepath.Join(sub, "..", "outside-grant.txt"))},
		"hard delete no flag": {"file_delete", func() map[string]any {
			a := mutation(filepath.Join(sub, "ok.txt"))
			a["hard_delete"] = true
			return a
		}()},
		"write nonexistent": {"file_write", func() map[string]any {
			a := mutation(filepath.Join(sub, "nope.txt"))
			a["content"] = "x"
			return a
		}()},
		"move dest exists": {"file_move", map[string]any{
			"source_path": filepath.Join(sub, "ok.txt"), "dest_path": filepath.Join(sub, "ok.txt"),
			"confirm": true, "reason": "x"}},
		"delete allow root": {"dir_delete", mutation(rig.root)},
	}
	for name, tc := range refuse {
		if result := rig.callTool(t, tc.tool, tc.args); result["isError"] != true {
			t.Fatalf("%s: %s accepted: %v", name, tc.tool, result)
		}
	}
	// denylist binds under a full grant, create and delete alike
	envPath := filepath.Join(sub, ".env")
	args := mutation(envPath)
	args["content"] = "SECRET=1"
	if result := rig.callTool(t, "file_create", args); result["isError"] != true {
		t.Fatal("denylisted .env created under grant")
	}
	writeFile(t, envPath, "SECRET=1")
	if result := rig.callTool(t, "file_delete", mutation(envPath)); result["isError"] != true {
		t.Fatal("denylisted .env deleted under grant")
	}
	// symlink escape: link inside grant pointing outside refuses writes
	if runtime.GOOS != "windows" {
		link := filepath.Join(sub, "link-out")
		if err := os.Symlink(rig.outside, link); err == nil {
			args = mutation(filepath.Join(link, "evil.txt"))
			args["content"] = "x"
			if result := rig.callTool(t, "file_create", args); result["isError"] != true {
				t.Fatal("symlink escape create accepted")
			}
			if result := rig.callTool(t, "file_delete", mutation(filepath.Join(link, "secret.txt"))); result["isError"] != true {
				t.Fatal("symlink escape delete accepted")
			}
		}
	}
	// content cap
	rig.agent.cfg.MaxWriteBytes = 8
	args = mutation(filepath.Join(sub, "big.txt"))
	args["content"] = strings.Repeat("a", 100)
	if result := rig.callTool(t, "file_create", args); result["isError"] != true {
		t.Fatal("over-cap content accepted")
	}
	// nothing refused above touched the filesystem
	if data, _ := os.ReadFile(filepath.Join(sub, "ok.txt")); string(data) != "inside" {
		t.Fatal("refused mutations changed ok.txt")
	}
	// hard delete works under a hard_delete grant
	rig.issue(t, grantRequest{Verbs: []string{"D"}, Paths: []string{sub}, HardDelete: true})
	args = mutation(filepath.Join(sub, "ok.txt"))
	args["hard_delete"] = true
	if result := rig.callTool(t, "file_delete", args); result["isError"] == true {
		t.Fatalf("hard delete under hard_delete grant refused: %v", result)
	}
	if _, err := os.Stat(filepath.Join(sub, "ok.txt")); !os.IsNotExist(err) {
		t.Fatal("hard-deleted file still exists")
	}
}

func TestTwoGrantsDoNotCombine(t *testing.T) {
	rig := newTestRig(t)
	a := filepath.Join(rig.root, "a")
	b := filepath.Join(rig.root, "b")
	os.MkdirAll(a, 0o755)
	os.MkdirAll(b, 0o755)
	writeFile(t, filepath.Join(a, "f.txt"), "x")
	rig.issue(t, grantRequest{Verbs: []string{"U"}, Paths: []string{a}})
	rig.issue(t, grantRequest{Verbs: []string{"U"}, Paths: []string{b}})
	result := rig.callTool(t, "file_move", map[string]any{
		"source_path": filepath.Join(a, "f.txt"), "dest_path": filepath.Join(b, "f.txt"),
		"confirm": true, "reason": "combine test"})
	if result["isError"] != true {
		t.Fatal("two narrow grants combined into a wider move")
	}
}

func TestAuditFailureBlocksMutation(t *testing.T) {
	rig := newTestRig(t)
	rig.issue(t, grantRequest{Verbs: []string{"C"}, Paths: []string{rig.root}})
	rig.agent.audit.close()
	p := filepath.Join(rig.root, "never.txt")
	args := mutation(p)
	args["content"] = "x"
	status, _ := rig.rpc(t, rig.token, "tools/call", map[string]any{
		"name": "file_create", "arguments": args})
	if status != 500 {
		t.Fatalf("audit failure mutation: http %d, want 500", status)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("mutation happened despite audit failure")
	}
	// grant issuance also fails closed without audit
	admin := &adminServer{agent: rig.agent, limiter: newRateLimiter(60)}
	resp := admin.dispatch(adminRequest{Op: "issue", Grant: &grantRequest{
		Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "x"}})
	if resp.OK {
		t.Fatal("grant issued despite audit failure")
	}
	if names := rig.agent.listTools(); len(names) != 17 { // 15 always + C tools from first grant
		t.Fatalf("failed issuance left grant state behind: %d tools", len(names))
	}
}

func TestAdminChannel(t *testing.T) {
	rig := newTestRig(t)
	rig.agent.cfg.AdminPort = 0 // ephemeral
	admin, err := startAdmin(rig.agent)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.close()

	// token file is owner-only where posix modes apply
	if runtime.GOOS != "windows" {
		info, err := os.Stat(adminTokenPath(rig.agent.cfg))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("admin token file mode %v, want 0600", info.Mode().Perm())
		}
	}
	// wrong token refuses over the wire
	conn, err := net.Dial("tcp", admin.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(adminRequest{Token: "wrong", Op: "revoke_all"})
	conn.Write(append(payload, '\n'))
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	conn.Close()
	var resp adminResponse
	json.Unmarshal(buf[:n], &resp)
	if resp.OK {
		t.Fatal("wrong admin token accepted")
	}
	// full lifecycle through the cli client path
	if _, err := adminCall(rig.agent.cfg, adminRequest{Op: "ping"}); err != nil {
		t.Fatalf("admin ping: %v", err)
	}
	issued, err := adminCall(rig.agent.cfg, adminRequest{Op: "issue", Grant: &grantRequest{
		Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 300, Reason: "admin test"}})
	if err != nil {
		t.Fatalf("admin issue: %v", err)
	}
	if names := rig.toolNames(t); !names["file_delete"] {
		t.Fatal("admin-issued grant does not expose file_delete")
	}
	// over-cap issuance refuses through admin too
	if _, err := adminCall(rig.agent.cfg, adminRequest{Op: "issue", Grant: &grantRequest{
		Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 99999, Reason: "x"}}); err == nil {
		t.Fatal("over-cap grant issued through admin")
	}
	list, err := adminCall(rig.agent.cfg, adminRequest{Op: "list"})
	if err != nil || len(list.Grants) != 1 {
		t.Fatalf("admin list: %v %v", list, err)
	}
	if _, err := adminCall(rig.agent.cfg, adminRequest{Op: "revoke", ID: issued.Grant.ID}); err != nil {
		t.Fatalf("admin revoke: %v", err)
	}
	if names := rig.toolNames(t); len(names) != 15 {
		t.Fatal("revoked grant still exposes tools")
	}
	if _, err := adminCall(rig.agent.cfg, adminRequest{Op: "revoke", ID: "grant-nope"}); err == nil {
		t.Fatal("revoking a nonexistent grant succeeded")
	}
	if _, err := verifyAuditFile(rig.audit); err != nil {
		t.Fatalf("audit chain broken after admin session: %v", err)
	}
	entries, _ := readAuditEntries(rig.audit)
	var sawIssued, sawRevoked, sawRefused bool
	for _, e := range entries {
		switch e.Event {
		case "grant_issued":
			sawIssued = true
			if e.Args["canonical_hash"] == nil {
				t.Fatal("grant_issued audit lacks canonical hash")
			}
		case "grant_revoked":
			sawRevoked = true
		case "admin":
			if e.Result == "refused" {
				sawRefused = true
			}
		}
	}
	if !sawIssued || !sawRevoked || !sawRefused {
		t.Fatalf("admin audit incomplete: issued=%v revoked=%v refused=%v", sawIssued, sawRevoked, sawRefused)
	}
}

func TestDiagnoseUsesProfileRoot(t *testing.T) {
	rig := newTestRig(t)
	profile := filepath.Join(t.TempDir(), "ozprofile")
	writeFile(t, filepath.Join(profile, "Downloads", "big.bin"), strings.Repeat("z", 4096))
	writeFile(t, filepath.Join(profile, ".ollama", "model.bin"), strings.Repeat("z", 2048))
	rig.agent.cfg.ProfileRoot = profile
	result := rig.callTool(t, "diagnose", map[string]any{"name": "disk_suspects"})
	if result["isError"] == true {
		t.Fatalf("disk_suspects refused: %v", result)
	}
	suspects := result["structuredContent"].(map[string]any)["suspects"].([]any)
	byLabel := map[string]map[string]any{}
	for _, raw := range suspects {
		s := raw.(map[string]any)
		byLabel[s["label"].(string)] = s
	}
	dl := byLabel["downloads"]
	if dl == nil || dl["exists"] != true {
		t.Fatalf("downloads suspect not resolved under profile_root: %v", dl)
	}
	if !strings.HasPrefix(dl["path"].(string), profile) {
		t.Fatalf("downloads suspect path %v not under profile_root %s", dl["path"], profile)
	}
	if dl["size_bytes"].(float64) < 4096 {
		t.Fatalf("downloads suspect size %v, want >= 4096", dl["size_bytes"])
	}
	if ol := byLabel["ollama models"]; ol == nil || ol["exists"] != true {
		t.Fatalf("ollama suspect not resolved under profile_root: %v", ol)
	}
}

func TestGrantPathSymlinkResolution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privilege on windows; junction proof is a live-drill item")
	}
	rig := newTestRig(t)
	real := filepath.Join(rig.root, "real")
	os.MkdirAll(real, 0o755)
	link := filepath.Join(rig.root, "link-in")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	g := rig.issue(t, grantRequest{Verbs: []string{"C"}, Paths: []string{link}})
	canonReal, _ := canonicalize(real)
	if g.Paths[0] != canonReal {
		t.Fatalf("grant path stored as %q, want resolved %q", g.Paths[0], canonReal)
	}
	// grant via a link pointing outside the allow roots refuses
	linkOut := filepath.Join(rig.root, "link-out")
	os.Symlink(rig.outside, linkOut)
	if _, err := rig.agent.caps.validateAndBuild(grantRequest{
		Verbs: []string{"C"}, Paths: []string{linkOut}, Reason: "x"},
		"oz-local-cli", time.Now()); err == nil {
		t.Fatal("grant through symlink to outside accepted")
	}
}

func TestMutationAuditTrail(t *testing.T) {
	rig := newTestRig(t)
	g := rig.issue(t, grantRequest{Verbs: []string{"C"}, Paths: []string{rig.root}})
	secretContent := "content-that-must-not-be-audited"
	args := mutation(filepath.Join(rig.root, "audited.txt"))
	args["content"] = secretContent
	if result := rig.callTool(t, "file_create", args); result["isError"] == true {
		t.Fatalf("file_create refused: %v", result)
	}
	data, err := os.ReadFile(rig.audit)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), secretContent) {
		t.Fatal("file content leaked into audit log")
	}
	entries, _ := readAuditEntries(rig.audit)
	var started, ok bool
	for _, e := range entries {
		if e.Tool == "file_create" && e.GrantID == g.ID && e.Verb == "C" {
			if e.Result == "started" {
				started = true
			}
			if e.Result == "ok" {
				ok = true
			}
		}
	}
	if !started || !ok {
		t.Fatalf("mutation audit trail incomplete: started=%v ok=%v", started, ok)
	}
	if _, err := verifyAuditFile(rig.audit); err != nil {
		t.Fatalf("audit chain broken: %v", err)
	}
}
