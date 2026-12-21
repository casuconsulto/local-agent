package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSyncSSHKeysValidates(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	valid := `expiry-time="20261221025317",from="100.64.0.0/10",no-agent-forwarding,no-port-forwarding,no-X11-forwarding ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl local-agent-ssh:ssh-1`
	lines := []string{valid,
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl standing",
		`from="0.0.0.0/0" ssh-ed25519 AAAA local-agent-ssh:x`,
		"",
	}
	os.WriteFile(src, []byte(strings.Join(lines, "\n")), 0o600)
	os.WriteFile(dst, []byte("stale\n"), 0o600)
	if err := syncSSHKeys(src, dst); err != nil {
		t.Fatal(err)
	}
	out, _ := os.ReadFile(dst)
	if string(out) != valid+"\n" {
		t.Fatalf("got %q", out)
	}
	os.WriteFile(src, nil, 0o600)
	if err := syncSSHKeys(src, dst); err != nil {
		t.Fatal(err)
	}
	out, _ = os.ReadFile(dst)
	if len(out) != 0 {
		t.Fatalf("revoke clear got %q", out)
	}
}
