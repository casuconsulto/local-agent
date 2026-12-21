package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// ssh-sync: SYSTEM helper bridging agent-written managed file to
// sshd-trusted file. windows sshd StrictModes refuses authorized_keys
// writable by NT SERVICE\local-agent; AuthorizedKeysCommand unsupported
// on windows openssh. helper runs LocalSystem, validates every line
// strictly against grant-line shape, copies only valid lines atomically
// to trusted file acl'd SYSTEM+Administrators only. invalid lines are
// dropped, never copied: compromised agent cannot smuggle standing key
// without expiry/from/forwarding bans.
var sshGrantLineRe = regexp.MustCompile(`^expiry-time="[0-9]{14}",from="100\.64\.0\.0/10",no-agent-forwarding,no-port-forwarding,no-X11-forwarding ssh-ed25519 [A-Za-z0-9+/=]+ local-agent-ssh:[A-Za-z0-9-]+$`)

func syncSSHKeys(source, dest string) error {
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	var kept []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if sshGrantLineRe.MatchString(line) {
			kept = append(kept, line)
		}
	}
	out := ""
	if len(kept) > 0 {
		out = strings.Join(kept, "\n") + "\n"
	}
	if cur, err := os.ReadFile(dest); err == nil && bytes.Equal(cur, []byte(out)) {
		return nil
	}
	// rename below lands a fresh tmp file that inherits the parent
	// dir acl (ProgramData\\ssh grants Authenticated Users RX),
	// which sshd StrictModes refuses. acl is reapplied after every
	// write; failure removes dest (fail closed, next poll retries).
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, []byte(out), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		os.Remove(tmp)
		// windows rename cannot replace existing; remove then rename.
		// brief absence fails closed (no grant keys), never open.
		if rerr := os.Remove(dest); rerr != nil && !os.IsNotExist(rerr) {
			return err
		}
		if err := os.Rename(tmp, dest); err != nil {
			return err
		}
	}
	if err := platformApplyTrustedACL(dest); err != nil {
		os.Remove(dest)
		return err
	}
	return nil
}

func cmdSSHSync(args []string) error {
	fs := flag.NewFlagSet("ssh-sync", flag.ContinueOnError)
	source := fs.String("source", "", "agent-written managed authorized_keys")
	dest := fs.String("dest", "", "sshd-trusted authorized_keys")
	interval := fs.Duration("interval", time.Second, "poll interval")
	once := fs.Bool("once", false, "sync once and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *source == "" || *dest == "" {
		return errors.New("ssh-sync needs --source and --dest")
	}
	*source = filepath.Clean(*source)
	*dest = filepath.Clean(*dest)
	if *once {
		return syncSSHKeys(*source, *dest)
	}
	return runServiceFunc("local-agent-ssh-sync", func(stop <-chan struct{}) error {
		for {
			_ = syncSSHKeys(*source, *dest)
			select {
			case <-stop:
				// fail closed on stop: clear trusted keys.
				if os.WriteFile(*dest, nil, 0o600) == nil {
					_ = platformApplyTrustedACL(*dest)
				}
				return nil
			case <-time.After(*interval):
			}
		}
	})
}

var _ = fmt.Sprintf
