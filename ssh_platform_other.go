//go:build !windows && !linux

package main

import (
	"errors"
	"runtime"
	"time"
)

// non-windows/linux ssh platform surface: no sshd integration is
// claimed, so availability fails closed unless config records an
// sshd path, and session kill/log polling refuse plainly rather
// than pretending. the agent's ssh targets are windows (the
// Lenovo) and linux (tests).

func platformSSHDPaths() []string { return nil }

func platformKillSSHSessions(user, fingerprint string) (sshKillResult, error) {
	return sshKillResult{
		Attribution: "unavailable",
		Note:        "session kill unsupported on " + runtime.GOOS,
	}, errors.New("ssh session kill unsupported on " + runtime.GOOS)
}

func platformSSHLogEvents(g *sshGrant, since time.Time) ([]sshLogEvent, error) {
	return nil, errors.New("ssh session log polling unsupported on " + runtime.GOOS)
}

func platformApplyTrustedACL(path string) error { return nil }

func platformKillSSHSessionsByPorts(user, fingerprint string, ports []int) (sshKillResult, error) {
	return sshKillResult{
		Attribution: "unattributed-left-running",
		Note:        "scoped session kill unsupported on " + runtime.GOOS + "; sessions left running",
	}, errors.New("ssh scoped session kill unsupported on " + runtime.GOOS)
}
