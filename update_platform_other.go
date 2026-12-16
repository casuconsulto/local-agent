//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

// non-windows update-helper process plumbing (phase 2b.2): the helper
// gets its own session so it survives the agent's exit; pid liveness
// is kill(pid, 0).

func detachProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}
