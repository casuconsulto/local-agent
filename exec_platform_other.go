//go:build !linux && !windows

package main

import (
	"os"
	"os/exec"
	"syscall"
)

// non-linux/windows exec process-tree control: own session, kill
// the process group. the agent's real targets are windows (Lenovo)
// and linux (tests); this keeps other unixes buildable and honest.

type execTree struct{}

func prepareExecTree(cmd *exec.Cmd) (*execTree, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return &execTree{}, nil
}

func (t *execTree) attach(cmd *exec.Cmd) string { return "process-group" }

func (t *execTree) kill(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		cmd.Process.Kill()
	}
}

func (t *execTree) close() {}

func exitSignal(state *os.ProcessState) string {
	if ws, ok := state.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return ws.Signal().String()
	}
	return ""
}
