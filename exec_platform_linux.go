//go:build linux

package main

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

// linux exec process-tree control: the job runs in its own process
// group (Setpgid), and kill signals the whole group — SIGTERM
// first so training code can checkpoint, SIGKILL after a grace
// period if anything in the group is still alive. timeout and
// revoke use the same path; the job's max_job_seconds cap is the
// deadline that matters, the grace is inside the kill, not extra
// runtime the caller can spend productively.

type execTree struct{}

func prepareExecTree(cmd *exec.Cmd) (*execTree, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return &execTree{}, nil
}

func (t *execTree) attach(cmd *exec.Cmd) string { return "process-group" }

func (t *execTree) kill(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	// negative pid: the whole process group. fall back to the
	// single process if the group is already gone.
	if err := syscall.Kill(-pid, syscall.SIGTERM); err != nil {
		cmd.Process.Signal(syscall.SIGTERM)
	}
	go func() {
		time.Sleep(5 * time.Second)
		// escalate only if the group still exists; ESRCH means the
		// tree already exited and the pgid must not be signaled
		// blindly beyond this probe.
		if err := syscall.Kill(-pid, 0); err == nil {
			syscall.Kill(-pid, syscall.SIGKILL)
		}
	}()
}

func (t *execTree) close() {}

func exitSignal(state *os.ProcessState) string {
	if ws, ok := state.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return ws.Signal().String()
	}
	return ""
}
