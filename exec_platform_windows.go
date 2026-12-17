//go:build windows

package main

import (
	"encoding/binary"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"unsafe"
)

// windows exec process-tree control: a job object per job, with
// KILL_ON_JOB_CLOSE (agent death takes its jobs with it — restart
// revokes everything) and an active-process limit. the process is
// assigned right after Start; the small race (child spawns before
// assignment) is bounded by taskkill /T as the kill fallback, which
// walks the live tree by pid. no memory limit: training jobs are
// the point, and a guessed cap would kill them for nothing. this is
// tree control, not confinement (spec section 5 says so plainly).

const (
	jobObjectExtendedLimitInfo = 9
	jobLimitActiveProcess      = 0x00000008
	jobLimitKillOnJobClose     = 0x00002000
	execJobActiveProcessLimit  = 64
	processSetQuota            = 0x00000100
	processTerminate           = 0x00000001
	createNewProcessGroupFlag  = 0x00000200
)

var (
	procCreateJobObjectW         = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = kernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject       = kernel32.NewProc("TerminateJobObject")
)

type execTree struct {
	jobHandle uintptr
	assigned  bool
}

func prepareExecTree(cmd *exec.Cmd) (*execTree, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNewProcessGroupFlag,
		HideWindow:    true,
	}
	handle, _, err := procCreateJobObjectW.Call(0, 0)
	if handle == 0 {
		// job object unavailable: taskkill tree is the fallback,
		// recorded in the start result. not fatal — refusing every
		// job because tree control degraded would be its own outage,
		// and kill still walks the tree.
		_ = err
		return &execTree{}, nil
	}
	// JOBOBJECT_EXTENDED_LIMIT_INFORMATION (144 bytes on amd64):
	// LimitFlags at offset 16, ActiveProcessLimit at offset 40.
	var info [144]byte
	binary.LittleEndian.PutUint32(info[16:], jobLimitKillOnJobClose|jobLimitActiveProcess)
	binary.LittleEndian.PutUint32(info[40:], execJobActiveProcessLimit)
	ret, _, _ := procSetInformationJobObject.Call(
		handle, jobObjectExtendedLimitInfo,
		uintptr(unsafe.Pointer(&info[0])), uintptr(len(info)))
	if ret == 0 {
		procCloseHandle.Call(handle)
		return &execTree{}, nil
	}
	return &execTree{jobHandle: handle}, nil
}

// attach assigns the started process to the job object. returns a
// short note for the start result/audit trail.
func (t *execTree) attach(cmd *exec.Cmd) string {
	if t.jobHandle == 0 || cmd.Process == nil {
		return "taskkill-tree (no job object)"
	}
	proc, _, _ := procOpenProcess.Call(processSetQuota|processTerminate, 0, uintptr(cmd.Process.Pid))
	if proc == 0 {
		return "taskkill-tree (open process failed)"
	}
	defer procCloseHandle.Call(proc)
	ret, _, _ := procAssignProcessToJobObject.Call(t.jobHandle, proc)
	if ret == 0 {
		return "taskkill-tree (assign failed)"
	}
	t.assigned = true
	return "job-object"
}

func (t *execTree) kill(cmd *exec.Cmd) {
	if t.assigned && t.jobHandle != 0 {
		if ret, _, _ := procTerminateJobObject.Call(t.jobHandle, 1); ret != 0 {
			return
		}
	}
	// fallback: taskkill walks the tree by pid. fixed argv, system
	// binary by absolute path where resolvable.
	if cmd.Process == nil {
		return
	}
	taskkill := "taskkill.exe"
	if root := os.Getenv("SystemRoot"); root != "" {
		taskkill = root + `\System32\taskkill.exe`
	}
	exec.Command(taskkill, "/PID", strconv.Itoa(cmd.Process.Pid), "/T", "/F").Run()
}

func (t *execTree) close() {
	if t.jobHandle != 0 {
		// KILL_ON_JOB_CLOSE: closing after natural exit is a no-op
		// for the finished tree; closing early (agent shutdown path
		// never reaches here, process death closes handles) kills.
		procCloseHandle.Call(t.jobHandle)
		t.jobHandle = 0
	}
}

func exitSignal(state *os.ProcessState) string { return "" }
