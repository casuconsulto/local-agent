//go:build windows

package main

import (
	"os/exec"
	"syscall"
	"unsafe"
)

// windows update-helper process plumbing (phase 2b.2): detach the
// helper from the service process so it survives the agent's exit,
// and probe pid liveness through the win32 api (os.FindProcess on
// windows succeeds for any pid, and Signal is unsupported).

const (
	detachedProcess         = 0x00000008
	createNewProcessGroup   = 0x00000200
	processQueryLimitedInfo = 0x00001000
	stillActive             = 259
)

var (
	kernel32        = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess = kernel32.NewProc("OpenProcess")
	procGetExitCode = kernel32.NewProc("GetExitCodeProcess")
	procCloseHandle = kernel32.NewProc("CloseHandle")
)

func detachProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: detachedProcess | createNewProcessGroup,
		HideWindow:    true,
	}
}

func processAlive(pid int) bool {
	handle, _, _ := procOpenProcess.Call(processQueryLimitedInfo, 0, uintptr(pid))
	if handle == 0 {
		return false
	}
	defer procCloseHandle.Call(handle)
	var code uint32
	ret, _, _ := procGetExitCode.Call(handle, uintptr(unsafe.Pointer(&code)))
	if ret == 0 {
		return false
	}
	return code == stillActive
}
