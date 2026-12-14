//go:build windows

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// minimal windows service control manager integration, stdlib only, so the
// same exe runs as a service (install.ps1) and in a console (debugging).
// if the SCM is not the parent, RegisterServiceCtrlHandlerEx fails with
// ERROR_FAILED_SERVICE_CONTROLLER_CONNECT and we fall back to console mode.

const (
	serviceWin32OwnProcess = 0x00000010
	serviceStopped         = 0x00000001
	serviceStopPending     = 0x00000003
	serviceRunning         = 0x00000004
	serviceAcceptStop      = 0x00000001
	serviceAcceptShutdown  = 0x00000004
	controlStop            = 0x00000001
	controlInterrogate     = 0x00000004
	controlShutdown        = 0x00000005
	errFailedController    = 1063
)

type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

var (
	advapi32                  = syscall.NewLazyDLL("advapi32.dll")
	procRegisterCtrlHandlerEx = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus      = advapi32.NewProc("SetServiceStatus")
	svcStopOnce               sync.Once
	svcStopCh                 = make(chan struct{})
	svcStatusHandle           uintptr
	svcCtrlCallback           uintptr // kept alive for the process lifetime
	svcCurrentState           uint32  = serviceRunning
)

func svcSetStatus(state uint32) {
	svcCurrentState = state
	status := serviceStatus{
		ServiceType:      serviceWin32OwnProcess,
		CurrentState:     state,
		ControlsAccepted: serviceAcceptStop | serviceAcceptShutdown,
	}
	if state == serviceStopPending {
		status.WaitHint = 10000
	}
	procSetServiceStatus.Call(svcStatusHandle, uintptr(unsafe.Pointer(&status)))
}

func svcHandler(control, eventType, eventData, context uintptr) uintptr {
	switch control {
	case controlStop, controlShutdown:
		svcSetStatus(serviceStopPending)
		svcStopOnce.Do(func() { close(svcStopCh) })
	case controlInterrogate:
		svcSetStatus(svcCurrentState)
	}
	return 0
}

func runServer(srv *http.Server, ln net.Listener) error {
	name, err := syscall.UTF16PtrFromString("local-agent")
	if err != nil {
		return err
	}
	svcCtrlCallback = syscall.NewCallback(svcHandler)
	handle, _, callErr := procRegisterCtrlHandlerEx.Call(
		uintptr(unsafe.Pointer(name)), svcCtrlCallback, 0)
	if handle == 0 {
		if errno, ok := callErr.(syscall.Errno); ok && errno == errFailedController {
			return runConsole(srv, ln) // not started by the SCM
		}
		return callErr
	}
	svcStatusHandle = handle
	svcSetStatus(serviceRunning)

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	select {
	case err := <-errCh:
		svcSetStatus(serviceStopped)
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-svcStopCh:
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := srv.Shutdown(ctx)
		svcSetStatus(serviceStopped)
		return err
	}
}

func runConsole(srv *http.Server, ln net.Listener) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}
