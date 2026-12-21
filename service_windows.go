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
// the SCM contract: the process must call StartServiceCtrlDispatcher,
// which blocks and invokes serviceMain on its own thread; serviceMain
// registers the control handler and reports status. registering a handler
// without the dispatcher (the original shape here) never connects, and
// the SCM kills the start after 30s with events 7009/7000 — exactly what
// the first Lenovo install did on dec 15 2026. if the SCM is not the
// parent, the dispatcher fails with ERROR_FAILED_SERVICE_CONTROLLER_CONNECT
// and we fall back to console mode.

const (
	serviceWin32OwnProcess = 0x00000010
	serviceStopped         = 0x00000001
	serviceStartPending    = 0x00000002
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

type serviceTableEntry struct {
	ServiceName *uint16
	ServiceProc uintptr
}

var (
	advapi32                  = syscall.NewLazyDLL("advapi32.dll")
	procRegisterCtrlHandlerEx = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus      = advapi32.NewProc("SetServiceStatus")
	procStartCtrlDispatcher   = advapi32.NewProc("StartServiceCtrlDispatcherW")
	svcStopOnce               sync.Once
	svcStopCh                 = make(chan struct{})
	svcStatusHandle           uintptr
	svcCtrlCallback           uintptr // kept alive for the process lifetime
	svcMainCallback           uintptr
	svcCurrentState           uint32 = serviceStartPending
	svcServer                 *http.Server
	svcName                   string
	svcWork                   func(<-chan struct{}) error
	svcListener               net.Listener
	svcRunErr                 error
)

func svcSetStatus(state uint32) {
	svcCurrentState = state
	status := serviceStatus{
		ServiceType:      serviceWin32OwnProcess,
		CurrentState:     state,
		ControlsAccepted: serviceAcceptStop | serviceAcceptShutdown,
	}
	if state == serviceStopPending || state == serviceStartPending {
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
	svcServer, svcListener = srv, ln
	return runServiceFunc("local-agent", nil)
}

func runServiceFunc(svcname string, work func(<-chan struct{}) error) error {
	svcName, svcWork = svcname, work
	name, err := syscall.UTF16PtrFromString(svcname)
	if err != nil {
		return err
	}
	svcMainCallback = syscall.NewCallback(svcMain)
	table := []serviceTableEntry{
		{ServiceName: name, ServiceProc: svcMainCallback},
		{ServiceName: nil, ServiceProc: 0},
	}
	// blocks until the service stops; svcMain runs on a dispatcher thread.
	ret, _, callErr := procStartCtrlDispatcher.Call(uintptr(unsafe.Pointer(&table[0])))
	if ret == 0 {
		if errno, ok := callErr.(syscall.Errno); ok && errno == errFailedController {
			if svcWork != nil {
				ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
				defer stop()
				done := make(chan struct{})
				go func() { <-ctx.Done(); close(done) }()
				return svcWork(done)
			}
			return runConsole(svcServer, svcListener) // not started by the SCM
		}
		return callErr
	}
	return svcRunErr
}

// svcMain is the SERVICE_MAIN_FUNCTION the dispatcher invokes. it owns the
// handler registration and the running/stopped status reports.
func svcMain(argc, argv uintptr) uintptr {
	name, err := syscall.UTF16PtrFromString(svcName)
	if err != nil {
		svcRunErr = err
		return 0
	}
	svcCtrlCallback = syscall.NewCallback(svcHandler)
	handle, _, callErr := procRegisterCtrlHandlerEx.Call(
		uintptr(unsafe.Pointer(name)), svcCtrlCallback, 0)
	if handle == 0 {
		svcRunErr = callErr
		return 0
	}
	svcStatusHandle = handle
	svcSetStatus(serviceStartPending)

	if svcWork != nil {
		svcSetStatus(serviceRunning)
		svcRunErr = svcWork(svcStopCh)
		svcSetStatus(serviceStopped)
		return 0
	}
	errCh := make(chan error, 1)
	go func() { errCh <- svcServer.Serve(svcListener) }()
	svcSetStatus(serviceRunning)
	select {
	case err := <-errCh:
		svcSetStatus(serviceStopped)
		if !errors.Is(err, http.ErrServerClosed) {
			svcRunErr = err
		}
	case <-svcStopCh:
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		svcRunErr = svcServer.Shutdown(ctx)
		svcSetStatus(serviceStopped)
	}
	return 0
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
