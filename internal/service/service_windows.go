//go:build windows

// Package service runs proctrace as a Windows service and installs,
// starts, stops and removes it, using the Service Control Manager API
// directly (no third-party code).
//
// How a service runs: Windows starts "proctrace.exe service ...". Run then
// calls StartServiceCtrlDispatcher, which connects to the Service Control
// Manager (SCM) and calls serviceMain on a new thread. serviceMain reports
// RUNNING, runs the agent until the SCM asks it to stop, and reports
// STOPPED. Stop and shutdown requests arrive on handler.
package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/HPK13/proctrace/internal/winapi"
)

var (
	modAdvapi32                       = winapi.SystemDLL("advapi32.dll")
	procStartServiceCtrlDispatcherW   = modAdvapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerExW = modAdvapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus              = modAdvapi32.NewProc("SetServiceStatus")
	procOpenSCManagerW                = modAdvapi32.NewProc("OpenSCManagerW")
	procCreateServiceW                = modAdvapi32.NewProc("CreateServiceW")
	procOpenServiceW                  = modAdvapi32.NewProc("OpenServiceW")
	procDeleteService                 = modAdvapi32.NewProc("DeleteService")
	procCloseServiceHandle            = modAdvapi32.NewProc("CloseServiceHandle")
	procStartServiceW                 = modAdvapi32.NewProc("StartServiceW")
	procControlService                = modAdvapi32.NewProc("ControlService")
	procQueryServiceStatus            = modAdvapi32.NewProc("QueryServiceStatus")
	procChangeServiceConfig2W         = modAdvapi32.NewProc("ChangeServiceConfig2W")
)

const (
	serviceWin32OwnProcess = 0x10
	serviceAutoStart       = 2
	serviceErrorNormal     = 1

	stateStopped      = 1
	stateStartPending = 2
	stateStopPending  = 3
	stateRunning      = 4

	acceptStop     = 0x1
	acceptShutdown = 0x4

	controlStop        = 1
	controlInterrogate = 4
	controlShutdown    = 5

	scManagerConnect       = 0x1
	scManagerCreateService = 0x2
	serviceQueryStatus     = 0x4
	serviceStart           = 0x10
	serviceStop            = 0x20
	serviceAllAccess       = 0xF01FF
	accessDelete           = 0x10000

	configDescription        = 1
	configFailureActions     = 2
	configFailureActionsFlag = 4
	scActionRestart          = 1

	errAccessDenied                   = 5
	errServiceAlreadyRunning          = 1056
	errServiceDoesNotExist            = 1060
	errServiceNotActive               = 1062
	errFailedServiceControllerConnect = 1063
	errServiceSpecificError           = 1066
	errServiceMarkedForDelete         = 1072
	errServiceExists                  = 1073
)

// ErrNotService means the program was not started by the Service Control
// Manager (someone ran "proctrace service" by hand).
var ErrNotService = errors.New("not started by the Windows Service Control Manager")

// ErrNotInstalled means the service does not exist.
var ErrNotInstalled = errors.New("the proctrace service is not installed")

var errNeedAdmin = errors.New("managing services needs administrator rights (run from an admin prompt)")

// State shared with the callbacks. Windows hands callbacks no Go context,
// and a process runs one service, so package variables are enough.
var (
	svcName   []uint16
	runAgent  func(context.Context) error
	runResult error

	mu           sync.Mutex
	statusHandle uintptr
	status       serviceStatus
	cancelAgent  context.CancelFunc

	mainCallback    = syscall.NewCallback(serviceMain)
	handlerCallback = syscall.NewCallback(handler)
)

// Run connects to the SCM and runs agent as the service called name until
// Windows stops it. It returns agent's error, or ErrNotService when the
// program was not started as a service.
func Run(name string, agent func(context.Context) error) error {
	n, err := syscall.UTF16FromString(name)
	if err != nil {
		return err
	}
	svcName, runAgent = n, agent
	table := []serviceTableEntry{{ServiceName: &svcName[0], ServiceProc: mainCallback}, {}}
	r, _, e := procStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	if r == 0 {
		if e == syscall.Errno(errFailedServiceControllerConnect) {
			return ErrNotService
		}
		return fmt.Errorf("StartServiceCtrlDispatcher: %w", e)
	}
	return runResult
}

// setStatus reports the service state to the SCM.
func setStatus(state, accepts, waitHint uint32, exitCode, specific uint32) {
	mu.Lock()
	defer mu.Unlock()
	status.ServiceType = serviceWin32OwnProcess
	status.CurrentState = state
	status.ControlsAccepted = accepts
	status.Win32ExitCode = exitCode
	status.ServiceSpecificExitCode = specific
	status.WaitHint = waitHint
	if state == stateStartPending || state == stateStopPending {
		status.CheckPoint++
	} else {
		status.CheckPoint = 0
	}
	procSetServiceStatus.Call(statusHandle, uintptr(unsafe.Pointer(&status)))
}

// serviceMain is called by the SCM on its own thread (LPSERVICE_MAIN_FUNCTIONW).
func serviceMain(argc, argv uintptr) uintptr {
	h, _, e := procRegisterServiceCtrlHandlerExW.Call(uintptr(unsafe.Pointer(&svcName[0])), handlerCallback, 0)
	if h == 0 {
		runResult = fmt.Errorf("RegisterServiceCtrlHandlerEx: %w", e)
		return 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	mu.Lock()
	statusHandle, cancelAgent = h, cancel
	mu.Unlock()

	setStatus(stateStartPending, 0, 10000, 0, 0)
	setStatus(stateRunning, acceptStop|acceptShutdown, 0, 0, 0)
	runResult = runAgent(ctx)
	cancel()

	// A non-zero exit lets "sc query proctrace" show the failure and makes
	// the recovery actions restart the service.
	var code, specific uint32
	if runResult != nil {
		code, specific = errServiceSpecificError, 1
	}
	setStatus(stateStopped, 0, 0, code, specific)
	return 0
}

// handler receives control requests from the SCM (LPHANDLER_FUNCTION_EX).
func handler(control, eventType, eventData, context uintptr) uintptr {
	switch control {
	case controlStop, controlShutdown:
		setStatus(stateStopPending, 0, 15000, 0, 0)
		mu.Lock()
		if cancelAgent != nil {
			cancelAgent()
		}
		mu.Unlock()
	case controlInterrogate:
		mu.Lock()
		procSetServiceStatus.Call(statusHandle, uintptr(unsafe.Pointer(&status)))
		mu.Unlock()
	}
	return 0 // NO_ERROR
}

func utf16(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func closeHandle(h uintptr) { procCloseServiceHandle.Call(h) }

func openManager(access uint32) (uintptr, error) {
	h, _, e := procOpenSCManagerW.Call(0, 0, uintptr(access))
	if h == 0 {
		if e == syscall.Errno(errAccessDenied) {
			return 0, errNeedAdmin
		}
		return 0, fmt.Errorf("OpenSCManager: %w", e)
	}
	return h, nil
}

func openService(name string, access uint32) (scm, svc uintptr, err error) {
	scm, err = openManager(scManagerConnect)
	if err != nil {
		return 0, 0, err
	}
	svc, _, e := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(utf16(name))), uintptr(access))
	if svc == 0 {
		closeHandle(scm)
		switch e {
		case syscall.Errno(errServiceDoesNotExist):
			return 0, 0, ErrNotInstalled
		case syscall.Errno(errAccessDenied):
			return 0, 0, errNeedAdmin
		}
		return 0, 0, fmt.Errorf("OpenService: %w", e)
	}
	return scm, svc, nil
}

// Install creates an automatically started service running as LocalSystem
// that runs exe with args, and configures it to restart after failures.
func Install(name, displayName, description, exe string, args []string) error {
	scm, err := openManager(scManagerConnect | scManagerCreateService)
	if err != nil {
		return err
	}
	defer closeHandle(scm)

	parts := []string{syscall.EscapeArg(exe)}
	for _, a := range args {
		parts = append(parts, syscall.EscapeArg(a))
	}
	cmdline := strings.Join(parts, " ")

	svc, _, e := procCreateServiceW.Call(scm,
		uintptr(unsafe.Pointer(utf16(name))), uintptr(unsafe.Pointer(utf16(displayName))),
		serviceAllAccess, serviceWin32OwnProcess, serviceAutoStart, serviceErrorNormal,
		uintptr(unsafe.Pointer(utf16(cmdline))),
		0, 0, 0, 0, 0) // no load-order group or dependencies; LocalSystem account
	if svc == 0 {
		switch e {
		case syscall.Errno(errServiceExists):
			return errors.New("the proctrace service is already installed (run \"proctrace uninstall\" first to reinstall)")
		case syscall.Errno(errServiceMarkedForDelete):
			return errors.New("the previous proctrace service is still being removed; close Services (services.msc) and try again")
		case syscall.Errno(errAccessDenied):
			return errNeedAdmin
		}
		return fmt.Errorf("CreateService: %w", e)
	}
	defer closeHandle(svc)

	desc := serviceDescription{Description: utf16(description)}
	procChangeServiceConfig2W.Call(svc, configDescription, uintptr(unsafe.Pointer(&desc)))

	// Restart after 5 s, 30 s and 60 s; forget earlier failures after a day.
	actions := []scAction{{scActionRestart, 5000}, {scActionRestart, 30000}, {scActionRestart, 60000}}
	fa := serviceFailureActions{ResetPeriod: 86400, ActionsCount: uint32(len(actions)), Actions: &actions[0]}
	if r, _, e := procChangeServiceConfig2W.Call(svc, configFailureActions, uintptr(unsafe.Pointer(&fa))); r == 0 {
		return fmt.Errorf("service installed, but setting restart-on-failure failed: %w", e)
	}
	// Also restart when the agent stops with an error, not only on crashes.
	flag := serviceFailureActionsFlag{FailureActionsOnNonCrashFailures: 1}
	procChangeServiceConfig2W.Call(svc, configFailureActionsFlag, uintptr(unsafe.Pointer(&flag)))
	return nil
}

// Uninstall stops the service if it runs, then removes it.
func Uninstall(name string) error {
	if err := Stop(name); err != nil && !errors.Is(err, ErrNotInstalled) {
		return err
	}
	scm, svc, err := openService(name, accessDelete)
	if err != nil {
		return err
	}
	defer closeHandle(scm)
	defer closeHandle(svc)
	if r, _, e := procDeleteService.Call(svc); r == 0 {
		if e == syscall.Errno(errServiceMarkedForDelete) {
			return nil
		}
		return fmt.Errorf("DeleteService: %w", e)
	}
	return nil
}

// Start starts the service and waits until it runs or fails.
func Start(name string) error {
	scm, svc, err := openService(name, serviceStart|serviceQueryStatus)
	if err != nil {
		return err
	}
	defer closeHandle(scm)
	defer closeHandle(svc)
	if r, _, e := procStartServiceW.Call(svc, 0, 0); r == 0 && e != syscall.Errno(errServiceAlreadyRunning) {
		return fmt.Errorf("StartService: %w", e)
	}
	st, err := waitFor(svc, stateRunning, 20*time.Second)
	if err != nil {
		return err
	}
	if st.CurrentState == stateStopped {
		return errors.New("the service started but stopped again; see proctrace-service.log next to proctrace.exe")
	}
	return nil
}

// Stop asks the service to stop and waits until it has.
func Stop(name string) error {
	scm, svc, err := openService(name, serviceStop|serviceQueryStatus)
	if err != nil {
		return err
	}
	defer closeHandle(scm)
	defer closeHandle(svc)
	var st serviceStatus
	if r, _, e := procControlService.Call(svc, controlStop, uintptr(unsafe.Pointer(&st))); r == 0 {
		if e == syscall.Errno(errServiceNotActive) {
			return nil
		}
		return fmt.Errorf("ControlService: %w", e)
	}
	_, err = waitFor(svc, stateStopped, 30*time.Second)
	return err
}

// Status describes the service state ("running", "stopped", ...).
func Status(name string) (string, error) {
	scm, svc, err := openService(name, serviceQueryStatus)
	if err != nil {
		return "", err
	}
	defer closeHandle(scm)
	defer closeHandle(svc)
	st, err := query(svc)
	if err != nil {
		return "", err
	}
	s := map[uint32]string{
		stateStopped: "stopped", stateStartPending: "starting", stateStopPending: "stopping", stateRunning: "running",
	}[st.CurrentState]
	if s == "" {
		s = fmt.Sprintf("state %d", st.CurrentState)
	}
	if st.CurrentState == stateStopped && st.Win32ExitCode != 0 {
		s += fmt.Sprintf(" (last run failed with code %d; see proctrace-service.log)", st.Win32ExitCode)
	}
	return s, nil
}

func query(svc uintptr) (serviceStatus, error) {
	var st serviceStatus
	if r, _, e := procQueryServiceStatus.Call(svc, uintptr(unsafe.Pointer(&st))); r == 0 {
		return st, fmt.Errorf("QueryServiceStatus: %w", e)
	}
	return st, nil
}

// waitFor polls until the service reaches want (or stops), or times out.
func waitFor(svc uintptr, want uint32, timeout time.Duration) (serviceStatus, error) {
	deadline := time.Now().Add(timeout)
	for {
		st, err := query(svc)
		if err != nil {
			return st, err
		}
		if st.CurrentState == want || st.CurrentState == stateStopped {
			return st, nil
		}
		if time.Now().After(deadline) {
			return st, fmt.Errorf("timed out waiting for the service (state %d)", st.CurrentState)
		}
		time.Sleep(250 * time.Millisecond)
	}
}
