package service

// Windows service structures, written out so their layout matches winsvc.h.
// types_test.go checks the sizes on 64-bit platforms.

// serviceStatus is SERVICE_STATUS.
type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

// serviceTableEntry is SERVICE_TABLE_ENTRYW.
type serviceTableEntry struct {
	ServiceName *uint16
	ServiceProc uintptr
}

// serviceDescription is SERVICE_DESCRIPTIONW.
type serviceDescription struct {
	Description *uint16
}

// scAction is SC_ACTION: what the service manager does after a failure.
type scAction struct {
	Type  uint32
	Delay uint32 // milliseconds
}

// serviceFailureActions is SERVICE_FAILURE_ACTIONSW.
type serviceFailureActions struct {
	ResetPeriod  uint32 // seconds without failure before the count resets
	RebootMsg    *uint16
	Command      *uint16
	ActionsCount uint32
	Actions      *scAction
}

// serviceFailureActionsFlag is SERVICE_FAILURE_ACTIONS_FLAG.
type serviceFailureActionsFlag struct {
	FailureActionsOnNonCrashFailures int32
}
