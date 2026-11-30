//go:build amd64 || arm64

package service

import (
	"testing"
	"unsafe"
)

// Expected values are sizeof/offsetof from winsvc.h for 64-bit Windows.
func TestServiceStructLayout(t *testing.T) {
	var fa serviceFailureActions
	checks := []struct {
		name      string
		got, want uintptr
	}{
		{"sizeof(SERVICE_STATUS)", unsafe.Sizeof(serviceStatus{}), 28},
		{"sizeof(SERVICE_TABLE_ENTRYW)", unsafe.Sizeof(serviceTableEntry{}), 16},
		{"sizeof(SERVICE_DESCRIPTIONW)", unsafe.Sizeof(serviceDescription{}), 8},
		{"sizeof(SC_ACTION)", unsafe.Sizeof(scAction{}), 8},
		{"sizeof(SERVICE_FAILURE_ACTIONSW)", unsafe.Sizeof(fa), 40},
		{"SERVICE_FAILURE_ACTIONSW.lpRebootMsg", unsafe.Offsetof(fa.RebootMsg), 8},
		{"SERVICE_FAILURE_ACTIONSW.cActions", unsafe.Offsetof(fa.ActionsCount), 24},
		{"SERVICE_FAILURE_ACTIONSW.lpsaActions", unsafe.Offsetof(fa.Actions), 32},
		{"sizeof(SERVICE_FAILURE_ACTIONS_FLAG)", unsafe.Sizeof(serviceFailureActionsFlag{}), 4},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}
