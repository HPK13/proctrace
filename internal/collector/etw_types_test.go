//go:build amd64 || arm64

package collector

import (
	"testing"
	"unsafe"
)

// The expected values are sizeof/offsetof from the Windows SDK headers
// (evntrace.h, evntcons.h, tdh.h) for 64-bit Windows. A mismatch would make
// Windows read or write the wrong bytes, so these must never drift.
func TestETWStructLayout(t *testing.T) {
	var p eventTraceProperties
	var l eventTraceLogfile
	var r eventRecord
	checks := []struct {
		name      string
		got, want uintptr
	}{
		{"sizeof(GUID)", unsafe.Sizeof(guid{}), 16},
		{"sizeof(WNODE_HEADER)", unsafe.Sizeof(wnodeHeader{}), 48},
		{"sizeof(EVENT_TRACE_PROPERTIES)", unsafe.Sizeof(p), 120},
		{"EVENT_TRACE_PROPERTIES.LogFileMode", unsafe.Offsetof(p.LogFileMode), 64},
		{"EVENT_TRACE_PROPERTIES.FlushTimer", unsafe.Offsetof(p.FlushTimer), 68},
		{"EVENT_TRACE_PROPERTIES.EventsLost", unsafe.Offsetof(p.EventsLost), 88},
		{"EVENT_TRACE_PROPERTIES.LoggerThreadId", unsafe.Offsetof(p.LoggerThreadID), 104},
		{"EVENT_TRACE_PROPERTIES.LoggerNameOffset", unsafe.Offsetof(p.LoggerNameOffset), 116},
		{"sizeof(EVENT_TRACE_LOGFILEW)", unsafe.Sizeof(l), 448},
		{"EVENT_TRACE_LOGFILEW.ProcessTraceMode", unsafe.Offsetof(l.ProcessTraceMode), 28},
		{"EVENT_TRACE_LOGFILEW.LogfileHeader", unsafe.Offsetof(l.LogfileHeader), 120},
		{"EVENT_TRACE_LOGFILEW.BufferCallback", unsafe.Offsetof(l.BufferCallback), 400},
		{"EVENT_TRACE_LOGFILEW.EventRecordCallback", unsafe.Offsetof(l.EventRecordCallback), 424},
		{"EVENT_TRACE_LOGFILEW.Context", unsafe.Offsetof(l.Context), 440},
		{"sizeof(EVENT_DESCRIPTOR)", unsafe.Sizeof(eventDescriptor{}), 16},
		{"sizeof(EVENT_HEADER)", unsafe.Sizeof(eventHeader{}), 80},
		{"EVENT_HEADER.ProcessId", unsafe.Offsetof(r.EventHeader.ProcessID), 12},
		{"EVENT_HEADER.TimeStamp", unsafe.Offsetof(r.EventHeader.TimeStamp), 16},
		{"EVENT_HEADER.ProviderId", unsafe.Offsetof(r.EventHeader.ProviderID), 24},
		{"EVENT_HEADER.EventDescriptor", unsafe.Offsetof(r.EventHeader.EventDescriptor), 40},
		{"sizeof(EVENT_RECORD)", unsafe.Sizeof(r), 112},
		{"EVENT_RECORD.UserDataLength", unsafe.Offsetof(r.UserDataLength), 86},
		{"EVENT_RECORD.UserData", unsafe.Offsetof(r.UserData), 96},
		{"sizeof(PROPERTY_DATA_DESCRIPTOR)", unsafe.Sizeof(propertyDataDescriptor{}), 16},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}
