//go:build windows && (amd64 || arm64)

package collector

// ETW collector: a real-time Event Tracing for Windows session subscribed
// to the Microsoft-Windows-Kernel-Process provider. The kernel reports
// every process start (event 1) and exit (event 2) as it happens, so
// nothing is missed between polls.
//
// What ETW gives that polling cannot:
//   - every process, however short-lived
//   - exit time and exit code
//   - the real creator: a start event is logged from the thread that called
//     CreateProcess, so EVENT_HEADER.ProcessId is the creator even when the
//     ParentProcessID field was spoofed (MITRE T1134.004)
//
// What it does not give: the command line. The kernel-process start event
// carries no command line, so it is read from the new process immediately,
// as the snapshot collector does. Command-line spoofing (rewriting it after
// creation) is therefore still not detected.
//
// Event fields are decoded by name with TDH, which reads the provider's
// manifest, so the code does not depend on the event layout of a
// particular Windows version.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/HPK13/proctrace/internal/event"
	"github.com/HPK13/proctrace/internal/lineage"
	"github.com/HPK13/proctrace/internal/winapi"
)

var (
	modAdvapi32            = winapi.SystemDLL("advapi32.dll")
	modTdh                 = winapi.SystemDLL("tdh.dll")
	procStartTraceW        = modAdvapi32.NewProc("StartTraceW")
	procControlTraceW      = modAdvapi32.NewProc("ControlTraceW")
	procEnableTraceEx2     = modAdvapi32.NewProc("EnableTraceEx2")
	procOpenTraceW         = modAdvapi32.NewProc("OpenTraceW")
	procProcessTrace       = modAdvapi32.NewProc("ProcessTrace")
	procCloseTrace         = modAdvapi32.NewProc("CloseTrace")
	procTdhGetPropertySize = modTdh.NewProc("TdhGetPropertySize")
	procTdhGetProperty     = modTdh.NewProc("TdhGetProperty")
	procQueryDosDeviceW    = modKernel32.NewProc("QueryDosDeviceW")
)

const (
	wnodeFlagTracedGUID            = 0x00020000
	eventTraceRealTimeMode         = 0x00000100
	eventTraceUseMsFlushTimer      = 0x00000010 // FlushTimer in milliseconds (Windows 8+)
	flushMillis                    = 100
	eventTraceControlQuery         = 0
	eventTraceControlStop          = 1
	processTraceModeRealTime       = 0x00000100
	processTraceModeEventRecord    = 0x10000000
	eventControlCodeEnableProvider = 1
	traceLevelInformation          = 4
	keywordProcess                 = 0x10 // WINEVENT_KEYWORD_PROCESS

	errorAccessDenied         = 5
	errorInvalidParameter     = 87
	errorAlreadyExists        = 183
	errorNoSystemResources    = 1450
	eventIDProcessStart       = 1
	eventIDProcessStop        = 2
	invalidProcessTraceHandle = ^uint64(0)

	recordBuffer   = 4096        // events queued between the ETW thread and the collector
	exitedKeep     = time.Minute // exited processes kept for late parent lookups
	maxPropertyLen = 64 << 10    // largest event field accepted from TDH
)

// Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}.
var kernelProcessProvider = guid{0x22FB2CD6, 0x0E7B, 0x422B, [8]byte{0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}}

// Field names in the provider's manifest, kept alive for the program's
// lifetime because TDH receives raw pointers to them.
var (
	propProcessID       = utf16z("ProcessID")
	propParentProcessID = utf16z("ParentProcessID")
	propCreateTime      = utf16z("CreateTime")
	propExitTime        = utf16z("ExitTime")
	propExitCode        = utf16z("ExitCode")
	propImageName       = utf16z("ImageName")
)

func utf16z(s string) []uint16 { return append(utf16.Encode([]rune(s)), 0) }

// etwRecord is what the ETW callback extracts from one event.
type etwRecord struct {
	start    bool
	pid      int
	ppid     int // as claimed (start only)
	creator  int // real creator from the event header (start only)
	create   time.Time
	exit     time.Time
	exitCode *int
	image    string // NT path, e.g. \Device\HarddiskVolume3\Windows\System32\cmd.exe
}

type etwCollector struct {
	interval time.Duration
	hooks    Hooks
	session  uint64

	records   chan etwRecord
	dropped   atomic.Uint64 // queue full
	undecoded atomic.Uint64 // TDH could not read a required field
	devices   deviceMap
	stopOnce  sync.Once
}

// active is the collector the ETW callback delivers to. ETW callbacks get
// no Go context pointer (Go pointers may not be handed to Windows to keep),
// so there is one consumer at a time.
var active atomic.Pointer[etwCollector]

// eventCallback is created once: Windows allows a limited number of
// callbacks per process.
var eventCallback = syscall.NewCallback(onEvent)

// newProperties returns an EVENT_TRACE_PROPERTIES buffer with room for the
// session name after the structure. A []uint64 keeps it 8-byte aligned.
//
// fastFlush makes Windows deliver buffered events every 100 ms instead of
// every second. The start event carries no command line, so it has to be
// read from the new process before it exits: the sooner the event arrives,
// the shorter-lived the processes whose command line can still be read.
func newProperties(fastFlush bool) ([]uint64, *eventTraceProperties) {
	size := int(unsafe.Sizeof(eventTraceProperties{})) + 2*(len(ETWSessionName)+1) + 512
	buf := make([]uint64, (size+7)/8)
	p := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	p.Wnode.BufferSize = uint32(len(buf) * 8)
	p.Wnode.Flags = wnodeFlagTracedGUID
	p.Wnode.ClientContext = 1 // QPC clock; ETW converts to system time for consumers
	p.LogFileMode = eventTraceRealTimeMode
	p.FlushTimer = 1 // seconds
	if fastFlush {
		p.LogFileMode |= eventTraceUseMsFlushTimer
		p.FlushTimer = flushMillis
	}
	p.LoggerNameOffset = uint32(unsafe.Sizeof(eventTraceProperties{}))
	return buf, p
}

func controlTrace(session uint64, code uint32) (*eventTraceProperties, error) {
	buf, p := newProperties(false)
	var name *uint16
	if session == 0 {
		name, _ = syscall.UTF16PtrFromString(ETWSessionName)
	}
	r, _, _ := procControlTraceW.Call(uintptr(session), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(p)), uintptr(code))
	runtime.KeepAlive(buf)
	if r != 0 {
		return p, syscall.Errno(r)
	}
	return p, nil
}

// newETW starts the trace session and enables the provider. Events are
// consumed by Run.
func newETW(interval time.Duration, hooks Hooks) (Collector, error) {
	if err := modAdvapi32.Load(); err != nil {
		return nil, err
	}
	if err := modTdh.Load(); err != nil {
		return nil, err
	}
	name, _ := syscall.UTF16PtrFromString(ETWSessionName)

	start := func(fastFlush bool) (uint64, syscall.Errno) {
		buf, p := newProperties(fastFlush)
		var h uint64
		r, _, _ := procStartTraceW.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(p)))
		runtime.KeepAlive(buf)
		return h, syscall.Errno(r)
	}
	fastFlush := true
	session, errno := start(fastFlush)
	if errno == errorAlreadyExists {
		// Left over from an agent that did not shut down cleanly.
		controlTrace(0, eventTraceControlStop)
		session, errno = start(fastFlush)
	}
	if errno == errorInvalidParameter {
		// Windows versions without millisecond flush timers.
		fastFlush = false
		session, errno = start(fastFlush)
	}
	switch errno {
	case 0:
	case errorAccessDenied:
		return nil, errors.New("starting a trace session needs administrator rights")
	case errorNoSystemResources:
		return nil, errors.New("Windows has no free trace sessions (limit reached)")
	default:
		return nil, fmt.Errorf("StartTrace: %w", errno)
	}

	if !fastFlush {
		log.Printf("ETW: millisecond flush timer not supported; events are delivered up to 1 s late, so command lines of processes shorter than that may be missing")
	}

	r, _, _ := procEnableTraceEx2.Call(uintptr(session), uintptr(unsafe.Pointer(&kernelProcessProvider)),
		eventControlCodeEnableProvider, traceLevelInformation, keywordProcess, 0, 0, 0)
	if r != 0 {
		controlTrace(session, eventTraceControlStop)
		return nil, fmt.Errorf("EnableTraceEx2: %w", syscall.Errno(r))
	}
	return &etwCollector{
		interval: interval,
		hooks:    hooks,
		session:  session,
		records:  make(chan etwRecord, recordBuffer),
	}, nil
}

func (c *etwCollector) stopSession() {
	c.stopOnce.Do(func() {
		p, err := controlTrace(c.session, eventTraceControlStop)
		if err == nil && (p.EventsLost > 0 || p.RealTimeBuffersLost > 0) {
			log.Printf("ETW: Windows dropped %d events (%d buffers) during the session", p.EventsLost, p.RealTimeBuffersLost)
		}
		if n := c.dropped.Load(); n > 0 {
			log.Printf("ETW: %d events dropped because the agent fell behind", n)
		}
		if n := c.undecoded.Load(); n > 0 {
			log.Printf("ETW: %d events could not be decoded", n)
		}
	})
}

// Run consumes events until ctx is cancelled. Processes already running
// are listed once at start and emitted with initial = true.
func (c *etwCollector) Run(ctx context.Context, emit EmitFunc) error {
	active.Store(c)
	defer active.Store(nil)
	defer c.stopSession()

	// Start consuming before listing existing processes, so a process that
	// starts during the listing is not missed (duplicates are dropped below).
	logger, _ := syscall.UTF16PtrFromString(ETWSessionName)
	lf := eventTraceLogfile{
		LoggerName:          logger,
		ProcessTraceMode:    processTraceModeRealTime | processTraceModeEventRecord,
		EventRecordCallback: eventCallback,
	}
	r, _, e := procOpenTraceW.Call(uintptr(unsafe.Pointer(&lf)))
	handle := uint64(r)
	if handle == invalidProcessTraceHandle {
		return fmt.Errorf("OpenTrace: %v", e)
	}
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // ProcessTrace blocks this thread and calls back on it
		h := handle
		r, _, _ := procProcessTrace.Call(uintptr(unsafe.Pointer(&h)), 1, 0, 0)
		if r != 0 {
			done <- syscall.Errno(r)
			return
		}
		done <- nil
	}()
	defer func() {
		c.stopSession() // makes ProcessTrace return
		procCloseTrace.Call(uintptr(handle))
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}()

	initial, err := listProcesses()
	if err != nil {
		return err
	}
	live := lineage.Table{}
	seen := map[procKey]bool{}
	for _, p := range initial {
		live[p.PID] = p
		seen[keyOf(p)] = true
	}
	for _, p := range initial {
		lineage.Link(&p, live)
		emit(p, true)
	}

	exited := lineage.Table{}
	exitedAt := map[int]time.Time{}
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil

		case err := <-done:
			if err == nil {
				err = errors.New("session stopped")
			}
			return fmt.Errorf("ETW session ended unexpectedly: %v", err)

		case rec := <-c.records:
			if rec.start {
				p := c.started(rec, live)
				k := keyOf(p)
				if seen[k] {
					continue // already listed in the initial snapshot
				}
				seen[k] = true
				lineage.Link(&p, live, exited)
				live[p.PID] = p
				emit(p, false)
				continue
			}
			p, ok := live[rec.pid]
			if !ok || (!p.Start.IsZero() && !rec.create.IsZero() && !p.Start.Equal(rec.create)) {
				continue // a process proctrace never saw start
			}
			delete(live, rec.pid)
			delete(seen, keyOf(p))
			p.End, p.ExitCode = rec.exit, rec.exitCode
			exited[p.PID], exitedAt[p.PID] = p, time.Now()
			if c.hooks.OnExit != nil {
				c.hooks.OnExit(p)
			}

		case <-ticker.C:
			for pid, at := range exitedAt {
				if time.Since(at) > exitedKeep {
					delete(exited, pid)
					delete(exitedAt, pid)
				}
			}
			if c.hooks.OnScan != nil {
				all := make([]event.Process, 0, len(live))
				for _, p := range live {
					all = append(all, p)
				}
				c.hooks.OnScan(all)
			}
		}
	}
}

// started turns a start record into a Process, reading what ETW does not
// carry (command line, Win32 path) from the process itself if it is still
// running.
func (c *etwCollector) started(rec etwRecord, live lineage.Table) event.Process {
	p := event.Process{
		PID:        rec.pid,
		PPID:       rec.ppid,
		Start:      rec.create.UTC(),
		CreatorPID: rec.creator,
	}
	if path := c.devices.toDOS(rec.image); path != "" {
		p.Executable = path
		p.Name = filepath.Base(path)
	}
	etwStart, etwPath := p.Start, p.Executable
	fillDetails(&p) // command line and exact path, if the process can be opened
	if !etwStart.IsZero() {
		p.Start = etwStart // keep the kernel's timestamp as the identity
	}
	if p.Executable == "" {
		// The process was opened but is already exiting and can no longer
		// report its path: keep the one from the kernel event.
		p.Executable = etwPath
	}
	if p.Name == "" && p.Executable != "" {
		p.Name = filepath.Base(p.Executable)
	}
	if cr, ok := live[rec.creator]; ok {
		p.CreatorName, p.CreatorExecutable = cr.Name, cr.Executable
	}
	return p
}

// onEvent runs on the ETW thread for every event. It copies the fields
// proctrace needs and hands them to Run; the record is only valid during
// the call.
func onEvent(rec *eventRecord) uintptr {
	c := active.Load()
	if c == nil || rec.EventHeader.ProviderID != kernelProcessProvider {
		return 0
	}
	var r etwRecord
	var ok bool
	switch rec.EventHeader.EventDescriptor.ID {
	case eventIDProcessStart:
		r.start = true
		r.creator = int(rec.EventHeader.ProcessID)
		var pid, ppid uint32
		if pid, ok = propUint32(rec, propProcessID); !ok {
			break
		}
		if ppid, ok = propUint32(rec, propParentProcessID); !ok {
			break
		}
		r.pid, r.ppid = int(pid), int(ppid)
		r.create, _ = propFiletime(rec, propCreateTime)
		r.image, _ = propString(rec, propImageName)
	case eventIDProcessStop:
		var pid uint32
		if pid, ok = propUint32(rec, propProcessID); !ok {
			break
		}
		r.pid = int(pid)
		r.create, _ = propFiletime(rec, propCreateTime)
		r.exit, _ = propFiletime(rec, propExitTime)
		if code, ok := propUint32(rec, propExitCode); ok {
			v := int(int32(code)) // NTSTATUS-style codes read as signed
			r.exitCode = &v
		}
	default:
		return 0
	}
	if !ok {
		c.undecoded.Add(1)
		return 0
	}
	select {
	case c.records <- r:
	default:
		c.dropped.Add(1)
	}
	return 0
}

// property reads one named field of an event with TDH.
func property(rec *eventRecord, name []uint16) ([]byte, bool) {
	desc := propertyDataDescriptor{PropertyName: uint64(uintptr(unsafe.Pointer(&name[0]))), ArrayIndex: 0xFFFFFFFF}
	var size uint32
	r, _, _ := procTdhGetPropertySize.Call(uintptr(unsafe.Pointer(rec)), 0, 0, 1,
		uintptr(unsafe.Pointer(&desc)), uintptr(unsafe.Pointer(&size)))
	if r != 0 || size == 0 || size > maxPropertyLen {
		return nil, false
	}
	buf := make([]byte, size)
	r, _, _ = procTdhGetProperty.Call(uintptr(unsafe.Pointer(rec)), 0, 0, 1,
		uintptr(unsafe.Pointer(&desc)), uintptr(size), uintptr(unsafe.Pointer(&buf[0])))
	if r != 0 {
		return nil, false
	}
	return buf, true
}

func propUint32(rec *eventRecord, name []uint16) (uint32, bool) {
	b, ok := property(rec, name)
	if !ok || len(b) < 4 {
		return 0, false
	}
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24, true
}

func propFiletime(rec *eventRecord, name []uint16) (time.Time, bool) {
	b, ok := property(rec, name)
	if !ok || len(b) < 8 {
		return time.Time{}, false
	}
	ft := syscall.Filetime{
		LowDateTime:  uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24,
		HighDateTime: uint32(b[4]) | uint32(b[5])<<8 | uint32(b[6])<<16 | uint32(b[7])<<24,
	}
	if ft.LowDateTime == 0 && ft.HighDateTime == 0 {
		return time.Time{}, false
	}
	return time.Unix(0, ft.Nanoseconds()).UTC(), true
}

func propString(rec *eventRecord, name []uint16) (string, bool) {
	b, ok := property(rec, name)
	if !ok {
		return "", false
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return syscall.UTF16ToString(u), true
}

// deviceMap converts kernel paths (\Device\HarddiskVolume3\...) to drive
// paths (C:\...).
type deviceMap struct {
	mu        sync.Mutex
	devices   map[string]string // lower-case device -> "C:"
	refreshed time.Time
}

func (d *deviceMap) refresh() {
	d.devices = map[string]string{}
	d.refreshed = time.Now()
	buf := make([]uint16, 1024)
	for drive := 'A'; drive <= 'Z'; drive++ {
		name, _ := syscall.UTF16PtrFromString(string(drive) + ":")
		n, _, _ := procQueryDosDeviceW.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n == 0 {
			continue
		}
		if target := syscall.UTF16ToString(buf); target != "" {
			d.devices[strings.ToLower(target)] = string(drive) + ":"
		}
	}
}

func (d *deviceMap) toDOS(nt string) string {
	switch {
	case nt == "":
		return ""
	case len(nt) >= 2 && nt[1] == ':':
		return nt
	case strings.HasPrefix(nt, `\??\`):
		return nt[4:]
	case strings.HasPrefix(strings.ToLower(nt), `\systemroot\`):
		return filepath.Join(filepath.Dir(winapi.SystemDirectory()), nt[len(`\SystemRoot\`):])
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	lookup := func() string {
		low := strings.ToLower(nt)
		for dev, drive := range d.devices {
			if strings.HasPrefix(low, dev+`\`) {
				return drive + nt[len(dev):]
			}
		}
		return ""
	}
	if d.devices == nil {
		d.refresh()
	}
	if p := lookup(); p != "" {
		return p
	}
	if time.Since(d.refreshed) > 10*time.Second { // a drive may have been mounted since
		d.refresh()
		if p := lookup(); p != "" {
			return p
		}
	}
	return nt
}
