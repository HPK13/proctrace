//go:build amd64 || arm64

package collector

// Windows ETW structures for 64-bit Windows, written out field by field so
// their memory layout matches the Windows SDK exactly. etw_types_test.go
// checks every size and offset the code relies on, on any 64-bit platform.

// guid is the Windows GUID structure.
type guid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

// wnodeHeader is WNODE_HEADER (48 bytes).
type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	GUID              guid
	ClientContext     uint32
	Flags             uint32
}

// eventTraceProperties is EVENT_TRACE_PROPERTIES (120 bytes). The session
// name is stored in the same buffer, right after the structure.
type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

// eventTraceLogfile is EVENT_TRACE_LOGFILEW (448 bytes). The parts proctrace
// never reads (CurrentEvent, LogfileHeader) are kept as opaque bytes.
type eventTraceLogfile struct {
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	CurrentEvent        [88]byte  // EVENT_TRACE
	LogfileHeader       [280]byte // TRACE_LOGFILE_HEADER
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	_                   uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	_                   uint32
	Context             uintptr
}

// eventDescriptor is EVENT_DESCRIPTOR (16 bytes).
type eventDescriptor struct {
	ID      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

// eventHeader is EVENT_HEADER (80 bytes). ProcessID is the process the
// event was logged from: for a process-start event, the real creator.
type eventHeader struct {
	Size            uint16
	HeaderType      uint16
	Flags           uint16
	EventProperty   uint16
	ThreadID        uint32
	ProcessID       uint32
	TimeStamp       int64
	ProviderID      guid
	EventDescriptor eventDescriptor
	ProcessorTime   uint64
	ActivityID      guid
}

// eventRecord is EVENT_RECORD (112 bytes).
type eventRecord struct {
	EventHeader       eventHeader
	BufferContext     uint32 // ETW_BUFFER_CONTEXT
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          uintptr
	UserContext       uintptr
}

// propertyDataDescriptor is PROPERTY_DATA_DESCRIPTOR (16 bytes), used to
// ask TDH for one named field of an event.
type propertyDataDescriptor struct {
	PropertyName uint64 // pointer to a UTF-16 name
	ArrayIndex   uint32
	Reserved     uint32
}
