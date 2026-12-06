# Architecture

```
            ┌──────────────────────── proctrace agent ────────────────────────┐
            │                                                                  │
 OS ──────► │ collector ──► lineage ──► enrich ──► detect ──► redact ──► sinks │
            │ (snapshot,    (parent     (SHA-256,  (JSON       (secrets   ├ stdout│
            │  ETW next)    validation)  PE name,   rules)      masked)   ├ JSONL │
            │                            signer*)                         └ fwd ──────► HTTPS / mTLS
            └──────────────────────────────────────────────────────────────────┘    collector
                                                                     (spool file)
* planned
```

Collection, lineage, enrichment and detection are identical in both modes. The `mode` setting only chooses the output sink, so detection logic is written and tested once.

## Collector

`collector.Collector` is the extension point, and `collector.New` picks one from the `collector` setting. Both implementations emit each new process once, call `OnExit` when one ends, and call `OnScan` with the full live table every `scan_interval` (which keeps `state.json` current).

**ETW** (`etw_windows.go`, 64-bit Windows, admin) starts a real-time trace session named `proctrace` and enables `Microsoft-Windows-Kernel-Process` for process events. Windows calls back on a dedicated thread for every event; the callback copies the fields it needs, decoded by name with TDH from the provider's manifest, and queues them to the collector goroutine, which keeps the live process table, links parents and emits. Each start event is logged from the thread that called CreateProcess, so the event header's process ID is the **real creator**; comparing it with the claimed parent detects parent-PID spoofing. The start event has no command line, and reading it from the new process races against processes that exit within milliseconds (`reg.exe`, `schtasks.exe`). So the same session is also a system logger (`EVENT_TRACE_SYSTEM_LOGGER_MODE` with `EVENT_TRACE_FLAG_PROCESS`, Windows 8+) and receives the kernel's classic process events, whose start event carries the command line as recorded at creation. The two start events arrive in either order; `cmdJoiner` pairs them by PID and claimed parent, holding a start that has no command line for up to 300 ms. An exit that arrives before its start was emitted is parked and applied afterwards. Each command line is tagged with its source (`kernel` or `process`). If Windows refuses system-logger mode, the session runs without it and command lines come from the process only. Kernel paths (`\Device\HarddiskVolume3\...`) are mapped to drive letters. A session left behind by a crashed agent is replaced on start, and the session is stopped on exit.

**Snapshot** polls `CreateToolhelp32Snapshot` (Windows) or `/proc` (Linux) every `scan_interval` and emits processes not seen before, keyed on PID + start time so a reused PID counts as a new process. It misses anything that starts and exits between two scans. Each process is opened with `PROCESS_QUERY_LIMITED_INFORMATION` (the least access that works) for `GetProcessTimes`, `QueryFullProcessImageNameW` and `NtQueryInformationProcess(ProcessCommandLineInformation)`; the ETW collector uses the same calls.

## Lineage

The OS-reported PPID is not trusted on its own. A candidate parent is accepted only if it started before the child; otherwise the PID was reused. Rules that test the parent (`parent_name`, `parent_name_not`) never fire unless the parent is `verified`, which keeps PID-reuse mix-ups from becoming false alerts.

## Enrichment

Each executable is read once (cached by path, size and modification time) for its SHA-256 and, on Windows, its PE `OriginalFileName` from the version resource. The original name is set by the publisher at build time, so it survives renaming the file.

## Detection

Rules are data (`rules/default.json`), embedded in the binary with `go:embed` and compiled once at start-up. A custom rule file can replace them; the agent logs the rule source and its SHA-256 at start-up, so a swapped rule file is visible.

Before matching, each process is prepared once: `name` conditions also match the OriginalFileName, and command lines are normalised (Unicode dashes, carets, backticks, quotes and string concatenation removed). PowerShell `-EncodedCommand` payloads are decoded so regexes see the hidden script. An `except` block on a rule suppresses it for known-good cases instead of disabling it. All conditions in a rule must hold, and any entry in a list condition is enough. Each detection carries a reason string built from the conditions that matched, so an analyst can see *why* without reading the rule. Risk score = highest rule score + 5 per additional detection, capped at 100.

## Redaction

After detection and before output, command lines go through `internal/redact`, which masks passwords, tokens and keys (generic `key=value` and flag patterns, tool-specific arguments such as `net use` and `sqlcmd -P`, and known token formats). Rules therefore see the full command line, while nothing secret is stored or forwarded.

## Output

- `Writer`: JSONL to stdout.
- `File`: JSONL file with size-based rotation (`.1`).
- `Forwarder`: appends to a spool file. On each flush the spool is renamed to `.inflight` and POSTed as NDJSON. Bytes are dropped from `.inflight` only after a 2xx response. Writes never block on the network, and a crash or outage loses nothing that reached the spool.

## State file

Alongside the event log, the agent keeps a table of the processes currently running (`internal/state`). Each process is recorded with its analysis when first seen, and removed when a scan no longer finds it. After every scan the table is written to `state.json`, atomically (temporary file, then rename), so viewers such as the GUI can draw a live tree by reading a file. They never connect to the agent, which keeps no listening port. The format is in [schema.md](schema.md).

## Self-protection

- **Unsafe-install check:** when running elevated, the agent checks the owner and access list of its executable and folder, config, custom rules, certificates and data folder. If any non-admin principal can write to them, it refuses to start.
- **Private data folder:** when elevated, the agent restricts `data_dir` on every start to SYSTEM, Administrators and an optional read-only viewers group, removing the read access every user inherits from Program Files.
- **Confined output:** output file settings must be bare file names inside `data_dir`, which resolves relative to the executable, never the current directory.
- **DLL loading:** Windows DLLs are loaded by absolute System32 path (`internal/winapi`), so a DLL planted next to the exe is never loaded.

## Running as a service

`cmd/proctrace` has one agent function (`runAgent`) that returns errors instead of exiting, so it can run in a console (stopped by Ctrl+C) or under the Windows Service Control Manager (stopped by Windows). `internal/service` talks to the SCM directly through `advapi32.dll`:

- **Running:** Windows starts `proctrace.exe service -config ...`. `StartServiceCtrlDispatcher` connects to the SCM, which calls `serviceMain` on its own thread. It reports `RUNNING`, runs the agent, and reports `STOPPED`, with a failure code if the agent returned an error. Stop and shutdown requests arrive on the control handler, which reports `STOP_PENDING` and cancels the agent's context.
- **Managing:** `install` calls `CreateService` (automatic start, LocalSystem), sets a description, and sets recovery actions: restart after 5 s, 30 s and 60 s, also on non-crash failures. `start`, `stop`, `status` and `uninstall` use `StartService`, `ControlService`, `QueryServiceStatus` and `DeleteService`.

A service has no console, so its log goes to `proctrace-service.log` next to the executable, rotated at 10 MB. The structures passed to the SCM are checked against `winsvc.h` sizes in tests.

## Design constraints

- **Standard library only** (for now): small attack surface and supply chain, and a single static binary.
- **Read-only agent:** no remote command execution. An agent running as SYSTEM that accepts commands is a ready-made backdoor if the server is compromised.
- **Least privilege:** processes are opened with limited query rights only.
- **ECS field names**, so events need no custom parser downstream.