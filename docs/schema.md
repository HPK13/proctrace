# Output schema (version 1)

This is the contract for anything that reads proctrace output: the GUI, scripts, SIEM pipelines. Field names follow the [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html) where one exists; proctrace-specific fields live under `proctrace`.

## Versioning

Every record carries a schema version: `proctrace.schema_version` in events, `schema_version` at the top of `state.json`.

- **Adding** a field keeps the version. Readers must ignore fields they don't know.
- **Removing, renaming or changing the meaning** of a field increments the version.
- A reader that sees a version newer than it supports should warn and read what it can.

## Files

All files live in the data folder (`data_dir`, by default `data\` next to the executable).

| File | Written | Content |
|---|---|---|
| `events.jsonl` | Appended as processes are seen | One event per line; rotated to `events.jsonl.1` at `local.max_size_mb` |
| `state.json` | Replaced after every scan | The processes running right now, with their scores |
| `spool.jsonl` | Forward mode only | Events waiting to be sent |

### Access

When the agent runs elevated, it sets the data folder's permissions on every start:

- **Full control:** SYSTEM and Administrators.
- **Read only:** members of the local group named in `viewers_group` (default `proctrace Viewers`), if that group exists.
- **Nobody else.** Permissions inherited from Program Files (where all users can read) are removed.

To let your own account read the data, for example to run the GUI without admin rights:

```powershell
net localgroup "proctrace Viewers" /add
net localgroup "proctrace Viewers" $env:USERNAME /add
```

Then sign out and back in (group membership is read at sign-in) and restart the agent.

## Event record (`events.jsonl`)

```jsonc
{
  "@timestamp": "2026-11-26T03:32:56Z",          // when the event was written (UTC)
  "agent":   { "name": "proctrace", "type": "endpoint", "version": "v0.3.0" },
  "host":    { "hostname": "iworld", "os": { "type": "windows" } },
  "event": {
    "kind": "alert",                // "alert" if any rule matched, else "event"
    "category": ["process"],
    "type": ["start"],              // "start": started while the agent ran; "info": already running at agent start; "end": exited
    "action": "process-started",    // or "process-observed", "process-ended"
    "risk_score": 75                // 0-100
  },
  "process": {
    "pid": 7412,
    "name": "update.exe",
    "executable": "C:\\Users\\bob\\Downloads\\update.exe",   // absent if unreadable
    "command_line": "update.exe -c ...",                    // redacted; absent if unreadable or dropped
    "start": "2026-11-26T03:32:55Z",
    "hash": { "sha256": "…" },
    "pe": { "original_file_name": "PowerShell.EXE" },
    "parent": { "pid": 6120, "name": "WINWORD.EXE", "executable": "…", "start": "…" },

    // End events only (ETW collector; absent when the snapshot collector noticed the exit):
    "end": "…",                      // exit time
    "exit_code": 0,                  // exit status

    // Reserved, not filled yet:
    "code_signature": { "exists": true, "trusted": true, "subject_name": "Microsoft Windows", "status": "trusted" }  // Authenticode
  },
  "proctrace": {
    "schema_version": 1,
    "parent_status": "verified",     // verified | parent_exited | pid_reused | no_parent
    "detections": [
      { "rule_id": "PT-W014", "title": "Renamed Windows system utility", "severity": "high",
        "score": 75, "attack": ["T1036.003"], "reason": "renamed copy of powershell.exe running as update.exe" }
    ],
    // ETW collector only: the process that really created this one. Differs
    // from process.parent.pid when the parent was spoofed (rule PT-W016).
    "creator_pid": 6120,
    "creator_name": "WINWORD.EXE",
    "creator_executable": "C:\\Program Files\\…\\WINWORD.EXE",
    // Where process.command_line came from (absent when none was captured):
    //   "kernel"  recorded by the kernel when the process was created (ETW collector)
    //   "process" read from the running process afterwards; a process can
    //             change this copy after it starts
    "command_line_source": "kernel"
  }
}
```

An **end** event is written when a process that matched a rule exits. It repeats the detections and score from its start, and adds `process.end` and `process.exit_code` when the ETW collector knows them. Exits of unflagged processes only remove them from `state.json`.

Optional fields are omitted rather than written empty. `process.parent` is present whenever the OS reports a parent PID; it has only `pid` when the parent couldn't be verified (see `parent_status`).

## State file (`state.json`)

```jsonc
{
  "schema_version": 1,
  "generated_at": "2026-11-26T03:32:58Z",
  "agent": { … }, "host": { … },
  "collector": "etw",               // or "snapshot"
  "scan_interval": "2s",             // with ETW: how often this file is refreshed
  "summary": { "processes": 294, "alerting": 1, "max_score": 75 },
  "processes": [                    // sorted by PID
    {
      "process":    { … },          // same as an event's "process"
      "risk_score": 75,
      "proctrace":  { … },          // same as an event's "proctrace"
      "first_seen": "2026-11-26T03:32:56Z"
    }
  ]
}
```

To draw a tree, link each entry to the entry whose `process.pid` equals its `process.parent.pid`. When `parent_status` isn't `verified`, or no entry has that PID, treat the process as a root.

### Reading it safely

- **Open, read the whole file, close.** The agent replaces `state.json` by writing `state.json.tmp` and renaming it over the old file. On Windows the rename fails while a reader keeps the file open; the agent retries after the next scan, so a reader that holds the file only blocks one update.
- **Check freshness.** If `generated_at` is older than about three `scan_interval`s, the agent has stopped. Show it as offline rather than showing stale processes as running.
- **Ignore `state.json.tmp`.** It's an incomplete write in progress.