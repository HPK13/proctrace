# proctrace-ui

A desktop viewer for proctrace, built with [Wails v2](https://wails.io). It shows the live process tree, alerts and per-process details from a running proctrace agent.

![proctrace-ui](../docs/gui.png)

The GUI is **read-only**. It never talks to the agent and never changes anything on the machine. It only reads two files from the agent's data folder:

| File | Used for |
|---|---|
| `state.json` | The process tree and details, re-read every poll (default 2 s) |
| `events.jsonl` | The Alerts tab (last 4 MB, newest first) |

Both formats are described in [docs/schema.md](../docs/schema.md). The GUI understands schema version 1 and shows a warning if the agent writes a newer one.

## What it shows

- **Status bar:** online (state fresh), stale (agent stopped or stuck), missing, or access denied, plus the collector (ETW or snapshot), host and agent version.
- **Processes:** the tree from verified parents only. A process whose claimed parent failed the creation-time check, or whose parent has exited, appears as a root. You can search by name, PID, path, command line or rule ID, and tick *Score ≥ 50 only* to show flagged processes with their ancestors.
- **Alerts:** recent alerts from `events.jsonl`, including ones for processes that have already exited. Click one to see its details.
- **Details:** detections with their reason and ATT&CK technique, path, command line, hashes and creator. When the real creator differs from the claimed parent (PT-W016), the details show both.
- **Settings:** data folder, the score threshold (default 50) for the *flagged* counter and filter, and the poll interval. Saved to `%AppData%\proctrace-ui\settings.json`.

The *VirusTotal* and *ATT&CK* buttons open your browser. Only a validated SHA-256 or technique ID (such as `T1036.005`) is ever put into the URL, and nothing is uploaded.

## Requirements

- Go 1.26 or newer (the version `go mod tidy` set in `ui/go.mod` for Wails' dependencies; the agent itself still builds with 1.24)
- WebView2 runtime (built into Windows 11 and up-to-date Windows 10)
- Wails CLI:

  ```powershell
  go install github.com/wailsapp/wails/v2/cmd/wails@latest
  wails doctor
  ```

No Node.js or npm is needed. The frontend is plain HTML, CSS and JavaScript in `frontend/dist`, with no build step.

## Build

From the `ui` folder of the repo (not from Program Files):

```powershell
cd ui
go get github.com/wailsapp/wails/v2@latest
go mod tidy
wails build -ldflags "-X main.version=v0.6.0"
```

The result is `ui\build\bin\proctrace-ui.exe`. `go get` and `go mod tidy` are only needed the first time, or after updating Wails; they add `go.sum` and the Wails requirement to `ui/go.mod`, and both should be committed.

`ui` is its own Go module, so the agent keeps zero third-party dependencies and `go test ./...` at the repo root does not build the GUI.

If `wails build` complains about the empty `frontend:install` / `frontend:build` commands in `wails.json`, add `-s` (skip frontend build): `wails build -s -ldflags "-X main.version=v0.6.0"`.

## Run

1. Make sure the agent is running (`proctrace status` shows `running`).
2. Make sure your normal account can read the data folder. Add it to the viewers group once from an **admin** PowerShell, then sign out and back in so the new group membership takes effect:

   ```powershell
   net localgroup "proctrace Viewers" $env:USERNAME /add
   ```

3. Start `proctrace-ui.exe` as a **normal user**. It does not need, and should not get, admin rights.

If the status says *access denied*, the account is not in the group yet, or you have not signed out since adding it. If it says *missing*, the data folder in Settings does not match `data_dir` in the agent's config. The default is `C:\Program Files\proctrace\data`.

In forward mode the agent writes no `events.jsonl`, so the Alerts tab is empty. The process tree still works, because `state.json` is always written.

## Develop

```powershell
cd ui
wails dev
```

To work on the frontend without Wails or an agent, open `frontend/dist/index.html` directly in a browser. When the Wails bindings are absent it loads sample data from `demo.js` and shows *Demo data* in the status bar.

Tests:

```powershell
cd ui
go test ./...
node --test frontend/tests/app.test.js
```

## Security notes

- **Read-only access.** The viewers group has read and execute rights on the data folder, nothing more. A compromised GUI cannot change rules, config or logs.
- **No HTML from data.** Process names, paths and command lines come from untrusted programs. They are rendered with `textContent`, never `innerHTML`, so a process named `<img onerror=...>` shows up as text.
- **Strict Content Security Policy.** Only the app's own scripts and styles can load; no inline script, no remote content, no forms.
- **Validated links.** URLs are built in Go from values that match a strict pattern. Arbitrary text from a process can never become a link.
- **Shared file access.** Files are opened with `FILE_SHARE_DELETE`, so the GUI never blocks the agent's atomic replacement of `state.json` or log rotation.

## Layout

```
main.go                   Wails entry point, window options
app.go                    methods bound to the frontend (window.go.main.App)
internal/viewer/          reads state.json and events.jsonl, settings, link validation
frontend/dist/            index.html, style.css, app.js, demo.js
frontend/tests/           Node tests for the pure JavaScript helpers
wails.json                Wails project file
```