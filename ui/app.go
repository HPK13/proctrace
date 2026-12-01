package main

import (
	"context"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/HPK13/proctrace/ui/internal/viewer"
)

// App is the backend the frontend calls (window.go.main.App.* in JS).
// Each exported method becomes a JavaScript function returning a Promise.
type App struct {
	ctx context.Context

	mu           sync.Mutex
	settings     viewer.Settings
	settingsPath string
}

// NewApp loads the saved settings, or defaults.
func NewApp() *App {
	a := &App{settings: viewer.DefaultSettings()}
	if p, err := viewer.SettingsPath(); err == nil {
		a.settingsPath = p
		a.settings = viewer.LoadSettings(p)
	}
	return a
}

func (a *App) startup(ctx context.Context) { a.ctx = ctx }

func (a *App) dataDir() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.settings.DataDir
}

// Snapshot returns the agent's status and current process list.
func (a *App) Snapshot() viewer.Snapshot {
	return viewer.ReadState(a.dataDir(), time.Now())
}

// Alerts returns up to limit of the newest alerts, newest first.
func (a *App) Alerts(limit int) viewer.AlertList {
	return viewer.ReadAlerts(a.dataDir(), limit)
}

// GetSettings returns the current settings.
func (a *App) GetSettings() viewer.Settings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.settings
}

// SaveSettings validates, stores and applies new settings.
func (a *App) SaveSettings(s viewer.Settings) (viewer.Settings, error) {
	if a.settingsPath == "" {
		if err := s.Validate(); err != nil {
			return s, err
		}
	} else {
		var err error
		if s, err = viewer.SaveSettings(a.settingsPath, s); err != nil {
			return s, err
		}
	}
	a.mu.Lock()
	a.settings = s
	a.mu.Unlock()
	return s, nil
}

// ChooseDataDir shows a folder picker; "" means cancelled.
func (a *App) ChooseDataDir() (string, error) {
	return runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{
		Title:            "Choose the proctrace data folder",
		DefaultDirectory: a.dataDir(),
	})
}

// OpenVirusTotal opens VirusTotal's page for a SHA-256 in the browser.
func (a *App) OpenVirusTotal(sha256 string) error {
	u, err := viewer.VirusTotalURL(sha256)
	if err != nil {
		return err
	}
	runtime.BrowserOpenURL(a.ctx, u)
	return nil
}

// OpenAttack opens a MITRE ATT&CK technique page in the browser.
func (a *App) OpenAttack(technique string) error {
	u, err := viewer.AttackURL(technique)
	if err != nil {
		return err
	}
	runtime.BrowserOpenURL(a.ctx, u)
	return nil
}

// Version returns the viewer's version.
func (a *App) Version() string { return version }
