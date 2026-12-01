package viewer

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// Settings are the viewer's own preferences, stored per user.
type Settings struct {
	DataDir     string `json:"dataDir"`     // the agent's data folder
	MinScore    int    `json:"minScore"`    // alerts below this are shown as informational
	PollSeconds int    `json:"pollSeconds"` // how often the tree refreshes
}

// DefaultDataDir is where an agent installed as described in the README
// keeps its data.
func DefaultDataDir() string {
	if runtime.GOOS == "windows" {
		pf := os.Getenv("ProgramFiles")
		if pf == "" {
			pf = `C:\Program Files`
		}
		return filepath.Join(pf, "proctrace", "data")
	}
	return "/opt/proctrace/data"
}

// DefaultSettings returns the settings used before any are saved.
func DefaultSettings() Settings {
	return Settings{DataDir: DefaultDataDir(), MinScore: 50, PollSeconds: 2}
}

// Validate checks and normalises s.
func (s *Settings) Validate() error {
	if s.DataDir == "" {
		return errors.New("choose the agent's data folder")
	}
	if !filepath.IsAbs(s.DataDir) {
		return fmt.Errorf("the data folder must be a full path, got %q", s.DataDir)
	}
	s.DataDir = filepath.Clean(s.DataDir)
	if s.MinScore < 0 || s.MinScore > 100 {
		return errors.New("the alert threshold must be between 0 and 100")
	}
	if s.PollSeconds < 1 || s.PollSeconds > 60 {
		return errors.New("the refresh interval must be between 1 and 60 seconds")
	}
	return nil
}

// SettingsPath is where settings are stored (per user, e.g.
// %AppData%\proctrace-ui\settings.json).
func SettingsPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "proctrace-ui", "settings.json"), nil
}

// LoadSettings reads settings from path, falling back to defaults for a
// missing or invalid file.
func LoadSettings(path string) Settings {
	s := DefaultSettings()
	data, err := os.ReadFile(path)
	if err != nil {
		return s
	}
	loaded := DefaultSettings()
	if json.Unmarshal(data, &loaded) != nil || loaded.Validate() != nil {
		return s
	}
	return loaded
}

// SaveSettings validates s and writes it to path.
func SaveSettings(path string, s Settings) (Settings, error) {
	if err := s.Validate(); err != nil {
		return s, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return s, err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return s, err
	}
	return s, os.WriteFile(path, append(data, '\n'), 0o600)
}
