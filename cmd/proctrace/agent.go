package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/HPK13/proctrace/internal/collector"
	"github.com/HPK13/proctrace/internal/config"
	"github.com/HPK13/proctrace/internal/detect"
	"github.com/HPK13/proctrace/internal/enrich"
	"github.com/HPK13/proctrace/internal/event"
	"github.com/HPK13/proctrace/internal/harden"
	"github.com/HPK13/proctrace/internal/output"
	"github.com/HPK13/proctrace/internal/redact"
	"github.com/HPK13/proctrace/internal/state"
	"github.com/HPK13/proctrace/rules"
)

// options are the command-line settings that shape a run of the agent.
type options struct {
	cfgPath     string // absolute, or "" for defaults
	rulesPath   string // absolute override, or ""
	collector   string // override, or ""
	once        bool
	alertsOnly  bool
	allowUnsafe bool
	asService   bool // started by the Windows Service Control Manager
}

// loadConfig reads the config (or defaults) and applies the overrides.
func loadConfig(o options) (config.Config, error) {
	_, exeDir, err := executable()
	if err != nil {
		return config.Config{}, err
	}
	cfg := config.Default()
	configDir := exeDir
	if o.cfgPath != "" {
		if cfg, err = config.Load(o.cfgPath); err != nil {
			return cfg, fmt.Errorf("config: %w", err)
		}
		configDir = filepath.Dir(o.cfgPath)
	}
	cfg.Resolve(configDir, exeDir)
	if o.rulesPath != "" {
		cfg.RulesPath = o.rulesPath
	}
	if o.alertsOnly {
		cfg.OnlyAlerts = true
	}
	if o.collector != "" {
		cfg.Collector = o.collector
	}
	if o.asService {
		cfg.Stdout = false // there is no console
	}
	return cfg, cfg.Validate()
}

// runAgent runs the agent until ctx is cancelled (or, with o.once, scans
// once). Errors are returned rather than ending the program, so the
// service wrapper can report them to Windows.
func runAgent(ctx context.Context, o options) error {
	cfg, err := loadConfig(o)
	if err != nil {
		return err
	}
	exe, _, err := executable()
	if err != nil {
		return err
	}

	// Refuse to run with admin rights from files a normal user can change.
	targets := []harden.Target{{Path: exe, Role: "executable"}}
	if o.cfgPath != "" {
		targets = append(targets, harden.Target{Path: o.cfgPath, Role: "config"})
	}
	if cfg.RulesPath != "" {
		targets = append(targets, harden.Target{Path: cfg.RulesPath, Role: "rules"})
	}
	if !o.once {
		if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
			return fmt.Errorf("data_dir: %w", err)
		}
		// The data folder holds every command line seen on the machine, so
		// when running elevated restrict it to admins (and the viewers group).
		if harden.Elevated() {
			note, err := harden.LockDown(cfg.DataDir, cfg.ViewersGroup)
			if err != nil {
				return fmt.Errorf("data_dir: cannot restrict permissions: %w", err)
			}
			if note != "" {
				log.Printf("note: %s", note)
			}
		}
		targets = append(targets, harden.Target{Path: cfg.DataDir, Dir: true, Role: "data folder"})
	}
	for _, f := range []string{cfg.Forward.CAFile, cfg.Forward.CertFile, cfg.Forward.KeyFile} {
		if cfg.Mode == config.ModeForward && f != "" {
			targets = append(targets, harden.Target{Path: f, Role: "certificate"})
		}
	}
	if err := safetyCheck(targets, o.allowUnsafe); err != nil {
		return err
	}

	engine, err := loadRules(cfg.RulesPath)
	if err != nil {
		return fmt.Errorf("rules: %w", err)
	}

	sinks, err := buildSinks(cfg, o.once)
	if err != nil {
		return fmt.Errorf("output: %w", err)
	}
	defer func() {
		for _, s := range sinks {
			if err := s.Close(); err != nil {
				log.Printf("close: %v", err)
			}
		}
	}()
	write := func(ev event.Event) {
		for _, s := range sinks {
			if err := s.Write(ev); err != nil {
				log.Printf("write: %v", err)
			}
		}
	}

	enricher := enrich.New(cfg.Hash.Enabled, cfg.Hash.MaxFileMB<<20)
	host := event.LocalHost()
	tracker := state.NewTracker() // live processes: feeds state.json and end events

	handle := func(p event.Process, initial bool) {
		enricher.Enrich(&p)
		// Detection sees the full command line; only the output is redacted.
		dets, score := engine.Evaluate(p)
		p.CommandLine = privacy(p.CommandLine, cfg.Privacy)
		if !o.once {
			tracker.Observe(p, dets, score)
		}
		if cfg.OnlyAlerts && len(dets) == 0 {
			return
		}
		write(event.New(p, dets, score, initial, host, version))
	}

	if o.once {
		procs, err := collector.NewSnapshot(cfg.ScanInterval.Duration).Once()
		if err != nil {
			return fmt.Errorf("scan: %w", err)
		}
		for _, p := range procs {
			handle(p, true)
		}
		return nil
	}

	var hooks collector.Hooks
	var meta state.Meta // filled once the collector is chosen
	hooks.OnExit = func(p event.Process) {
		e, ok := tracker.Remove(p)
		if !ok || len(e.Proctrace.Detections) == 0 {
			return // end events are only written for flagged processes
		}
		end := e.Process
		end.End, end.ExitCode = p.End, p.ExitCode
		write(event.NewEnd(end, e.Proctrace.Detections, e.RiskScore, host, version))
	}
	if cfg.State.Enabled {
		var lastErr time.Time
		hooks.OnScan = func(all []event.Process) {
			tracker.Prune(all)
			if err := state.Write(cfg.StateFile(), tracker.Snapshot(meta)); err != nil && time.Since(lastErr) > time.Minute {
				lastErr = time.Now()
				log.Printf("state: %v (will retry after each scan)", err)
			}
		}
	}
	col, kind, err := collector.New(cfg.Collector, cfg.ScanInterval.Duration, hooks)
	if err != nil {
		return fmt.Errorf("collector: %w", err)
	}
	meta = state.Meta{Agent: event.NewAgent(version), Host: host, Collector: kind, ScanInterval: cfg.ScanInterval.Duration}

	log.Printf("%s starting: mode=%s collector=%s data=%s state=%v rules=%d from %s (sha256 %s) interval=%s",
		version, cfg.Mode, kind, cfg.DataDir, cfg.State.Enabled, engine.Len(), engine.Source, engine.SHA256[:16], cfg.ScanInterval)
	if err := col.Run(ctx, handle); err != nil {
		return fmt.Errorf("collector: %w", err)
	}
	log.Printf("stopped")
	return nil
}

// executable returns the agent's own path (symlinks resolved) and folder.
func executable() (string, string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", "", fmt.Errorf("cannot locate own executable: %w", err)
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	return exe, filepath.Dir(exe), nil
}

// safetyCheck refuses an elevated run from files non-admins can modify.
func safetyCheck(targets []harden.Target, allowUnsafe bool) error {
	if !harden.Elevated() {
		return nil
	}
	problems := harden.Check(targets)
	if len(problems) == 0 {
		return nil
	}
	for _, p := range problems {
		log.Printf("unsafe: %s", p)
	}
	if allowUnsafe {
		log.Printf("WARNING: running elevated anyway (-allow-unsafe-paths). A non-admin user who can change these files can run code as admin.")
		return nil
	}
	return errors.New("refusing to run with admin rights: non-admin users can modify the files above. " +
		"Install proctrace in an admin-only folder such as C:\\Program Files\\proctrace (see README, \"Installing safely\")")
}

func loadRules(path string) (*detect.Engine, error) {
	if path == "" {
		return detect.Load(rules.Default, "built-in rules")
	}
	return detect.LoadFile(path)
}

func privacy(cmd string, p config.Privacy) string {
	if p.DropCommandLines {
		return ""
	}
	if p.RedactCommandLines {
		cmd = redact.CommandLine(cmd)
	}
	return redact.Truncate(cmd, p.MaxCommandLine)
}

// buildSinks returns stdout (if enabled) plus the mode's sink. A one-off
// scan only prints to stdout.
func buildSinks(cfg config.Config, once bool) ([]output.Sink, error) {
	if once {
		return []output.Sink{output.NewWriter(os.Stdout)}, nil
	}
	var sinks []output.Sink
	if cfg.Stdout {
		sinks = append(sinks, output.NewWriter(os.Stdout))
	}
	switch cfg.Mode {
	case config.ModeLocal:
		f, err := output.OpenFile(cfg.LocalFile(), cfg.Local.MaxSizeMB<<20)
		if err != nil {
			return nil, err
		}
		sinks = append(sinks, f)
	case config.ModeForward:
		fwd := cfg.Forward
		fwd.SpoolPath = cfg.SpoolFile()
		f, err := output.NewForwarder(fwd)
		if err != nil {
			return nil, err
		}
		sinks = append(sinks, f)
	}
	return sinks, nil
}
