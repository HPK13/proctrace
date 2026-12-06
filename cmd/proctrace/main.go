// Command proctrace is a lightweight process-monitoring agent. It watches
// process starts, validates parent/child lineage, hashes executables, scores
// each process against detection rules, and writes the results locally or
// forwards them to a central collector.
//
// It runs in a console, or as a Windows service (see servicecmd.go).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/HPK13/proctrace/internal/collector"
	"github.com/HPK13/proctrace/internal/config"
	"github.com/HPK13/proctrace/internal/event"
	"github.com/HPK13/proctrace/internal/redact"
	"github.com/HPK13/proctrace/internal/service"
	"github.com/HPK13/proctrace/rules"
)

// version is set at build time: -ldflags "-X main.version=v0.5.0".
var version = "dev"

const usageText = `proctrace: process-monitoring agent

Usage:
  proctrace [flags]                 run in this console (Ctrl+C to stop)
  proctrace install [-config FILE]  install as a Windows service (admin)
  proctrace start                   start the service
  proctrace stop                    stop the service
  proctrace status                  show whether the service is running
  proctrace uninstall               stop and remove the service

Flags:
`

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("proctrace: ")

	command, args := "", os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		command, args = args[0], args[1:]
	}

	fs := flag.NewFlagSet("proctrace", flag.ExitOnError)
	var (
		cfgPath     = fs.String("config", "", "path to JSON config (defaults apply if omitted)")
		rulesPath   = fs.String("rules", "", "use this rule file instead of the built-in rules")
		once        = fs.Bool("once", false, "scan running processes once, print results and exit")
		alertsOnly  = fs.Bool("alerts", false, "only output processes that matched a rule")
		dumpRules   = fs.Bool("dump-rules", false, "print the built-in rules (to start a custom rule file) and exit")
		allowUnsafe = fs.Bool("allow-unsafe-paths", false, "run elevated even if non-admin users can modify the agent's files (testing only)")
		collectorF  = fs.String("collector", "", "override the collector setting: auto, etw or snapshot")
		debugCol    = fs.Duration("debug-collector", 0, "print process starts and exits seen by the collector for this long (e.g. 30s), then exit; no rules or files")
		showVer     = fs.Bool("version", false, "print version and exit")
	)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usageText)
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() > 0 {
		fail(fmt.Errorf("unexpected argument %q (see proctrace -h)", fs.Arg(0)))
	}

	o := options{
		rulesPath:   absOrEmpty(*rulesPath),
		cfgPath:     absOrEmpty(*cfgPath),
		collector:   *collectorF,
		once:        *once,
		alertsOnly:  *alertsOnly,
		allowUnsafe: *allowUnsafe,
	}

	if command != "service" {
		collector.ETWSessionName = "proctrace-console" // never disturb the service's session
	}

	var err error
	switch command {
	case "":
		switch {
		case *showVer:
			fmt.Println("proctrace", version)
		case *dumpRules:
			os.Stdout.Write(rules.Default)
		case *debugCol > 0:
			err = debugCollector(o, *debugCol)
		default:
			if !o.once && serviceRunning() {
				err = errors.New("the proctrace service is already running and writing to the data folder; " +
					`stop it first ("proctrace stop"), or use -once or -debug-collector, which write no files`)
				break
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			err = runAgent(ctx, o)
			stop()
		}
	case "install":
		err = cmdInstall(o)
	case "uninstall":
		err = cmdUninstall()
	case "start":
		err = cmdStart()
	case "stop":
		err = cmdStop()
	case "status":
		err = cmdStatus()
	case "service":
		err = cmdService(o)
	case "help":
		fs.Usage()
	default:
		err = fmt.Errorf("unknown command %q (see proctrace -h)", command)
	}
	if err != nil {
		fail(err)
	}
}

// serviceRunning reports whether the proctrace Windows service is running
// (always false where services do not exist).
func serviceRunning() bool {
	s, err := service.Status(serviceName)
	return err == nil && s == "running"
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "proctrace: %v\n", err)
	os.Exit(1)
}

func absOrEmpty(p string) string {
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// debugCollector prints what the collector reports (process starts and
// exits) for d, without rules or output files. It is for checking that a
// collector works on a given machine.
func debugCollector(o options, d time.Duration) error {
	cfg := config.Default()
	if c, err := loadConfig(o); err == nil {
		cfg = c
	} else if o.cfgPath != "" {
		return err
	}

	var starts, exits int
	sources := map[string]int{}
	hooks := collector.Hooks{OnExit: func(p event.Process) {
		exits++
		code := "unknown"
		if p.ExitCode != nil {
			code = fmt.Sprint(*p.ExitCode)
		}
		lived := "unknown"
		if !p.End.IsZero() && !p.Start.IsZero() {
			lived = p.End.Sub(p.Start).Round(time.Millisecond).String()
		}
		fmt.Printf("EXIT  pid=%-6d name=%s exit_code=%s lived=%s\n", p.PID, p.Name, code, lived)
	}}
	col, name, err := collector.New(cfg.Collector, cfg.ScanInterval.Duration, hooks)
	if err != nil {
		return fmt.Errorf("collector: %w", err)
	}
	log.Printf("debug: %s collector, showing new processes for %s (Ctrl+C to stop early)", name, d)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	err = col.Run(ctx, func(p event.Process, initial bool) {
		if initial {
			return
		}
		starts++
		creator := ""
		if p.CreatorPID != 0 && p.CreatorPID != p.PPID {
			creator = fmt.Sprintf(" creator=%d(%s)", p.CreatorPID, p.CreatorName)
		}
		cmd := "(not captured)"
		if p.CommandLine != "" {
			cmd = fmt.Sprintf("%q (%s)", redact.Truncate(redact.CommandLine(p.CommandLine), 200), p.CommandLineSource)
		}
		src := p.CommandLineSource
		if src == "" {
			src = "not captured"
		}
		sources[src]++
		fmt.Printf("START pid=%-6d ppid=%-6d%s name=%s path=%s cmd=%s\n",
			p.PID, p.PPID, creator, p.Name, p.Executable, cmd)
	})
	if err != nil {
		return fmt.Errorf("collector: %w", err)
	}
	log.Printf("debug: %d starts and %d exits seen", starts, exits)
	if starts > 0 {
		log.Printf("debug: command lines: %d from the kernel, %d read from the process, %d not captured",
			sources["kernel"], sources["process"], sources["not captured"])
	}
	return nil
}
