package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/HPK13/proctrace/internal/harden"
	"github.com/HPK13/proctrace/internal/service"
)

const (
	serviceName        = "proctrace"
	serviceDisplayName = "proctrace"
	serviceDescription = "Process-monitoring agent: records process starts and parent/child lineage, and flags suspicious processes."

	serviceLogName = "proctrace-service.log"
	serviceLogMax  = 10 << 20 // rotate to .1 above 10 MB
)

// cmdInstall registers proctrace as an automatically started service that
// runs this executable with the given config.
func cmdInstall(o options) error {
	exe, _, err := executable()
	if err != nil {
		return err
	}
	if _, err := loadConfig(o); err != nil {
		return err
	}
	// The service runs as SYSTEM, so its files must be admin-only.
	targets := []harden.Target{{Path: exe, Role: "executable"}}
	if o.cfgPath != "" {
		targets = append(targets, harden.Target{Path: o.cfgPath, Role: "config"})
	}
	if err := safetyCheck(targets, o.allowUnsafe); err != nil {
		return err
	}

	args := []string{"service"}
	if o.cfgPath != "" {
		args = append(args, "-config", o.cfgPath)
	}
	if o.collector != "" {
		args = append(args, "-collector", o.collector)
	}
	if o.allowUnsafe {
		args = append(args, "-allow-unsafe-paths")
	}
	if err := service.Install(serviceName, serviceDisplayName, serviceDescription, exe, args); err != nil {
		return err
	}
	fmt.Printf("Installed the %q service (starts automatically at boot, runs as LocalSystem).\n", serviceName)
	fmt.Printf("Start it now with:  %s start\n", filepath.Base(exe))
	return nil
}

// cmdService is what Windows runs. The agent's log goes to a file next to
// the executable, since a service has no console.
func cmdService(o options) error {
	o.asService = true
	_, exeDir, err := executable()
	if err != nil {
		return err
	}
	logFile, logErr := openServiceLog(filepath.Join(exeDir, serviceLogName))

	err = service.Run(serviceName, func(ctx context.Context) error {
		if logErr == nil {
			log.SetOutput(logFile)
		}
		log.Printf("%s service starting", version)
		err := runAgent(ctx, o)
		if err != nil {
			log.Printf("error: %v", err)
		}
		log.Printf("service stopped")
		return err
	})
	if logFile != nil {
		logFile.Close()
	}
	if errors.Is(err, service.ErrNotService) {
		return errors.New(`"proctrace service" is run by Windows to start the service; use "proctrace start" instead`)
	}
	return err
}

// openServiceLog opens the service log for appending, first moving a log
// over serviceLogMax aside to .1.
func openServiceLog(path string) (*os.File, error) {
	if fi, err := os.Stat(path); err == nil && fi.Size() > serviceLogMax {
		os.Rename(path, path+".1")
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}

func cmdStart() error {
	if err := service.Start(serviceName); err != nil {
		return err
	}
	fmt.Println("proctrace service: running")
	return nil
}

func cmdStop() error {
	if err := service.Stop(serviceName); err != nil {
		return err
	}
	fmt.Println("proctrace service: stopped")
	return nil
}

func cmdUninstall() error {
	if err := service.Uninstall(serviceName); err != nil {
		return err
	}
	fmt.Println("proctrace service: removed (the program files and data folder are left in place)")
	return nil
}

func cmdStatus() error {
	s, err := service.Status(serviceName)
	if errors.Is(err, service.ErrNotInstalled) {
		fmt.Println("proctrace service: not installed")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Println("proctrace service:", s)
	return nil
}
