//go:build !windows

// Package service runs proctrace as a Windows service. On other systems,
// use the init system instead: contrib/systemd/proctrace.service for Linux.
package service

import (
	"context"
	"errors"
)

var errUnsupported = errors.New("Windows services are only available on Windows; on Linux use systemd (see contrib/systemd/proctrace.service)")

// ErrNotService is returned by Run outside Windows.
var ErrNotService = errUnsupported

// ErrNotInstalled is never returned outside Windows.
var ErrNotInstalled = errors.New("the proctrace service is not installed")

// Run is not supported outside Windows.
func Run(string, func(context.Context) error) error { return errUnsupported }

// Install is not supported outside Windows.
func Install(string, string, string, string, []string) error { return errUnsupported }

// Uninstall is not supported outside Windows.
func Uninstall(string) error { return errUnsupported }

// Start is not supported outside Windows.
func Start(string) error { return errUnsupported }

// Stop is not supported outside Windows.
func Stop(string) error { return errUnsupported }

// Status is not supported outside Windows.
func Status(string) (string, error) { return "", errUnsupported }
