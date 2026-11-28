//go:build !windows

package harden

import "os"

// LockDown makes dir readable and writable by its owner only. Viewer groups
// are supported on Windows only.
func LockDown(dir, viewersGroup string) (note string, err error) {
	if viewersGroup != "" && viewersGroup != "proctrace Viewers" {
		note = "viewers_group is supported on Windows only; " + dir + " is limited to its owner"
	}
	return note, os.Chmod(dir, 0o700)
}
