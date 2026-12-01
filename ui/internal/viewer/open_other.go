//go:build !windows

package viewer

import "os"

// openShared opens a file for reading. Renaming over an open file is
// always allowed outside Windows.
func openShared(path string) (*os.File, error) { return os.Open(path) }
