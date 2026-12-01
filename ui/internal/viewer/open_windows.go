//go:build windows

package viewer

import (
	"os"
	"syscall"
)

// openShared opens a file for reading while letting the agent rename or
// replace it at the same time (FILE_SHARE_DELETE). The agent replaces
// state.json by renaming a new file over it, and rotates events.jsonl the
// same way; os.Open would make those renames fail while the GUI reads.
func openShared(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	const fileShareDelete = 0x4
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|fileShareDelete,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}
