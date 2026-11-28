//go:build windows

package harden

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	procConvertSDDL               = modAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescriptorDacl = modAdvapi32.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSecurityInfoW     = modAdvapi32.NewProc("SetNamedSecurityInfoW")
)

const (
	sddlRevision1                    = 1
	protectedDACLSecurityInformation = 0x80000000
	// FILE_GENERIC_READ | FILE_GENERIC_EXECUTE: read files, list the folder.
	readAndExecute = "0x1200a9"
)

// LockDown replaces dir's permissions with: SYSTEM and Administrators full
// control, plus read-only access for viewersGroup if that local group
// exists. Permissions inherited from the parent folder (Program Files gives
// every user read access) are cut off, and Windows applies the new
// permissions to the files already in dir.
//
// note is set when viewersGroup is configured but missing, so the caller
// can tell the user how to create it.
func LockDown(dir, viewersGroup string) (note string, err error) {
	sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	if viewersGroup != "" {
		sid, _, _, lerr := syscall.LookupSID("", viewersGroup)
		if lerr != nil {
			note = fmt.Sprintf("viewers group %q does not exist, so only administrators can read %s. "+
				"To let your account read it (for the GUI): net localgroup %q /add, then net localgroup %q <your user name> /add",
				viewersGroup, dir, viewersGroup, viewersGroup)
		} else {
			s, serr := sid.String()
			if serr != nil {
				return "", serr
			}
			sddl += "(A;OICI;" + readAndExecute + ";;;" + s + ")"
		}
	}

	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return note, err
	}
	var sd unsafe.Pointer
	if r, _, e := procConvertSDDL.Call(uintptr(unsafe.Pointer(sddlPtr)), sddlRevision1,
		uintptr(unsafe.Pointer(&sd)), 0); r == 0 {
		return note, fmt.Errorf("build security descriptor: %w", e)
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(sd)))

	var present, defaulted int32
	var dacl unsafe.Pointer
	if r, _, e := procGetSecurityDescriptorDacl.Call(uintptr(sd), uintptr(unsafe.Pointer(&present)),
		uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted))); r == 0 || present == 0 {
		return note, fmt.Errorf("read security descriptor: %w", e)
	}

	pathPtr, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return note, err
	}
	if r, _, _ := procSetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(pathPtr)), seFileObject,
		daclSecurityInformation|protectedDACLSecurityInformation, 0, 0, uintptr(dacl), 0); r != 0 {
		return note, fmt.Errorf("set permissions on %s: %w", dir, syscall.Errno(r))
	}
	return note, nil
}
