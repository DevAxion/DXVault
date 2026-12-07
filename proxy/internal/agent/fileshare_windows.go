//go:build windows

package agent

import (
	"golang.org/x/sys/windows"
)

const keepAttrMask = windows.FILE_ATTRIBUTE_READONLY | windows.FILE_ATTRIBUTE_HIDDEN | windows.FILE_ATTRIBUTE_SYSTEM | windows.FILE_ATTRIBUTE_ARCHIVE

func fileAttributes(p string) uint32 {
	ptr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return 0
	}
	a, err := windows.GetFileAttributes(ptr)
	if err != nil {
		return 0
	}
	return a & keepAttrMask
}

func setFileAttributes(p string, attrs uint32) {
	ptr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return
	}
	cur, err := windows.GetFileAttributes(ptr)
	if err != nil {
		return
	}
	_ = windows.SetFileAttributes(ptr, (cur&^keepAttrMask)|(attrs&keepAttrMask))
}

func clearReadOnly(p string) {
	ptr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return
	}
	if cur, err := windows.GetFileAttributes(ptr); err == nil && cur&windows.FILE_ATTRIBUTE_READONLY != 0 {
		_ = windows.SetFileAttributes(ptr, cur&^windows.FILE_ATTRIBUTE_READONLY)
	}
}

// readACL returns the owner + DACL of a file as SDDL ("" when unavailable).
func readACL(p string) string {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return ""
	}
	return sd.String()
}

// writeACL applies the DACL (and owner when the process may set it) from SDDL.
func writeACL(p, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return err
	}
	if owner, _, err := sd.Owner(); err == nil && owner != nil {
		_ = windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil)
	}
	return nil
}
