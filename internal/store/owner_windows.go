//go:build windows

package store

import (
	"fmt"

	"golang.org/x/sys/windows"
)

func verifyDataDirOwner(dir string) error {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read data directory owner: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read data directory owner SID: %w", err)
	}
	if owner == nil || !trustedDataDirOwner(owner.String()) {
		sid := ""
		if owner != nil {
			sid = owner.String()
		}
		return fmt.Errorf("data directory owner %s is not SYSTEM or Administrators", sid)
	}
	return nil
}
