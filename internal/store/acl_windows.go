//go:build windows

package store

import (
	"os/exec"
)

func restrictACL(dir string) error {
	// Restrict ProgramData\CertPilot to SYSTEM and Administrators.
	cmd := exec.Command("icacls", dir, "/inheritance:r", "/grant:r", "SYSTEM:(OI)(CI)F", "/grant:r", "Administrators:(OI)(CI)F")
	_ = cmd.Run()
	return nil
}
