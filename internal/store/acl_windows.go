//go:build windows

package store

import (
	"fmt"
	"os"
	"os/exec"
)

func restrictACL(dir string) error {
	// Restrict ProgramData\Cryptyd to SYSTEM and Administrators.
	cmd := exec.Command("icacls", dir, "/inheritance:r", "/grant:r", "SYSTEM:(OI)(CI)F", "/grant:r", "Administrators:(OI)(CI)F")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("icacls failed: %v: %s", err, string(out))
	}
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return nil
}

func RestrictACL(dir string) error { return restrictACL(dir) }
