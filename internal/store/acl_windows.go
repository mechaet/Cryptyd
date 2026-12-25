//go:build windows

package store

import (
	"fmt"
	"os"
	"os/exec"
)

func restrictACL(dir string) error {
	cmd := exec.Command("icacls", icaclsRestrictArgs(dir)...)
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
	return verifyDataDirOwner(dir)
}

func RestrictACL(dir string) error { return restrictACL(dir) }

func RestrictFileACL(path string) error {
	cmd := exec.Command("icacls", icaclsRestrictFileArgs(path)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("icacls failed: %v: %s", err, string(out))
	}
	return nil
}
