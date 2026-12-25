//go:build !windows

package store

import "os"

func restrictACL(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return os.ErrInvalid
	}
	return os.Chmod(dir, 0o700)
}

func RestrictACL(dir string) error { return restrictACL(dir) }

func RestrictFileACL(path string) error {
	return os.Chmod(path, 0o600)
}
