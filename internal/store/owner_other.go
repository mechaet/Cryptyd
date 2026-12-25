//go:build !windows

package store

func verifyDataDirOwner(dir string) error {
	_ = dir
	return nil
}
