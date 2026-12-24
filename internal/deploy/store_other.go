//go:build !windows

package deploy

func InstallWindowsStore(pfxPath, password, friendlyName string) error {
	return nil
}
