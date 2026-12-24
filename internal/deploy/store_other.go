//go:build !windows

package deploy

func InstallWindowsStore(pfxPath, password, friendlyName string) error {
	return nil
}

func InstallWindowsStoreNamed(pfxPath, password, friendlyName, storeName string) error {
	return nil
}
