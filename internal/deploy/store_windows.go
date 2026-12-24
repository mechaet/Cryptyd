//go:build windows

package deploy

import (
	"fmt"
	"os/exec"
	"strings"
)

func InstallWindowsStore(pfxPath, password, friendlyName string) error {
	script := fmt.Sprintf(`
$pwd =  ConvertTo-SecureString -String '%s' -AsPlainText -Force
$imported = Import-PfxCertificate -FilePath '%s' -CertStoreLocation Cert:\LocalMachine\My -Password $pwd -Exportable
if (-not $imported) { throw 'Import-PfxCertificate failed' }
$imported | ForEach-Object { $_.FriendlyName = '%s' }
`, escapePS(password), escapePS(pfxPath), escapePS(friendlyName))
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("windows cert store import failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func escapePS(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}
