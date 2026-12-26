package winsvc

import "strings"

// ServiceCommand is the argument registered with the Windows Service Control Manager.
const ServiceCommand = "service"

// ServiceBinaryPath returns the SCM binary path for the Cryptyd service.
func ServiceBinaryPath(exe string) string {
	if strings.ContainsAny(exe, " \t") {
		exe = `"` + strings.ReplaceAll(exe, `"`, `\"`) + `"`
	}
	return exe + " " + ServiceCommand
}
