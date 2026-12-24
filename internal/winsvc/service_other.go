//go:build !windows

package winsvc

import "fmt"

const ServiceName = "CertPilot"

type Runner func(stop <-chan struct{}) error

func IsService() bool { return false }

func Run(r Runner) error {
	stop := make(chan struct{})
	return r(stop)
}

func Install() error   { return fmt.Errorf("Windows service install is only supported on Windows") }
func Uninstall() error { return fmt.Errorf("Windows service uninstall is only supported on Windows") }
func Start() error     { return fmt.Errorf("Windows service start is only supported on Windows") }
func Stop() error      { return fmt.Errorf("Windows service stop is only supported on Windows") }

func Status() map[string]any {
	return map[string]any{"installed": false, "running": true, "name": ServiceName, "supported": false, "state": "foreground"}
}
