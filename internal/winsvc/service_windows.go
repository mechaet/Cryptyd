//go:build windows

package winsvc

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const ServiceName = "Cryptyd"
const DisplayName = "Cryptyd ACME Service"

type Runner func(stop <-chan struct{}) error

func IsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

func Run(r Runner) error {
	return svc.Run(ServiceName, &handler{run: r})
}

type handler struct{ run Runner }

func (h *handler) Execute(args []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	stop := make(chan struct{})
	errCh := make(chan error, 1)
	go func() { errCh <- h.run(stop) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-errCh:
			if err != nil {
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				close(stop)
				select {
				case <-errCh:
				case <-time.After(15 * time.Second):
				}
				return false, 0
			}
		}
	}
}

func exePath() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Abs(p)
}

func Install() error {
	path, err := exePath()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err == nil {
		defer s.Close()
		cfg, cfgErr := s.Config()
		if cfgErr != nil {
			return cfgErr
		}
		cfg.BinaryPathName = ServiceBinaryPath(path)
		cfg.DisplayName = DisplayName
		cfg.Description = "Let's Encrypt ACME v2 client with HTTP-01 and Cloudflare DNS-01"
		cfg.StartType = mgr.StartAutomatic
		return s.UpdateConfig(cfg)
	}
	s, err = m.CreateService(ServiceName, path, mgr.Config{
		DisplayName: DisplayName,
		Description: "Let's Encrypt ACME v2 client with HTTP-01 and Cloudflare DNS-01",
		StartType:   mgr.StartAutomatic,
	}, ServiceCommand)
	if err != nil {
		return err
	}
	defer s.Close()
	return nil
}

func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return err
	}
	defer s.Close()
	_, _ = s.Control(svc.Stop)
	return s.Delete()
}

func Start() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.Start()
}

func Stop() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return err
	}
	defer s.Close()
	_, err = s.Control(svc.Stop)
	return err
}

func Status() map[string]any {
	out := map[string]any{"installed": false, "running": false, "name": ServiceName, "supported": true}
	m, err := mgr.Connect()
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return out
	}
	defer s.Close()
	out["installed"] = true
	st, err := s.Query()
	if err == nil {
		out["running"] = st.State == svc.Running
		out["state"] = stateName(st.State)
	}
	return out
}

func stateName(s svc.State) string {
	switch s {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "start-pending"
	case svc.StopPending:
		return "stop-pending"
	case svc.Running:
		return "running"
	default:
		return fmt.Sprintf("%d", s)
	}
}
