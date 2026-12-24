//go:build !windows

package main

import (
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"time"

	"certpilot/internal/config"
	"certpilot/internal/store"
)

func openGUI() error {
	st, err := store.Open(config.DataDir())
	if err != nil {
		return err
	}
	cfg := st.Settings()
	url := fmt.Sprintf("http://127.0.0.1:%d/?token=%s", cfg.APIPort, st.APIToken())
	_ = waitForAPI(cfg.APIPort)
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", url).Start()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}

func waitForAPI(port int) error {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := dialLocal(port)
		if err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("management API is not reachable")
}

func dialLocal(port int) (net.Conn, error) {
	return net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
}
