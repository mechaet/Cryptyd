//go:build !windows

package main

import (
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"runtime"
	"time"

	"cryptyd/internal/actor"
	"cryptyd/internal/config"
	"cryptyd/internal/store"
)

func openGUI() error {
	st, err := store.Open(config.DataDir())
	if err != nil {
		return err
	}
	cfg := st.Settings()
	openURL := fmt.Sprintf("http://127.0.0.1:%d/?token=%s&actor=%s", cfg.APIPort, url.QueryEscape(st.APIToken()), url.QueryEscape(actor.CurrentUsername()))
	_ = waitForAPI(cfg.APIPort)
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", openURL).Start()
	default:
		return exec.Command("xdg-open", openURL).Start()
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
