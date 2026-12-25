//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"cryptyd/internal/config"
	"cryptyd/internal/store"
)

func openGUI() error {
	cfgPort := 8447
	if st, err := store.OpenReadOnly(config.DataDir()); err == nil {
		cfgPort = st.Settings().APIPort
	}
	if err := waitForAPI(cfgPort); err != nil {
		// Try to start the service if the GUI is launched first.
		_ = exec.Command(selfPath(), "start").Start()
		_ = waitForAPI(cfgPort)
	}
	openURL, err := guiLaunchURL()
	if err != nil {
		return err
	}
	edge := findEdge()
	if edge != "" {
		profile := filepath.Join(config.DataDir(), "gui-profile")
		_ = os.MkdirAll(profile, 0o700)
		cmd := exec.Command(edge, "--app="+openURL, "--user-data-dir="+profile, "--window-size=1280,840")
		return cmd.Start()
	}
	return exec.Command("rundll32", "url.dll,FileProtocolHandler", openURL).Start()
}

func waitForAPI(port int) error {
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		st, err := store.OpenReadOnly(config.DataDir())
		if err == nil {
			_ = st
			conn, err := dialLocal(port)
			if err == nil {
				conn.Close()
				return nil
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("management API is not reachable on 127.0.0.1:%d", port)
}

func findEdge() string {
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("LocalAppData"), "Microsoft", "Edge", "Application", "msedge.exe"),
	}
	for _, c := range candidates {
		if c != "" {
			if _, err := os.Stat(c); err == nil {
				return c
			}
		}
	}
	return ""
}

func selfPath() string {
	p, err := os.Executable()
	if err != nil {
		return "cryptyd.exe"
	}
	return p
}
