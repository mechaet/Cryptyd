//go:build !windows

package main

import (
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"time"
)

func openGUI() error {
	_ = waitForAPI(8447)
	openURL, err := guiLaunchURL()
	if err != nil {
		return err
	}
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
