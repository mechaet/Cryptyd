//go:build !windows

package main

func showFatalDialog(message string) {
	_ = message
}
