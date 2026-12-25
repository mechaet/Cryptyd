//go:build !windows

package store

import "testing"

func TestDevKeyPathUsesConfigDir(t *testing.T) {
	TestDevKeyNotInTempDir(t)
}
