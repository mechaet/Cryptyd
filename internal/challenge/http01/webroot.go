package http01

import (
	"fmt"
	"os"
	"path/filepath"
)

type Webroot struct {
	Root string
}

func (w *Webroot) Present(token, keyAuth string) error {
	if !ValidToken(token) {
		return fmt.Errorf("invalid ACME token")
	}
	dir := filepath.Join(w.Root, ".well-known", "acme-challenge")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dir, token)
	return os.WriteFile(path, []byte(keyAuth), 0o644)
}

func (w *Webroot) Cleanup(token string) {
	if !ValidToken(token) {
		return
	}
	_ = os.Remove(filepath.Join(w.Root, ".well-known", "acme-challenge", token))
}
