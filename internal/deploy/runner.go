package deploy

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Runner executes PowerShell used by IIS and RDS post-processing.
type Runner interface {
	PowerShell(ctx context.Context, script string) (string, error)
}

// DefaultRunner runs Windows PowerShell and fails clearly on other platforms.
type DefaultRunner struct{}

func (DefaultRunner) PowerShell(ctx context.Context, script string) (string, error) {
	if runtime.GOOS != "windows" {
		return "", fmt.Errorf("this deployment step requires Windows")
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if text == "" {
			return text, err
		}
		return text, fmt.Errorf("%v: %s", err, text)
	}
	return text, nil
}

func runnerOrDefault(r Runner) Runner {
	if r == nil {
		return DefaultRunner{}
	}
	return r
}

func escapePS(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

func psArray(items []string) string {
	if len(items) == 0 {
		return "@()"
	}
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = "'" + escapePS(item) + "'"
	}
	return "@(" + strings.Join(parts, ",") + ")"
}
