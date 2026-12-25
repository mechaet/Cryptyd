package deploy

import (
	"context"
	"encoding/base64"
	"encoding/json"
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
	replacer := strings.NewReplacer(
		"'", "''",
		"\u2018", "\u2018\u2018",
		"\u2019", "\u2019\u2019",
		"\u201A", "\u201A\u201A",
		"\u201B", "\u201B\u201B",
	)
	return replacer.Replace(s)
}

func psJSON(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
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
