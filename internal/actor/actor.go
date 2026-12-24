package actor

import (
	"context"
	"os"
	"os/user"
	"runtime"
	"strings"
	"unicode"
)

const MaxLen = 128

type ctxKey struct{}

// Info is the structured identity attached to a request or background job.
type Info struct {
	Source string
	Name   string
	ID     string
}

func With(ctx context.Context, info Info) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, ctxKey{}, info)
}

func From(ctx context.Context) Info {
	if ctx == nil {
		return Info{}
	}
	info, _ := ctx.Value(ctxKey{}).(Info)
	return info
}

func System() Info {
	return Info{Source: "system", Name: "system"}
}

// CurrentUsername returns the interactive OS username, preferring DOMAIN\user on Windows.
func CurrentUsername() string {
	if u, err := user.Current(); err == nil {
		if name := Sanitize(u.Username); name != "" {
			if runtime.GOOS == "windows" && !strings.Contains(name, `\`) {
				if domain := strings.TrimSpace(os.Getenv("USERDOMAIN")); domain != "" {
					return Sanitize(domain + `\` + name)
				}
			}
			return name
		}
	}
	if runtime.GOOS == "windows" {
		domain := strings.TrimSpace(os.Getenv("USERDOMAIN"))
		name := strings.TrimSpace(os.Getenv("USERNAME"))
		if domain != "" && name != "" {
			return Sanitize(domain + `\` + name)
		}
		if name != "" {
			return Sanitize(name)
		}
	}
	if name := strings.TrimSpace(os.Getenv("USER")); name != "" {
		return Sanitize(name)
	}
	return "unknown"
}

// Sanitize strips control characters and caps actor names at MaxLen.
func Sanitize(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if r == '\n' || r == '\r' || r == '\t' || unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= MaxLen {
			break
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > MaxLen {
		out = out[:MaxLen]
	}
	return out
}
