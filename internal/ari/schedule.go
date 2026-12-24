package ari

import (
	"crypto/rand"
	"math/big"
	"time"

	"certpilot/internal/acme"
)

func RandomTimeInWindow(start, end time.Time) time.Time {
	if !end.After(start) {
		return start
	}
	span := end.Sub(start)
	n, err := rand.Int(rand.Reader, big.NewInt(span.Nanoseconds()))
	if err != nil {
		return start.Add(span / 2)
	}
	t := start.Add(time.Duration(n.Int64()))
	return AvoidAligned(t)
}

func AvoidAligned(t time.Time) time.Time {
	utc := t.UTC()
	if utc.Hour() == 0 && utc.Minute() == 0 {
		t = t.Add(time.Duration(17+utc.Second()%40) * time.Minute)
	}
	if utc.Minute() == 0 {
		t = t.Add(time.Duration(11+utc.Second()%37) * time.Second)
	}
	if t.Second() == 0 {
		t = t.Add(time.Duration(3+utc.Nanosecond()%50) * time.Second)
	}
	return t
}

func FallbackRenewal(notBefore, notAfter time.Time) time.Time {
	lifetime := notAfter.Sub(notBefore)
	if lifetime <= 0 {
		return notAfter
	}
	remainingFraction := time.Duration(float64(lifetime) / 3.0)
	if lifetime < 10*24*time.Hour {
		remainingFraction = lifetime / 2
	}
	renewAt := notAfter.Add(-remainingFraction)
	// jitter up to 1/24 of remaining lifetime, never aligned
	jitterMax := remainingFraction / 12
	if jitterMax < time.Minute {
		jitterMax = time.Minute
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(jitterMax)))
	if err == nil {
		renewAt = renewAt.Add(time.Duration(n.Int64()) - jitterMax/2)
	}
	return AvoidAligned(renewAt)
}

func NextCheckInterval(info *acme.RenewalInfo) time.Duration {
	if info == nil || info.RetryAfter <= 0 {
		return 12 * time.Hour
	}
	d := info.RetryAfter
	if d < time.Minute {
		d = time.Minute
	}
	if d > 12*time.Hour {
		d = 12 * time.Hour
	}
	return d
}

func Backoff(failureCount int) time.Duration {
	switch {
	case failureCount <= 1:
		return time.Minute
	case failureCount == 2:
		return 10 * time.Minute
	case failureCount == 3:
		return 100 * time.Minute
	default:
		return 24 * time.Hour
	}
}
