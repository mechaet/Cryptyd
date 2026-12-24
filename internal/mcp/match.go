package mcp

import (
	"fmt"
	"net"
	"strings"
	"time"
	"unicode"

	"cryptyd/internal/store"
)

func normalizeHost(h string) string {
	return strings.ToLower(strings.TrimSpace(h))
}

func normalizeHosts(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range in {
		h := normalizeHost(raw)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}

func validateHostname(h string) error {
	h = normalizeHost(h)
	if h == "" {
		return fmt.Errorf("hostname is empty")
	}
	if strings.HasPrefix(h, "*.") {
		h = h[2:]
		if h == "" || strings.Contains(h, "*") {
			return fmt.Errorf("invalid wildcard hostname")
		}
	} else if strings.Contains(h, "*") {
		return fmt.Errorf("wildcard is only allowed as the left-most label")
	}
	if len(h) > 253 {
		return fmt.Errorf("hostname %q is too long", h)
	}
	if ip := net.ParseIP(h); ip != nil {
		return fmt.Errorf("IP addresses are not supported: %s", h)
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return fmt.Errorf("hostname %q must contain a dot", h)
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("invalid hostname %q", h)
		}
		for i, r := range label {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				continue
			}
			if r == '-' && i > 0 && i < len(label)-1 {
				continue
			}
			return fmt.Errorf("invalid hostname %q", h)
		}
	}
	return nil
}

func validateHostnames(hosts []string) error {
	if len(hosts) == 0 {
		return fmt.Errorf("at least one domain is required")
	}
	for _, h := range hosts {
		if err := validateHostname(h); err != nil {
			return err
		}
	}
	return nil
}

func hasWildcard(hosts []string) bool {
	for _, h := range hosts {
		if strings.HasPrefix(h, "*.") {
			return true
		}
	}
	return false
}

// sanCovers reports whether a certificate SAN covers a requested hostname.
func sanCovers(san, requested string) bool {
	san = normalizeHost(san)
	requested = normalizeHost(requested)
	if san == "" || requested == "" {
		return false
	}
	if san == requested {
		return true
	}
	if !strings.HasPrefix(san, "*.") || strings.HasPrefix(requested, "*.") {
		return false
	}
	suffix := san[1:] // ".example.com"
	if !strings.HasSuffix(requested, suffix) {
		return false
	}
	rest := strings.TrimSuffix(requested, suffix)
	return rest != "" && !strings.Contains(rest, ".")
}

func certCoversAll(cert *store.Certificate, domains []string) bool {
	if cert == nil {
		return false
	}
	for _, want := range domains {
		covered := false
		for _, san := range cert.Hostnames {
			if sanCovers(san, want) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func sameDomainSet(cert *store.Certificate, domains []string) bool {
	if cert == nil || len(cert.Hostnames) != len(domains) {
		return false
	}
	have := map[string]bool{}
	for _, h := range cert.Hostnames {
		have[normalizeHost(h)] = true
	}
	for _, h := range domains {
		if !have[normalizeHost(h)] {
			return false
		}
	}
	return true
}

func environmentMatches(cert *store.Certificate, directory string) bool {
	directory = strings.ToLower(strings.TrimSpace(directory))
	if directory == "" {
		return true
	}
	env := strings.ToLower(strings.TrimSpace(cert.Environment))
	dirURL := strings.ToLower(strings.TrimSpace(cert.DirectoryURL))
	switch directory {
	case "staging", "production", "custom":
		return env == directory
	default:
		return dirURL == directory || env == directory
	}
}

func needsRenewal(cert *store.Certificate, now time.Time) bool {
	if cert == nil {
		return true
	}
	if cert.Status == "revoked" {
		return true
	}
	if cert.Status != "active" {
		return true
	}
	if cert.NotAfter.IsZero() || !cert.NotAfter.After(now) {
		return true
	}
	if !cert.ScheduledRenewal.IsZero() && !now.Before(cert.ScheduledRenewal) {
		return true
	}
	if !cert.ARIWindowStart.IsZero() && !now.Before(cert.ARIWindowStart) {
		return true
	}
	return false
}

func findCoveringCert(certs []*store.Certificate, domains []string, directory string) *store.Certificate {
	var best *store.Certificate
	for _, cert := range certs {
		if cert.Status == "revoked" {
			continue
		}
		if !environmentMatches(cert, directory) {
			continue
		}
		if !sameDomainSet(cert, domains) && !certCoversAll(cert, domains) {
			continue
		}
		if best == nil {
			best = cert
			continue
		}
		if cert.NotAfter.After(best.NotAfter) {
			best = cert
		}
	}
	return best
}

func findCertByIDOrDomain(certs []*store.Certificate, id, domain string) (*store.Certificate, error) {
	id = strings.TrimSpace(id)
	domain = normalizeHost(domain)
	if id != "" {
		for _, cert := range certs {
			if cert.ID == id {
				return cert, nil
			}
		}
		return nil, fmt.Errorf("certificate %s not found", id)
	}
	if domain == "" {
		return nil, fmt.Errorf("id or domain is required")
	}
	var matches []*store.Certificate
	for _, cert := range certs {
		if certCoversAll(cert, []string{domain}) || strings.EqualFold(cert.Name, domain) {
			matches = append(matches, cert)
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("certificate for %s not found", domain)
	}
	best := matches[0]
	for _, cert := range matches[1:] {
		if cert.NotAfter.After(best.NotAfter) {
			best = cert
		}
	}
	return best, nil
}
