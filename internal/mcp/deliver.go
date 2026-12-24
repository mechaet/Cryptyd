package mcp

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"time"

	certcrypto "cryptyd/internal/crypto"
	"cryptyd/internal/store"
)

type delivery struct {
	Status         string         `json:"status"`
	Reused         bool           `json:"reused"`
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	Domains        []string       `json:"domains"`
	SANs           []string       `json:"sans,omitempty"`
	Issuer         string         `json:"issuer,omitempty"`
	Directory      string         `json:"directory,omitempty"`
	Environment    string         `json:"environment,omitempty"`
	ChallengeType  string         `json:"challenge_type,omitempty"`
	Profile        string         `json:"profile,omitempty"`
	CertStatus     string         `json:"cert_status,omitempty"`
	NotBefore      time.Time      `json:"not_before,omitempty"`
	NotAfter       time.Time      `json:"not_after,omitempty"`
	DaysRemaining  int            `json:"days_remaining"`
	Serial         string         `json:"serial,omitempty"`
	Fingerprint    string         `json:"fingerprint,omitempty"`
	CertificatePEM string         `json:"certificate_pem,omitempty"`
	PrivateKeyPEM  string         `json:"private_key_pem,omitempty"`
	PrivateKeyNote string         `json:"private_key_note,omitempty"`
	CertPath       string         `json:"cert_path,omitempty"`
	FullchainPath  string         `json:"fullchain_path,omitempty"`
	KeyPath        string         `json:"key_path,omitempty"`
	PFXPath        string         `json:"pfx_path,omitempty"`
	LastError      string         `json:"last_error,omitempty"`
	PostProcessing map[string]any `json:"post_processing,omitempty"`
}

func (s *Server) exportDir(cert *store.Certificate) string {
	if cert.ExportDir != "" {
		if _, err := os.Stat(filepath.Join(cert.ExportDir, "fullchain.pem")); err == nil {
			return cert.ExportDir
		}
	}
	return s.Store.CertDir(cert.ID)
}

func (s *Server) deliverCert(cert *store.Certificate, status string, reused, includePrivateKey bool) (delivery, error) {
	now := time.Now().UTC()
	days := 0
	if !cert.NotAfter.IsZero() {
		days = int(cert.NotAfter.Sub(now).Hours() / 24)
	}
	out := delivery{
		Status:         status,
		Reused:         reused,
		ID:             cert.ID,
		Name:           cert.Name,
		Domains:        append([]string{}, cert.Hostnames...),
		Directory:      cert.DirectoryURL,
		Environment:    cert.Environment,
		ChallengeType:  cert.Challenge,
		Profile:        cert.Profile,
		CertStatus:     cert.Status,
		NotBefore:      cert.NotBefore,
		NotAfter:       cert.NotAfter,
		DaysRemaining:  days,
		LastError:      cert.LastError,
		PostProcessing: redactedPostProcessing(cert.PostProcessing),
	}
	dir := s.exportDir(cert)
	out.CertPath = filepath.Join(dir, "cert.pem")
	out.FullchainPath = filepath.Join(dir, "fullchain.pem")
	out.KeyPath = filepath.Join(dir, "privkey.pem")
	if _, err := os.Stat(filepath.Join(dir, "cert.pfx")); err == nil {
		out.PFXPath = filepath.Join(dir, "cert.pfx")
	}
	if pemBytes, err := os.ReadFile(out.FullchainPath); err == nil {
		out.CertificatePEM = string(pemBytes)
		if parsed, err := certcrypto.ParseCertificatesPEM(pemBytes); err == nil && len(parsed) > 0 {
			leaf := parsed[0]
			out.Issuer = leaf.Issuer.String()
			out.Serial = leaf.SerialNumber.Text(16)
			sum := sha256.Sum256(leaf.Raw)
			out.Fingerprint = strings.ToUpper(hex.EncodeToString(sum[:]))
			out.SANs = append([]string{}, leaf.DNSNames...)
			if out.NotBefore.IsZero() {
				out.NotBefore = leaf.NotBefore.UTC()
			}
			if out.NotAfter.IsZero() {
				out.NotAfter = leaf.NotAfter.UTC()
				out.DaysRemaining = int(out.NotAfter.Sub(now).Hours() / 24)
			}
		}
	} else if pemBytes, err := os.ReadFile(out.CertPath); err == nil {
		out.CertificatePEM = string(pemBytes)
	}

	cfg := s.Store.Settings()
	switch {
	case includePrivateKey && cfg.MCPAllowPrivateKeyDelivery:
		key, err := os.ReadFile(out.KeyPath)
		if err != nil {
			out.PrivateKeyNote = "Private key file is not available yet."
		} else {
			out.PrivateKeyPEM = string(key)
		}
	case includePrivateKey:
		out.PrivateKeyNote = "Private key delivery is disabled. Enable Allow MCP private key delivery in Settings to receive private_key_pem."
	}
	return out, nil
}

func redactedPostProcessing(pp store.PostProcessing) map[string]any {
	masked := pp.Masked()
	targets := make([]map[string]any, 0, len(masked.LinuxSSH.Targets))
	for _, t := range masked.LinuxSSH.Targets {
		item := map[string]any{
			"name":       t.Name,
			"host":       t.Host,
			"port":       t.Port,
			"username":   t.Username,
			"web_server": t.WebServer,
			"cert_path":  t.CertPath,
			"key_path":   t.KeyPath,
			"chain_path": t.ChainPath,
			"status":     t.LastStatus,
			"last_error": t.LastError,
		}
		if t.PrivateKeyPath != "" {
			item["private_key_path"] = t.PrivateKeyPath
		}
		if t.PrivateKeyInline != "" {
			item["private_key_inline"] = store.SecretMask
		}
		if t.Passphrase != "" {
			item["passphrase"] = store.SecretMask
		}
		targets = append(targets, item)
	}
	return map[string]any{
		"iis": map[string]any{
			"enabled":     masked.IIS.Enabled,
			"sites":       masked.IIS.Sites,
			"bind_ip":     masked.IIS.BindIP,
			"port":        masked.IIS.Port,
			"last_status": masked.IIS.LastStatus,
			"last_error":  masked.IIS.LastError,
		},
		"rds": map[string]any{
			"enabled":     masked.RDS.Enabled,
			"rd_gateway":  masked.RDS.GatewayEnabled(),
			"rd_web":      masked.RDS.WebEnabled(),
			"last_status": masked.RDS.LastStatus,
			"last_error":  masked.RDS.LastError,
		},
		"linux_ssh": map[string]any{
			"enabled":     masked.LinuxSSH.Enabled,
			"targets":     targets,
			"last_status": masked.LinuxSSH.LastStatus,
			"last_error":  masked.LinuxSSH.LastError,
		},
	}
}

func listItem(cert *store.Certificate) map[string]any {
	now := time.Now().UTC()
	days := 0
	if !cert.NotAfter.IsZero() {
		days = int(cert.NotAfter.Sub(now).Hours() / 24)
	}
	ari := "unavailable"
	if !cert.ARIWindowStart.IsZero() {
		switch {
		case now.Before(cert.ARIWindowStart):
			ari = "scheduled"
		case !cert.ARIWindowEnd.IsZero() && now.After(cert.ARIWindowEnd):
			ari = "overdue"
		default:
			ari = "in-window"
		}
	}
	workflows := []string{}
	if cert.PostProcessing.IIS.Enabled {
		workflows = append(workflows, "iis")
	}
	if cert.PostProcessing.RDS.Enabled {
		workflows = append(workflows, "rds")
	}
	if cert.PostProcessing.LinuxSSH.Enabled {
		workflows = append(workflows, "linux_ssh")
	}
	return map[string]any{
		"id":               cert.ID,
		"name":             cert.Name,
		"domains":          cert.Hostnames,
		"status":           cert.Status,
		"not_before":       cert.NotBefore,
		"not_after":        cert.NotAfter,
		"days_remaining":   days,
		"ari_window":       ari,
		"ari_window_start": cert.ARIWindowStart,
		"ari_window_end":   cert.ARIWindowEnd,
		"challenge_type":   cert.Challenge,
		"issuer":           cert.Environment,
		"directory":        cert.DirectoryURL,
		"post_processing":  workflows,
		"last_error":       cert.LastError,
	}
}
