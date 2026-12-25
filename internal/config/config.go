package config

import (
	"os"
	"path/filepath"
	"runtime"
)

type Settings struct {
	Environment       string `json:"environment"`
	DirectoryURL      string `json:"directoryUrl"`
	Email             string `json:"email"`
	TOSAgreed         bool   `json:"tosAgreed"`
	TOSURL            string `json:"tosUrl"`
	HTTPBind          string `json:"httpBind"`
	HTTPPort          int    `json:"httpPort"`
	APIBind           string `json:"apiBind"`
	APIPort           int    `json:"apiPort"`
	CloudflareToken   string `json:"cloudflareToken,omitempty"`
	CloudflareZoneID  string `json:"cloudflareZoneId"`
	DNSTimeoutSec     int    `json:"dnsTimeoutSec"`
	DNSDelaySec       int    `json:"dnsDelaySec"`
	ARIEnabled        bool   `json:"ariEnabled"`
	DefaultKeyAlg     string `json:"defaultKeyAlg"`
	DefaultProfile    string `json:"defaultProfile"`
	RenewFreshKey     bool   `json:"renewFreshKey"`
	Theme             string `json:"theme"`
	AccountKIDStaging string `json:"accountKidStaging,omitempty"`
	AccountKIDProd    string `json:"accountKidProd,omitempty"`
	AccountKIDCustom  string `json:"accountKidCustom,omitempty"`
	AccountStatus     string `json:"accountStatus,omitempty"`

	MCPEnabled                 bool   `json:"mcpEnabled"`
	MCPBind                    string `json:"mcpBind"`
	MCPAllowPrivateKeyDelivery bool   `json:"mcpAllowPrivateKeyDelivery"`
	MCPTLSCertPath             string `json:"mcpTlsCertPath"`
	MCPTLSKeyPath              string `json:"mcpTlsKeyPath"`
}

func Default() Settings {
	return Settings{
		Environment:    "staging",
		HTTPBind:       "0.0.0.0",
		HTTPPort:       80,
		APIBind:        "127.0.0.1",
		APIPort:        8447,
		DNSTimeoutSec:  120,
		DNSDelaySec:    5,
		ARIEnabled:     true,
		DefaultKeyAlg:  "ecdsa-p256",
		DefaultProfile: "auto",
		RenewFreshKey:  true,
		Theme:          "system",
		MCPEnabled:     true,
	}
}

func DataDir() string {
	if v := os.Getenv("CRYPTYD_DATA"); v != "" {
		return v
	}
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "Cryptyd")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", "data")
	}
	return filepath.Join(home, ".local", "share", "cryptyd")
}

func DirectoryURL(s Settings) string {
	if s.DirectoryURL != "" {
		return s.DirectoryURL
	}
	if s.Environment == "production" {
		return "https://acme-v02.api.letsencrypt.org/directory"
	}
	return "https://acme-staging-v02.api.letsencrypt.org/directory"
}
