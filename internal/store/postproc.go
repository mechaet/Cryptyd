package store

import (
	"strings"
	"time"
)

const SecretMask = "********"

// PostProcessing holds independent, composable workflows that run after issuance.
type PostProcessing struct {
	IIS      IISWorkflow      `json:"iis"`
	RDS      RDSWorkflow      `json:"rds"`
	LinuxSSH LinuxSSHWorkflow `json:"linuxSsh"`
}

// IISWorkflow binds an issued certificate to one or more IIS websites.
type IISWorkflow struct {
	Enabled       bool      `json:"enabled"`
	Sites         []string  `json:"sites,omitempty"`
	BindIP        string    `json:"bindIp,omitempty"`
	Port          int       `json:"port,omitempty"`
	HostnameMode  string    `json:"hostnameMode,omitempty"`
	Hostnames     []string  `json:"hostnames,omitempty"`
	RequireSNI    *bool     `json:"requireSni,omitempty"`
	CreateBinding *bool     `json:"createBinding,omitempty"`
	Store         string    `json:"store,omitempty"`
	LastStatus    string    `json:"lastStatus,omitempty"`
	LastAt        time.Time `json:"lastAt,omitempty"`
	LastError     string    `json:"lastError,omitempty"`
}

// RDSWorkflow assigns an issued certificate to RD Web Access and RD Gateway.
type RDSWorkflow struct {
	Enabled          bool      `json:"enabled"`
	RDGateway        *bool     `json:"rdGateway,omitempty"`
	RDWebAccess      *bool     `json:"rdWebAccess,omitempty"`
	ConnectionBroker string    `json:"connectionBroker,omitempty"`
	RDRedirector     bool      `json:"rdRedirector"`
	RDPublishing     bool      `json:"rdPublishing"`
	RestartTSGateway *bool     `json:"restartTsgateway,omitempty"`
	LastStatus       string    `json:"lastStatus,omitempty"`
	LastAt           time.Time `json:"lastAt,omitempty"`
	LastError        string    `json:"lastError,omitempty"`
}

func BoolPtr(v bool) *bool { return &v }

// LinuxSSHWorkflow deploys exported certificate files to one or more Linux hosts.
type LinuxSSHWorkflow struct {
	Enabled    bool             `json:"enabled"`
	Targets    []LinuxSSHTarget `json:"targets,omitempty"`
	LastStatus string           `json:"lastStatus,omitempty"`
	LastAt     time.Time        `json:"lastAt,omitempty"`
	LastError  string           `json:"lastError,omitempty"`
}

// LinuxSSHTarget is one remote Apache2, Nginx, or files-only destination.
type LinuxSSHTarget struct {
	ID                  string    `json:"id,omitempty"`
	Name                string    `json:"name,omitempty"`
	Host                string    `json:"host"`
	Port                int       `json:"port,omitempty"`
	Username            string    `json:"username"`
	PrivateKeyPath      string    `json:"privateKeyPath,omitempty"`
	PrivateKeyInline    string    `json:"privateKeyInline,omitempty"`
	Passphrase          string    `json:"passphrase,omitempty"`
	KnownHostsPath      string    `json:"knownHostsPath,omitempty"`
	HostFingerprint     string    `json:"hostFingerprint,omitempty"`
	InsecureSkipHostKey bool      `json:"insecureSkipHostKey,omitempty"`
	WebServer           string    `json:"webServer,omitempty"`
	CertPath            string    `json:"certPath,omitempty"`
	KeyPath             string    `json:"keyPath,omitempty"`
	ChainPath           string    `json:"chainPath,omitempty"`
	UpdateConfig        bool      `json:"updateConfig,omitempty"`
	ConfigPath          string    `json:"configPath,omitempty"`
	ReloadCommand       string    `json:"reloadCommand,omitempty"`
	LastStatus          string    `json:"lastStatus,omitempty"`
	LastAt              time.Time `json:"lastAt,omitempty"`
	LastError           string    `json:"lastError,omitempty"`
}

func (p *PostProcessing) Normalize() {
	p.IIS.Normalize()
	p.RDS.Normalize()
	p.LinuxSSH.Normalize()
}

func (c *LinuxSSHWorkflow) Normalize() {
	for i := range c.Targets {
		c.Targets[i].Normalize()
	}
}

func (t *LinuxSSHTarget) Normalize() {
	t.ID = strings.TrimSpace(t.ID)
	if t.ID == "" {
		t.ID = NewID()
	}
	t.Name = strings.TrimSpace(t.Name)
	t.Host = strings.TrimSpace(t.Host)
	t.Username = strings.TrimSpace(t.Username)
	t.PrivateKeyPath = strings.TrimSpace(t.PrivateKeyPath)
	t.KnownHostsPath = strings.TrimSpace(t.KnownHostsPath)
	t.HostFingerprint = strings.TrimSpace(t.HostFingerprint)
	t.CertPath = strings.TrimSpace(t.CertPath)
	t.KeyPath = strings.TrimSpace(t.KeyPath)
	t.ChainPath = strings.TrimSpace(t.ChainPath)
	t.ConfigPath = strings.TrimSpace(t.ConfigPath)
	t.ReloadCommand = strings.TrimSpace(t.ReloadCommand)
	if t.Port == 0 {
		t.Port = 22
	}
	switch strings.ToLower(strings.TrimSpace(t.WebServer)) {
	case "nginx":
		t.WebServer = "nginx"
	case "custom", "files", "files-only":
		t.WebServer = "custom"
	default:
		t.WebServer = "apache2"
	}
}

func (t LinuxSSHTarget) Label() string {
	if t.Name != "" {
		return t.Name
	}
	if t.Host != "" {
		return t.Host
	}
	return "linux target"
}

func (p PostProcessing) Masked() PostProcessing {
	out := p
	if len(p.LinuxSSH.Targets) == 0 {
		return out
	}
	out.LinuxSSH.Targets = make([]LinuxSSHTarget, len(p.LinuxSSH.Targets))
	copy(out.LinuxSSH.Targets, p.LinuxSSH.Targets)
	for i := range out.LinuxSSH.Targets {
		if out.LinuxSSH.Targets[i].PrivateKeyInline != "" {
			out.LinuxSSH.Targets[i].PrivateKeyInline = SecretMask
		}
		if out.LinuxSSH.Targets[i].Passphrase != "" {
			out.LinuxSSH.Targets[i].Passphrase = SecretMask
		}
	}
	return out
}

func PreserveLinuxSecrets(next, prev LinuxSSHWorkflow) LinuxSSHWorkflow {
	used := map[int]bool{}
	for i := range next.Targets {
		oldIdx := matchLinuxTarget(next.Targets[i], prev.Targets, used, i)
		if oldIdx < 0 {
			continue
		}
		used[oldIdx] = true
		old := prev.Targets[oldIdx]
		next.Targets[i].LastStatus = old.LastStatus
		next.Targets[i].LastAt = old.LastAt
		next.Targets[i].LastError = old.LastError
		sameEndpoint := next.Targets[i].Host == old.Host && next.Targets[i].Port == old.Port && next.Targets[i].Username == old.Username
		if !sameEndpoint {
			if next.Targets[i].PrivateKeyInline == "" || next.Targets[i].PrivateKeyInline == SecretMask || next.Targets[i].PrivateKeyInline == old.PrivateKeyInline {
				next.Targets[i].PrivateKeyInline = ""
			}
			if next.Targets[i].Passphrase == "" || next.Targets[i].Passphrase == SecretMask || next.Targets[i].Passphrase == old.Passphrase {
				next.Targets[i].Passphrase = ""
			}
			if next.Targets[i].HostFingerprint == "" || next.Targets[i].HostFingerprint == old.HostFingerprint {
				next.Targets[i].HostFingerprint = ""
			}
			continue
		}
		if next.Targets[i].PrivateKeyInline == "" || next.Targets[i].PrivateKeyInline == SecretMask {
			next.Targets[i].PrivateKeyInline = old.PrivateKeyInline
		}
		if next.Targets[i].Passphrase == "" || next.Targets[i].Passphrase == SecretMask {
			next.Targets[i].Passphrase = old.Passphrase
		}
		if next.Targets[i].HostFingerprint == "" {
			next.Targets[i].HostFingerprint = old.HostFingerprint
		}
		if next.Targets[i].KnownHostsPath == "" {
			next.Targets[i].KnownHostsPath = old.KnownHostsPath
		}
		if next.Targets[i].PrivateKeyPath == "" {
			next.Targets[i].PrivateKeyPath = old.PrivateKeyPath
		}
	}
	next.LastStatus = prev.LastStatus
	next.LastAt = prev.LastAt
	next.LastError = prev.LastError
	return next
}

func matchLinuxTarget(target LinuxSSHTarget, prev []LinuxSSHTarget, used map[int]bool, fallback int) int {
	_ = fallback
	if target.ID != "" {
		for i, old := range prev {
			if used[i] {
				continue
			}
			if old.ID != "" && old.ID == target.ID {
				return i
			}
		}
	}
	for i, old := range prev {
		if used[i] {
			continue
		}
		if target.Host != "" && old.Host == target.Host && old.Username == target.Username && old.Port == target.Port {
			return i
		}
	}
	return -1
}

func (c *IISWorkflow) Normalize() {
	c.Sites = cleanNames(c.Sites)
	c.Hostnames = cleanNames(c.Hostnames)
	if strings.TrimSpace(c.BindIP) == "" {
		c.BindIP = "*"
	}
	if c.Port == 0 {
		c.Port = 443
	}
	switch strings.ToLower(strings.TrimSpace(c.HostnameMode)) {
	case "specific", "blank", "auto":
		c.HostnameMode = strings.ToLower(strings.TrimSpace(c.HostnameMode))
	default:
		c.HostnameMode = "auto"
	}
	if c.RequireSNI == nil {
		c.RequireSNI = BoolPtr(c.HostnameMode != "blank")
	}
	if c.CreateBinding == nil {
		c.CreateBinding = BoolPtr(true)
	}
	switch strings.TrimSpace(c.Store) {
	case "WebHosting", "webhosting":
		c.Store = "WebHosting"
	default:
		c.Store = "My"
	}
}

func (c IISWorkflow) SNIEnabled() bool {
	if c.RequireSNI == nil {
		return c.HostnameMode != "blank"
	}
	return *c.RequireSNI
}

func (c IISWorkflow) ShouldCreateBinding() bool {
	if c.CreateBinding == nil {
		return true
	}
	return *c.CreateBinding
}

func (c *RDSWorkflow) Normalize() {
	c.ConnectionBroker = strings.TrimSpace(c.ConnectionBroker)
	if c.RDGateway == nil {
		c.RDGateway = BoolPtr(true)
	}
	if c.RDWebAccess == nil {
		c.RDWebAccess = BoolPtr(true)
	}
	if c.RestartTSGateway == nil {
		c.RestartTSGateway = BoolPtr(c.GatewayEnabled())
	}
}

func (c RDSWorkflow) GatewayEnabled() bool {
	if c.RDGateway == nil {
		return true
	}
	return *c.RDGateway
}

func (c RDSWorkflow) WebEnabled() bool {
	if c.RDWebAccess == nil {
		return true
	}
	return *c.RDWebAccess
}

func (c RDSWorkflow) ShouldRestartGateway() bool {
	if c.RestartTSGateway == nil {
		return c.GatewayEnabled()
	}
	return *c.RestartTSGateway
}

func (p PostProcessing) AnyEnabled() bool {
	return p.IIS.Enabled || p.RDS.Enabled || p.LinuxSSH.Enabled
}

func cleanNames(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" || seen[strings.ToLower(v)] {
			continue
		}
		seen[strings.ToLower(v)] = true
		out = append(out, v)
	}
	return out
}
