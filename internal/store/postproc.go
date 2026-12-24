package store

import (
	"strings"
	"time"
)

// PostProcessing holds independent, composable workflows that run after issuance.
type PostProcessing struct {
	IIS IISWorkflow `json:"iis"`
	RDS RDSWorkflow `json:"rds"`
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

func (p *PostProcessing) Normalize() {
	p.IIS.Normalize()
	p.RDS.Normalize()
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
	return p.IIS.Enabled || p.RDS.Enabled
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
