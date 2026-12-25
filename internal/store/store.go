package store

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"cryptyd/internal/config"
)

type Certificate struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	Hostnames        []string       `json:"hostnames"`
	Challenge        string         `json:"challenge"`
	HTTPMode         string         `json:"httpMode"`
	Webroot          string         `json:"webroot,omitempty"`
	KeyAlg           string         `json:"keyAlg"`
	Profile          string         `json:"profile"`
	Environment      string         `json:"environment"`
	DirectoryURL     string         `json:"directoryUrl"`
	InstallStore     bool           `json:"installStore"`
	ExportDir        string         `json:"exportDir"`
	Hook             string         `json:"hook,omitempty"`
	PostProcessing   PostProcessing `json:"postProcessing"`
	Status           string         `json:"status"`
	LastError        string         `json:"lastError,omitempty"`
	NotBefore        time.Time      `json:"notBefore,omitempty"`
	NotAfter         time.Time      `json:"notAfter,omitempty"`
	ARICertID        string         `json:"ariCertId,omitempty"`
	ARIWindowStart   time.Time      `json:"ariWindowStart,omitempty"`
	ARIWindowEnd     time.Time      `json:"ariWindowEnd,omitempty"`
	ARIExplanation   string         `json:"ariExplanation,omitempty"`
	NextARICheck     time.Time      `json:"nextAriCheck,omitempty"`
	ScheduledRenewal time.Time      `json:"scheduledRenewal,omitempty"`
	FailureCount     int            `json:"failureCount"`
	NextRetry        time.Time      `json:"nextRetry,omitempty"`
	LastOrderURL     string         `json:"lastOrderUrl,omitempty"`
	CreatedAt        time.Time      `json:"createdAt"`
	UpdatedAt        time.Time      `json:"updatedAt"`
	PFXPassword      string         `json:"-"`
}

type History struct {
	Time     time.Time `json:"time"`
	CertID   string    `json:"certId"`
	Action   string    `json:"action"`
	Status   string    `json:"status"`
	Detail   string    `json:"detail"`
	OrderURL string    `json:"orderUrl,omitempty"`
	Source   string    `json:"source,omitempty"`
	Actor    string    `json:"actor,omitempty"`
	ActorID  string    `json:"actorId,omitempty"`
}

type Store struct {
	mu        sync.Mutex
	dir       string
	settings  config.Settings
	certs     map[string]*Certificate
	history   []History
	apiToken  string
	mcpToken  string
	mcpTokens []MCPToken
}

func Open(dir string) (*Store, error) {
	if dir == "" {
		dir = config.DataDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := restrictACL(dir); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, certs: map[string]*Certificate{}, settings: config.Default()}
	if err := s.load(); err != nil {
		return nil, err
	}
	changed := false
	if s.apiToken == "" {
		tok, err := randomToken()
		if err != nil {
			return nil, err
		}
		s.apiToken = tok
		changed = true
	}
	before := len(s.mcpTokens)
	legacy := s.mcpToken
	if err := s.ensureMCPTokensLocked(); err != nil {
		return nil, err
	}
	if len(s.mcpTokens) != before || (legacy == "" && s.mcpToken != "") || changed {
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// OpenReadOnly loads existing state without creating tokens or rewriting state.json.
func OpenReadOnly(dir string) (*Store, error) {
	if dir == "" {
		dir = config.DataDir()
	}
	s := &Store{dir: dir, certs: map[string]*Certificate{}, settings: config.Default()}
	path := filepath.Join(dir, "state.json")
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Dir() string { return s.dir }

func (s *Store) APIToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.apiToken
}

func (s *Store) Settings() config.Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

func (s *Store) SaveSettings(cfg config.Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings = cfg
	return s.saveLocked()
}

func (s *Store) ListCerts() []*Certificate {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Certificate, 0, len(s.certs))
	for _, c := range s.certs {
		cp := *c
		out = append(out, &cp)
	}
	return out
}

func (s *Store) GetCert(id string) (*Certificate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.certs[id]
	if !ok {
		return nil, false
	}
	cp := *c
	return &cp, true
}

func (s *Store) PutCert(c *Certificate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.UpdatedAt = time.Now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = c.UpdatedAt
	}
	c.PostProcessing.Normalize()
	cp := *c
	s.certs[c.ID] = &cp
	return s.saveLocked()
}

func (s *Store) DeleteCert(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.certs, id)
	_ = os.RemoveAll(s.CertDir(id))
	return s.saveLocked()
}

func (s *Store) CertDir(id string) string {
	return filepath.Join(s.dir, "certs", id)
}

func (s *Store) AccountKeyPath(env, directoryURL string) string {
	key := env
	if directoryURL != "" && env == "custom" {
		key = "custom"
	}
	if env == "" {
		key = "staging"
	}
	return filepath.Join(s.dir, "accounts", key+".pem")
}

func (s *Store) AddHistory(h History) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h.Time.IsZero() {
		h.Time = time.Now().UTC()
	}
	s.history = append(s.history, h)
	if len(s.history) > 500 {
		s.history = s.history[len(s.history)-500:]
	}
	return s.saveLocked()
}

func (s *Store) History() []History {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]History, len(s.history))
	copy(out, s.history)
	return out
}

type diskState struct {
	Settings         config.Settings `json:"settings"`
	Certificates     []*Certificate  `json:"certificates"`
	History          []History       `json:"history"`
	APIToken         string          `json:"apiToken"`
	MCPToken         string          `json:"mcpToken,omitempty"`
	MCPTokens        []MCPToken      `json:"mcpTokens,omitempty"`
	MCPInitialized   bool            `json:"mcpInitialized,omitempty"`
	CloudflareSecret string          `json:"cloudflareSecret,omitempty"`
}

func (s *Store) load() error {
	path := filepath.Join(s.dir, "state.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s.saveLocked()
		}
		return err
	}
	var st diskState
	if err := json.Unmarshal(data, &st); err != nil {
		return err
	}
	if st.Settings.APIPort == 0 {
		st.Settings = mergeDefaults(st.Settings)
	}
	s.settings = st.Settings
	if !st.MCPInitialized {
		s.settings.MCPEnabled = true
	}
	s.history = st.History
	s.apiToken = st.APIToken
	s.mcpToken = st.MCPToken
	s.mcpTokens = unprotectMCPTokens(st.MCPTokens)
	if st.CloudflareSecret != "" {
		raw, err := base64.StdEncoding.DecodeString(st.CloudflareSecret)
		if err == nil {
			if plain, err := Unprotect(raw); err == nil {
				s.settings.CloudflareToken = string(plain)
			}
		}
	}
	for _, c := range st.Certificates {
		unprotectCertSecrets(c)
		c.PostProcessing.Normalize()
		s.certs[c.ID] = c
	}
	return nil
}

func (s *Store) saveLocked() error {
	st := diskState{
		Settings:       s.settings,
		History:        s.history,
		APIToken:       s.apiToken,
		MCPToken:       s.mcpToken,
		MCPInitialized: true,
		Certificates:   make([]*Certificate, 0, len(s.certs)),
	}
	protectedTokens, err := protectMCPTokens(s.mcpTokens)
	if err != nil {
		return err
	}
	st.MCPTokens = protectedTokens
	token := st.Settings.CloudflareToken
	st.Settings.CloudflareToken = ""
	if token != "" {
		enc, err := Protect([]byte(token))
		if err != nil {
			return err
		}
		st.CloudflareSecret = base64.StdEncoding.EncodeToString(enc)
	}
	for _, c := range s.certs {
		protected, err := protectCertSecrets(c)
		if err != nil {
			return err
		}
		st.Certificates = append(st.Certificates, protected)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(s.dir, "state.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	tokenPath := filepath.Join(s.dir, "api.token")
	if err := os.WriteFile(tokenPath, []byte(s.apiToken), 0o600); err != nil {
		return err
	}
	mcpPath := filepath.Join(s.dir, "mcp.token")
	if err := os.WriteFile(mcpPath, []byte(s.mcpToken), 0o600); err != nil {
		return err
	}
	return restrictACL(s.dir)
}

func mergeDefaults(s config.Settings) config.Settings {
	d := config.Default()
	if s.Environment == "" {
		s.Environment = d.Environment
	}
	if s.HTTPBind == "" {
		s.HTTPBind = d.HTTPBind
	}
	if s.HTTPPort == 0 {
		s.HTTPPort = d.HTTPPort
	}
	if s.APIBind == "" {
		s.APIBind = d.APIBind
	}
	if s.APIPort == 0 {
		s.APIPort = d.APIPort
	}
	if s.DNSTimeoutSec == 0 {
		s.DNSTimeoutSec = d.DNSTimeoutSec
	}
	if s.DNSDelaySec == 0 {
		s.DNSDelaySec = d.DNSDelaySec
	}
	if s.DefaultKeyAlg == "" {
		s.DefaultKeyAlg = d.DefaultKeyAlg
	}
	if s.DefaultProfile == "" {
		s.DefaultProfile = d.DefaultProfile
	}
	if s.Theme == "" {
		s.Theme = d.Theme
	}
	return s
}

func randomToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func NewID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%x", b[:])
}
