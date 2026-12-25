package store

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strings"
	"time"
)

// MCPToken is a named Bearer credential for the MCP server.
type MCPToken struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Token          string    `json:"token"`
	Enabled        bool      `json:"enabled"`
	CreatedAt      time.Time `json:"createdAt"`
	LastUsedAt     time.Time `json:"lastUsedAt,omitempty"`
	Scopes         []string  `json:"scopes,omitempty"`
	AllowedDomains []string  `json:"allowedDomains,omitempty"`
}

var FullMCPScopes = []string{"read", "issue", "deploy", "delete"}

func NormalizeScopes(scopes []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, scope := range scopes {
		scope = strings.ToLower(strings.TrimSpace(scope))
		switch scope {
		case "read", "issue", "deploy", "delete":
			if !seen[scope] {
				seen[scope] = true
				out = append(out, scope)
			}
		}
	}
	if len(out) == 0 {
		return []string{"read"}
	}
	return out
}

func (t MCPToken) HasScope(scope string) bool {
	scopes := t.Scopes
	if len(scopes) == 0 {
		scopes = FullMCPScopes
	}
	for _, s := range scopes {
		if s == scope {
			return true
		}
	}
	return false
}

func (t MCPToken) AllowsDomains(domains []string) bool {
	if len(t.AllowedDomains) == 0 {
		return true
	}
	for _, domain := range domains {
		ok := false
		for _, allowed := range t.AllowedDomains {
			if domainAllowed(allowed, domain) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func domainAllowed(pattern, domain string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	domain = strings.ToLower(strings.TrimSpace(domain))
	if pattern == domain {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:]
		if strings.HasSuffix(domain, suffix) {
			rest := strings.TrimSuffix(domain, suffix)
			return rest != "" && !strings.Contains(rest, ".")
		}
	}
	return false
}

func (s *Store) ListMCPTokens() []MCPToken {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneMCPTokens(s.mcpTokens)
}

func (s *Store) MCPToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tok, ok := firstEnabledLocked(s.mcpTokens); ok {
		return tok.Token
	}
	if len(s.mcpTokens) > 0 {
		return s.mcpTokens[0].Token
	}
	return s.mcpToken
}

func (s *Store) FirstEnabledMCPToken() (MCPToken, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return firstEnabledLocked(s.mcpTokens)
}

func (s *Store) FindMCPTokenByName(name string) (MCPToken, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name = strings.TrimSpace(name)
	for _, tok := range s.mcpTokens {
		if strings.EqualFold(tok.Name, name) {
			return tok, true
		}
	}
	return MCPToken{}, false
}

func (s *Store) CreateMCPToken(name string) (MCPToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name = strings.TrimSpace(name)
	if name == "" {
		return MCPToken{}, fmt.Errorf("token name is required")
	}
	if tokenNameTakenLocked(s.mcpTokens, name, "") {
		return MCPToken{}, fmt.Errorf("token name %q already exists", name)
	}
	secret, err := randomToken()
	if err != nil {
		return MCPToken{}, err
	}
	tok := MCPToken{
		ID:        NewID(),
		Name:      name,
		Token:     secret,
		Enabled:   true,
		CreatedAt: time.Now().UTC(),
		Scopes:    []string{"read"},
	}
	s.mcpTokens = append(s.mcpTokens, tok)
	s.syncLegacyMCPTokenLocked()
	if err := s.saveLocked(); err != nil {
		return MCPToken{}, err
	}
	return tok, nil
}

func (s *Store) RenameMCPToken(id, name string) (MCPToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name = strings.TrimSpace(name)
	if name == "" {
		return MCPToken{}, fmt.Errorf("token name is required")
	}
	idx := indexMCPTokenLocked(s.mcpTokens, id)
	if idx < 0 {
		return MCPToken{}, fmt.Errorf("token not found")
	}
	if tokenNameTakenLocked(s.mcpTokens, name, id) {
		return MCPToken{}, fmt.Errorf("token name %q already exists", name)
	}
	s.mcpTokens[idx].Name = name
	if err := s.saveLocked(); err != nil {
		return MCPToken{}, err
	}
	return s.mcpTokens[idx], nil
}

func (s *Store) SetMCPTokenEnabled(id string, enabled bool) (MCPToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := indexMCPTokenLocked(s.mcpTokens, id)
	if idx < 0 {
		return MCPToken{}, fmt.Errorf("token not found")
	}
	s.mcpTokens[idx].Enabled = enabled
	s.syncLegacyMCPTokenLocked()
	if err := s.saveLocked(); err != nil {
		return MCPToken{}, err
	}
	return s.mcpTokens[idx], nil
}

func (s *Store) SetMCPTokenPolicy(id string, scopes, domains []string) (MCPToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := indexMCPTokenLocked(s.mcpTokens, id)
	if idx < 0 {
		return MCPToken{}, fmt.Errorf("token not found")
	}
	s.mcpTokens[idx].Scopes = NormalizeScopes(scopes)
	clean := []string{}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" {
			clean = append(clean, d)
		}
	}
	s.mcpTokens[idx].AllowedDomains = clean
	if err := s.saveLocked(); err != nil {
		return MCPToken{}, err
	}
	return s.mcpTokens[idx], nil
}

func (s *Store) DeleteMCPToken(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := indexMCPTokenLocked(s.mcpTokens, id)
	if idx < 0 {
		return fmt.Errorf("token not found")
	}
	s.mcpTokens = append(s.mcpTokens[:idx], s.mcpTokens[idx+1:]...)
	s.syncLegacyMCPTokenLocked()
	return s.saveLocked()
}

func (s *Store) RotateMCPToken() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := 0
	if tok, ok := firstEnabledLocked(s.mcpTokens); ok {
		idx = indexMCPTokenLocked(s.mcpTokens, tok.ID)
	} else if len(s.mcpTokens) == 0 {
		secret, err := randomToken()
		if err != nil {
			return "", err
		}
		s.mcpTokens = append(s.mcpTokens, MCPToken{
			ID: NewID(), Name: "Default", Token: secret, Enabled: true, CreatedAt: time.Now().UTC(),
		})
		s.syncLegacyMCPTokenLocked()
		if err := s.saveLocked(); err != nil {
			return "", err
		}
		return secret, nil
	}
	secret, err := randomToken()
	if err != nil {
		return "", err
	}
	s.mcpTokens[idx].Token = secret
	s.syncLegacyMCPTokenLocked()
	if err := s.saveLocked(); err != nil {
		return "", err
	}
	return secret, nil
}

// AuthenticateMCP checks every stored token in constant time and returns the
// matching enabled credential. Disabled, unknown, and missing secrets fail.
func (s *Store) AuthenticateMCP(secret string) (MCPToken, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	got := sha256.Sum256([]byte(secret))
	matched := -1
	enabledMatch := 0
	for i, tok := range s.mcpTokens {
		want := sha256.Sum256([]byte(tok.Token))
		eq := subtle.ConstantTimeCompare(got[:], want[:])
		if eq == 1 {
			matched = i
			if tok.Enabled {
				enabledMatch = 1
			} else {
				enabledMatch = 0
			}
		}
	}
	// Compare a dummy digest even when the list is empty so missing-token
	// checks still do secret-independent work.
	dummy := sha256.Sum256([]byte("cryptyd-mcp-auth-dummy"))
	_ = subtle.ConstantTimeCompare(got[:], dummy[:])
	if matched < 0 || enabledMatch != 1 || secret == "" {
		return MCPToken{}, false
	}
	s.mcpTokens[matched].LastUsedAt = time.Now().UTC()
	out := s.mcpTokens[matched]
	_ = s.saveLocked()
	return out, true
}

func (s *Store) ensureMCPTokensLocked() error {
	if len(s.mcpTokens) == 0 && s.mcpToken != "" {
		s.mcpTokens = append(s.mcpTokens, MCPToken{
			ID:        NewID(),
			Name:      "Default",
			Token:     s.mcpToken,
			Enabled:   true,
			CreatedAt: time.Now().UTC(),
			Scopes:    append([]string{}, FullMCPScopes...),
		})
	}
	if len(s.mcpTokens) == 0 {
		secret, err := randomToken()
		if err != nil {
			return err
		}
		s.mcpTokens = append(s.mcpTokens, MCPToken{
			ID:        NewID(),
			Name:      "Default",
			Token:     secret,
			Enabled:   true,
			CreatedAt: time.Now().UTC(),
			Scopes:    append([]string{}, FullMCPScopes...),
		})
	}
	for i := range s.mcpTokens {
		if len(s.mcpTokens[i].Scopes) == 0 {
			s.mcpTokens[i].Scopes = append([]string{}, FullMCPScopes...)
		}
	}
	s.syncLegacyMCPTokenLocked()
	return nil
}

func (s *Store) syncLegacyMCPTokenLocked() {
	if tok, ok := firstEnabledLocked(s.mcpTokens); ok {
		s.mcpToken = tok.Token
		return
	}
	if len(s.mcpTokens) > 0 {
		s.mcpToken = s.mcpTokens[0].Token
		return
	}
	s.mcpToken = ""
}

func firstEnabledLocked(tokens []MCPToken) (MCPToken, bool) {
	for _, tok := range tokens {
		if tok.Enabled && tok.Token != "" {
			return tok, true
		}
	}
	return MCPToken{}, false
}

func indexMCPTokenLocked(tokens []MCPToken, id string) int {
	for i, tok := range tokens {
		if tok.ID == id {
			return i
		}
	}
	return -1
}

func tokenNameTakenLocked(tokens []MCPToken, name, exceptID string) bool {
	for _, tok := range tokens {
		if tok.ID != exceptID && strings.EqualFold(tok.Name, name) {
			return true
		}
	}
	return false
}

func cloneMCPTokens(in []MCPToken) []MCPToken {
	out := make([]MCPToken, len(in))
	copy(out, in)
	return out
}

func protectMCPTokens(in []MCPToken) ([]MCPToken, error) {
	out := cloneMCPTokens(in)
	for i := range out {
		if err := protectField(&out[i].Token); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func unprotectMCPTokens(in []MCPToken) []MCPToken {
	out := cloneMCPTokens(in)
	for i := range out {
		unprotectField(&out[i].Token)
	}
	return out
}
