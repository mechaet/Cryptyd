package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"cryptyd/internal/config"
	"cryptyd/internal/deploy"
	"cryptyd/internal/engine"
	"cryptyd/internal/store"
)

func toolDefinitions() []map[string]any {
	return []map[string]any{
		tool("list_certificates", "List managed certificates with status, expiry, ARI window, and enabled post-processing workflows.", map[string]any{
			"type": "object", "properties": map[string]any{},
		}),
		tool("get_certificate", "Get detailed metadata, public certificate_pem, and redacted post-processing targets for one certificate.", map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":                  map[string]any{"type": "string"},
				"domain":              map[string]any{"type": "string"},
				"include_private_key": map[string]any{"type": "boolean", "default": false},
			},
		}),
		tool("request_certificate", "Idempotently deliver an existing valid certificate or issue/renew one for the requested domains.", map[string]any{
			"type":     "object",
			"required": []string{"domains"},
			"properties": map[string]any{
				"domains":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"challenge_type":      map[string]any{"type": "string", "enum": []string{"http-01", "dns-01"}},
				"profile":             map[string]any{"type": "string"},
				"directory":           map[string]any{"type": "string"},
				"include_private_key": map[string]any{"type": "boolean", "default": false},
				"force_renew":         map[string]any{"type": "boolean", "default": false},
				"post_processing":     map[string]any{"type": "object"},
				"export_pem":          map[string]any{"type": "boolean"},
				"export_pfx":          map[string]any{"type": "boolean"},
				"windows_store":       map[string]any{"type": "boolean"},
			},
		}),
		tool("renew_certificate", "Renew an existing certificate by id or domain and deliver the refreshed certificate.", map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":                  map[string]any{"type": "string"},
				"domain":              map[string]any{"type": "string"},
				"force":               map[string]any{"type": "boolean", "default": false},
				"include_private_key": map[string]any{"type": "boolean", "default": false},
			},
		}),
		tool("run_post_processing", "Run configured IIS, RD Web/RD Gateway, and Linux SSH workflows for a certificate.", map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":     map[string]any{"type": "string"},
				"domain": map[string]any{"type": "string"},
			},
		}),
		tool("delete_certificate", "Remove a managed certificate by id or domain, optionally revoking it first.", map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":     map[string]any{"type": "string"},
				"domain": map[string]any{"type": "string"},
				"revoke": map[string]any{"type": "boolean", "default": false},
			},
		}),
		tool("list_iis_sites", "List local IIS websites when Cryptyd is running on Windows with IIS.", map[string]any{
			"type": "object", "properties": map[string]any{},
		}),
		tool("get_service_status", "Return Cryptyd health, version, ACME directory, certificate counts, MCP status, and recent events.", map[string]any{
			"type": "object", "properties": map[string]any{},
		}),
	}
}

func tool(name, desc string, schema map[string]any) map[string]any {
	return map[string]any{"name": name, "description": desc, "inputSchema": schema}
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func (s *Server) callTool(ctx context.Context, params json.RawMessage) (any, *rpcError) {
	var p toolCallParams
	if len(params) > 0 {
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &rpcError{Code: -32602, Message: "invalid tool params"}
		}
	}
	if p.Name == "" {
		return nil, &rpcError{Code: -32602, Message: "tool name is required"}
	}
	if err := s.authorizeTool(ctx, p.Name, p.Arguments); err != nil {
		s.audit(ctx, "", "tools/call %s denied: %v", p.Name, err)
		return toolError(err.Error()), nil
	}
	result, err := s.dispatchTool(ctx, p.Name, p.Arguments)
	if err != nil {
		s.audit(ctx, "", "tools/call %s failed: %v", p.Name, err)
		return toolError(err.Error()), nil
	}
	return toolOK(result), nil
}

func (s *Server) authorizeTool(ctx context.Context, name string, args json.RawMessage) error {
	actor := ActorFrom(ctx)
	need := "read"
	switch name {
	case "request_certificate", "renew_certificate":
		need = "issue"
	case "run_post_processing":
		need = "deploy"
	case "delete_certificate":
		need = "delete"
	}
	if actor.Name != "" && !actor.HasScope(need) {
		return fmt.Errorf("token %s is not authorized for scope %s", actor.Name, need)
	}
	if name == "request_certificate" && hasPostProcessingArg(args) {
		if actor.Name != "" && !actor.HasScope("deploy") {
			return fmt.Errorf("token %s is not authorized for scope deploy", actor.Name)
		}
	}
	if len(actor.AllowedDomains) == 0 {
		return nil
	}
	tok := store.MCPToken{AllowedDomains: actor.AllowedDomains}
	domains := domainsFromArgs(args)
	if len(domains) > 0 && !tok.AllowsDomains(domains) {
		return fmt.Errorf("token %s is not allowed for the requested domains", actor.Name)
	}
	switch name {
	case "get_certificate", "renew_certificate", "run_post_processing", "delete_certificate":
		cert, _, err := s.lookup(args)
		if err != nil {
			return nil
		}
		if !tok.AllowsDomains(cert.Hostnames) {
			return fmt.Errorf("token %s is not allowed for the requested domains", actor.Name)
		}
	case "request_certificate":
		if existing := findCoveringCert(s.Store.ListCerts(), domains, ""); existing != nil && !tok.AllowsDomains(existing.Hostnames) {
			return fmt.Errorf("token %s is not allowed for the requested domains", actor.Name)
		}
	}
	return nil
}

func hasPostProcessingArg(args json.RawMessage) bool {
	var in requestArgs
	if err := json.Unmarshal(args, &in); err != nil {
		return false // the handler rejects these arguments too
	}
	trimmed := bytes.TrimSpace(in.PostProcessing)
	return len(trimmed) > 0 && string(trimmed) != "null"
}

func (s *Server) certAllowed(ctx context.Context, cert *store.Certificate) bool {
	actor := ActorFrom(ctx)
	if len(actor.AllowedDomains) == 0 || cert == nil {
		return true
	}
	return store.MCPToken{AllowedDomains: actor.AllowedDomains}.AllowsDomains(cert.Hostnames)
}

func domainsFromArgs(args json.RawMessage) []string {
	var req requestArgs
	_ = json.Unmarshal(args, &req)
	if len(req.Domains) > 0 {
		return req.Domains
	}
	var lookup certLookup
	_ = json.Unmarshal(args, &lookup)
	if lookup.Domain != "" {
		return []string{lookup.Domain}
	}
	return nil
}

func (s *Server) dispatchTool(ctx context.Context, name string, args json.RawMessage) (any, error) {
	switch name {
	case "list_certificates":
		s.audit(ctx, "", "list_certificates")
		return s.toolListCertificates(ctx)
	case "get_certificate":
		s.audit(ctx, "", "get_certificate")
		return s.toolGetCertificate(args)
	case "request_certificate":
		return s.toolRequestCertificate(ctx, args)
	case "renew_certificate":
		return s.toolRenewCertificate(ctx, args)
	case "run_post_processing":
		return s.toolRunPostProcessing(ctx, args)
	case "delete_certificate":
		return s.toolDeleteCertificate(ctx, args)
	case "list_iis_sites":
		s.audit(ctx, "", "list_iis_sites")
		return s.toolListIISSites()
	case "get_service_status":
		s.audit(ctx, "", "get_service_status")
		return s.serviceStatus(ctx), nil
	default:
		return nil, fmt.Errorf("unknown tool %s", name)
	}
}

func toolOK(v any) map[string]any {
	raw, _ := json.MarshalIndent(v, "", "  ")
	return map[string]any{
		"content":           []map[string]any{{"type": "text", "text": string(raw)}},
		"structuredContent": v,
		"isError":           false,
	}
}

func toolError(msg string) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": msg}},
		"isError": true,
	}
}

func (s *Server) toolListCertificates(ctx context.Context) (any, error) {
	certs := s.Store.ListCerts()
	out := make([]map[string]any, 0, len(certs))
	for _, cert := range certs {
		if !s.certAllowed(ctx, cert) {
			continue
		}
		out = append(out, listItem(cert))
	}
	return map[string]any{"certificates": out}, nil
}

type certLookup struct {
	ID                string `json:"id"`
	Domain            string `json:"domain"`
	IncludePrivateKey bool   `json:"include_private_key"`
	Force             bool   `json:"force"`
	Revoke            bool   `json:"revoke"`
}

func (s *Server) lookup(args json.RawMessage) (*store.Certificate, certLookup, error) {
	var in certLookup
	if len(args) > 0 {
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, in, fmt.Errorf("invalid arguments")
		}
	}
	cert, err := findCertByIDOrDomain(s.Store.ListCerts(), in.ID, in.Domain)
	return cert, in, err
}

func (s *Server) toolGetCertificate(args json.RawMessage) (any, error) {
	cert, in, err := s.lookup(args)
	if err != nil {
		return nil, err
	}
	return s.deliverCert(cert, cert.Status, true, in.IncludePrivateKey)
}

type requestArgs struct {
	Domains           []string        `json:"domains"`
	ChallengeType     string          `json:"challenge_type"`
	Profile           string          `json:"profile"`
	Directory         string          `json:"directory"`
	IncludePrivateKey bool            `json:"include_private_key"`
	ForceRenew        bool            `json:"force_renew"`
	PostProcessing    json.RawMessage `json:"post_processing"`
	ExportPEM         *bool           `json:"export_pem"`
	ExportPFX         *bool           `json:"export_pfx"`
	WindowsStore      *bool           `json:"windows_store"`
}

func (s *Server) toolRequestCertificate(ctx context.Context, args json.RawMessage) (any, error) {
	var in requestArgs
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid arguments")
	}
	domains := normalizeHosts(in.Domains)
	if err := validateHostnames(domains); err != nil {
		return nil, err
	}
	s.audit(ctx, "", "request_certificate domains=%s force_renew=%v", strings.Join(domains, ","), in.ForceRenew)

	existing := findCoveringCert(s.Store.ListCerts(), domains, "")
	if existing != nil && strings.TrimSpace(in.Directory) != "" {
		env, dirURL, err := resolveDirectory(s.Store.Settings(), in.Directory, existing)
		if err != nil {
			return nil, err
		}
		if existing.Environment != "" && (env != existing.Environment || (existing.DirectoryURL != "" && dirURL != existing.DirectoryURL)) {
			return nil, fmt.Errorf("MCP cannot change the ACME directory of an existing certificate")
		}
	}
	now := time.Now().UTC()
	if existing != nil && !in.ForceRenew && !needsRenewal(existing, now) {
		s.audit(ctx, existing.ID, "request_certificate reused existing certificate for %s", strings.Join(domains, ","))
		return s.deliverCert(existing, "existing", true, in.IncludePrivateKey)
	}

	renewal := existing != nil
	cert := existing
	if cert == nil {
		cert = &store.Certificate{ID: store.NewID(), Status: "pending"}
	}
	if err := s.applyRequestChecked(cert, domains, in); err != nil {
		return nil, err
	}
	if err := s.Store.PutCert(cert); err != nil {
		return nil, err
	}
	if s.Runtime == nil {
		return nil, fmt.Errorf("certificate runtime is unavailable")
	}
	if err := s.Runtime.Issue(s.runtimeContext(ctx), cert.ID, renewal && cert.Status == "active"); err != nil {
		updated, _ := s.Store.GetCert(cert.ID)
		if updated != nil {
			s.audit(ctx, cert.ID, "request_certificate issuance failed: %v", err)
			del, _ := s.deliverCert(updated, "failed", false, false)
			return del, err
		}
		return nil, err
	}
	updated, ok := s.Store.GetCert(cert.ID)
	if !ok {
		return nil, fmt.Errorf("certificate disappeared after issuance")
	}
	status := "issued"
	if renewal {
		status = "renewed"
	}
	s.audit(ctx, updated.ID, "request_certificate %s %s", status, strings.Join(domains, ","))
	return s.deliverCert(updated, status, false, in.IncludePrivateKey)
}

func (s *Server) applyRequest(cert *store.Certificate, domains []string, in requestArgs) error {
	cfg := s.Store.Settings()
	if len(cert.Hostnames) > 0 && certCoversAll(cert, domains) {
		// Never shrink or overwrite SANs that already cover the request.
	} else {
		cert.Hostnames = domains
	}
	if cert.Name == "" {
		cert.Name = cert.Hostnames[0]
	}
	challenge := strings.ToLower(strings.TrimSpace(in.ChallengeType))
	if challenge == "" {
		challenge = cert.Challenge
	}
	if challenge == "" {
		challenge = "http-01"
	}
	if hasWildcard(domains) {
		challenge = "dns-01"
	}
	if challenge != "http-01" && challenge != "dns-01" {
		return fmt.Errorf("challenge_type must be http-01 or dns-01")
	}
	cert.Challenge = challenge
	if cert.HTTPMode == "" {
		cert.HTTPMode = "standalone"
	}
	if cert.KeyAlg == "" {
		cert.KeyAlg = cfg.DefaultKeyAlg
	}
	if in.Profile != "" {
		cert.Profile = in.Profile
	} else if cert.Profile == "" {
		cert.Profile = cfg.DefaultProfile
	}
	if cert.DirectoryURL != "" && cert.Environment != "" {
		if strings.TrimSpace(in.Directory) != "" {
			env, dirURL, err := resolveDirectory(cfg, in.Directory, cert)
			if err != nil {
				return err
			}
			if env != cert.Environment || (dirURL != "" && cert.DirectoryURL != "" && dirURL != cert.DirectoryURL) {
				return fmt.Errorf("MCP cannot change the ACME directory of an existing certificate")
			}
		}
	} else {
		env, dirURL, err := resolveDirectory(cfg, in.Directory, cert)
		if err != nil {
			return err
		}
		cert.Environment = env
		cert.DirectoryURL = dirURL
	}
	if in.WindowsStore != nil {
		cert.InstallStore = *in.WindowsStore
	}
	if in.ExportPEM != nil && *in.ExportPEM && cert.ExportDir == "" {
		cert.ExportDir = s.Store.CertDir(cert.ID)
	}
	if in.ExportPFX != nil && *in.ExportPFX && cert.ExportDir == "" {
		cert.ExportDir = s.Store.CertDir(cert.ID)
	}
	if len(in.PostProcessing) > 0 && string(in.PostProcessing) != "null" {
		pp, err := parsePostProcessing(in.PostProcessing, cert.PostProcessing)
		if err != nil {
			return err
		}
		cert.PostProcessing = pp
	}
	return nil
}

func resolveDirectory(cfg config.Settings, directory string, cert *store.Certificate) (string, string, error) {
	directory = strings.TrimSpace(directory)
	if directory == "" {
		if cert.Environment != "" {
			return cert.Environment, firstNonEmpty(cert.DirectoryURL, config.DirectoryURL(cfg)), nil
		}
		return cfg.Environment, config.DirectoryURL(cfg), nil
	}
	switch strings.ToLower(directory) {
	case "staging":
		tmp := cfg
		tmp.Environment = "staging"
		tmp.DirectoryURL = ""
		return "staging", config.DirectoryURL(tmp), nil
	case "production":
		tmp := cfg
		tmp.Environment = "production"
		tmp.DirectoryURL = ""
		return "production", config.DirectoryURL(tmp), nil
	case "custom":
		if cfg.DirectoryURL == "" {
			return "", "", fmt.Errorf("custom directory URL is not configured")
		}
		if !strings.HasPrefix(strings.ToLower(cfg.DirectoryURL), "https://") {
			return "", "", fmt.Errorf("custom directory URL must use https://")
		}
		return "custom", cfg.DirectoryURL, nil
	default:
		if cfg.DirectoryURL != "" && directory == cfg.DirectoryURL && strings.HasPrefix(strings.ToLower(directory), "https://") {
			return "custom", cfg.DirectoryURL, nil
		}
		return "", "", fmt.Errorf("directory must be staging, production, or the administrator's configured https custom directory")
	}
}

func parsePostProcessing(raw json.RawMessage, prev store.PostProcessing) (store.PostProcessing, error) {
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return prev, fmt.Errorf("invalid post_processing")
	}
	next := prev
	if iis, ok := generic["iis"].(map[string]any); ok {
		if v, ok := iis["enabled"].(bool); ok {
			next.IIS.Enabled = v
		}
		if sites := stringSlice(iis["sites"]); len(sites) > 0 {
			next.IIS.Sites = sites
		}
		if v, ok := iis["bind_ip"].(string); ok {
			if err := deploy.ValidateIISBindIP(v); err != nil {
				return prev, err
			}
			next.IIS.BindIP = v
		}
		if v, ok := iis["bindIp"].(string); ok {
			if err := deploy.ValidateIISBindIP(v); err != nil {
				return prev, err
			}
			next.IIS.BindIP = v
		}
		if v, ok := asInt(iis["port"]); ok {
			next.IIS.Port = v
		}
		next.IIS.Enabled = next.IIS.Enabled || len(next.IIS.Sites) > 0
	}
	if sites := stringSlice(generic["iis_sites"]); len(sites) > 0 {
		next.IIS.Enabled = true
		next.IIS.Sites = sites
	}
	if rds, ok := generic["rds"].(map[string]any); ok {
		if v, ok := rds["enabled"].(bool); ok {
			next.RDS.Enabled = v
		}
		if v, ok := rds["rd_gateway"].(bool); ok {
			next.RDS.RDGateway = store.BoolPtr(v)
			next.RDS.Enabled = next.RDS.Enabled || v
		}
		if v, ok := rds["rdGateway"].(bool); ok {
			next.RDS.RDGateway = store.BoolPtr(v)
		}
		if v, ok := rds["rd_web"].(bool); ok {
			next.RDS.RDWebAccess = store.BoolPtr(v)
			next.RDS.Enabled = next.RDS.Enabled || v
		}
		if v, ok := rds["rdWebAccess"].(bool); ok {
			next.RDS.RDWebAccess = store.BoolPtr(v)
		}
	}
	if v, ok := generic["rd_web"].(bool); ok && v {
		next.RDS.Enabled = true
		next.RDS.RDWebAccess = store.BoolPtr(true)
	}
	if v, ok := generic["rd_gateway"].(bool); ok && v {
		next.RDS.Enabled = true
		next.RDS.RDGateway = store.BoolPtr(true)
	}
	if linux, ok := firstMap(generic, "linux_ssh", "linuxSsh"); ok {
		if v, ok := linux["enabled"].(bool); ok {
			next.LinuxSSH.Enabled = v
		}
		if targets, ok := linux["targets"].([]any); ok {
			selected, err := selectExistingLinuxTargets(targets, prev.LinuxSSH.Targets)
			if err != nil {
				return prev, err
			}
			next.LinuxSSH.Targets = selected
			next.LinuxSSH.Enabled = next.LinuxSSH.Enabled || len(selected) > 0
		}
	}
	next.Normalize()
	next.LinuxSSH = store.PreserveLinuxSecrets(next.LinuxSSH, prev.LinuxSSH)
	return next, nil
}

func (s *Server) applyRequestChecked(cert *store.Certificate, domains []string, in requestArgs) error {
	if err := s.applyRequest(cert, domains, in); err != nil {
		return err
	}
	if len(cert.PostProcessing.IIS.Sites) > 0 {
		return s.validateMCPIISSites(cert.PostProcessing.IIS.Sites)
	}
	return nil
}

func selectExistingLinuxTargets(in []any, prev []store.LinuxSSHTarget) ([]store.LinuxSSHTarget, error) {
	var out []store.LinuxSSHTarget
	for _, item := range in {
		m, ok := item.(map[string]any)
		if !ok {
			if name, ok := item.(string); ok {
				m = map[string]any{"name": name}
			} else {
				return nil, fmt.Errorf("linux SSH targets must reference an existing saved target")
			}
		}
		for _, forbidden := range []string{"host", "username", "private_key_path", "privateKeyPath", "private_key_inline", "privateKeyInline", "passphrase", "cert_path", "certPath", "key_path", "keyPath", "chain_path", "chainPath", "config_path", "configPath"} {
			if v, exists := m[forbidden]; exists && strings.TrimSpace(asString(v)) != "" {
				return nil, fmt.Errorf("MCP cannot create or modify SSH hosts, usernames, key paths, or remote paths")
			}
		}
		id := firstNonEmpty(asString(m["id"]), asString(m["target_id"]))
		name := firstNonEmpty(asString(m["name"]), asString(m["reference"]))
		found := false
		for _, old := range prev {
			if (id != "" && old.ID == id) || (name != "" && strings.EqualFold(old.Name, name)) {
				out = append(out, old)
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("MCP can only select existing Linux SSH targets saved by an administrator")
		}
	}
	return out, nil
}

func (s *Server) toolRenewCertificate(ctx context.Context, args json.RawMessage) (any, error) {
	cert, in, err := s.lookup(args)
	if err != nil {
		return nil, err
	}
	s.audit(ctx, cert.ID, "renew_certificate force=%v", in.Force)
	if s.Runtime == nil {
		return nil, fmt.Errorf("certificate runtime is unavailable")
	}
	if err := s.Runtime.Issue(s.runtimeContext(ctx), cert.ID, true); err != nil {
		return nil, err
	}
	updated, _ := s.Store.GetCert(cert.ID)
	s.audit(ctx, cert.ID, "renew_certificate completed")
	return s.deliverCert(updated, "renewed", false, in.IncludePrivateKey)
}

func (s *Server) toolRunPostProcessing(ctx context.Context, args json.RawMessage) (any, error) {
	cert, _, err := s.lookup(args)
	if err != nil {
		return nil, err
	}
	if s.Runtime == nil {
		return nil, fmt.Errorf("certificate runtime is unavailable")
	}
	s.audit(ctx, cert.ID, "run_post_processing")
	result, err := s.Runtime.Deploy(s.runtimeContext(ctx), cert.ID)
	updated, _ := s.Store.GetCert(cert.ID)
	out := map[string]any{
		"id":      cert.ID,
		"result":  result,
		"details": nil,
	}
	if updated != nil {
		del, _ := s.deliverCert(updated, updated.Status, true, false)
		out["details"] = del
	}
	if err != nil {
		return out, err
	}
	return out, nil
}

func (s *Server) toolDeleteCertificate(ctx context.Context, args json.RawMessage) (any, error) {
	cert, in, err := s.lookup(args)
	if err != nil {
		return nil, err
	}
	s.audit(ctx, cert.ID, "delete_certificate revoke=%v", in.Revoke)
	if in.Revoke {
		if s.Runtime == nil {
			return nil, fmt.Errorf("certificate runtime is unavailable")
		}
		if err := s.Runtime.Revoke(s.runtimeContext(ctx), cert.ID, 0); err != nil {
			return nil, err
		}
	}
	if err := s.Store.DeleteCert(cert.ID); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "id": cert.ID, "revoked": in.Revoke}, nil
}

func (s *Server) toolListIISSites() (any, error) {
	result := deploy.DiscoverIIS(context.Background(), s.Runner)
	if s.Demo && !result.Available {
		result = deploy.DemoIISDiscovery()
	}
	return result, nil
}

func (s *Server) validateMCPIISSites(sites []string) error {
	for _, site := range sites {
		if err := deploy.ValidateIISSiteName(site); err != nil {
			return err
		}
	}
	discovery := deploy.DiscoverIIS(context.Background(), s.Runner)
	if s.Demo && !discovery.Available {
		discovery = deploy.DemoIISDiscovery()
	}
	if discovery.Available {
		for _, site := range sites {
			if !deploy.SiteNameAllowed(site, discovery.Sites) {
				return fmt.Errorf("IIS site %q is not in the discovered local IIS sites", site)
			}
		}
	}
	return nil
}

func (s *Server) listResources(ctx context.Context) map[string]any {
	resources := []map[string]any{
		{"uri": "cryptyd://status", "name": "Cryptyd status", "mimeType": "application/json", "description": "Service health and MCP status"},
		{"uri": "cryptyd://certificates", "name": "Managed certificates", "mimeType": "application/json", "description": "List of managed certificates"},
	}
	for _, cert := range s.Store.ListCerts() {
		if !s.certAllowed(ctx, cert) {
			continue
		}
		resources = append(resources, map[string]any{
			"uri":         "cryptyd://certificates/" + cert.ID,
			"name":        cert.Name,
			"mimeType":    "application/json",
			"description": "Certificate details and public PEM chain",
		})
	}
	return map[string]any{"resources": resources}
}

func (s *Server) readResource(ctx context.Context, params json.RawMessage) (any, *rpcError) {
	actor := ActorFrom(ctx)
	if actor.Name != "" && !actor.HasScope("read") {
		s.audit(ctx, "", "resources/read denied: token %s is not authorized for scope read", actor.Name)
		return nil, &rpcError{Code: -32001, Message: "token " + actor.Name + " is not authorized for scope read"}
	}
	s.audit(ctx, "", "resources/read")
	var p struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.URI == "" {
		return nil, &rpcError{Code: -32602, Message: "uri is required"}
	}
	var payload any
	switch {
	case p.URI == "cryptyd://status":
		payload = s.serviceStatus(ctx)
	case p.URI == "cryptyd://certificates":
		list, _ := s.toolListCertificates(ctx)
		payload = list
	case strings.HasPrefix(p.URI, "cryptyd://certificates/"):
		id := strings.TrimPrefix(p.URI, "cryptyd://certificates/")
		cert, ok := s.Store.GetCert(id)
		if !ok {
			return nil, &rpcError{Code: -32602, Message: "certificate not found"}
		}
		if !s.certAllowed(ctx, cert) {
			s.audit(ctx, cert.ID, "resources/read denied: token %s is not allowed for the requested domains", actor.Name)
			return nil, &rpcError{Code: -32001, Message: "token " + actor.Name + " is not allowed for the requested domains"}
		}
		del, _ := s.deliverCert(cert, cert.Status, true, false)
		del.PrivateKeyPEM = ""
		del.PrivateKeyNote = ""
		payload = del
	default:
		return nil, &rpcError{Code: -32602, Message: "unknown resource"}
	}
	raw, _ := json.MarshalIndent(payload, "", "  ")
	return map[string]any{
		"contents": []map[string]any{{
			"uri":      p.URI,
			"mimeType": "application/json",
			"text":     string(raw),
		}},
	}, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	default:
		return 0, false
	}
}

func stringSlice(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		var out []string
		for _, item := range t {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		return engine.ParseHostnames(t)
	default:
		return nil
	}
}

func firstMap(m map[string]any, keys ...string) (map[string]any, bool) {
	for _, k := range keys {
		if v, ok := m[k].(map[string]any); ok {
			return v, true
		}
	}
	return nil, false
}
