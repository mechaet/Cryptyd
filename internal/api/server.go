package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cryptyd/internal/actor"
	"cryptyd/internal/challenge/dns01"
	"cryptyd/internal/config"
	"cryptyd/internal/deploy"
	"cryptyd/internal/engine"
	"cryptyd/internal/logging"
	"cryptyd/internal/mcp"
	"cryptyd/internal/store"
	"cryptyd/internal/version"
	"cryptyd/internal/winsvc"
)

type Server struct {
	Engine *engine.Engine
	Store  *store.Store
	Log    *logging.Logger
	Web    fs.FS
	Demo   bool

	httpServer *http.Server
	mcpServer  *mcp.Server
	mcpHTTP    *http.Server
	mcpAddr    string
	authState  *authState
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", s.withAuth(s.handleHealth))
	mux.HandleFunc("/api/auth/code", s.withAuth(s.handleAuthCode))
	mux.HandleFunc("/api/auth/exchange", s.handleAuthExchange)
	mux.HandleFunc("/api/whoami", s.withAuth(s.handleWhoami))
	mux.HandleFunc("/api/session", s.withAuth(s.handleWhoami))
	mux.HandleFunc("/api/status", s.withAuth(s.handleStatus))
	mux.HandleFunc("/api/settings", s.withAuth(s.handleSettings))
	mux.HandleFunc("/api/certificates", s.withAuth(s.handleCertificates))
	mux.HandleFunc("/api/certificates/", s.withAuth(s.handleCertificate))
	mux.HandleFunc("/api/logs", s.withAuth(s.handleLogs))
	mux.HandleFunc("/api/history", s.withAuth(s.handleHistory))
	mux.HandleFunc("/api/cloudflare/test", s.withAuth(s.handleCloudflareTest))
	mux.HandleFunc("/api/account", s.withAuth(s.handleAccount))
	mux.HandleFunc("/api/service", s.withAuth(s.handleService))
	mux.HandleFunc("/api/discovery/iis-sites", s.withAuth(s.handleIISDiscovery))
	mux.HandleFunc("/api/discovery/test-ssh", s.withAuth(s.handleTestSSH))
	mux.HandleFunc("/api/demo/seed", s.withAuth(s.handleDemoSeed))
	mux.HandleFunc("/api/mcp", s.withAuth(s.handleMCPSettings))
	mux.HandleFunc("/api/mcp/rotate", s.withAuth(s.handleMCPRotate))
	mux.HandleFunc("/api/mcp/tokens", s.withAuth(s.handleMCPTokens))
	mux.HandleFunc("/api/mcp/tokens/", s.withAuth(s.handleMCPToken))
	mux.Handle("/mcp", s.mcpHandler())
	if s.Web != nil {
		fileServer := http.FileServer(http.FS(s.Web))
		mux.Handle("/", fileServer)
	}
	return mux
}

func (s *Server) ListenAndServe(bind string, port int) error {
	if bind == "" {
		bind = "127.0.0.1"
	}
	if bind != "127.0.0.1" && bind != "localhost" && bind != "::1" {
		return fmt.Errorf("management API must bind to localhost")
	}
	addr := net.JoinHostPort(bind, fmt.Sprintf("%d", port))
	s.httpServer = &http.Server{Addr: addr, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.Log.Info("management API listening on http://%s", addr)
	if err := s.ReloadMCP(); err != nil {
		s.Log.Warn("MCP listener: %v", err)
	}
	return s.httpServer.Serve(ln)
}

func (s *Server) Shutdown() error {
	s.stopDedicatedMCP()
	if s.httpServer == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return s.httpServer.Shutdown(ctx)
}

func (s *Server) mcpRuntime() *mcp.Server {
	if s.mcpServer == nil {
		s.mcpServer = mcp.New(s.Store, s.Log, s.Engine)
		s.mcpServer.Demo = s.Demo
		if s.Engine != nil {
			s.mcpServer.Runner = s.Engine.Runner
		}
	}
	return s.mcpServer
}

func (s *Server) mcpHandler() http.Handler {
	return s.mcpRuntime().HTTPHandler()
}

func (s *Server) ReloadMCP() error {
	cfg := s.Store.Settings()
	bind := strings.TrimSpace(cfg.MCPBind)
	if !cfg.MCPEnabled || bind == "" {
		s.stopDedicatedMCP()
		return nil
	}
	host, port, err := mcp.ParseBind(bind)
	if err != nil {
		return err
	}
	if err := mcp.ValidateMCPBind(bind, cfg.MCPTLSCertPath, cfg.MCPTLSKeyPath); err != nil {
		return err
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	tlsKey := cfg.MCPTLSCertPath + "|" + cfg.MCPTLSKeyPath
	if s.mcpHTTP != nil && s.mcpAddr == addr+"|"+tlsKey {
		return nil
	}
	s.stopDedicatedMCP()
	mux := http.NewServeMux()
	mux.Handle("/mcp", s.mcpHandler())
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.mcpHTTP = srv
	s.mcpAddr = addr + "|" + tlsKey
	scheme := "http"
	if cfg.MCPTLSCertPath != "" && cfg.MCPTLSKeyPath != "" && !mcp.IsLoopbackHost(host) {
		scheme = "https"
	}
	s.Log.Info("[MCP] dedicated listener on %s://%s/mcp", scheme, addr)
	go func() {
		var serveErr error
		if scheme == "https" {
			serveErr = srv.ServeTLS(ln, cfg.MCPTLSCertPath, cfg.MCPTLSKeyPath)
		} else {
			serveErr = srv.Serve(ln)
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			s.Log.Error("[MCP] dedicated listener stopped: %v", serveErr)
		}
	}()
	return nil
}

func (s *Server) stopDedicatedMCP() {
	if s.mcpHTTP == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = s.mcpHTTP.Shutdown(ctx)
	s.mcpHTTP = nil
	s.mcpAddr = ""
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/health" && r.URL.Path != "/api/auth/exchange" {
			token := r.Header.Get("X-Cryptyd-Token")
			if token == "" {
				if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
					token = strings.TrimPrefix(auth, "Bearer ")
				}
			}
			bearerOK := tokenEqual(token, s.Store.APIToken())
			cookieOK := s.sessionOK(r)
			if !bearerOK && !cookieOK {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			if !bearerOK && cookieOK && mutatingMethod(r.Method) && !s.originOK(r) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
				return
			}
			name := actor.Sanitize(r.Header.Get("X-Cryptyd-Actor"))
			if name == "" {
				name = actor.CurrentUsername()
			}
			r = r.WithContext(actor.With(r.Context(), actor.Info{Source: "gui", Name: name}))
		}
		next(w, r)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": version.Name, "version": version.Version})
}

func (s *Server) handleWhoami(w http.ResponseWriter, r *http.Request) {
	info := actor.From(r.Context())
	if info.Name == "" {
		info = actor.Info{Source: "gui", Name: actor.CurrentUsername()}
	}
	writeJSON(w, http.StatusOK, map[string]any{"username": info.Name, "source": "gui"})
}

func (s *Server) guiActor(r *http.Request) actor.Info {
	info := actor.From(r.Context())
	if info.Name == "" {
		info = actor.Info{Source: "gui", Name: actor.CurrentUsername()}
	}
	if info.Source == "" {
		info.Source = "gui"
	}
	return info
}

func (s *Server) logGUI(r *http.Request, certID, action, detail string) {
	info := s.guiActor(r)
	msg := fmt.Sprintf("GUI · %s · %s", info.Name, detail)
	if s.Log != nil {
		s.Log.Actor("gui", info.Name, info.ID, certID, "info", "%s", msg)
	}
	if s.Store != nil {
		_ = s.Store.AddHistory(store.History{
			CertID: certID, Action: action, Status: "info", Detail: msg,
			Source: "gui", Actor: info.Name, ActorID: info.ID,
		})
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	certs := s.Store.ListCerts()
	active, expiring, failed := 0, 0, 0
	now := time.Now()
	for _, c := range certs {
		switch c.Status {
		case "failed":
			failed++
		case "active":
			active++
			if !c.NotAfter.IsZero() && c.NotAfter.Sub(now) < 21*24*time.Hour {
				expiring++
			}
		}
	}
	svc := winsvc.Status()
	writeJSON(w, http.StatusOK, map[string]any{
		"name":         version.Name,
		"version":      version.Version,
		"service":      svc,
		"active":       active,
		"expiringSoon": expiring,
		"failed":       failed,
		"total":        len(certs),
		"environment":  s.Store.Settings().Environment,
	})
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := s.Store.Settings()
		masked := cfg
		if masked.CloudflareToken != "" {
			masked.CloudflareToken = "********"
		}
		writeJSON(w, http.StatusOK, masked)
	case http.MethodPut, http.MethodPost:
		var incoming config.Settings
		if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		cur := s.Store.Settings()
		if incoming.CloudflareToken == "" || incoming.CloudflareToken == "********" {
			incoming.CloudflareToken = cur.CloudflareToken
		}
		if incoming.APIPort == 0 {
			incoming.APIPort = cur.APIPort
		}
		if incoming.APIBind == "" {
			incoming.APIBind = cur.APIBind
		}
		incoming.AccountKIDStaging = cur.AccountKIDStaging
		incoming.AccountKIDProd = cur.AccountKIDProd
		incoming.AccountKIDCustom = cur.AccountKIDCustom
		incoming.MCPEnabled = cur.MCPEnabled
		incoming.MCPBind = cur.MCPBind
		incoming.MCPAllowPrivateKeyDelivery = cur.MCPAllowPrivateKeyDelivery
		incoming.MCPTLSCertPath = cur.MCPTLSCertPath
		incoming.MCPTLSKeyPath = cur.MCPTLSKeyPath
		if incoming.TOSURL == "" {
			incoming.TOSURL = cur.TOSURL
		}
		if err := s.Store.SaveSettings(incoming); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if err := s.ReloadMCP(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.logGUI(r, "", "settings", "settings updated")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleCertificates(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.decorate(s.Store.ListCerts()))
	case http.MethodPost:
		var req certRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		cert, err := s.upsert("", req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.logGUI(r, cert.ID, "create", "certificate created")
		writeJSON(w, http.StatusCreated, cert)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleCertificate(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/certificates/")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	id := parts[0]
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}
	cert, ok := s.Store.GetCert(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	switch {
	case action == "" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, s.decorateOne(cert))
	case action == "" && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		var req certRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		updated, err := s.upsert(id, req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.logGUI(r, id, "update", "certificate updated")
		writeJSON(w, http.StatusOK, updated)
	case action == "" && r.Method == http.MethodDelete:
		_ = s.Store.DeleteCert(id)
		s.logGUI(r, id, "delete", "certificate deleted")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case action == "issue" && r.Method == http.MethodPost:
		renewal := cert.Status == "active"
		detail := "certificate issue requested"
		if renewal {
			detail = "certificate renew requested"
		}
		s.logGUI(r, id, "issue", detail)
		ctx := context.WithoutCancel(r.Context())
		go func() { _ = s.Engine.Issue(ctx, id, renewal) }()
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true})
	case action == "deploy" && r.Method == http.MethodPost:
		s.logGUI(r, id, "deploy", "post-processing requested")
		result, err := s.Engine.Deploy(r.Context(), id)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "result": result})
			return
		}
		writeJSON(w, http.StatusOK, result)
	case action == "revoke" && r.Method == http.MethodPost:
		var body struct {
			Reason int `json:"reason"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.logGUI(r, id, "revoke", "certificate revoke requested")
		if err := s.Engine.Revoke(r.Context(), id, body.Reason); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case action == "export" && r.Method == http.MethodGet:
		s.handleExport(w, r, cert)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request, cert *store.Certificate) {
	kind := r.URL.Query().Get("file")
	if kind == "" {
		kind = "fullchain.pem"
	}
	allowed := map[string]bool{"fullchain.pem": true, "cert.pem": true, "privkey.pem": true, "chain.pem": true, "cert.pfx": true}
	if !allowed[kind] {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid file"})
		return
	}
	dir := s.Store.CertDir(cert.ID)
	if cert.ExportDir != "" {
		if _, err := os.Stat(filepath.Join(cert.ExportDir, kind)); err == nil {
			dir = cert.ExportDir
		}
	}
	path := filepath.Join(dir, kind)
	f, err := os.Open(path)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "artifact not found"})
		return
	}
	defer f.Close()
	w.Header().Set("Content-Disposition", "attachment; filename="+kind)
	_, _ = io.Copy(w, f)
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Log.Entries(r.URL.Query().Get("level"), r.URL.Query().Get("q")))
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Store.History())
}

func (s *Server) handleCloudflareTest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	token := body.Token
	if token == "" || token == "********" {
		token = s.Store.Settings().CloudflareToken
	}
	client := dns01.NewClient(token, s.Engine.CloudflareBase)
	zones, err := client.TestConnection(r.Context())
	if err != nil {
		s.logGUI(r, "", "cloudflare-test", "Cloudflare connection test failed")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.logGUI(r, "", "cloudflare-test", "Cloudflare connection test succeeded")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "zones": zones})
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	cfg := s.Store.Settings()
	writeJSON(w, http.StatusOK, map[string]any{
		"environment": cfg.Environment,
		"tosAgreed":   cfg.TOSAgreed,
		"tosUrl":      cfg.TOSURL,
		"email":       cfg.Email,
		"kid":         accountKID(cfg),
	})
}

func (s *Server) handleService(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, winsvc.Status())
		return
	}
	var body struct {
		Action string `json:"action"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	var err error
	switch body.Action {
	case "install":
		err = winsvc.Install()
	case "uninstall":
		err = winsvc.Uninstall()
	case "start":
		err = winsvc.Start()
	case "stop":
		err = winsvc.Stop()
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown action"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, winsvc.Status())
}

func (s *Server) handleIISDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	result := deploy.DiscoverIIS(r.Context(), s.Engine.Runner)
	if s.Demo && !result.Available {
		result = deploy.DemoIISDiscovery()
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleTestSSH(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		store.LinuxSSHTarget
		CertID      string `json:"certId"`
		TargetIndex *int   `json:"targetIndex"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	target := req.LinuxSSHTarget
	if req.CertID != "" {
		if cert, ok := s.Store.GetCert(req.CertID); ok {
			idx := 0
			if req.TargetIndex != nil {
				idx = *req.TargetIndex
			}
			if idx >= 0 && idx < len(cert.PostProcessing.LinuxSSH.Targets) {
				stored := cert.PostProcessing.LinuxSSH.Targets[idx]
				if target.PrivateKeyInline == "" || target.PrivateKeyInline == store.SecretMask {
					target.PrivateKeyInline = stored.PrivateKeyInline
				}
				if target.Passphrase == "" || target.Passphrase == store.SecretMask {
					target.Passphrase = stored.Passphrase
				}
				if target.PrivateKeyPath == "" {
					target.PrivateKeyPath = stored.PrivateKeyPath
				}
			}
		}
	}
	result, err := deploy.TestLinuxSSH(r.Context(), target)
	if err != nil {
		s.logGUI(r, req.CertID, "ssh-test", "Linux SSH connection test failed")
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "result": result})
		return
	}
	s.logGUI(r, req.CertID, "ssh-test", "Linux SSH connection test succeeded")
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleMCPSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.mcpSettingsPayload())
	case http.MethodPut, http.MethodPost:
		var incoming struct {
			Enabled                 *bool   `json:"enabled"`
			Bind                    *string `json:"bind"`
			AllowPrivateKeyDelivery *bool   `json:"allowPrivateKeyDelivery"`
			TLSCertPath             *string `json:"tlsCertPath"`
			TLSKeyPath              *string `json:"tlsKeyPath"`
		}
		if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		cfg := s.Store.Settings()
		if incoming.Enabled != nil {
			cfg.MCPEnabled = *incoming.Enabled
		}
		if incoming.Bind != nil {
			cfg.MCPBind = strings.TrimSpace(*incoming.Bind)
		}
		if incoming.AllowPrivateKeyDelivery != nil {
			cfg.MCPAllowPrivateKeyDelivery = *incoming.AllowPrivateKeyDelivery
		}
		if incoming.TLSCertPath != nil {
			cfg.MCPTLSCertPath = strings.TrimSpace(*incoming.TLSCertPath)
		}
		if incoming.TLSKeyPath != nil {
			cfg.MCPTLSKeyPath = strings.TrimSpace(*incoming.TLSKeyPath)
		}
		if cfg.MCPBind != "" {
			if err := mcp.ValidateMCPBind(cfg.MCPBind, cfg.MCPTLSCertPath, cfg.MCPTLSKeyPath); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
		}
		if err := s.Store.SaveSettings(cfg); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if err := s.ReloadMCP(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.logGUI(r, "", "mcp-settings", "MCP server settings updated")
		writeJSON(w, http.StatusOK, s.mcpSettingsPayload())
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleMCPRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if _, err := s.Store.RotateMCPToken(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.logGUI(r, "", "mcp-token", "MCP bearer token regenerated")
	writeJSON(w, http.StatusOK, s.mcpSettingsPayload())
}

func (s *Server) mcpSettingsPayload() map[string]any {
	cfg := s.Store.Settings()
	tokens := s.Store.ListMCPTokens()
	token := s.Store.MCPToken()
	selectedName := ""
	if tok, ok := s.Store.FirstEnabledMCPToken(); ok {
		selectedName = tok.Name
		token = tok.Token
	}
	endpoint := mcp.EndpointURL(cfg)
	return map[string]any{
		"enabled":                 cfg.MCPEnabled,
		"bind":                    cfg.MCPBind,
		"allowPrivateKeyDelivery": cfg.MCPAllowPrivateKeyDelivery,
		"tlsCertPath":             cfg.MCPTLSCertPath,
		"tlsKeyPath":              cfg.MCPTLSKeyPath,
		"endpoint":                endpoint,
		"token":                   token,
		"tokens":                  tokens,
		"selectedToken":           selectedName,
		"sharedListener":          strings.TrimSpace(cfg.MCPBind) == "",
		"httpConfig":              mcp.ClientConfigHTTP(endpoint, token),
		"stdioConfig":             mcp.ClientConfigStdioNamed(selectedName),
	}
}

func (s *Server) handleMCPTokens(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	tok, err := s.Store.CreateMCPToken(body.Name)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.logGUI(r, "", "mcp-token", "MCP token created: "+tok.Name)
	writeJSON(w, http.StatusCreated, s.mcpSettingsPayload())
}

func (s *Server) handleMCPToken(w http.ResponseWriter, r *http.Request) {
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/mcp/tokens/"), "/")
	if id == "" {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		var body struct {
			Name           *string  `json:"name"`
			Enabled        *bool    `json:"enabled"`
			Scopes         []string `json:"scopes"`
			AllowedDomains []string `json:"allowedDomains"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if body.Name != nil {
			if _, err := s.Store.RenameMCPToken(id, *body.Name); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
		}
		if body.Enabled != nil {
			if _, err := s.Store.SetMCPTokenEnabled(id, *body.Enabled); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
		}
		if body.Scopes != nil || body.AllowedDomains != nil {
			curScopes := body.Scopes
			curDomains := body.AllowedDomains
			if curScopes == nil || curDomains == nil {
				for _, tok := range s.Store.ListMCPTokens() {
					if tok.ID == id {
						if curScopes == nil {
							curScopes = tok.Scopes
						}
						if curDomains == nil {
							curDomains = tok.AllowedDomains
						}
					}
				}
			}
			if _, err := s.Store.SetMCPTokenPolicy(id, curScopes, curDomains); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
		}
		s.logGUI(r, "", "mcp-token", "MCP token updated")
		writeJSON(w, http.StatusOK, s.mcpSettingsPayload())
	case http.MethodDelete:
		if err := s.Store.DeleteMCPToken(id); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.logGUI(r, "", "mcp-token", "MCP token deleted")
		writeJSON(w, http.StatusOK, s.mcpSettingsPayload())
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleDemoSeed(w http.ResponseWriter, r *http.Request) {
	if !s.Demo {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "demo mode disabled"})
		return
	}
	seedDemo(s.Store, s.Log)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type certRequest struct {
	Name           string               `json:"name"`
	Hostnames      []string             `json:"hostnames"`
	HostnamesRaw   string               `json:"hostnamesRaw"`
	Challenge      string               `json:"challenge"`
	HTTPMode       string               `json:"httpMode"`
	Webroot        string               `json:"webroot"`
	KeyAlg         string               `json:"keyAlg"`
	Profile        string               `json:"profile"`
	Environment    string               `json:"environment"`
	InstallStore   bool                 `json:"installStore"`
	ExportDir      string               `json:"exportDir"`
	Hook           string               `json:"hook"`
	PostProcessing store.PostProcessing `json:"postProcessing"`
}

func (s *Server) upsert(id string, req certRequest) (*store.Certificate, error) {
	hosts := req.Hostnames
	if len(hosts) == 0 {
		hosts = engine.ParseHostnames(req.HostnamesRaw)
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("at least one hostname is required")
	}
	cfg := s.Store.Settings()
	var cert *store.Certificate
	if id != "" {
		existing, ok := s.Store.GetCert(id)
		if !ok {
			return nil, fmt.Errorf("not found")
		}
		cert = existing
	} else {
		cert = &store.Certificate{ID: store.NewID(), Status: "pending"}
	}
	cert.Hostnames = hosts
	cert.Name = req.Name
	if cert.Name == "" {
		cert.Name = hosts[0]
	}
	cert.Challenge = req.Challenge
	if cert.Challenge == "" {
		cert.Challenge = "http-01"
	}
	for _, h := range hosts {
		if strings.HasPrefix(h, "*.") {
			cert.Challenge = "dns-01"
		}
	}
	cert.HTTPMode = req.HTTPMode
	if cert.HTTPMode == "" {
		cert.HTTPMode = "standalone"
	}
	cert.Webroot = req.Webroot
	cert.KeyAlg = req.KeyAlg
	if cert.KeyAlg == "" {
		cert.KeyAlg = cfg.DefaultKeyAlg
	}
	cert.Profile = req.Profile
	if cert.Profile == "" {
		cert.Profile = cfg.DefaultProfile
	}
	cert.Environment = req.Environment
	if cert.Environment == "" {
		cert.Environment = cfg.Environment
	}
	cert.DirectoryURL = config.DirectoryURL(cfg)
	if cert.Environment == "custom" {
		cert.DirectoryURL = cfg.DirectoryURL
	}
	cert.InstallStore = req.InstallStore
	cert.ExportDir = req.ExportDir
	cert.Hook = req.Hook
	prev := cert.PostProcessing
	cert.PostProcessing = req.PostProcessing
	cert.PostProcessing.Normalize()
	cert.PostProcessing.IIS.LastStatus = prev.IIS.LastStatus
	cert.PostProcessing.IIS.LastAt = prev.IIS.LastAt
	cert.PostProcessing.IIS.LastError = prev.IIS.LastError
	cert.PostProcessing.RDS.LastStatus = prev.RDS.LastStatus
	cert.PostProcessing.RDS.LastAt = prev.RDS.LastAt
	cert.PostProcessing.RDS.LastError = prev.RDS.LastError
	cert.PostProcessing.LinuxSSH = store.PreserveLinuxSecrets(cert.PostProcessing.LinuxSSH, prev.LinuxSSH)
	if err := s.Store.PutCert(cert); err != nil {
		return nil, err
	}
	return cert, nil
}

func (s *Server) decorate(certs []*store.Certificate) []map[string]any {
	out := make([]map[string]any, 0, len(certs))
	for _, c := range certs {
		out = append(out, s.decorateOne(c))
	}
	return out
}

func (s *Server) decorateOne(c *store.Certificate) map[string]any {
	now := time.Now().UTC()
	days := 0
	if !c.NotAfter.IsZero() {
		days = int(c.NotAfter.Sub(now).Hours() / 24)
	}
	ariStatus := "unavailable"
	if !c.ARIWindowStart.IsZero() {
		switch {
		case now.Before(c.ARIWindowStart):
			ariStatus = "scheduled"
		case now.After(c.ARIWindowEnd):
			ariStatus = "overdue"
		default:
			ariStatus = "in-window"
		}
	}
	return map[string]any{
		"id": c.ID, "name": c.Name, "hostnames": c.Hostnames, "challenge": c.Challenge,
		"httpMode": c.HTTPMode, "webroot": c.Webroot, "keyAlg": c.KeyAlg, "profile": c.Profile,
		"environment": c.Environment, "installStore": c.InstallStore, "exportDir": c.ExportDir,
		"hook": c.Hook, "postProcessing": c.PostProcessing.Masked(), "status": c.Status, "lastError": c.LastError, "notBefore": c.NotBefore,
		"notAfter": c.NotAfter, "daysRemaining": days, "ariCertId": c.ARICertID,
		"ariWindowStart": c.ARIWindowStart, "ariWindowEnd": c.ARIWindowEnd,
		"ariExplanation": c.ARIExplanation, "ariStatus": ariStatus,
		"scheduledRenewal": c.ScheduledRenewal, "failureCount": c.FailureCount,
		"nextRetry": c.NextRetry, "createdAt": c.CreatedAt, "updatedAt": c.UpdatedAt,
	}
}

func accountKID(cfg config.Settings) string {
	switch cfg.Environment {
	case "production":
		return cfg.AccountKIDProd
	case "custom":
		return cfg.AccountKIDCustom
	default:
		return cfg.AccountKIDStaging
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func SeedDemo(st *store.Store, log *logging.Logger) {
	seedDemo(st, log)
}

func seedDemo(st *store.Store, log *logging.Logger) {
	now := time.Now().UTC()
	samples := []*store.Certificate{
		{
			ID: "demo-www", Name: "www.example.com", Hostnames: []string{"www.example.com", "example.com"},
			Challenge: "http-01", HTTPMode: "standalone", KeyAlg: "ecdsa-p256", Profile: "classic",
			Environment: "production", Status: "active", InstallStore: true,
			PostProcessing: store.PostProcessing{
				IIS: store.IISWorkflow{
					Enabled: true, Sites: []string{"Default Web Site", "Contoso Portal"},
					BindIP: "*", Port: 443, HostnameMode: "auto", Store: "My",
					RequireSNI: store.BoolPtr(true), CreateBinding: store.BoolPtr(true),
					LastStatus: "success", LastAt: now.Add(-2 * time.Hour),
				},
				RDS: store.RDSWorkflow{
					Enabled: true, RDGateway: store.BoolPtr(true), RDWebAccess: store.BoolPtr(true),
					RestartTSGateway: store.BoolPtr(true),
					LastStatus:       "success", LastAt: now.Add(-2 * time.Hour),
				},
				LinuxSSH: store.LinuxSSHWorkflow{
					Enabled: true, LastStatus: "success", LastAt: now.Add(-90 * time.Minute),
					Targets: []store.LinuxSSHTarget{
						{
							Name: "web-apache", Host: "apache.example.com", Port: 22, Username: "deploy",
							WebServer: "apache2", CertPath: "/etc/ssl/certs/example-fullchain.pem",
							KeyPath: "/etc/ssl/private/example-privkey.pem", UpdateConfig: true,
							ConfigPath: "/etc/apache2/sites-available/example-ssl.conf",
							LastStatus: "success", LastAt: now.Add(-90 * time.Minute),
						},
						{
							Name: "web-nginx", Host: "nginx.example.com", Port: 22, Username: "deploy",
							WebServer: "nginx", CertPath: "/etc/ssl/certs/example-fullchain.pem",
							KeyPath: "/etc/ssl/private/example-privkey.pem", UpdateConfig: true,
							ConfigPath: "/etc/nginx/sites-available/example.conf",
							LastStatus: "success", LastAt: now.Add(-90 * time.Minute),
						},
					},
				},
			},
			NotBefore: now.Add(-40 * 24 * time.Hour), NotAfter: now.Add(50 * 24 * time.Hour),
			ARICertID:      "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE",
			ARIWindowStart: now.Add(10 * 24 * time.Hour), ARIWindowEnd: now.Add(12 * 24 * time.Hour),
			ScheduledRenewal: now.Add(11 * 24 * time.Hour),
		},
		{
			ID: "demo-api", Name: "api.example.com", Hostnames: []string{"api.example.com"},
			Challenge: "dns-01", KeyAlg: "ecdsa-p384", Profile: "tlsserver",
			Environment: "production", Status: "active",
			PostProcessing: store.PostProcessing{
				IIS: store.IISWorkflow{
					Enabled: true, Sites: []string{"Default Web Site"},
					BindIP: "*", Port: 443, HostnameMode: "specific", Hostnames: []string{"api.example.com"},
					RequireSNI: store.BoolPtr(true), CreateBinding: store.BoolPtr(true), Store: "WebHosting",
					LastStatus: "success", LastAt: now.Add(-6 * time.Hour),
				},
				LinuxSSH: store.LinuxSSHWorkflow{
					Enabled: true, LastStatus: "success", LastAt: now.Add(-5 * time.Hour),
					Targets: []store.LinuxSSHTarget{{
						Name: "api-nginx", Host: "api.example.com", Port: 22, Username: "deploy",
						WebServer: "nginx", CertPath: "/etc/nginx/ssl/api-fullchain.pem",
						KeyPath: "/etc/nginx/ssl/api-privkey.pem", LastStatus: "success", LastAt: now.Add(-5 * time.Hour),
					}},
				},
			},
			NotBefore: now.Add(-30 * 24 * time.Hour), NotAfter: now.Add(15 * 24 * time.Hour),
			ARIWindowStart: now.Add(-2 * time.Hour), ARIWindowEnd: now.Add(20 * time.Hour),
			ScheduledRenewal: now.Add(6 * time.Hour),
		},
		{
			ID: "demo-wild", Name: "*.shop.example.com", Hostnames: []string{"*.shop.example.com", "shop.example.com"},
			Challenge: "dns-01", KeyAlg: "rsa-2048", Profile: "classic",
			Environment: "staging", Status: "failed", LastError: "DNS-01 TXT record did not propagate before timeout",
			FailureCount: 2, NextRetry: now.Add(10 * time.Minute),
		},
		{
			ID: "demo-mail", Name: "mail.example.com", Hostnames: []string{"mail.example.com"},
			Challenge: "http-01", HTTPMode: "webroot", Webroot: `C:\inetpub\wwwroot`,
			KeyAlg: "rsa-4096", Profile: "shortlived", Environment: "staging", Status: "active",
			PostProcessing: store.PostProcessing{
				RDS: store.RDSWorkflow{
					Enabled: true, RDGateway: store.BoolPtr(true), RDWebAccess: store.BoolPtr(true),
					ConnectionBroker: "rds.example.com", RestartTSGateway: store.BoolPtr(true),
					LastStatus: "failed", LastAt: now.Add(-30 * time.Minute),
					LastError: "Set-RDCertificate failed: Remote Desktop deployment is not configured on this host",
				},
			},
			NotBefore: now.Add(-3 * 24 * time.Hour), NotAfter: now.Add(3 * 24 * time.Hour),
			ScheduledRenewal: now.Add(12 * time.Hour),
		},
	}
	for _, c := range samples {
		_ = st.PutCert(c)
	}
	_ = st.AddHistory(store.History{CertID: "demo-www", Action: "renew", Status: "success", Detail: "ARI renewal completed", Source: "system", Actor: "system"})
	_ = st.AddHistory(store.History{CertID: "demo-wild", Action: "issue", Status: "failed", Detail: "DNS-01 timeout", Source: "system", Actor: "system"})
	log.Info("demo data loaded")
	log.Cert("demo-www", "info", "certificate active; ARI window starts in 10 days")
	log.Cert("demo-api", "info", "renewal scheduled inside ARI suggestedWindow")
	log.Cert("demo-wild", "error", "issuance failed: DNS-01 TXT record did not propagate before timeout")
}
