package engine

import (
	"context"
	"crypto"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"cryptyd/internal/acme"
	"cryptyd/internal/actor"
	"cryptyd/internal/ari"
	"cryptyd/internal/challenge/dns01"
	"cryptyd/internal/challenge/http01"
	"cryptyd/internal/config"
	certcrypto "cryptyd/internal/crypto"
	"cryptyd/internal/deploy"
	"cryptyd/internal/logging"
	"cryptyd/internal/store"
)

type Engine struct {
	Store  *store.Store
	Log    *logging.Logger
	HTTP01 *http01.Presenter

	CloudflareBase string
	DNSResolver    dns01.Resolver
	SkipDNSWait    bool
	HTTPClientWait time.Duration
	Runner         deploy.Runner

	mu      sync.Mutex
	running map[string]bool
	stopCh  chan struct{}
}

func New(st *store.Store, log *logging.Logger) *Engine {
	cfg := st.Settings()
	return &Engine{
		Store:   st,
		Log:     log,
		HTTP01:  http01.New(cfg.HTTPBind, cfg.HTTPPort),
		running: map[string]bool{},
		stopCh:  make(chan struct{}),
	}
}

func (e *Engine) StartScheduler() {
	go e.loop()
}

func (e *Engine) Stop() {
	select {
	case <-e.stopCh:
	default:
		close(e.stopCh)
	}
	if e.HTTP01 != nil {
		_ = e.HTTP01.Close()
	}
}

func (e *Engine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	e.tick()
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			e.tick()
		}
	}
}

func (e *Engine) tick() {
	now := time.Now().UTC()
	for _, cert := range e.Store.ListCerts() {
		if cert.Status == "revoked" {
			continue
		}
		if !cert.NextRetry.IsZero() && now.Before(cert.NextRetry) {
			continue
		}
		if e.Store.Settings().ARIEnabled && (cert.NextARICheck.IsZero() || now.After(cert.NextARICheck)) && cert.ARICertID != "" && !cert.NotAfter.IsZero() && now.Before(cert.NotAfter) {
			e.refreshARI(cert)
			cert, _ = e.Store.GetCert(cert.ID)
			if cert == nil {
				continue
			}
		}
		if cert.ScheduledRenewal.IsZero() && !cert.NotAfter.IsZero() {
			cert.ScheduledRenewal = ari.FallbackRenewal(cert.NotBefore, cert.NotAfter)
			_ = e.Store.PutCert(cert)
		}
		if !cert.ScheduledRenewal.IsZero() && !now.Before(cert.ScheduledRenewal) && cert.Status != "issuing" {
			go func(id string) {
				_ = e.Issue(actor.With(context.Background(), actor.System()), id, true)
			}(cert.ID)
		}
	}
}

func (e *Engine) refreshARI(cert *store.Certificate) {
	client, err := e.acmeClient(cert.Environment, cert.DirectoryURL)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(actor.With(context.Background(), actor.System()), 30*time.Second)
	defer cancel()
	info, err := client.GetRenewalInfo(ctx, cert.ARICertID)
	if err != nil {
		cert.NextARICheck = time.Now().UTC().Add(6 * time.Hour)
		_ = e.Store.PutCert(cert)
		e.logActor(ctx, cert.ID, "warn", "ARI check failed: %v", err)
		return
	}
	cert.ARIWindowStart = info.SuggestedWindow.Start
	cert.ARIWindowEnd = info.SuggestedWindow.End
	cert.ARIExplanation = info.ExplanationURL
	cert.NextARICheck = time.Now().UTC().Add(ari.NextCheckInterval(info))
	renewAt := ari.RandomTimeInWindow(info.SuggestedWindow.Start, info.SuggestedWindow.End)
	if time.Now().After(renewAt) {
		renewAt = ari.AvoidAligned(time.Now().UTC().Add(30 * time.Second))
	}
	cert.ScheduledRenewal = renewAt
	_ = e.Store.PutCert(cert)
	e.logActor(ctx, cert.ID, "info", "ARI window %s .. %s; renewal scheduled %s", info.SuggestedWindow.Start.Format(time.RFC3339), info.SuggestedWindow.End.Format(time.RFC3339), renewAt.Format(time.RFC3339))
}

func (e *Engine) Issue(ctx context.Context, certID string, renewal bool) error {
	e.mu.Lock()
	if e.running[certID] {
		e.mu.Unlock()
		return fmt.Errorf("issuance already in progress")
	}
	e.running[certID] = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.running, certID)
		e.mu.Unlock()
	}()

	cert, ok := e.Store.GetCert(certID)
	if !ok {
		return fmt.Errorf("certificate %s not found", certID)
	}
	cfg := e.Store.Settings()
	if !cfg.TOSAgreed {
		return e.fail(ctx, cert, fmt.Errorf("Let's Encrypt terms of service must be accepted"))
	}
	if err := validateHostnames(cert); err != nil {
		return e.fail(ctx, cert, err)
	}

	cert.Status = "issuing"
	cert.LastError = ""
	_ = e.Store.PutCert(cert)
	e.logActor(ctx, cert.ID, "info", "starting issuance for %s", strings.Join(cert.Hostnames, ", "))

	if err := e.issueOnce(ctx, cert, cfg, renewal); err != nil {
		return e.fail(ctx, cert, err)
	}
	return nil
}

func (e *Engine) issueOnce(ctx context.Context, cert *store.Certificate, cfg config.Settings, renewal bool) error {
	client, err := e.acmeClient(cert.Environment, firstNonEmpty(cert.DirectoryURL, config.DirectoryURL(cfg)))
	if err != nil {
		return err
	}
	if _, err := client.EnsureAccount(ctx, cfg.Email, cfg.TOSAgreed); err != nil {
		return err
	}
	if client.KID != "" {
		e.PersistAccountKID(cert.Environment, client.KID)
	}
	dir, err := client.Directory(ctx)
	if err != nil {
		return err
	}
	if dir.Meta.TermsOfService != "" && cfg.TOSURL != dir.Meta.TermsOfService {
		cfg.TOSURL = dir.Meta.TermsOfService
		_ = e.Store.SaveSettings(cfg)
	}

	ids := make([]acme.Identifier, 0, len(cert.Hostnames))
	for _, h := range cert.Hostnames {
		ids = append(ids, acme.Identifier{Type: "dns", Value: h})
	}
	req := acme.NewOrderRequest{Identifiers: ids}
	if cert.Profile != "" && cert.Profile != "auto" && cert.Profile != "default" {
		req.Profile = cert.Profile
	}
	if renewal && cert.ARICertID != "" {
		req.Replaces = cert.ARICertID
	}
	order, err := client.NewOrder(ctx, req)
	if err != nil {
		return err
	}
	cert.LastOrderURL = order.URL
	_ = e.Store.PutCert(cert)
	_ = e.Store.AddHistory(e.history(ctx, store.History{CertID: cert.ID, Action: actionName(renewal), Status: "pending", Detail: "order created", OrderURL: order.URL}))

	accountKey := client.AccountKey
	challengeType := "http-01"
	if cert.Challenge == "dns-01" || hasWildcard(cert.Hostnames) {
		challengeType = "dns-01"
		cert.Challenge = "dns-01"
	}

	var cf *dns01.Client
	if challengeType == "dns-01" {
		if cfg.CloudflareToken == "" && e.CloudflareBase == "" {
			return fmt.Errorf("cloudflare API token is required for DNS-01")
		}
		cf = dns01.NewClient(cfg.CloudflareToken, e.CloudflareBase)
		cf.ZoneID = cfg.CloudflareZoneID
		defer func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := cf.Cleanup(cleanupCtx); err != nil {
				e.Log.Cert(cert.ID, "warn", "failed to clean up DNS TXT records: %v", err)
			}
		}()
	}

	standaloneTokens := []string{}
	webrootTokens := []string{}
	webroots := []*http01.Webroot{}
	standaloneHTTP := false
	defer func() {
		for _, tok := range standaloneTokens {
			if e.HTTP01 != nil {
				e.HTTP01.Cleanup(tok)
			}
		}
		for _, wr := range webroots {
			for _, tok := range webrootTokens {
				wr.Cleanup(tok)
			}
		}
		if standaloneHTTP && e.HTTP01 != nil {
			if err := e.HTTP01.Release(); err != nil {
				e.logActor(ctx, cert.ID, "warn", "failed to stop HTTP-01 listener: %v", err)
			} else if !e.HTTP01.Running() {
				e.logActor(ctx, cert.ID, "info", "HTTP-01 listener stopped")
			}
		}
	}()

	for _, authzURL := range order.Authorizations {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return err
		}
		if authz.Status == "valid" {
			e.Log.Cert(cert.ID, "info", "reusing valid authorization for %s", authz.Identifier.Value)
			continue
		}
		chal := acme.FindChallenge(authz, challengeType)
		if chal == nil {
			return fmt.Errorf("authorization for %s has no %s challenge", authz.Identifier.Value, challengeType)
		}
		keyAuth, err := certcrypto.KeyAuthorization(chal.Token, accountKey.Public())
		if err != nil {
			return err
		}
		fqdn := authz.Identifier.Value
		if authz.Wildcard {
			fqdn = "*." + fqdn
		}
		switch challengeType {
		case "http-01":
			if cert.HTTPMode == "webroot" {
				if cert.Webroot == "" {
					return fmt.Errorf("webroot path is required")
				}
				wr := &http01.Webroot{Root: cert.Webroot}
				if err := wr.Present(chal.Token, keyAuth); err != nil {
					return err
				}
				webroots = append(webroots, wr)
				webrootTokens = append(webrootTokens, chal.Token)
			} else {
				if e.HTTP01 == nil {
					return fmt.Errorf("http-01 listener is not configured")
				}
				if !standaloneHTTP {
					e.HTTP01.Bind = cfg.HTTPBind
					e.HTTP01.Port = cfg.HTTPPort
					if err := e.HTTP01.Acquire(); err != nil {
						return err
					}
					standaloneHTTP = true
					e.logActor(ctx, cert.ID, "info", "HTTP-01 listener started on %s", e.HTTP01.Addr())
				}
				if err := e.HTTP01.Present(chal.Token, keyAuth); err != nil {
					return err
				}
				standaloneTokens = append(standaloneTokens, chal.Token)
			}
		case "dns-01":
			value := certcrypto.DNS01Value(keyAuth)
			if err := cf.Present(ctx, fqdn, value); err != nil {
				return err
			}
			if !e.SkipDNSWait {
				resolver := e.DNSResolver
				if resolver == nil {
					resolver = dns01.NetResolver{}
				}
				timeout := time.Duration(cfg.DNSTimeoutSec) * time.Second
				delay := time.Duration(cfg.DNSDelaySec) * time.Second
				if err := dns01.WaitForTXT(ctx, resolver, dns01.ChallengeName(fqdn), value, timeout, delay); err != nil {
					return err
				}
			}
		}
		if _, _, err := client.AcceptChallenge(ctx, chal.URL); err != nil {
			return err
		}
		finalAuthz, err := client.WaitAuthorization(ctx, authzURL)
		if err != nil {
			return err
		}
		if finalAuthz.Status != "valid" {
			return fmt.Errorf("authorization for %s failed: %s", authz.Identifier.Value, finalAuthz.Status)
		}
	}

	ready, err := client.WaitOrder(ctx, order.URL, "ready", "valid")
	if err != nil {
		return err
	}
	if ready.Status == "invalid" {
		return fmt.Errorf("order became invalid")
	}

	keyAlg := cert.KeyAlg
	if keyAlg == "" {
		keyAlg = cfg.DefaultKeyAlg
	}
	var certKey crypto.Signer
	keyPath := filepath.Join(e.Store.CertDir(cert.ID), "privkey.pem")
	if renewal && !cfg.RenewFreshKey {
		if pemBytes, err := os.ReadFile(keyPath); err == nil {
			certKey, _ = certcrypto.ParsePrivateKeyPEM(pemBytes)
		}
	}
	if certKey == nil {
		certKey, err = certcrypto.GenerateKey(keyAlg)
		if err != nil {
			return err
		}
	}
	csr, err := certcrypto.CreateCSR(certKey, cert.Hostnames)
	if err != nil {
		return err
	}
	finalized, err := client.Finalize(ctx, ready.Finalize, csr)
	if err != nil {
		return err
	}
	if finalized.Status != "valid" {
		finalized, err = client.WaitOrder(ctx, order.URL, "valid")
		if err != nil {
			return err
		}
	}
	if finalized.Status != "valid" || finalized.Certificate == "" {
		return fmt.Errorf("order did not become valid")
	}
	chainPEM, _, err := client.FetchCertificate(ctx, finalized.Certificate)
	if err != nil {
		return err
	}
	keyPEM, err := certcrypto.MarshalPrivateKeyPEM(certKey)
	if err != nil {
		return err
	}
	exportDir := cert.ExportDir
	if exportDir == "" {
		exportDir = e.Store.CertDir(cert.ID)
	}
	art, err := deploy.Export(exportDir, chainPEM, keyPEM, cert.PFXPassword)
	if err != nil {
		return err
	}
	if exportDir != e.Store.CertDir(cert.ID) {
		_, _ = deploy.Export(e.Store.CertDir(cert.ID), chainPEM, keyPEM, art.PFXPassword)
	}
	certs, err := certcrypto.ParseCertificatesPEM(chainPEM)
	if err != nil {
		return err
	}
	leaf := certs[0]
	cert.NotBefore = leaf.NotBefore.UTC()
	cert.NotAfter = leaf.NotAfter.UTC()
	if id, err := ari.CertID(leaf); err == nil {
		cert.ARICertID = id
	}
	cert.Status = "active"
	cert.FailureCount = 0
	cert.NextRetry = time.Time{}
	cert.LastError = ""
	cert.PFXPassword = art.PFXPassword
	cert.ScheduledRenewal = ari.FallbackRenewal(cert.NotBefore, cert.NotAfter)
	cert.NextARICheck = time.Now().UTC()
	_ = e.Store.PutCert(cert)

	if err := e.applyPostProcessing(ctx, cert, art, exportDir); err != nil {
		e.Log.Cert(cert.ID, "error", "post-processing completed with errors: %v", err)
	}
	_ = e.Store.AddHistory(e.history(ctx, store.History{CertID: cert.ID, Action: actionName(renewal), Status: "success", Detail: "certificate issued", OrderURL: order.URL}))
	e.logActor(ctx, cert.ID, "info", "issued certificate expiring %s", cert.NotAfter.Format(time.RFC3339))
	e.refreshARI(cert)
	return nil
}

func (e *Engine) Deploy(ctx context.Context, certID string) (deploy.PipelineResult, error) {
	e.mu.Lock()
	if e.running[certID] {
		e.mu.Unlock()
		return deploy.PipelineResult{}, fmt.Errorf("certificate operation already in progress")
	}
	e.running[certID] = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.running, certID)
		e.mu.Unlock()
	}()

	cert, ok := e.Store.GetCert(certID)
	if !ok {
		return deploy.PipelineResult{}, fmt.Errorf("certificate %s not found", certID)
	}
	art, exportDir, err := e.loadIssuedArtifacts(cert)
	if err != nil {
		return deploy.PipelineResult{}, err
	}
	if err := e.applyPostProcessing(ctx, cert, art, exportDir); err != nil {
		_ = e.Store.AddHistory(e.history(ctx, store.History{CertID: certID, Action: "deploy", Status: "failed", Detail: err.Error()}))
		e.logActor(ctx, certID, "error", "post-processing failed: %v", err)
		updated, _ := e.Store.GetCert(certID)
		result := pipelineResultFromCert(updated)
		return result, err
	}
	_ = e.Store.AddHistory(e.history(ctx, store.History{CertID: certID, Action: "deploy", Status: "success", Detail: "post-processing completed"}))
	e.logActor(ctx, certID, "info", "post-processing completed")
	updated, _ := e.Store.GetCert(certID)
	return pipelineResultFromCert(updated), nil
}

func (e *Engine) applyPostProcessing(ctx context.Context, cert *store.Certificate, art *deploy.Artifacts, exportDir string) error {
	name := "Cryptyd: " + strings.Join(cert.Hostnames, ", ")
	cfg, result := deploy.RunPostProcessing(ctx, e.Runner, e.Log, deploy.PipelineInput{
		CertID:       cert.ID,
		Hostnames:    cert.Hostnames,
		FriendlyName: name,
		InstallStore: cert.InstallStore,
		Artifacts:    art,
		Config:       cert.PostProcessing,
	})
	cert.PostProcessing = cfg
	if result.Failed {
		cert.LastError = deploy.PipelineError(result).Error()
	} else if cert.Status == "active" {
		cert.LastError = ""
	}
	_ = e.Store.PutCert(cert)
	if strings.TrimSpace(cert.Hook) != "" {
		e.runHook(cert, exportDir)
	}
	return deploy.PipelineError(result)
}

func (e *Engine) loadIssuedArtifacts(cert *store.Certificate) (*deploy.Artifacts, string, error) {
	dirs := []string{e.Store.CertDir(cert.ID)}
	if cert.ExportDir != "" {
		dirs = append(dirs, cert.ExportDir)
	}
	var lastErr error
	for _, dir := range dirs {
		art, err := deploy.LoadArtifacts(dir)
		if err == nil {
			return art, dir, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("certificate has not been issued yet")
	}
	return nil, "", lastErr
}

func pipelineResultFromCert(cert *store.Certificate) deploy.PipelineResult {
	result := deploy.PipelineResult{}
	if cert == nil {
		return result
	}
	if cert.PostProcessing.IIS.Enabled || cert.PostProcessing.IIS.LastStatus != "" {
		item := deploy.WorkflowResult{Name: "iis", Status: cert.PostProcessing.IIS.LastStatus, Error: cert.PostProcessing.IIS.LastError}
		result.Results = append(result.Results, item)
		if item.Status == "failed" {
			result.Failed = true
		}
	}
	if cert.PostProcessing.RDS.Enabled || cert.PostProcessing.RDS.LastStatus != "" {
		item := deploy.WorkflowResult{Name: "rds", Status: cert.PostProcessing.RDS.LastStatus, Error: cert.PostProcessing.RDS.LastError}
		result.Results = append(result.Results, item)
		if item.Status == "failed" {
			result.Failed = true
		}
	}
	if cert.PostProcessing.LinuxSSH.Enabled || cert.PostProcessing.LinuxSSH.LastStatus != "" {
		item := deploy.WorkflowResult{Name: "linuxSsh", Status: cert.PostProcessing.LinuxSSH.LastStatus, Error: cert.PostProcessing.LinuxSSH.LastError}
		result.Results = append(result.Results, item)
		if item.Status == "failed" {
			result.Failed = true
		}
	}
	return result
}

func (e *Engine) Revoke(ctx context.Context, certID string, reason int) error {
	cert, ok := e.Store.GetCert(certID)
	if !ok {
		return fmt.Errorf("certificate not found")
	}
	chain, _, err := deploy.LoadChain(e.Store.CertDir(cert.ID))
	if err != nil {
		if cert.ExportDir != "" {
			chain, _, err = deploy.LoadChain(cert.ExportDir)
		}
		if err != nil {
			return err
		}
	}
	certs, err := certcrypto.ParseCertificatesPEM(chain)
	if err != nil {
		return err
	}
	client, err := e.acmeClient(cert.Environment, cert.DirectoryURL)
	if err != nil {
		return err
	}
	cfg := e.Store.Settings()
	if _, err := client.EnsureAccount(ctx, cfg.Email, cfg.TOSAgreed); err != nil {
		return err
	}
	if client.KID != "" {
		e.PersistAccountKID(cert.Environment, client.KID)
	}
	if err := client.Revoke(ctx, certs[0].Raw, reason, nil); err != nil {
		return err
	}
	cert.Status = "revoked"
	_ = e.Store.PutCert(cert)
	_ = e.Store.AddHistory(e.history(ctx, store.History{CertID: cert.ID, Action: "revoke", Status: "success", Detail: fmt.Sprintf("reason=%d", reason)}))
	e.logActor(ctx, cert.ID, "info", "certificate revoked (reason %d)", reason)
	return nil
}

func (e *Engine) fail(ctx context.Context, cert *store.Certificate, err error) error {
	cert.FailureCount++
	cert.Status = "failed"
	cert.LastError = err.Error()
	cert.NextRetry = time.Now().UTC().Add(ari.Backoff(cert.FailureCount))
	_ = e.Store.PutCert(cert)
	_ = e.Store.AddHistory(e.history(ctx, store.History{CertID: cert.ID, Action: "issue", Status: "failed", Detail: err.Error()}))
	e.logActor(ctx, cert.ID, "error", "issuance failed: %v (retry after %s)", err, ari.Backoff(cert.FailureCount))
	return err
}

func (e *Engine) history(ctx context.Context, h store.History) store.History {
	info := actor.From(ctx)
	if info.Source == "" {
		info = actor.System()
	}
	h.Source = info.Source
	h.Actor = info.Name
	h.ActorID = info.ID
	return h
}

func (e *Engine) logActor(ctx context.Context, certID, level, format string, args ...any) {
	info := actor.From(ctx)
	if info.Source == "" {
		info = actor.System()
	}
	if e.Log != nil {
		e.Log.Actor(info.Source, info.Name, info.ID, certID, level, format, args...)
	}
}

func (e *Engine) acmeClient(env, directoryURL string) (*acme.Client, error) {
	cfg := e.Store.Settings()
	if directoryURL == "" {
		if env == "production" {
			directoryURL = acme.ProdDirectory
		} else if env == "custom" && cfg.DirectoryURL != "" {
			directoryURL = cfg.DirectoryURL
		} else if cfg.DirectoryURL != "" && env == cfg.Environment {
			directoryURL = cfg.DirectoryURL
		} else if env == "staging" || env == "" {
			directoryURL = acme.StagingDirectory
		} else {
			directoryURL = config.DirectoryURL(cfg)
		}
	}
	key, err := e.loadOrCreateAccountKey(env, directoryURL)
	if err != nil {
		return nil, err
	}
	client := acme.NewClient(directoryURL, key)
	switch env {
	case "production":
		client.KID = cfg.AccountKIDProd
	case "custom":
		client.KID = cfg.AccountKIDCustom
	default:
		client.KID = cfg.AccountKIDStaging
	}
	return client, nil
}

func (e *Engine) loadOrCreateAccountKey(env, directoryURL string) (crypto.Signer, error) {
	path := e.Store.AccountKeyPath(env, directoryURL)
	if data, err := os.ReadFile(path); err == nil {
		return certcrypto.ParsePrivateKeyPEM(data)
	}
	key, err := certcrypto.GenerateKey(certcrypto.AlgECDSAP256)
	if err != nil {
		return nil, err
	}
	pemBytes, err := certcrypto.MarshalPrivateKeyPEM(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func (e *Engine) PersistAccountKID(env, kid string) {
	cfg := e.Store.Settings()
	switch env {
	case "production":
		cfg.AccountKIDProd = kid
	case "custom":
		cfg.AccountKIDCustom = kid
	default:
		cfg.AccountKIDStaging = kid
	}
	_ = e.Store.SaveSettings(cfg)
}

func (e *Engine) runHook(cert *store.Certificate, exportDir string) {
	cmd := exec.Command(cert.Hook)
	cmd.Env = append(os.Environ(),
		"CRYPTYD_CERT_ID="+cert.ID,
		"CRYPTYD_EXPORT_DIR="+exportDir,
		"CRYPTYD_HOSTNAMES="+strings.Join(cert.Hostnames, ","),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		e.Log.Cert(cert.ID, "error", "post-renewal hook failed: %v: %s", err, strings.TrimSpace(string(out)))
		return
	}
	e.Log.Cert(cert.ID, "info", "post-renewal hook completed")
}

func validateHostnames(cert *store.Certificate) error {
	if len(cert.Hostnames) == 0 {
		return fmt.Errorf("at least one hostname is required")
	}
	if hasWildcard(cert.Hostnames) && cert.Challenge != "dns-01" {
		return fmt.Errorf("wildcard hostnames require DNS-01 validation")
	}
	return nil
}

func hasWildcard(names []string) bool {
	for _, n := range names {
		if strings.HasPrefix(n, "*.") {
			return true
		}
	}
	return false
}

func actionName(renewal bool) string {
	if renewal {
		return "renew"
	}
	return "issue"
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func ParseHostnames(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == ';'
	})
	seen := map[string]bool{}
	var out []string
	for _, f := range fields {
		h := strings.ToLower(strings.TrimSpace(f))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}
