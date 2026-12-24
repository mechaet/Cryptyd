package mcp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cryptyd/internal/deploy"
	"cryptyd/internal/logging"
	"cryptyd/internal/store"
)

type fakeRuntime struct {
	store  *store.Store
	issues int
	renews int
}

func (f *fakeRuntime) Issue(ctx context.Context, certID string, renewal bool) error {
	f.issues++
	if renewal {
		f.renews++
	}
	cert, ok := f.store.GetCert(certID)
	if !ok {
		return errString("missing cert")
	}
	if err := writeTestCert(f.store.CertDir(certID), cert.Hostnames, time.Now().Add(-time.Hour), time.Now().Add(60*24*time.Hour)); err != nil {
		return err
	}
	cert.Status = "active"
	cert.LastError = ""
	cert.NotBefore = time.Now().UTC().Add(-time.Hour)
	cert.NotAfter = time.Now().UTC().Add(60 * 24 * time.Hour)
	cert.ScheduledRenewal = time.Now().UTC().Add(30 * 24 * time.Hour)
	return f.store.PutCert(cert)
}

func (f *fakeRuntime) Deploy(ctx context.Context, certID string) (deploy.PipelineResult, error) {
	cert, ok := f.store.GetCert(certID)
	if !ok {
		return deploy.PipelineResult{}, errString("missing cert")
	}
	cert.PostProcessing.IIS.LastStatus = "success"
	_ = f.store.PutCert(cert)
	return deploy.PipelineResult{Results: []deploy.WorkflowResult{{Name: "iis", Status: "success"}}}, nil
}

func (f *fakeRuntime) Revoke(ctx context.Context, certID string, reason int) error {
	cert, ok := f.store.GetCert(certID)
	if !ok {
		return errString("missing cert")
	}
	cert.Status = "revoked"
	return f.store.PutCert(cert)
}

type errString string

func (e errString) Error() string { return string(e) }

func writeTestCert(dir string, hosts []string, notBefore, notAfter time.Time) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: hosts[0]},
		DNSNames:     hosts,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), certPEM, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), certPEM, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "privkey.pem"), keyPEM, 0o600)
}

func setupMCP(t *testing.T) (*Server, *store.Store, *fakeRuntime) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rt := &fakeRuntime{store: st}
	srv := New(st, logging.New(), rt)
	srv.Demo = true
	return srv, st, rt
}

func rpc(t *testing.T, srv *Server, method string, params any) map[string]any {
	t.Helper()
	req := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method}
	if params != nil {
		req["params"] = params
	}
	raw, _ := json.Marshal(req)
	resp, note, err := srv.HandleJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if note {
		t.Fatalf("unexpected notification for %s", method)
	}
	var out map[string]any
	if err := json.Unmarshal(resp, &out); err != nil {
		t.Fatal(err)
	}
	if out["error"] != nil {
		t.Fatalf("%s error: %v", method, out["error"])
	}
	return out
}

func callTool(t *testing.T, srv *Server, name string, args any) map[string]any {
	t.Helper()
	out := rpc(t, srv, "tools/call", map[string]any{"name": name, "arguments": args})
	result, _ := out["result"].(map[string]any)
	if result["isError"] == true {
		t.Fatalf("tool %s failed: %v", name, result)
	}
	structured, _ := result["structuredContent"].(map[string]any)
	if structured == nil {
		t.Fatalf("tool %s missing structured content: %v", name, result)
	}
	return structured
}

func TestInitializePingToolsAndResources(t *testing.T) {
	srv, st, _ := setupMCP(t)
	init := rpc(t, srv, "initialize", map[string]any{"protocolVersion": ProtocolVersion})
	result := init["result"].(map[string]any)
	if result["protocolVersion"] != ProtocolVersion {
		t.Fatalf("protocol %v", result["protocolVersion"])
	}
	info := result["serverInfo"].(map[string]any)
	if info["name"] != "cryptyd" {
		t.Fatalf("server name %v", info["name"])
	}
	caps := result["capabilities"].(map[string]any)
	if caps["tools"] == nil || caps["resources"] == nil {
		t.Fatalf("missing capabilities: %v", caps)
	}
	rpc(t, srv, "ping", map[string]any{})
	tools := rpc(t, srv, "tools/list", nil)["result"].(map[string]any)["tools"].([]any)
	if len(tools) < 8 {
		t.Fatalf("expected tools, got %d", len(tools))
	}
	_ = st.PutCert(&store.Certificate{ID: "c1", Name: "www.example.com", Hostnames: []string{"www.example.com"}, Status: "active", NotAfter: time.Now().Add(40 * 24 * time.Hour)})
	resources := rpc(t, srv, "resources/list", nil)["result"].(map[string]any)["resources"].([]any)
	if len(resources) < 3 {
		t.Fatalf("resources: %v", resources)
	}
	read := rpc(t, srv, "resources/read", map[string]any{"uri": "cryptyd://status"})
	contents := read["result"].(map[string]any)["contents"].([]any)
	if len(contents) == 0 {
		t.Fatal("empty resource")
	}
}

func TestRequestCertificateIdempotencyAndPrivateKeyGate(t *testing.T) {
	srv, st, rt := setupMCP(t)
	cfg := st.Settings()
	cfg.CloudflareToken = "cf-secret-token-value"
	if err := st.SaveSettings(cfg); err != nil {
		t.Fatal(err)
	}
	hosts := []string{"www.example.com", "example.com"}
	if err := writeTestCert(st.CertDir("exist1"), hosts, time.Now().Add(-24*time.Hour), time.Now().Add(50*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.PutCert(&store.Certificate{
		ID: "exist1", Name: "www.example.com", Hostnames: hosts, Challenge: "http-01",
		Environment: "staging", Status: "active",
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(50 * 24 * time.Hour),
		ScheduledRenewal: time.Now().Add(20 * 24 * time.Hour),
		PostProcessing: store.PostProcessing{
			LinuxSSH: store.LinuxSSHWorkflow{
				Enabled: true,
				Targets: []store.LinuxSSHTarget{{
					Host: "linux.example.com", Username: "deploy",
					PrivateKeyInline: "SUPER-SECRET-SSH-KEY", Passphrase: "ssh-passphrase",
				}},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	got := callTool(t, srv, "request_certificate", map[string]any{
		"domains": hosts, "include_private_key": true,
	})
	if got["status"] != "existing" || got["reused"] != true {
		t.Fatalf("expected existing reuse: %v", got)
	}
	if got["certificate_pem"] == "" {
		t.Fatal("expected certificate_pem")
	}
	if rt.issues != 0 {
		t.Fatalf("ACME issuance should not run for a valid existing cert, issues=%d", rt.issues)
	}
	if got["private_key_pem"] != nil && got["private_key_pem"] != "" {
		t.Fatal("private key returned while delivery is disabled")
	}
	if note, _ := got["private_key_note"].(string); !strings.Contains(note, "disabled") {
		t.Fatalf("expected private key note, got %v", got["private_key_note"])
	}
	blob, _ := json.Marshal(got)
	assertNoSecrets(t, string(blob), st)

	wildHosts := []string{"*.shop.example.com", "shop.example.com"}
	if err := writeTestCert(st.CertDir("wild1"), wildHosts, time.Now().Add(-time.Hour), time.Now().Add(40*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	_ = st.PutCert(&store.Certificate{
		ID: "wild1", Name: "*.shop.example.com", Hostnames: wildHosts, Challenge: "dns-01",
		Environment: "staging", Status: "active",
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(40 * 24 * time.Hour),
		ScheduledRenewal: time.Now().Add(15 * 24 * time.Hour),
	})
	covered := callTool(t, srv, "request_certificate", map[string]any{"domains": []string{"www.shop.example.com"}})
	if covered["status"] != "existing" || covered["id"] != "wild1" {
		t.Fatalf("wildcard coverage failed: %v", covered)
	}
	if rt.issues != 0 {
		t.Fatalf("wildcard reuse invoked ACME: %d", rt.issues)
	}

	issued := callTool(t, srv, "request_certificate", map[string]any{"domains": []string{"api.example.com"}})
	if issued["status"] != "issued" || issued["reused"] != false {
		t.Fatalf("expected issued: %v", issued)
	}
	if issued["certificate_pem"] == "" || rt.issues != 1 {
		t.Fatalf("new domain should issue once: issues=%d pem=%v", rt.issues, issued["certificate_pem"] != "")
	}

	renewed := callTool(t, srv, "request_certificate", map[string]any{"domains": hosts, "force_renew": true})
	if renewed["status"] != "renewed" || renewed["reused"] != false {
		t.Fatalf("force_renew should renew: %v", renewed)
	}
	if rt.renews == 0 {
		t.Fatal("expected renewal issuance")
	}

	cfg = st.Settings()
	cfg.MCPAllowPrivateKeyDelivery = true
	if err := st.SaveSettings(cfg); err != nil {
		t.Fatal(err)
	}
	withKey := callTool(t, srv, "get_certificate", map[string]any{"id": "exist1", "include_private_key": true})
	if pem, _ := withKey["private_key_pem"].(string); !strings.Contains(pem, "PRIVATE KEY") {
		t.Fatalf("expected private key after enabling delivery: %v", withKey["private_key_pem"])
	}
}

func TestExpiredCertificateIsRenewed(t *testing.T) {
	srv, st, rt := setupMCP(t)
	hosts := []string{"old.example.com"}
	if err := writeTestCert(st.CertDir("old1"), hosts, time.Now().Add(-80*24*time.Hour), time.Now().Add(-2*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	_ = st.PutCert(&store.Certificate{
		ID: "old1", Name: "old.example.com", Hostnames: hosts, Status: "active",
		Environment: "staging", NotAfter: time.Now().Add(-2 * 24 * time.Hour),
	})
	got := callTool(t, srv, "request_certificate", map[string]any{"domains": hosts})
	if got["status"] != "renewed" || rt.issues != 1 {
		t.Fatalf("expired cert should renew: %v issues=%d", got, rt.issues)
	}
}

func TestLifecycleToolsAndSecretRedaction(t *testing.T) {
	srv, st, _ := setupMCP(t)
	cfg := st.Settings()
	cfg.CloudflareToken = "cf-secret-token-value"
	_ = st.SaveSettings(cfg)
	hosts := []string{"www.example.com"}
	_ = writeTestCert(st.CertDir("exist1"), hosts, time.Now().Add(-time.Hour), time.Now().Add(40*24*time.Hour))
	_ = st.PutCert(&store.Certificate{
		ID: "exist1", Name: "www.example.com", Hostnames: hosts, Status: "active",
		NotAfter: time.Now().Add(40 * 24 * time.Hour), ScheduledRenewal: time.Now().Add(10 * 24 * time.Hour),
		PostProcessing: store.PostProcessing{
			IIS: store.IISWorkflow{Enabled: true, Sites: []string{"Default Web Site"}},
			LinuxSSH: store.LinuxSSHWorkflow{
				Enabled: true,
				Targets: []store.LinuxSSHTarget{{Host: "linux.example.com", Username: "deploy", PrivateKeyInline: "SUPER-SECRET-SSH-KEY", Passphrase: "ssh-passphrase"}},
			},
		},
	})

	listed := callTool(t, srv, "list_certificates", map[string]any{})
	got := callTool(t, srv, "get_certificate", map[string]any{"domain": "www.example.com"})
	renewed := callTool(t, srv, "renew_certificate", map[string]any{"id": "exist1", "force": true})
	pp := callTool(t, srv, "run_post_processing", map[string]any{"id": "exist1"})
	status := callTool(t, srv, "get_service_status", map[string]any{})
	iis := callTool(t, srv, "list_iis_sites", map[string]any{})
	if listed["certificates"] == nil || got["id"] != "exist1" || renewed["status"] != "renewed" || pp["id"] != "exist1" {
		t.Fatalf("lifecycle tools failed")
	}
	if status["mcp_enabled"] != true || iis["available"] != true {
		t.Fatalf("status/iis unexpected: %v %v", status, iis)
	}
	resource := rpc(t, srv, "resources/read", map[string]any{"uri": "cryptyd://certificates/exist1"})
	text := resource["result"].(map[string]any)["contents"].([]any)[0].(map[string]any)["text"].(string)
	if strings.Contains(text, "PRIVATE KEY") {
		t.Fatal("resource leaked private key")
	}
	for _, blob := range []any{listed, got, renewed, pp, status, iis, resource} {
		raw, _ := json.Marshal(blob)
		assertNoSecrets(t, string(raw), st)
	}
	deleted := callTool(t, srv, "delete_certificate", map[string]any{"id": "exist1"})
	if deleted["ok"] != true {
		t.Fatalf("delete failed: %v", deleted)
	}
}

func TestStdioFraming(t *testing.T) {
	srv, _, _ := setupMCP(t)
	in := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n")
	var out bytes.Buffer
	if err := srv.ServeStdio(in, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 stdio responses, got %q", out.String())
	}
	if !strings.Contains(lines[0], `"cryptyd"`) || !strings.Contains(lines[1], `"id":2`) {
		t.Fatalf("stdio framing mismatch: %s", out.String())
	}
}

func TestDomainHelpers(t *testing.T) {
	if err := validateHostnames([]string{"www.example.com", "*.example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := validateHostname("bad host"); err == nil {
		t.Fatal("expected invalid hostname")
	}
	if !sanCovers("*.example.com", "www.example.com") || sanCovers("*.example.com", "example.com") {
		t.Fatal("wildcard coverage rules failed")
	}
	if _, _, err := net.SplitHostPort("127.0.0.1:8448"); err != nil {
		t.Fatal(err)
	}
}

func assertNoSecrets(t *testing.T, blob string, st *store.Store) {
	t.Helper()
	for _, tok := range st.ListMCPTokens() {
		if tok.Token != "" && strings.Contains(blob, tok.Token) {
			t.Fatalf("MCP response leaked token %s", tok.Name)
		}
	}
	for _, secret := range []string{
		"cf-secret-token-value",
		"SUPER-SECRET-SSH-KEY",
		"ssh-passphrase",
		st.APIToken(),
		st.MCPToken(),
	} {
		if secret != "" && strings.Contains(blob, secret) {
			t.Fatalf("MCP response leaked secret %q in %s", secret, blob)
		}
	}
}
