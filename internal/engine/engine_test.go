package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"certpilot/internal/acme"
	"certpilot/internal/ari"
	"certpilot/internal/challenge/dns01"
	"certpilot/internal/crypto"
	"certpilot/internal/logging"
	"certpilot/internal/store"
)

type cfResolver struct{ mock *dns01.MockCloudflare }

func (c cfResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return c.mock.LookupTXT(name)
}

type cfDNS struct{ mock *dns01.MockCloudflare }

func (c cfDNS) LookupTXT(name string) ([]string, error) { return c.mock.LookupTXT(name) }

func setup(t *testing.T) (*Engine, *store.Store, *acme.MockServer, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mock, err := acme.NewMockServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mock.Close)
	cfg := st.Settings()
	cfg.TOSAgreed = true
	cfg.Environment = "custom"
	cfg.DirectoryURL = mock.DirectoryURL()
	cfg.HTTPBind = "127.0.0.1"
	cfg.HTTPPort = 18081
	cfg.DNSTimeoutSec = 5
	cfg.DNSDelaySec = 1
	cfg.RenewFreshKey = true
	if err := st.SaveSettings(cfg); err != nil {
		t.Fatal(err)
	}
	log := logging.New()
	eng := New(st, log)
	eng.HTTP01 = nil
	eng.HTTP01 = newHTTP(cfg.HTTPBind, cfg.HTTPPort)
	t.Cleanup(eng.Stop)
	mock.HTTP01Port = cfg.HTTPPort
	return eng, st, mock, dir
}

func TestHTTP01IssuanceAndExport(t *testing.T) {
	eng, st, mock, dir := setup(t)
	cert := &store.Certificate{
		ID: "http1", Name: "example.test", Hostnames: []string{"example.test", "www.example.test"},
		Challenge: "http-01", HTTPMode: "standalone", KeyAlg: "ecdsa-p256", Profile: "classic",
		Environment: "custom", DirectoryURL: mock.DirectoryURL(), Status: "pending",
		ExportDir: filepath.Join(dir, "export"),
	}
	if err := st.PutCert(cert); err != nil {
		t.Fatal(err)
	}
	if err := eng.Issue(context.Background(), cert.ID, false); err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetCert(cert.ID)
	if got.Status != "active" {
		t.Fatalf("status %s error %s", got.Status, got.LastError)
	}
	for _, name := range []string{"fullchain.pem", "cert.pem", "privkey.pem", "chain.pem", "cert.pfx"} {
		if _, err := os.Stat(filepath.Join(cert.ExportDir, name)); err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
	}
	if mock.LastNewOrder.Profile != "classic" {
		t.Fatalf("profile not sent: %+v", mock.LastNewOrder)
	}
}

func TestDNS01WildcardAndCleanup(t *testing.T) {
	eng, st, mock, _ := setup(t)
	cf := dns01.NewMockCloudflare("test-token", []dns01.Zone{{ID: "zone1", Name: "example.test"}})
	defer cf.Close()
	cfg := st.Settings()
	cfg.CloudflareToken = "test-token"
	_ = st.SaveSettings(cfg)
	eng.CloudflareBase = cf.URL()
	eng.DNSResolver = cfResolver{cf}
	eng.SkipDNSWait = false
	mock.DNS = cfDNS{cf}

	cert := &store.Certificate{
		ID: "dns1", Name: "example.test", Hostnames: []string{"example.test", "*.example.test"},
		Challenge: "dns-01", KeyAlg: "rsa-2048", Profile: "classic",
		Environment: "custom", DirectoryURL: mock.DirectoryURL(), Status: "pending",
	}
	_ = st.PutCert(cert)
	if err := eng.Issue(context.Background(), cert.ID, false); err != nil {
		t.Fatal(err)
	}
	if cf.RecordCount() != 0 {
		t.Fatalf("TXT records were not cleaned up, remaining=%d", cf.RecordCount())
	}
	if len(cf.Created) < 2 {
		t.Fatalf("expected multiple TXT records for apex+wildcard, created=%d", len(cf.Created))
	}
	got, _ := st.GetCert(cert.ID)
	if got.Status != "active" {
		t.Fatalf("status %s %s", got.Status, got.LastError)
	}
}

func TestDNS01CleanupOnFailure(t *testing.T) {
	eng, st, mock, _ := setup(t)
	cf := dns01.NewMockCloudflare("test-token", []dns01.Zone{{ID: "zone1", Name: "example.test"}})
	defer cf.Close()
	cfg := st.Settings()
	cfg.CloudflareToken = "test-token"
	_ = st.SaveSettings(cfg)
	eng.CloudflareBase = cf.URL()
	eng.SkipDNSWait = true
	mock.DNS = cfDNS{cf}
	mock.AutoValidate = false
	// Force validation failure by pointing mock DNS at empty lookup after present...
	// Use a resolver that never sees records so wait isn't used; validation still looks at mock.DNS.
	// Make mock DNS return empty by wrapping.
	mock.DNS = emptyDNS{}

	cert := &store.Certificate{
		ID: "dnsfail", Hostnames: []string{"fail.example.test"}, Challenge: "dns-01",
		KeyAlg: "ecdsa-p256", Environment: "custom", DirectoryURL: mock.DirectoryURL(), Status: "pending",
	}
	_ = st.PutCert(cert)
	if err := eng.Issue(context.Background(), cert.ID, false); err == nil {
		t.Fatal("expected issuance failure")
	}
	if cf.RecordCount() != 0 {
		t.Fatalf("TXT records leaked after failure: %d", cf.RecordCount())
	}
}

type emptyDNS struct{}

func (emptyDNS) LookupTXT(name string) ([]string, error) { return nil, nil }

func TestARIRenewalIncludesReplaces(t *testing.T) {
	eng, st, mock, dir := setup(t)
	cert := &store.Certificate{
		ID: "ari1", Hostnames: []string{"ari.example.test"}, Challenge: "http-01", HTTPMode: "standalone",
		KeyAlg: "ecdsa-p256", Environment: "custom", DirectoryURL: mock.DirectoryURL(), Status: "pending",
		ExportDir: filepath.Join(dir, "ari"),
	}
	_ = st.PutCert(cert)
	if err := eng.Issue(context.Background(), cert.ID, false); err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetCert(cert.ID)
	if got.ARICertID == "" {
		t.Fatal("expected ARI CertID after issuance")
	}
	now := time.Now().UTC()
	mock.SetRenewalInfo(got.ARICertID, &acme.RenewalInfo{
		SuggestedWindow: acme.SuggestedWindow{Start: now.Add(-time.Hour), End: now.Add(time.Hour)},
	})
	eng.refreshARI(got)
	got, _ = st.GetCert(cert.ID)
	if got.ScheduledRenewal.IsZero() {
		t.Fatal("expected scheduled renewal from ARI window")
	}
	if err := eng.Issue(context.Background(), cert.ID, true); err != nil {
		t.Fatal(err)
	}
	if mock.LastNewOrder.Replaces != got.ARICertID && mock.LastNewOrder.Replaces == "" {
		t.Fatalf("renewal order missing replaces: %+v", mock.LastNewOrder)
	}
	if mock.LastNewOrder.Replaces == "" {
		t.Fatal("expected replaces field on renewal")
	}
}

func TestBackoffOnFailure(t *testing.T) {
	if ari.Backoff(1) != time.Minute || ari.Backoff(4) != 24*time.Hour {
		t.Fatal("backoff schedule mismatch")
	}
	eng, st, mock, _ := setup(t)
	mock.FailNextOrder = true
	cert := &store.Certificate{
		ID: "fail1", Hostnames: []string{"fail.example.test"}, Challenge: "http-01",
		Environment: "custom", DirectoryURL: mock.DirectoryURL(), Status: "pending", KeyAlg: "ecdsa-p256",
	}
	_ = st.PutCert(cert)
	if err := eng.Issue(context.Background(), cert.ID, false); err == nil {
		t.Fatal("expected failure")
	}
	got, _ := st.GetCert(cert.ID)
	if got.FailureCount != 1 || got.NextRetry.IsZero() {
		t.Fatalf("expected failure tracking, got %+v", got)
	}
	if time.Until(got.NextRetry) > 2*time.Minute || time.Until(got.NextRetry) < 30*time.Second {
		t.Fatalf("expected ~1 minute backoff, nextRetry=%s", got.NextRetry)
	}
}

func TestWildcardRequiresDNS(t *testing.T) {
	cert := &store.Certificate{Hostnames: []string{"*.example.test"}, Challenge: "http-01"}
	if err := validateHostnames(cert); err == nil {
		t.Fatal("expected wildcard HTTP-01 rejection")
	}
}

func TestKeyAlgorithms(t *testing.T) {
	for _, alg := range []string{crypto.AlgECDSAP256, crypto.AlgECDSAP384, crypto.AlgRSA2048, crypto.AlgRSA4096} {
		if _, err := crypto.GenerateKey(alg); err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
	}
}
