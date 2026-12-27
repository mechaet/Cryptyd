package engine

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"cryptyd/internal/acme"
	"cryptyd/internal/ari"
	"cryptyd/internal/challenge/dns01"
	"cryptyd/internal/crypto"
	"cryptyd/internal/logging"
	"cryptyd/internal/store"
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
	if eng.HTTP01.Running() || eng.HTTP01.Starts() != 0 {
		t.Fatal("HTTP-01 listener started at engine setup")
	}
	return eng, st, mock, dir
}

func assertListenerIdle(t *testing.T, eng *Engine) {
	t.Helper()
	if eng.HTTP01 == nil {
		t.Fatal("missing HTTP-01 presenter")
	}
	if eng.HTTP01.Running() || eng.HTTP01.Addr() != "" {
		t.Fatalf("HTTP-01 listener still running: addr=%s", eng.HTTP01.Addr())
	}
}

func watchListener(eng *Engine) (started *atomic.Bool, stop func()) {
	flag := &atomic.Bool{}
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if eng.HTTP01 != nil && eng.HTTP01.Running() {
					flag.Store(true)
				}
			}
		}
	}()
	return flag, func() {
		select {
		case <-done:
		default:
			close(done)
		}
		<-finished
	}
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
	if eng.HTTP01.Starts() == 0 {
		t.Fatal("expected HTTP-01 listener to start during standalone issuance")
	}
	assertListenerIdle(t, eng)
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
	if eng.HTTP01.Starts() != 0 {
		t.Fatal("DNS-01 issuance started the HTTP-01 listener")
	}
	assertListenerIdle(t, eng)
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
	if eng.HTTP01.Starts() != 0 {
		t.Fatal("failed DNS-01 issuance started the HTTP-01 listener")
	}
	assertListenerIdle(t, eng)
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
	if eng.HTTP01.Starts() != 0 {
		t.Fatal("order failure started the HTTP-01 listener")
	}
	assertListenerIdle(t, eng)
}

func TestWildcardRequiresDNS(t *testing.T) {
	cert := &store.Certificate{Hostnames: []string{"*.example.test"}, Challenge: "http-01"}
	if err := validateHostnames(cert); err == nil {
		t.Fatal("expected wildcard HTTP-01 rejection")
	}
}

func TestHTTP01ListenerIdleAtStartup(t *testing.T) {
	eng, _, _, _ := setup(t)
	assertListenerIdle(t, eng)
	if eng.HTTP01.Starts() != 0 {
		t.Fatal("HTTP-01 listener started before any certificate request")
	}
}

func TestHTTP01WebrootDoesNotStartListener(t *testing.T) {
	eng, st, mock, dir := setup(t)
	mock.AutoValidate = true
	webroot := filepath.Join(dir, "webroot")
	if err := os.MkdirAll(webroot, 0o755); err != nil {
		t.Fatal(err)
	}
	cert := &store.Certificate{
		ID: "webroot1", Hostnames: []string{"webroot.example.test"}, Challenge: "http-01", HTTPMode: "webroot",
		Webroot: webroot, KeyAlg: "ecdsa-p256", Environment: "custom", DirectoryURL: mock.DirectoryURL(), Status: "pending",
	}
	if err := st.PutCert(cert); err != nil {
		t.Fatal(err)
	}
	started, stop := watchListener(eng)
	defer stop()
	if err := eng.Issue(context.Background(), cert.ID, false); err != nil {
		t.Fatal(err)
	}
	stop()
	if started.Load() || eng.HTTP01.Starts() != 0 {
		t.Fatal("webroot HTTP-01 started the built-in listener")
	}
	assertListenerIdle(t, eng)
	got, _ := st.GetCert(cert.ID)
	if got.Status != "active" {
		t.Fatalf("status %s error %s", got.Status, got.LastError)
	}
}

func TestHTTP01ListenerStopsAfterSuccessAndFailure(t *testing.T) {
	eng, st, mock, _ := setup(t)
	mock.HTTP01Delay = 150 * time.Millisecond
	cert := &store.Certificate{
		ID: "http-life", Hostnames: []string{"life.example.test"}, Challenge: "http-01", HTTPMode: "standalone",
		KeyAlg: "ecdsa-p256", Environment: "custom", DirectoryURL: mock.DirectoryURL(), Status: "pending",
	}
	if err := st.PutCert(cert); err != nil {
		t.Fatal(err)
	}
	started, stop := watchListener(eng)
	if err := eng.Issue(context.Background(), cert.ID, false); err != nil {
		stop()
		t.Fatal(err)
	}
	stop()
	if !started.Load() {
		t.Fatal("HTTP-01 listener was not running during successful acquisition")
	}
	assertListenerIdle(t, eng)

	fail := &store.Certificate{
		ID: "http-fail-life", Hostnames: []string{"fail-life.example.test"}, Challenge: "http-01", HTTPMode: "standalone",
		KeyAlg: "ecdsa-p256", Environment: "custom", DirectoryURL: mock.DirectoryURL(), Status: "pending",
	}
	if err := st.PutCert(fail); err != nil {
		t.Fatal(err)
	}
	mock.HTTP01Port = 1
	started, stop = watchListener(eng)
	if err := eng.Issue(context.Background(), fail.ID, false); err == nil {
		stop()
		t.Fatal("expected issuance failure")
	}
	stop()
	if !started.Load() {
		t.Fatal("HTTP-01 listener was not running during failed acquisition")
	}
	assertListenerIdle(t, eng)
}

func TestHTTP01ListenerStopsAfterCancel(t *testing.T) {
	eng, st, mock, _ := setup(t)
	mock.HTTP01Delay = 400 * time.Millisecond
	cert := &store.Certificate{
		ID: "http-cancel", Hostnames: []string{"cancel.example.test"}, Challenge: "http-01", HTTPMode: "standalone",
		KeyAlg: "ecdsa-p256", Environment: "custom", DirectoryURL: mock.DirectoryURL(), Status: "pending",
	}
	if err := st.PutCert(cert); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- eng.Issue(ctx, cert.ID, false) }()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !eng.HTTP01.Running() {
		time.Sleep(5 * time.Millisecond)
	}
	if !eng.HTTP01.Running() {
		cancel()
		t.Fatal("HTTP-01 listener did not start before cancellation")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected cancelled issuance to fail")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled issuance did not return")
	}
	assertListenerIdle(t, eng)
}

func TestHTTP01ListenerSharedAcrossConcurrentIssuance(t *testing.T) {
	eng, st, mock, _ := setup(t)
	mock.HTTP01Delay = 200 * time.Millisecond
	certs := []*store.Certificate{
		{ID: "http-a", Hostnames: []string{"a.example.test"}, Challenge: "http-01", HTTPMode: "standalone", KeyAlg: "ecdsa-p256", Environment: "custom", DirectoryURL: mock.DirectoryURL(), Status: "pending"},
		{ID: "http-b", Hostnames: []string{"b.example.test"}, Challenge: "http-01", HTTPMode: "standalone", KeyAlg: "ecdsa-p256", Environment: "custom", DirectoryURL: mock.DirectoryURL(), Status: "pending"},
	}
	for _, cert := range certs {
		if err := st.PutCert(cert); err != nil {
			t.Fatal(err)
		}
	}
	errCh := make(chan error, len(certs))
	for _, cert := range certs {
		go func(id string) { errCh <- eng.Issue(context.Background(), id, false) }(cert.ID)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && eng.HTTP01.Holds() < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if eng.HTTP01.Holds() < 2 {
		t.Fatalf("expected overlapping HTTP-01 acquisitions, holds=%d", eng.HTTP01.Holds())
	}
	if !eng.HTTP01.Running() {
		t.Fatal("shared HTTP-01 listener stopped while acquisitions were active")
	}
	for range certs {
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	}
	assertListenerIdle(t, eng)
	if eng.HTTP01.Starts() != 1 {
		t.Fatalf("expected one shared listener start, starts=%d", eng.HTTP01.Starts())
	}
}

func TestKeyAlgorithms(t *testing.T) {
	for _, alg := range []string{crypto.AlgECDSAP256, crypto.AlgECDSAP384, crypto.AlgRSA2048, crypto.AlgRSA4096} {
		if _, err := crypto.GenerateKey(alg); err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
	}
}
