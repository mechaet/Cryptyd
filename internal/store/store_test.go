package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPostProcessingRoundTripAndLegacyCerts(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cert := &Certificate{
		ID: "c1", Name: "www.example.com", Hostnames: []string{"www.example.com"},
		Challenge: "http-01", Status: "active",
		PostProcessing: PostProcessing{
			IIS: IISWorkflow{
				Enabled: true, Sites: []string{"Default Web Site", "Contoso Portal"},
				BindIP: "*", Port: 443, HostnameMode: "auto", Store: "WebHosting",
				RequireSNI: BoolPtr(true), CreateBinding: BoolPtr(true),
				LastStatus: "success", LastAt: time.Now().UTC().Truncate(time.Second),
			},
			RDS: RDSWorkflow{
				Enabled: true, RDGateway: BoolPtr(true), RDWebAccess: BoolPtr(false),
				ConnectionBroker: "rds.example.com", RestartTSGateway: BoolPtr(true),
				LastStatus: "failed", LastError: "gateway unavailable",
			},
		},
	}
	if err := st.PutCert(cert); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reopened.GetCert("c1")
	if !ok {
		t.Fatal("missing cert")
	}
	if !got.PostProcessing.IIS.Enabled || len(got.PostProcessing.IIS.Sites) != 2 {
		t.Fatalf("iis config not persisted: %+v", got.PostProcessing.IIS)
	}
	if got.PostProcessing.IIS.Store != "WebHosting" || got.PostProcessing.IIS.LastStatus != "success" {
		t.Fatalf("iis status not persisted: %+v", got.PostProcessing.IIS)
	}
	if !got.PostProcessing.RDS.Enabled || got.PostProcessing.RDS.WebEnabled() {
		t.Fatalf("rds config not persisted: %+v", got.PostProcessing.RDS)
	}
	if got.PostProcessing.RDS.LastError != "gateway unavailable" {
		t.Fatalf("rds error not persisted: %s", got.PostProcessing.RDS.LastError)
	}

	legacy := `{
	  "settings": {"apiPort": 8447, "environment": "staging"},
	  "certificates": [{"id":"legacy","name":"legacy.example.com","hostnames":["legacy.example.com"],"status":"active"}],
	  "apiToken": "tok"
	}`
	legacyDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(legacyDir, "state.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyStore, err := Open(legacyDir)
	if err != nil {
		t.Fatal(err)
	}
	old, ok := legacyStore.GetCert("legacy")
	if !ok {
		t.Fatal("legacy cert missing")
	}
	if old.PostProcessing.IIS.Enabled || old.PostProcessing.RDS.Enabled {
		t.Fatalf("legacy cert should have disabled workflows: %+v", old.PostProcessing)
	}
	if old.PostProcessing.IIS.Port != 443 || old.PostProcessing.IIS.BindIP != "*" {
		t.Fatalf("legacy cert defaults missing: %+v", old.PostProcessing.IIS)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxSSHSecretsEncryptedAndMasked(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cert := &Certificate{
		ID: "ssh1", Name: "linux.example.com", Hostnames: []string{"linux.example.com"}, Status: "pending",
		PostProcessing: PostProcessing{
			LinuxSSH: LinuxSSHWorkflow{
				Enabled: true,
				Targets: []LinuxSSHTarget{{
					Host: "linux.example.com", Username: "deploy",
					PrivateKeyInline: "INLINE-SECRET-KEY", Passphrase: "secret-pass",
					WebServer: "nginx",
				}},
			},
		},
	}
	if err := st.PutCert(cert); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "INLINE-SECRET-KEY") || strings.Contains(string(raw), "secret-pass") {
		t.Fatal("linux ssh secrets were stored in plaintext")
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := reopened.GetCert("ssh1")
	if got.PostProcessing.LinuxSSH.Targets[0].PrivateKeyInline != "INLINE-SECRET-KEY" {
		t.Fatalf("secret not restored: %q", got.PostProcessing.LinuxSSH.Targets[0].PrivateKeyInline)
	}
	masked := got.PostProcessing.Masked()
	if masked.LinuxSSH.Targets[0].PrivateKeyInline != SecretMask || masked.LinuxSSH.Targets[0].Passphrase != SecretMask {
		t.Fatalf("secrets not masked: %+v", masked.LinuxSSH.Targets[0])
	}
}
