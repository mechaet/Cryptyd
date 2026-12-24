package deploy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cryptyd/internal/crypto"
	"cryptyd/internal/store"
)

type mockRunner struct {
	scripts []string
	fn      func(script string) (string, error)
}

func (m *mockRunner) PowerShell(ctx context.Context, script string) (string, error) {
	m.scripts = append(m.scripts, script)
	if m.fn != nil {
		return m.fn(script)
	}
	return "ok", nil
}

func testArtifacts(t *testing.T) *Artifacts {
	t.Helper()
	key, err := crypto.GenerateKey(crypto.AlgECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := crypto.MarshalPrivateKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	art, err := Export(t.TempDir(), mustSelfSignedChain(t, key), keyPEM, "test-password")
	if err != nil {
		t.Fatal(err)
	}
	return art
}

func TestIISScriptSingleAndMultiSiteSNI(t *testing.T) {
	cfg := store.IISWorkflow{
		Enabled: true, Sites: []string{"Default Web Site"},
		HostnameMode: "auto", RequireSNI: store.BoolPtr(true), CreateBinding: store.BoolPtr(true),
	}
	script, err := BuildIISScript(cfg, []string{"www.example.com", "example.com"}, `C:\certs\cert.pfx`, "secret", "AABBCC")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Default Web Site", "www.example.com", "example.com", "$sni = 1", "New-WebBinding", "AddSslCertificate", "Cert:\\LocalMachine\\"} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q\n%s", want, script)
		}
	}

	cfg.Sites = []string{"Default Web Site", "Contoso Portal"}
	cfg.HostnameMode = "specific"
	cfg.Hostnames = []string{"portal.example.com"}
	cfg.Store = "WebHosting"
	script, err = BuildIISScript(cfg, []string{"www.example.com"}, `C:\certs\cert.pfx`, "secret", "AABBCC")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "Contoso Portal") || !strings.Contains(script, "portal.example.com") || !strings.Contains(script, "WebHosting") {
		t.Fatalf("multi-site script incomplete:\n%s", script)
	}
	if strings.Contains(script, "www.example.com") {
		t.Fatal("specific hostname mode should not auto-bind certificate SANs")
	}
}

func TestIISScriptUpdateOnlyAndBlankHostname(t *testing.T) {
	cfg := store.IISWorkflow{
		Enabled: true, Sites: []string{"Default Web Site"},
		HostnameMode: "blank", RequireSNI: store.BoolPtr(false), CreateBinding: store.BoolPtr(false),
	}
	script, err := BuildIISScript(cfg, []string{"www.example.com"}, `C:\certs\cert.pfx`, "secret", "AABBCC")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "$create = $false") {
		t.Fatal("update-only script should disable binding creation")
	}
	if !strings.Contains(script, "$sni = 0") {
		t.Fatal("blank hostname should not require SNI by default in this config")
	}
	if !strings.Contains(script, "was not found on site") {
		t.Fatal("update-only script should fail when the HTTPS binding is missing")
	}
}

func TestDeployIISUsesRunner(t *testing.T) {
	art := testArtifacts(t)
	runner := &mockRunner{}
	cfg := store.IISWorkflow{Enabled: true, Sites: []string{"Default Web Site"}, HostnameMode: "auto"}
	out, err := DeployIIS(context.Background(), runner, cfg, []string{"example.test"}, art)
	if err != nil {
		t.Fatal(err)
	}
	if out != "ok" || len(runner.scripts) != 1 {
		t.Fatalf("runner not used: out=%q scripts=%d", out, len(runner.scripts))
	}
}

func TestRDSScriptsAndTempPFXCleanup(t *testing.T) {
	art := testArtifacts(t)
	cases := []struct {
		name string
		cfg  store.RDSWorkflow
		want []string
		deny []string
	}{
		{
			name: "gateway only",
			cfg:  store.RDSWorkflow{Enabled: true, RDGateway: store.BoolPtr(true), RDWebAccess: store.BoolPtr(false), RestartTSGateway: store.BoolPtr(true)},
			want: []string{"$roles = @('RDGateway')", "Restart-Service -Name TSGateway", "RDS:\\GatewayServer\\SSLCertificate\\Thumbprint"},
			deny: []string{"$roles = @('RDWebAccess')", "$roles = @('RDGateway','RDWebAccess')"},
		},
		{
			name: "web only",
			cfg:  store.RDSWorkflow{Enabled: true, RDGateway: store.BoolPtr(false), RDWebAccess: store.BoolPtr(true), RestartTSGateway: store.BoolPtr(false)},
			want: []string{"$roles = @('RDWebAccess')", "$restartGateway = $false"},
			deny: []string{"$roles = @('RDGateway')", "$roles = @('RDGateway','RDWebAccess')"},
		},
		{
			name: "both with broker",
			cfg: store.RDSWorkflow{
				Enabled: true, RDGateway: store.BoolPtr(true), RDWebAccess: store.BoolPtr(true),
				ConnectionBroker: "rds.example.com", RestartTSGateway: store.BoolPtr(true),
			},
			want: []string{"$roles = @('RDGateway','RDWebAccess')", "rds.example.com", "$restartGateway = $true"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seenPFX string
			runner := &mockRunner{fn: func(script string) (string, error) {
				for _, want := range tc.want {
					if !strings.Contains(script, want) {
						t.Fatalf("script missing %q\n%s", want, script)
					}
				}
				for _, deny := range tc.deny {
					if strings.Contains(script, deny) {
						t.Fatalf("script unexpectedly contained %q\n%s", deny, script)
					}
				}
				start := strings.Index(script, "$pfxPath = '")
				if start < 0 {
					t.Fatal("temp pfx path missing")
				}
				rest := script[start+len("$pfxPath = '"):]
				seenPFX = rest[:strings.Index(rest, "'")]
				if _, err := os.Stat(seenPFX); err != nil {
					t.Fatalf("temp pfx missing during deploy: %v", err)
				}
				return "rds-ok", nil
			}}
			out, err := DeployRDS(context.Background(), runner, tc.cfg, art)
			if err != nil {
				t.Fatal(err)
			}
			if out != "rds-ok" {
				t.Fatalf("output %q", out)
			}
			if seenPFX == "" {
				t.Fatal("pfx path not observed")
			}
			if _, err := os.Stat(seenPFX); !os.IsNotExist(err) {
				t.Fatalf("temp pfx was not cleaned up: %s", seenPFX)
			}
			if _, err := os.Stat(filepath.Dir(seenPFX)); !os.IsNotExist(err) {
				t.Fatalf("temp dir was not cleaned up: %s", filepath.Dir(seenPFX))
			}
		})
	}
}

func TestRDSCleanupOnFailure(t *testing.T) {
	art := testArtifacts(t)
	var seenPFX string
	runner := &mockRunner{fn: func(script string) (string, error) {
		start := strings.Index(script, "$pfxPath = '")
		rest := script[start+len("$pfxPath = '"):]
		seenPFX = rest[:strings.Index(rest, "'")]
		return "boom", os.ErrPermission
	}}
	_, err := DeployRDS(context.Background(), runner, store.RDSWorkflow{Enabled: true}, art)
	if err == nil {
		t.Fatal("expected failure")
	}
	if _, statErr := os.Stat(seenPFX); !os.IsNotExist(statErr) {
		t.Fatalf("temp pfx remained after failure: %s", seenPFX)
	}
}

func TestPipelineBothWorkflowsSuccessAndPartialFailure(t *testing.T) {
	art := testArtifacts(t)
	cfg := store.PostProcessing{
		IIS: store.IISWorkflow{Enabled: true, Sites: []string{"Default Web Site"}},
		RDS: store.RDSWorkflow{Enabled: true},
	}

	okRunner := &mockRunner{}
	got, result := RunPostProcessing(context.Background(), okRunner, nil, PipelineInput{
		CertID: "c1", Hostnames: []string{"example.test"}, Artifacts: art, Config: cfg,
	})
	if result.Failed || got.IIS.LastStatus != "success" || got.RDS.LastStatus != "success" {
		t.Fatalf("expected both workflows to succeed: %+v %+v", got, result)
	}
	if len(okRunner.scripts) != 2 {
		t.Fatalf("expected IIS then RDS scripts, got %d", len(okRunner.scripts))
	}

	failRunner := &mockRunner{fn: func(script string) (string, error) {
		if strings.Contains(script, "AddSslCertificate") && strings.Contains(script, "Default Web Site") && !strings.Contains(script, "Set-RDCertificate") {
			return "iis failed", os.ErrInvalid
		}
		return "rds ok", nil
	}}
	got, result = RunPostProcessing(context.Background(), failRunner, nil, PipelineInput{
		CertID: "c1", Hostnames: []string{"example.test"}, Artifacts: art, Config: cfg,
	})
	if !result.Failed || got.IIS.LastStatus != "failed" || got.RDS.LastStatus != "success" {
		t.Fatalf("expected IIS failure and RDS success: %+v %+v", got, result)
	}
	if len(failRunner.scripts) != 2 {
		t.Fatalf("RDS should still run after IIS failure, scripts=%d", len(failRunner.scripts))
	}
}

func TestDiscoverIISParsesSingleAndMultipleSites(t *testing.T) {
	sites, err := parseIISSites(`{"name":"Default Web Site","id":1,"state":"Started","bindings":[{"protocol":"https","bindingInformation":"*:443:","sslFlags":0}]}`)
	if err != nil || len(sites) != 1 || sites[0].Name != "Default Web Site" {
		t.Fatalf("single site parse failed: %+v %v", sites, err)
	}
	sites, err = parseIISSites(`[{"name":"A"},{"name":"B"}]`)
	if err != nil || len(sites) != 2 {
		t.Fatalf("multi site parse failed: %+v %v", sites, err)
	}

	runner := &mockRunner{fn: func(script string) (string, error) {
		return `[{"name":"Default Web Site","state":"Started"}]`, nil
	}}
	got := DiscoverIIS(context.Background(), runner)
	if !got.Available || len(got.Sites) != 1 {
		t.Fatalf("discovery failed: %+v", got)
	}
}
