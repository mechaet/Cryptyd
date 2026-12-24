package deploy

import (
	"context"
	"strings"
	"testing"

	"cryptyd/internal/store"
)

func TestPatchApacheAndNginxConfigs(t *testing.T) {
	apache := `
<VirtualHost *:443>
    SSLEngine on
    SSLCertificateFile /old/cert.pem
    SSLCertificateKeyFile /old/key.pem
    SSLCertificateChainFile /old/chain.pem
</VirtualHost>
`
	got := PatchApacheConfig(apache, "/etc/ssl/certs/example-fullchain.pem", "/etc/ssl/private/example-privkey.pem", "/etc/ssl/certs/example-chain.pem")
	for _, want := range []string{
		"SSLCertificateFile /etc/ssl/certs/example-fullchain.pem",
		"SSLCertificateKeyFile /etc/ssl/private/example-privkey.pem",
		"SSLCertificateChainFile /etc/ssl/certs/example-chain.pem",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("apache patch missing %q\n%s", want, got)
		}
	}
	if strings.Contains(got, "/old/") {
		t.Fatalf("apache patch left old paths:\n%s", got)
	}

	nginx := `
server {
    listen 443 ssl;
    ssl_certificate /old/fullchain.pem;
    ssl_certificate_key /old/privkey.pem;
}
`
	got = PatchNginxConfig(nginx, "/etc/ssl/certs/example-fullchain.pem", "/etc/ssl/private/example-privkey.pem")
	if !strings.Contains(got, "ssl_certificate /etc/ssl/certs/example-fullchain.pem;") {
		t.Fatalf("nginx cert directive not updated:\n%s", got)
	}
	if !strings.Contains(got, "ssl_certificate_key /etc/ssl/private/example-privkey.pem;") {
		t.Fatalf("nginx key directive not updated:\n%s", got)
	}
	if strings.Contains(got, "/old/") {
		t.Fatalf("nginx patch left old paths:\n%s", got)
	}
}

func TestLinuxSSHApacheDeployReloadAndRollback(t *testing.T) {
	srv, err := startMockSSHServer()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	host, port := srv.HostPort()
	art := testArtifacts(t)
	cfgPath := "/etc/apache2/sites-available/example-ssl.conf"
	srv.Put(cfgPath, "0644", "SSLCertificateFile /old/cert.pem\nSSLCertificateKeyFile /old/key.pem\n")

	target := store.LinuxSSHTarget{
		Host: host, Port: port, Username: "deploy",
		PrivateKeyInline: string(srv.ClientKeyPEM),
		HostFingerprint:  srv.HostFingerprint,
		WebServer:        "apache2",
		CertPath:         "/etc/ssl/certs/example-fullchain.pem",
		KeyPath:          "/etc/ssl/private/example-privkey.pem",
		UpdateConfig:     true,
		ConfigPath:       cfgPath,
	}
	wf, _, err := DeployLinuxSSH(context.Background(), store.LinuxSSHWorkflow{Enabled: true, Targets: []store.LinuxSSHTarget{target}}, art, nil, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if wf.Targets[0].LastStatus != "success" {
		t.Fatalf("target status %s %s", wf.Targets[0].LastStatus, wf.Targets[0].LastError)
	}
	keyFile, ok := srv.File(target.KeyPath)
	if !ok || keyFile.mode != "0600" {
		t.Fatalf("private key mode = %+v", keyFile)
	}
	cfg, _ := srv.File(cfgPath)
	if !strings.Contains(string(cfg.data), target.CertPath) || !strings.Contains(string(cfg.data), target.KeyPath) {
		t.Fatalf("apache config not updated: %s", cfg.data)
	}
	cmds := strings.Join(srv.Commands(), "\n")
	if !strings.Contains(cmds, "sudo apache2ctl configtest") {
		t.Fatalf("apache configtest not run:\n%s", cmds)
	}
	if !strings.Contains(cmds, "sudo systemctl reload apache2") {
		t.Fatalf("apache reload not run:\n%s", cmds)
	}

	srv.failApacheTest = true
	srv.Put(cfgPath, "0644", "SSLCertificateFile /keep/cert.pem\nSSLCertificateKeyFile /keep/key.pem\n")
	_, _, err = DeployLinuxSSH(context.Background(), store.LinuxSSHWorkflow{Enabled: true, Targets: []store.LinuxSSHTarget{target}}, art, nil, "c1")
	if err == nil {
		t.Fatal("expected apache configtest failure")
	}
	cfg, _ = srv.File(cfgPath)
	if !strings.Contains(string(cfg.data), "/keep/cert.pem") {
		t.Fatalf("apache backup was not restored: %s", cfg.data)
	}
}

func TestLinuxSSHNginxDeployReloadAndRollback(t *testing.T) {
	srv, err := startMockSSHServer()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	host, port := srv.HostPort()
	art := testArtifacts(t)
	cfgPath := "/etc/nginx/sites-available/example.conf"
	srv.Put(cfgPath, "0644", "ssl_certificate /old/fullchain.pem;\nssl_certificate_key /old/privkey.pem;\n")
	target := store.LinuxSSHTarget{
		Host: host, Port: port, Username: "deploy",
		PrivateKeyInline:    string(srv.ClientKeyPEM),
		InsecureSkipHostKey: true,
		WebServer:           "nginx",
		CertPath:            "/etc/ssl/certs/example-fullchain.pem",
		KeyPath:             "/etc/ssl/private/example-privkey.pem",
		UpdateConfig:        true,
		ConfigPath:          cfgPath,
	}
	if _, _, err := DeployLinuxSSH(context.Background(), store.LinuxSSHWorkflow{Enabled: true, Targets: []store.LinuxSSHTarget{target}}, art, nil, "c1"); err != nil {
		t.Fatal(err)
	}
	cfg, _ := srv.File(cfgPath)
	if !strings.Contains(string(cfg.data), "ssl_certificate /etc/ssl/certs/example-fullchain.pem;") {
		t.Fatalf("nginx config not updated: %s", cfg.data)
	}
	cmds := strings.Join(srv.Commands(), "\n")
	if !strings.Contains(cmds, "sudo nginx -t") || !strings.Contains(cmds, "sudo systemctl reload nginx") {
		t.Fatalf("nginx test/reload missing:\n%s", cmds)
	}

	srv.failNginxTest = true
	srv.Put(cfgPath, "0644", "ssl_certificate /keep/fullchain.pem;\nssl_certificate_key /keep/privkey.pem;\n")
	if _, _, err := DeployLinuxSSH(context.Background(), store.LinuxSSHWorkflow{Enabled: true, Targets: []store.LinuxSSHTarget{target}}, art, nil, "c1"); err == nil {
		t.Fatal("expected nginx -t failure")
	}
	cfg, _ = srv.File(cfgPath)
	if !strings.Contains(string(cfg.data), "/keep/fullchain.pem") {
		t.Fatalf("nginx backup was not restored: %s", cfg.data)
	}
}

func TestLinuxSSHMultiTargetAndConnectionTest(t *testing.T) {
	srv, err := startMockSSHServer()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	host, port := srv.HostPort()
	art := testArtifacts(t)
	srv.Put("/etc/apache2/sites-available/a.conf", "0644", "SSLCertificateFile /a\nSSLCertificateKeyFile /b\n")
	srv.Put("/etc/nginx/sites-available/n.conf", "0644", "ssl_certificate /a;\nssl_certificate_key /b;\n")

	targets := []store.LinuxSSHTarget{
		{
			Name: "apache", Host: host, Port: port, Username: "deploy",
			PrivateKeyInline: string(srv.ClientKeyPEM), HostFingerprint: srv.HostFingerprint,
			WebServer: "apache2", CertPath: "/etc/ssl/certs/a-fullchain.pem", KeyPath: "/etc/ssl/private/a-privkey.pem",
			UpdateConfig: true, ConfigPath: "/etc/apache2/sites-available/a.conf",
		},
		{
			Name: "nginx", Host: host, Port: port, Username: "deploy",
			PrivateKeyInline: string(srv.ClientKeyPEM), HostFingerprint: srv.HostFingerprint,
			WebServer: "nginx", CertPath: "/etc/ssl/certs/n-fullchain.pem", KeyPath: "/etc/ssl/private/n-privkey.pem",
			UpdateConfig: true, ConfigPath: "/etc/nginx/sites-available/n.conf",
		},
	}
	wf, _, err := DeployLinuxSSH(context.Background(), store.LinuxSSHWorkflow{Enabled: true, Targets: targets}, art, nil, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if wf.Targets[0].LastStatus != "success" || wf.Targets[1].LastStatus != "success" {
		t.Fatalf("multi-target status: %+v", wf.Targets)
	}
	res, err := TestLinuxSSH(context.Background(), targets[0])
	if err != nil || !res.OK || !res.Sudo || !res.Apache2 || !res.Nginx {
		t.Fatalf("test ssh failed: %+v %v", res, err)
	}
}

func TestPipelineIISRDSandLinuxSSHTogether(t *testing.T) {
	srv, err := startMockSSHServer()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	host, port := srv.HostPort()
	art := testArtifacts(t)
	srv.Put("/etc/apache2/sites-available/example-ssl.conf", "0644", "SSLCertificateFile /old\nSSLCertificateKeyFile /oldk\n")
	cfg := store.PostProcessing{
		IIS: store.IISWorkflow{Enabled: true, Sites: []string{"Default Web Site"}},
		RDS: store.RDSWorkflow{Enabled: true},
		LinuxSSH: store.LinuxSSHWorkflow{
			Enabled: true,
			Targets: []store.LinuxSSHTarget{{
				Host: host, Port: port, Username: "deploy",
				PrivateKeyInline: string(srv.ClientKeyPEM), HostFingerprint: srv.HostFingerprint,
				WebServer: "apache2", CertPath: "/etc/ssl/certs/example-fullchain.pem",
				KeyPath: "/etc/ssl/private/example-privkey.pem", UpdateConfig: true,
				ConfigPath: "/etc/apache2/sites-available/example-ssl.conf",
			}},
		},
	}
	got, result := RunPostProcessing(context.Background(), &mockRunner{}, nil, PipelineInput{
		CertID: "c1", Hostnames: []string{"example.test"}, Artifacts: art, Config: cfg,
	})
	if result.Failed || got.IIS.LastStatus != "success" || got.RDS.LastStatus != "success" || got.LinuxSSH.LastStatus != "success" {
		t.Fatalf("expected all workflows to succeed: %+v %+v", got, result)
	}
}
