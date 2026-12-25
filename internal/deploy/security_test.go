package deploy

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"

	"cryptyd/internal/store"
)

func TestEscapePSDoublesUnicodeSingleQuotes(t *testing.T) {
	in := "x’; Write-Output INJECTED; ‘"
	got := escapePS(in)
	if strings.Contains(got, "’") && !strings.Contains(got, "’’") {
		t.Fatalf("unicode quote was not doubled: %q", got)
	}
	for _, q := range []string{"'", "‘", "’", "‚", "‛"} {
		if escapePS(q) != q+q {
			t.Fatalf("escapePS(%q) = %q", q, escapePS(q))
		}
	}
}

func TestBuildIISScriptKeepsUnicodeInjectionQuoted(t *testing.T) {
	site := "x’; Write-Output INJECTED; ‘"
	script, err := BuildIISScript(store.IISWorkflow{Enabled: true, Sites: []string{site}, BindIP: "*", Port: 443}, []string{"example.com"}, `C:\certs\cert.pfx`, "secret", "AABBCC")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "Write-Output INJECTED") {
		t.Fatalf("injection text escaped into script body:\n%s", script)
	}
	re := regexp.MustCompile(`FromBase64String\('([^']+)'\)`)
	m := re.FindStringSubmatch(script)
	if len(m) != 2 {
		t.Fatal("expected JSON payload")
	}
	raw, err := base64.StdEncoding.DecodeString(m[1])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), site) {
		t.Fatalf("site name was not preserved as one JSON value: %s", raw)
	}
}

func TestRemoteInstallScriptUsesUmaskMktempAndTrap(t *testing.T) {
	cmd := RemoteInstallScript("/etc/ssl/private/example-privkey.pem", "0600")
	for _, want := range []string{"umask 077", "mktemp", "trap", "EXIT"} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("install command missing %q: %s", want, cmd)
		}
	}
}

func TestRejectUNCPrivateKeyPath(t *testing.T) {
	if err := RejectUNCPath(`\\server\share\id_rsa`); err == nil {
		t.Fatal("expected UNC rejection")
	}
	if err := RejectUNCPath("//server/share/id_rsa"); err == nil {
		t.Fatal("expected // UNC rejection")
	}
}

func TestUnpinnedSSHHostRejectedOnDeploy(t *testing.T) {
	_, err := dialLinux(t.Context(), store.LinuxSSHTarget{Host: "127.0.0.1", Username: "deploy"})
	if err == nil || !strings.Contains(err.Error(), "not pinned") {
		t.Fatalf("expected unpinned host rejection, got %v", err)
	}
}
