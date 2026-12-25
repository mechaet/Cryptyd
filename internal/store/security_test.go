package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMatchLinuxTargetDoesNotUsePositionalFallback(t *testing.T) {
	prev := LinuxSSHWorkflow{Targets: []LinuxSSHTarget{{
		ID: "one", Host: "a.example", Port: 22, Username: "deploy",
		PrivateKeyInline: "SECRET", Passphrase: "PASS", HostFingerprint: "SHA256:abc", KnownHostsPath: "/etc/ssh/known_hosts",
	}}}
	next := LinuxSSHWorkflow{Targets: []LinuxSSHTarget{{
		Host: "b.example", Port: 22, Username: "deploy",
	}}}
	got := PreserveLinuxSecrets(next, prev)
	if got.Targets[0].PrivateKeyInline != "" || got.Targets[0].Passphrase != "" || got.Targets[0].HostFingerprint != "" {
		t.Fatalf("positional fallback inherited secrets: %+v", got.Targets[0])
	}
}

func TestKnownHostsPathPreserved(t *testing.T) {
	prev := LinuxSSHWorkflow{Targets: []LinuxSSHTarget{{
		ID: "one", Host: "a.example", Port: 22, Username: "deploy", KnownHostsPath: "/etc/ssh/known_hosts", HostFingerprint: "SHA256:abc",
	}}}
	next := LinuxSSHWorkflow{Targets: []LinuxSSHTarget{{
		ID: "one", Host: "a.example", Port: 22, Username: "deploy",
	}}}
	got := PreserveLinuxSecrets(next, prev)
	if got.Targets[0].KnownHostsPath != "/etc/ssh/known_hosts" {
		t.Fatalf("known_hosts path dropped: %+v", got.Targets[0])
	}
}

func TestOpenReadOnlyDoesNotRewriteState(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	ro, err := OpenReadOnly(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ro.APIToken() != st.APIToken() {
		t.Fatal("read-only open lost API token")
	}
	after, _ := os.ReadFile(path)
	info2, _ := os.Stat(path)
	if string(before) != string(after) || !info.ModTime().Equal(info2.ModTime()) {
		t.Fatal("read-only open rewrote state.json")
	}
}

func TestPreserveLinuxSecretsKeepsFreshValuesOnEndpointChange(t *testing.T) {
	prev := LinuxSSHWorkflow{Targets: []LinuxSSHTarget{{
		ID: "one", Host: "a.example", Port: 22, Username: "deploy",
		PrivateKeyInline: "OLDKEY", Passphrase: "OLDPASS", HostFingerprint: "SHA256:old",
	}}}
	next := LinuxSSHWorkflow{Targets: []LinuxSSHTarget{{
		ID: "one", Host: "b.example", Port: 2222, Username: "ops",
		PrivateKeyInline: "NEWKEY", Passphrase: "NEWPASS", HostFingerprint: "SHA256:new",
	}}}
	got := PreserveLinuxSecrets(next, prev)
	if got.Targets[0].PrivateKeyInline != "NEWKEY" || got.Targets[0].Passphrase != "NEWPASS" || got.Targets[0].HostFingerprint != "SHA256:new" {
		t.Fatalf("fresh secrets were erased: %+v", got.Targets[0])
	}

	masked := LinuxSSHWorkflow{Targets: []LinuxSSHTarget{{
		ID: "one", Host: "c.example", Port: 22, Username: "deploy",
		PrivateKeyInline: SecretMask, Passphrase: SecretMask, HostFingerprint: "SHA256:old",
	}}}
	got = PreserveLinuxSecrets(masked, prev)
	if got.Targets[0].PrivateKeyInline != "" || got.Targets[0].Passphrase != "" || got.Targets[0].HostFingerprint != "" {
		t.Fatalf("old secrets were inherited after endpoint change: %+v", got.Targets[0])
	}
}

func TestIcaclsArgsUseUniversalSIDs(t *testing.T) {
	dirArgs := strings.Join(icaclsRestrictArgs(`C:\ProgramData\Cryptyd`), " ")
	fileArgs := strings.Join(icaclsRestrictFileArgs(`C:\certs\privkey.pem`), " ")
	for _, args := range []string{dirArgs, fileArgs} {
		if !strings.Contains(args, "*S-1-5-18") || !strings.Contains(args, "*S-1-5-32-544") {
			t.Fatalf("icacls args missing SIDs: %s", args)
		}
		if strings.Contains(args, "SYSTEM") || strings.Contains(args, "Administrators") {
			t.Fatalf("icacls args still use English group names: %s", args)
		}
	}
}

func TestTrustedDataDirOwnerSIDs(t *testing.T) {
	if !trustedDataDirOwner("S-1-5-18") || !trustedDataDirOwner("S-1-5-32-544") {
		t.Fatal("SYSTEM and Administrators SIDs must be trusted")
	}
	if trustedDataDirOwner("S-1-5-21-1-2-3-1001") {
		t.Fatal("untrusted account SID was accepted")
	}
}

func TestDevKeyNotInTempDir(t *testing.T) {
	path := keyPath()
	if filepath.Dir(path) == os.TempDir() {
		t.Fatalf("dev key stored in temp dir: %s", path)
	}
}
