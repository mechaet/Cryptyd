package store

import (
	"os"
	"path/filepath"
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

func TestDevKeyNotInTempDir(t *testing.T) {
	path := keyPath()
	if filepath.Dir(path) == os.TempDir() {
		t.Fatalf("dev key stored in temp dir: %s", path)
	}
}
