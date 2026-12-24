package deploy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cryptyd/internal/store"

	"golang.org/x/crypto/ssh"
)

const ppkTestPassphrase = "correct-horse"

func TestParsePPKVersionsAndEncryption(t *testing.T) {
	cases := []struct {
		file       string
		passphrase string
		wantErr    string
	}{
		{file: "ed25519-v2.ppk"},
		{file: "ed25519-v2-enc.ppk", passphrase: ppkTestPassphrase},
		{file: "ed25519-v2-enc.ppk", passphrase: "wrong-pass", wantErr: "wrong passphrase"},
		{file: "ed25519-v2-enc.ppk", wantErr: "passphrase is required"},
		{file: "ed25519-v3.ppk"},
		{file: "ed25519-v3-enc.ppk", passphrase: ppkTestPassphrase},
		{file: "ed25519-v3-enc.ppk", passphrase: "wrong-pass", wantErr: "wrong passphrase"},
		{file: "ed25519-v3-enc.ppk", wantErr: "passphrase is required"},
		{file: "ed25519-v3-argon2i.ppk", passphrase: ppkTestPassphrase},
		{file: "ed25519-v3-argon2d.ppk", passphrase: ppkTestPassphrase},
		{file: "rsa-v2.ppk"},
		{file: "rsa-v2-enc.ppk", passphrase: ppkTestPassphrase},
		{file: "rsa-v3.ppk"},
		{file: "rsa-v3-enc.ppk", passphrase: ppkTestPassphrase},
		{file: "ecdsa256-v2.ppk"},
		{file: "ecdsa256-v2-enc.ppk", passphrase: ppkTestPassphrase},
		{file: "ecdsa256-v3.ppk"},
		{file: "ecdsa256-v3-enc.ppk", passphrase: ppkTestPassphrase},
		{file: "ecdsa384-v3.ppk"},
		{file: "ecdsa521-v2.ppk"},
	}
	for _, tc := range cases {
		t.Run(tc.file+"/"+tc.passphrase+"/"+tc.wantErr, func(t *testing.T) {
			data := readPPKFixture(t, tc.file)
			signer, err := ParsePPK(data, tc.passphrase)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q", tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			assertSignerWorks(t, signer)
		})
	}
}

func TestLoadSSHSignerAcceptsPPKFromPathAndPaste(t *testing.T) {
	plain := readPPKFixture(t, "ed25519-v3.ppk")
	enc := readPPKFixture(t, "rsa-v2-enc.ppk")

	dir := t.TempDir()
	path := filepath.Join(dir, "id_ed25519.ppk")
	if err := os.WriteFile(path, plain, 0o600); err != nil {
		t.Fatal(err)
	}
	signer, err := loadSSHSigner(store.LinuxSSHTarget{PrivateKeyPath: path})
	if err != nil {
		t.Fatal(err)
	}
	assertSignerWorks(t, signer)

	pasted := "\r\n" + strings.ReplaceAll(string(enc), "\n", "\r\n")
	signer, err = loadSSHSigner(store.LinuxSSHTarget{PrivateKeyInline: pasted, Passphrase: ppkTestPassphrase})
	if err != nil {
		t.Fatal(err)
	}
	assertSignerWorks(t, signer)
}

func TestLoadSSHSignerKeepsOpenSSHParsing(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := loadSSHSigner(store.LinuxSSHTarget{PrivateKeyInline: string(pem.EncodeToMemory(block))})
	if err != nil {
		t.Fatal(err)
	}
	assertSignerWorks(t, signer)
}

func TestPPKSignersAuthenticateToMockSSH(t *testing.T) {
	for _, file := range []string{"ed25519-v3-enc.ppk", "rsa-v3.ppk", "ecdsa256-v2-enc.ppk"} {
		t.Run(file, func(t *testing.T) {
			pass := ""
			if strings.Contains(file, "-enc.") {
				pass = ppkTestPassphrase
			}
			signer, err := ParsePPK(readPPKFixture(t, file), pass)
			if err != nil {
				t.Fatal(err)
			}
			addr, closeFn := startPPKAuthServer(t, signer.PublicKey())
			defer closeFn()
			cfg := &ssh.ClientConfig{
				User:            "deploy",
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
				HostKeyCallback: ssh.InsecureIgnoreHostKey(),
				Timeout:         5 * time.Second,
			}
			client, err := ssh.Dial("tcp", addr, cfg)
			if err != nil {
				t.Fatalf("ssh auth with %s: %v", file, err)
			}
			client.Close()
		})
	}
}

func TestPPKRejectsTamperedMACAndUnsupportedFormat(t *testing.T) {
	data := string(readPPKFixture(t, "ed25519-v3.ppk"))
	lines := strings.Split(strings.TrimSpace(data), "\n")
	last := lines[len(lines)-1]
	if !strings.HasPrefix(last, "Private-MAC:") {
		t.Fatalf("fixture missing MAC: %s", last)
	}
	tampered := last[:len(last)-1] + "0"
	if strings.HasSuffix(last, "0") {
		tampered = last[:len(last)-1] + "1"
	}
	lines[len(lines)-1] = tampered
	_, err := ParsePPK([]byte(strings.Join(lines, "\n")+"\n"), "")
	if err == nil || !strings.Contains(err.Error(), "MAC verification failed") {
		t.Fatalf("tampered MAC error = %v", err)
	}

	_, err = ParsePPK([]byte("PuTTY-User-Key-File-1: ssh-rsa\nEncryption: none\n"), "")
	if err == nil || !strings.Contains(err.Error(), "unsupported PuTTY private key format") {
		t.Fatalf("v1 error = %v", err)
	}
}

func readPPKFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "ppk", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func assertSignerWorks(t *testing.T, signer ssh.Signer) {
	t.Helper()
	msg := []byte("cryptyd-ppk-signer")
	sig, err := signer.Sign(rand.Reader, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.PublicKey().Verify(msg, sig); err != nil {
		t.Fatalf("signature did not verify: %v", err)
	}
}

func startPPKAuthServer(t *testing.T, allowed ssh.PublicKey) (string, func()) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(allowed.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("unknown key")
		},
	}
	cfg.AddHostKey(hostSigner)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				serverConn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					_ = conn.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				go func() {
					for ch := range chans {
						_ = ch.Reject(ssh.Prohibited, "no channels")
					}
				}()
				_ = serverConn.Wait()
			}()
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}
