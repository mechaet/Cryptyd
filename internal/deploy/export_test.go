package deploy

import (
	"os"
	"path/filepath"
	"testing"

	"cryptyd/internal/crypto"
)

func TestExportPEMAndPFX(t *testing.T) {
	key, err := crypto.GenerateKey(crypto.AlgECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := crypto.MarshalPrivateKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	// Minimal self-signed chain using a CSR is overkill; reuse a generated cert via openssl-less path.
	csr, err := crypto.CreateCSR(key, []string{"example.test"})
	if err != nil {
		t.Fatal(err)
	}
	_ = csr
	dir := t.TempDir()
	// Create a tiny PEM chain by exporting after building a certificate in ari tests is heavier.
	// Use crypto helpers to make a leaf+chain with x509 in this test through a local CA.
	chain := mustSelfSignedChain(t, key)
	art, err := Export(dir, chain, keyPEM, "test-password")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{art.FullchainPEM, art.CertPEM, art.KeyPEM, art.ChainPEM, art.PFXPath} {
		if _, err := os.Stat(p); err != nil {
			t.Fatal(err)
		}
	}
	if filepath.Base(art.PFXPath) != "cert.pfx" {
		t.Fatal(art.PFXPath)
	}
}

func TestExportCustomDirRestrictsSensitiveFilesOnly(t *testing.T) {
	key, err := crypto.GenerateKey(crypto.AlgECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := crypto.MarshalPrivateKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	art, err := Export(dir, mustSelfSignedChain(t, key), keyPEM, "test-password")
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("custom ExportDir permissions changed to %o", info.Mode().Perm())
	}
	for _, path := range []string{art.KeyPEM, art.PFXPath, filepath.Join(dir, "pfx.password")} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o", path, fi.Mode().Perm())
		}
	}
}
