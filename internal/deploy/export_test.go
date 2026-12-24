package deploy

import (
	"os"
	"path/filepath"
	"testing"

	"certpilot/internal/crypto"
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
