package deploy

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	certcrypto "cryptyd/internal/crypto"
)

func ThumbprintSHA1(certPEM []byte) (string, error) {
	certs, err := certcrypto.ParseCertificatesPEM(certPEM)
	if err != nil {
		return "", err
	}
	if len(certs) == 0 {
		return "", fmt.Errorf("no certificate found")
	}
	sum := sha1.Sum(certs[0].Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:])), nil
}

func LoadArtifacts(dir string) (*Artifacts, error) {
	art := &Artifacts{
		Dir:          dir,
		FullchainPEM: filepath.Join(dir, "fullchain.pem"),
		CertPEM:      filepath.Join(dir, "cert.pem"),
		KeyPEM:       filepath.Join(dir, "privkey.pem"),
		ChainPEM:     filepath.Join(dir, "chain.pem"),
		PFXPath:      filepath.Join(dir, "cert.pfx"),
	}
	for _, p := range []string{art.FullchainPEM, art.CertPEM, art.KeyPEM, art.PFXPath} {
		if _, err := os.Stat(p); err != nil {
			return nil, fmt.Errorf("issued certificate artifacts are missing in %s", dir)
		}
	}
	if pw, err := os.ReadFile(filepath.Join(dir, "pfx.password")); err == nil {
		art.PFXPassword = strings.TrimSpace(string(pw))
	}
	return art, nil
}
