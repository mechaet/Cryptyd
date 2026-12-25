package deploy

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	certcrypto "cryptyd/internal/crypto"
	"cryptyd/internal/store"
)

type Artifacts struct {
	Dir          string
	FullchainPEM string
	CertPEM      string
	KeyPEM       string
	ChainPEM     string
	PFXPath      string
	PFXPassword  string
}

func Export(dir string, chainPEM, keyPEM []byte, pfxPassword string) (*Artifacts, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	certs, err := certcrypto.ParseCertificatesPEM(chainPEM)
	if err != nil {
		return nil, err
	}
	leafPEM := certcrypto.EncodeCertPEM(certs[0])
	var chainOnly []byte
	for _, c := range certs[1:] {
		chainOnly = append(chainOnly, certcrypto.EncodeCertPEM(c)...)
	}
	art := &Artifacts{
		Dir:          dir,
		FullchainPEM: filepath.Join(dir, "fullchain.pem"),
		CertPEM:      filepath.Join(dir, "cert.pem"),
		KeyPEM:       filepath.Join(dir, "privkey.pem"),
		ChainPEM:     filepath.Join(dir, "chain.pem"),
		PFXPath:      filepath.Join(dir, "cert.pfx"),
	}
	if err := os.WriteFile(art.FullchainPEM, chainPEM, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(art.CertPEM, leafPEM, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(art.KeyPEM, keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(art.ChainPEM, chainOnly, 0o600); err != nil {
		return nil, err
	}
	if pfxPassword == "" {
		pfxPassword, err = randomPassword()
		if err != nil {
			return nil, err
		}
	}
	art.PFXPassword = pfxPassword
	key, err := certcrypto.ParsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	var caCerts []*x509.Certificate
	if len(certs) > 1 {
		caCerts = certs[1:]
	}
	pfx, err := pkcs12.Modern.Encode(key, certs[0], caCerts, pfxPassword)
	if err != nil {
		return nil, fmt.Errorf("pkcs12 encode: %w", err)
	}
	if err := os.WriteFile(art.PFXPath, pfx, 0o600); err != nil {
		return nil, err
	}
	passwordPath := filepath.Join(dir, "pfx.password")
	if err := os.WriteFile(passwordPath, []byte(pfxPassword), 0o600); err != nil {
		return nil, err
	}
	for _, path := range []string{art.KeyPEM, art.PFXPath, passwordPath} {
		if err := store.RestrictFileACL(path); err != nil {
			return nil, err
		}
	}
	return art, nil
}

func randomPassword() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func LoadChain(dir string) ([]byte, []byte, error) {
	chain, err := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if err != nil {
		return nil, nil, err
	}
	key, err := os.ReadFile(filepath.Join(dir, "privkey.pem"))
	if err != nil {
		return nil, nil, err
	}
	return chain, key, nil
}
