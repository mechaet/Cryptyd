package ari

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
)

// CertID computes the RFC 9773 ARI certificate identifier:
// base64url(AKI keyIdentifier) + "." + base64url(DER serial content).
func CertID(cert *x509.Certificate) (string, error) {
	if cert == nil {
		return "", fmt.Errorf("certificate is nil")
	}
	aki := cert.AuthorityKeyId
	if len(aki) == 0 {
		var err error
		aki, err = extractAKI(cert)
		if err != nil {
			return "", err
		}
	}
	if len(aki) == 0 {
		return "", fmt.Errorf("certificate is missing Authority Key Identifier")
	}
	serial := serialDERContent(cert.SerialNumber)
	return b64url(aki) + "." + b64url(serial), nil
}

func serialDERContent(serial *big.Int) []byte {
	if serial == nil {
		return []byte{0}
	}
	b := serial.Bytes()
	if len(b) == 0 {
		return []byte{0}
	}
	if b[0]&0x80 != 0 {
		return append([]byte{0x00}, b...)
	}
	return b
}

func extractAKI(cert *x509.Certificate) ([]byte, error) {
	oidAKI := asn1.ObjectIdentifier{2, 5, 29, 35}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidAKI) {
			var parsed struct {
				KeyIdentifier []byte `asn1:"optional,tag:0"`
			}
			if _, err := asn1.Unmarshal(ext.Value, &parsed); err != nil {
				return nil, err
			}
			return parsed.KeyIdentifier, nil
		}
	}
	return nil, fmt.Errorf("AKI extension not found")
}

func b64url(b []byte) string {
	return strings.TrimRight(base64.RawURLEncoding.EncodeToString(b), "=")
}
