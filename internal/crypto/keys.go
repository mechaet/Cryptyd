package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
)

const (
	AlgECDSAP256 = "ecdsa-p256"
	AlgECDSAP384 = "ecdsa-p384"
	AlgRSA2048   = "rsa-2048"
	AlgRSA4096   = "rsa-4096"
)

func NormalizeAlg(alg string) string {
	switch strings.ToLower(strings.TrimSpace(alg)) {
	case "", "ecdsa", "ec", "p256", "p-256", AlgECDSAP256:
		return AlgECDSAP256
	case "p384", "p-384", AlgECDSAP384:
		return AlgECDSAP384
	case "rsa", "rsa2048", AlgRSA2048:
		return AlgRSA2048
	case "rsa4096", AlgRSA4096:
		return AlgRSA4096
	default:
		return alg
	}
}

func GenerateKey(alg string) (crypto.Signer, error) {
	switch NormalizeAlg(alg) {
	case AlgECDSAP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case AlgECDSAP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case AlgRSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case AlgRSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	default:
		return nil, fmt.Errorf("unsupported key algorithm %q", alg)
	}
}

func MarshalPrivateKeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func ParsePrivateKeyPEM(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("parsed key is not a crypto.Signer")
		}
		return signer, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, fmt.Errorf("unsupported private key encoding")
}

func JWK(pub crypto.PublicKey) (map[string]string, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return ecJWK(k)
	case *rsa.PublicKey:
		return rsaJWK(k), nil
	default:
		return nil, fmt.Errorf("unsupported public key type %T", pub)
	}
}

func ecJWK(k *ecdsa.PublicKey) (map[string]string, error) {
	var crv string
	var size int
	switch k.Curve {
	case elliptic.P256():
		crv, size = "P-256", 32
	case elliptic.P384():
		crv, size = "P-384", 48
	default:
		return nil, fmt.Errorf("unsupported ECDSA curve")
	}
	return map[string]string{
		"kty": "EC",
		"crv": crv,
		"x":   b64url(pad(k.X, size)),
		"y":   b64url(pad(k.Y, size)),
	}, nil
}

func rsaJWK(k *rsa.PublicKey) map[string]string {
	return map[string]string{
		"kty": "RSA",
		"n":   b64url(k.N.Bytes()),
		"e":   b64url(big.NewInt(int64(k.E)).Bytes()),
	}
}

func Thumbprint(pub crypto.PublicKey) (string, error) {
	jwk, err := JWK(pub)
	if err != nil {
		return "", err
	}
	// RFC 7638: lexicographic member order, no whitespace.
	var canonical string
	switch jwk["kty"] {
	case "EC":
		canonical = fmt.Sprintf(`{"crv":"%s","kty":"EC","x":"%s","y":"%s"}`, jwk["crv"], jwk["x"], jwk["y"])
	case "RSA":
		canonical = fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`, jwk["e"], jwk["n"])
	default:
		return "", fmt.Errorf("unsupported JWK kty")
	}
	sum := sha256.Sum256([]byte(canonical))
	return b64url(sum[:]), nil
}

func KeyAuthorization(token string, pub crypto.PublicKey) (string, error) {
	tp, err := Thumbprint(pub)
	if err != nil {
		return "", err
	}
	return token + "." + tp, nil
}

func DNS01Value(keyAuth string) string {
	sum := sha256.Sum256([]byte(keyAuth))
	return b64url(sum[:])
}

func CreateCSR(key crypto.Signer, dnsNames []string) ([]byte, error) {
	if len(dnsNames) == 0 {
		return nil, fmt.Errorf("at least one DNS name is required")
	}
	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: dnsNames[0]},
		DNSNames: dnsNames,
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, err
	}
	return der, nil
}

func ParseCertificatesPEM(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates found in PEM")
	}
	return certs, nil
}

func EncodeCertPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func JWKJSON(pub crypto.PublicKey) ([]byte, error) {
	jwk, err := JWK(pub)
	if err != nil {
		return nil, err
	}
	return json.Marshal(jwk)
}

func pad(n *big.Int, size int) []byte {
	b := n.Bytes()
	if len(b) >= size {
		return b
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}

func b64url(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}
