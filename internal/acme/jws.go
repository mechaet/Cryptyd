package acme

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"math/big"

	certcrypto "certpilot/internal/crypto"
)

type jwsHeader struct {
	Alg   string            `json:"alg"`
	Nonce string            `json:"nonce,omitempty"`
	URL   string            `json:"url"`
	JWK   map[string]string `json:"jwk,omitempty"`
	KID   string            `json:"kid,omitempty"`
}

type jwsBody struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

func signJWS(key crypto.Signer, header jwsHeader, payload []byte) ([]byte, error) {
	alg, hashFn, err := algForKey(key)
	if err != nil {
		return nil, err
	}
	header.Alg = alg
	protectedJSON, err := json.Marshal(header)
	if err != nil {
		return nil, err
	}
	protected := b64(protectedJSON)
	var payloadB64 string
	if payload != nil {
		payloadB64 = b64(payload)
	}
	signingInput := protected + "." + payloadB64
	sig, err := sign(key, hashFn, []byte(signingInput))
	if err != nil {
		return nil, err
	}
	return json.Marshal(jwsBody{
		Protected: protected,
		Payload:   payloadB64,
		Signature: b64(sig),
	})
}

func algForKey(key crypto.Signer) (string, func() hash.Hash, error) {
	switch k := key.Public().(type) {
	case *ecdsa.PublicKey:
		switch k.Curve.Params().BitSize {
		case 256:
			return "ES256", sha256.New, nil
		case 384:
			return "ES384", sha512.New384, nil
		default:
			return "", nil, fmt.Errorf("unsupported ECDSA curve size %d", k.Curve.Params().BitSize)
		}
	case *rsa.PublicKey:
		return "RS256", sha256.New, nil
	default:
		return "", nil, fmt.Errorf("unsupported account key type %T", key.Public())
	}
}

func sign(key crypto.Signer, hashFn func() hash.Hash, input []byte) ([]byte, error) {
	h := hashFn()
	h.Write(input)
	digest := h.Sum(nil)
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, digest)
		if err != nil {
			return nil, err
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		out := make([]byte, 2*size)
		rb, sb := r.Bytes(), s.Bytes()
		copy(out[size-len(rb):size], rb)
		copy(out[2*size-len(sb):], sb)
		return out, nil
	case *rsa.PrivateKey:
		return rsa.SignPKCS1v15(rand.Reader, k, cryptoHash(hashFn), digest)
	default:
		return key.Sign(rand.Reader, digest, cryptoHash(hashFn))
	}
}

func cryptoHash(hashFn func() hash.Hash) crypto.Hash {
	switch hashFn().Size() {
	case 32:
		return crypto.SHA256
	case 48:
		return crypto.SHA384
	default:
		return crypto.SHA256
	}
}

func accountJWKHeader(key crypto.Signer) (map[string]string, error) {
	return certcrypto.JWK(key.Public())
}

func b64(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeB64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

func verifyJWS(pub crypto.PublicKey, body jwsBody) error {
	signingInput := []byte(body.Protected + "." + body.Payload)
	sig, err := decodeB64(body.Signature)
	if err != nil {
		return err
	}
	protected, err := decodeB64(body.Protected)
	if err != nil {
		return err
	}
	var hdr jwsHeader
	if err := json.Unmarshal(protected, &hdr); err != nil {
		return err
	}
	switch hdr.Alg {
	case "ES256", "ES384":
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("expected ECDSA public key")
		}
		size := len(sig) / 2
		if size == 0 || len(sig) != 2*size {
			return fmt.Errorf("invalid ECDSA signature length")
		}
		r := new(big.Int).SetBytes(sig[:size])
		s := new(big.Int).SetBytes(sig[size:])
		var digest []byte
		if hdr.Alg == "ES256" {
			sum := sha256.Sum256(signingInput)
			digest = sum[:]
		} else {
			sum := sha512.Sum384(signingInput)
			digest = sum[:]
		}
		if !ecdsa.Verify(ec, digest, r, s) {
			return fmt.Errorf("invalid ECDSA signature")
		}
		return nil
	case "RS256":
		rk, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("expected RSA public key")
		}
		sum := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(rk, crypto.SHA256, sum[:], sig)
	default:
		return fmt.Errorf("unsupported alg %s", hdr.Alg)
	}
}
