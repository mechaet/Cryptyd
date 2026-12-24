package deploy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/ssh"
)

const (
	ppkV2Prefix = "PuTTY-User-Key-File-2:"
	ppkV3Prefix = "PuTTY-User-Key-File-3:"
	ppkMACKeyV2 = "putty-private-key-file-mac-key"
)

// looksLikePPK reports whether data is a PuTTY private key, ignoring leading
// whitespace so both file contents and pasted GUI input are detected.
func looksLikePPK(data []byte) bool {
	text := strings.TrimSpace(string(data))
	return strings.HasPrefix(text, ppkV2Prefix) || strings.HasPrefix(text, ppkV3Prefix) || strings.HasPrefix(text, "PuTTY-User-Key-File-")
}

// ParsePPK decrypts a PuTTY .ppk private key (v2 or v3) and returns an ssh.Signer.
// passphrase may be empty for unencrypted keys.
func ParsePPK(data []byte, passphrase string) (ssh.Signer, error) {
	key, err := parsePPKFile(data)
	if err != nil {
		return nil, err
	}
	plain, macKey, err := key.unlock(passphrase)
	if err != nil {
		return nil, err
	}
	if err := key.verifyMAC(plain, macKey); err != nil {
		return nil, err
	}
	signer, err := key.signer(plain)
	if err != nil {
		return nil, err
	}
	if string(signer.PublicKey().Marshal()) != string(key.public) {
		return nil, fmt.Errorf("PuTTY private key does not match its public key")
	}
	return signer, nil
}

type ppkFile struct {
	version     int
	algorithm   string
	encryption  string
	comment     string
	public      []byte
	private     []byte
	mac         []byte
	kdf         string
	argonMemory uint32
	argonPasses uint32
	argonLanes  uint32
	argonSalt   []byte
}

func parsePPKFile(data []byte) (*ppkFile, error) {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	text = strings.TrimSpace(text)
	lines := strings.Split(text, "\n")
	// Drop a trailing empty line produced by a final newline.
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return nil, fmt.Errorf("unsupported PuTTY private key format: empty input")
	}

	header := strings.TrimSpace(lines[0])
	key := &ppkFile{}
	switch {
	case strings.HasPrefix(header, ppkV2Prefix):
		key.version = 2
		key.algorithm = strings.TrimSpace(strings.TrimPrefix(header, ppkV2Prefix))
	case strings.HasPrefix(header, ppkV3Prefix):
		key.version = 3
		key.algorithm = strings.TrimSpace(strings.TrimPrefix(header, ppkV3Prefix))
	case strings.HasPrefix(header, "PuTTY-User-Key-File-"):
		return nil, fmt.Errorf("unsupported PuTTY private key format: only .ppk versions 2 and 3 are supported")
	default:
		return nil, fmt.Errorf("unsupported PuTTY private key format: missing PuTTY-User-Key-File header")
	}
	if key.algorithm == "" {
		return nil, fmt.Errorf("unsupported PuTTY private key format: missing key algorithm")
	}
	switch key.algorithm {
	case "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
	default:
		return nil, fmt.Errorf("unsupported PuTTY private key algorithm %q", key.algorithm)
	}

	fields := map[string]string{}
	i := 1
	readField := func(name string) (string, error) {
		if i >= len(lines) {
			return "", fmt.Errorf("unsupported PuTTY private key format: missing %s", name)
		}
		line := lines[i]
		i++
		prefix := name + ":"
		if !strings.HasPrefix(line, prefix) {
			return "", fmt.Errorf("unsupported PuTTY private key format: expected %s", name)
		}
		return strings.TrimSpace(strings.TrimPrefix(line, prefix)), nil
	}

	var err error
	key.encryption, err = readField("Encryption")
	if err != nil {
		return nil, err
	}
	if key.encryption != "none" && key.encryption != "aes256-cbc" {
		return nil, fmt.Errorf("unsupported PuTTY private key encryption %q", key.encryption)
	}
	key.comment, err = readField("Comment")
	if err != nil {
		return nil, err
	}
	pubLines, err := readField("Public-Lines")
	if err != nil {
		return nil, err
	}
	key.public, err = readPPKBlob(lines, &i, pubLines, "public")
	if err != nil {
		return nil, err
	}

	if key.encryption == "aes256-cbc" && key.version == 3 {
		key.kdf, err = readField("Key-Derivation")
		if err != nil {
			return nil, err
		}
		mem, err := readField("Argon2-Memory")
		if err != nil {
			return nil, err
		}
		passes, err := readField("Argon2-Passes")
		if err != nil {
			return nil, err
		}
		lanes, err := readField("Argon2-Parallelism")
		if err != nil {
			return nil, err
		}
		saltHex, err := readField("Argon2-Salt")
		if err != nil {
			return nil, err
		}
		if key.argonMemory, err = parsePPKUint(mem, "Argon2-Memory"); err != nil {
			return nil, err
		}
		if key.argonPasses, err = parsePPKUint(passes, "Argon2-Passes"); err != nil {
			return nil, err
		}
		if key.argonLanes, err = parsePPKUint(lanes, "Argon2-Parallelism"); err != nil {
			return nil, err
		}
		key.argonSalt, err = hex.DecodeString(saltHex)
		if err != nil || len(key.argonSalt) == 0 {
			return nil, fmt.Errorf("unsupported PuTTY private key format: invalid Argon2-Salt")
		}
		fields["kdf"] = key.kdf
	}

	privLines, err := readField("Private-Lines")
	if err != nil {
		return nil, err
	}
	key.private, err = readPPKBlob(lines, &i, privLines, "private")
	if err != nil {
		return nil, err
	}
	macHex, err := readField("Private-MAC")
	if err != nil {
		return nil, err
	}
	key.mac, err = hex.DecodeString(macHex)
	if err != nil {
		return nil, fmt.Errorf("unsupported PuTTY private key format: invalid Private-MAC")
	}
	wantMAC := sha1.Size
	if key.version == 3 {
		wantMAC = sha256.Size
	}
	if len(key.mac) != wantMAC {
		return nil, fmt.Errorf("unsupported PuTTY private key format: Private-MAC has the wrong length")
	}
	return key, nil
}

func readPPKBlob(lines []string, i *int, countText, label string) ([]byte, error) {
	var count int
	if _, err := fmt.Sscanf(countText, "%d", &count); err != nil || count < 1 {
		return nil, fmt.Errorf("unsupported PuTTY private key format: invalid %s line count", label)
	}
	if *i+count > len(lines) {
		return nil, fmt.Errorf("unsupported PuTTY private key format: truncated %s key data", label)
	}
	var b64 strings.Builder
	for n := 0; n < count; n++ {
		b64.WriteString(strings.TrimSpace(lines[*i]))
		*i++
	}
	raw, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		return nil, fmt.Errorf("unsupported PuTTY private key format: invalid %s key base64", label)
	}
	return raw, nil
}

func parsePPKUint(text, name string) (uint32, error) {
	var v uint64
	if _, err := fmt.Sscanf(text, "%d", &v); err != nil || v == 0 || v > 1<<31-1 {
		return 0, fmt.Errorf("unsupported PuTTY private key format: invalid %s", name)
	}
	return uint32(v), nil
}

func (k *ppkFile) unlock(passphrase string) (plain, macKey []byte, err error) {
	if k.encryption == "none" {
		if k.version == 2 {
			return append([]byte(nil), k.private...), ppkV2MACKey(nil), nil
		}
		return append([]byte(nil), k.private...), nil, nil
	}
	if passphrase == "" {
		return nil, nil, fmt.Errorf("PuTTY private key is encrypted; passphrase is required")
	}
	if len(k.private) == 0 || len(k.private)%aes.BlockSize != 0 {
		return nil, nil, fmt.Errorf("unsupported PuTTY private key format: encrypted private key length is invalid")
	}

	var cipherKey, iv []byte
	pass := []byte(passphrase)
	switch k.version {
	case 2:
		cipherKey = ppkV2CipherKey(pass)
		iv = make([]byte, aes.BlockSize)
		macKey = ppkV2MACKey(pass)
	case 3:
		derived, err := k.argon2Key(pass)
		if err != nil {
			return nil, nil, err
		}
		cipherKey = derived[:32]
		iv = derived[32:48]
		macKey = derived[48:80]
	default:
		return nil, nil, fmt.Errorf("unsupported PuTTY private key format: version %d", k.version)
	}

	block, err := aes.NewCipher(cipherKey)
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt PuTTY private key: %w", err)
	}
	plain = make([]byte, len(k.private))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, k.private)
	return plain, macKey, nil
}

func (k *ppkFile) argon2Key(passphrase []byte) ([]byte, error) {
	if k.argonMemory > 1<<20 {
		return nil, fmt.Errorf("unsupported PuTTY private key format: Argon2-Memory is too large")
	}
	if k.argonPasses > 1024 {
		return nil, fmt.Errorf("unsupported PuTTY private key format: Argon2-Passes is too large")
	}
	if k.argonLanes == 0 || k.argonLanes > 255 {
		return nil, fmt.Errorf("unsupported PuTTY private key format: invalid Argon2-Parallelism")
	}
	lanes := uint8(k.argonLanes)
	switch strings.ToLower(k.kdf) {
	case "argon2id":
		return argon2.IDKey(passphrase, k.argonSalt, k.argonPasses, k.argonMemory, lanes, 80), nil
	case "argon2i":
		return argon2.Key(passphrase, k.argonSalt, k.argonPasses, k.argonMemory, lanes, 80), nil
	case "argon2d":
		return argon2dKey(passphrase, k.argonSalt, k.argonPasses, k.argonMemory, lanes, 80), nil
	default:
		return nil, fmt.Errorf("unsupported PuTTY private key key derivation %q", k.kdf)
	}
}

func (k *ppkFile) verifyMAC(plain, macKey []byte) error {
	macInput := ppkMACInput(k.algorithm, k.encryption, k.comment, k.public, plain)
	var sum []byte
	if k.version == 2 {
		m := hmac.New(sha1.New, macKey)
		m.Write(macInput)
		sum = m.Sum(nil)
	} else {
		m := hmac.New(sha256.New, macKey)
		m.Write(macInput)
		sum = m.Sum(nil)
	}
	if hmac.Equal(sum, k.mac) {
		return nil
	}
	if k.encryption == "aes256-cbc" {
		return fmt.Errorf("PuTTY private key MAC verification failed: wrong passphrase or corrupted key")
	}
	return fmt.Errorf("PuTTY private key MAC verification failed: key file is corrupted")
}

func ppkMACInput(algorithm, encryption, comment string, public, private []byte) []byte {
	var b []byte
	b = appendPPKString(b, []byte(algorithm))
	b = appendPPKString(b, []byte(encryption))
	b = appendPPKString(b, []byte(comment))
	b = appendPPKString(b, public)
	b = appendPPKString(b, private)
	return b
}

func appendPPKString(dst, val []byte) []byte {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(val)))
	dst = append(dst, hdr[:]...)
	return append(dst, val...)
}

func ppkV2CipherKey(passphrase []byte) []byte {
	var out []byte
	for seq := uint32(0); len(out) < 32; seq++ {
		h := sha1.New()
		var ctr [4]byte
		binary.BigEndian.PutUint32(ctr[:], seq)
		h.Write(ctr[:])
		h.Write(passphrase)
		out = append(out, h.Sum(nil)...)
	}
	return out[:32]
}

func ppkV2MACKey(passphrase []byte) []byte {
	h := sha1.New()
	h.Write([]byte(ppkMACKeyV2))
	h.Write(passphrase)
	return h.Sum(nil)
}

func (k *ppkFile) signer(plain []byte) (ssh.Signer, error) {
	pub, err := ssh.ParsePublicKey(k.public)
	if err != nil {
		return nil, fmt.Errorf("unsupported PuTTY private key format: invalid public key blob")
	}
	if pub.Type() != k.algorithm {
		return nil, fmt.Errorf("unsupported PuTTY private key format: public key algorithm does not match header")
	}
	r := &ppkReader{b: plain}
	switch k.algorithm {
	case "ssh-rsa":
		return rsaSignerFromPPK(pub, r)
	case "ssh-ed25519":
		return ed25519SignerFromPPK(pub, r)
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		return ecdsaSignerFromPPK(pub, r, k.algorithm)
	default:
		return nil, fmt.Errorf("unsupported PuTTY private key algorithm %q", k.algorithm)
	}
}

func rsaSignerFromPPK(pub ssh.PublicKey, r *ppkReader) (ssh.Signer, error) {
	cryptoPub, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return nil, fmt.Errorf("unsupported PuTTY private key format: RSA public key is unavailable")
	}
	rsaPub, ok := cryptoPub.CryptoPublicKey().(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unsupported PuTTY private key format: RSA public key is unavailable")
	}
	d, err := r.mpint()
	if err != nil {
		return nil, fmt.Errorf("unsupported PuTTY private key format: truncated RSA private key")
	}
	p, err := r.mpint()
	if err != nil {
		return nil, fmt.Errorf("unsupported PuTTY private key format: truncated RSA private key")
	}
	q, err := r.mpint()
	if err != nil {
		return nil, fmt.Errorf("unsupported PuTTY private key format: truncated RSA private key")
	}
	if _, err := r.mpint(); err != nil { // iqmp, recomputed by crypto/rsa
		return nil, fmt.Errorf("unsupported PuTTY private key format: truncated RSA private key")
	}
	priv := &rsa.PrivateKey{
		PublicKey: *rsaPub,
		D:         d,
		Primes:    []*big.Int{p, q},
	}
	if err := priv.Validate(); err != nil {
		return nil, fmt.Errorf("PuTTY private key MAC verification failed: wrong passphrase or corrupted key")
	}
	priv.Precompute()
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("load PuTTY RSA private key: %w", err)
	}
	return signer, nil
}

func ecdsaSignerFromPPK(pub ssh.PublicKey, r *ppkReader, algorithm string) (ssh.Signer, error) {
	cryptoPub, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return nil, fmt.Errorf("unsupported PuTTY private key format: ECDSA public key is unavailable")
	}
	ecPub, ok := cryptoPub.CryptoPublicKey().(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unsupported PuTTY private key format: ECDSA public key is unavailable")
	}
	want := elliptic.P256()
	switch algorithm {
	case "ecdsa-sha2-nistp384":
		want = elliptic.P384()
	case "ecdsa-sha2-nistp521":
		want = elliptic.P521()
	}
	if ecPub.Curve != want {
		return nil, fmt.Errorf("unsupported PuTTY private key format: ECDSA curve does not match algorithm")
	}
	d, err := r.mpint()
	if err != nil {
		return nil, fmt.Errorf("unsupported PuTTY private key format: truncated ECDSA private key")
	}
	priv := &ecdsa.PrivateKey{PublicKey: *ecPub, D: d}
	if d.Sign() <= 0 || d.Cmp(ecPub.Curve.Params().N) >= 0 {
		return nil, fmt.Errorf("PuTTY private key MAC verification failed: wrong passphrase or corrupted key")
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("load PuTTY ECDSA private key: %w", err)
	}
	return signer, nil
}

func ed25519SignerFromPPK(pub ssh.PublicKey, r *ppkReader) (ssh.Signer, error) {
	cryptoPub, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return nil, fmt.Errorf("unsupported PuTTY private key format: Ed25519 public key is unavailable")
	}
	edPub, ok := cryptoPub.CryptoPublicKey().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unsupported PuTTY private key format: Ed25519 public key is unavailable")
	}
	// PuTTY stores the Ed25519 seed as an SSH string. When the high bit is set
	// the payload is still 32 bytes, so this is not always a canonical mpint.
	seed, err := r.bytes()
	if err != nil {
		return nil, fmt.Errorf("unsupported PuTTY private key format: truncated Ed25519 private key")
	}
	if len(seed) == ed25519.SeedSize+1 && seed[0] == 0 {
		seed = seed[1:]
	}
	if len(seed) == 0 || len(seed) > ed25519.SeedSize {
		return nil, fmt.Errorf("unsupported PuTTY private key format: invalid Ed25519 private key")
	}
	padded := make([]byte, ed25519.SeedSize)
	copy(padded[ed25519.SeedSize-len(seed):], seed)
	priv := ed25519.NewKeyFromSeed(padded)
	if !hmac.Equal(priv.Public().(ed25519.PublicKey), edPub) {
		return nil, fmt.Errorf("PuTTY private key does not match its public key")
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("load PuTTY Ed25519 private key: %w", err)
	}
	return signer, nil
}

type ppkReader struct {
	b []byte
}

func (r *ppkReader) bytes() ([]byte, error) {
	if len(r.b) < 4 {
		return nil, fmt.Errorf("short string")
	}
	n := binary.BigEndian.Uint32(r.b[:4])
	r.b = r.b[4:]
	if uint32(len(r.b)) < n {
		return nil, fmt.Errorf("short string")
	}
	raw := r.b[:n]
	r.b = r.b[n:]
	return raw, nil
}

func (r *ppkReader) mpint() (*big.Int, error) {
	raw, err := r.bytes()
	if err != nil {
		return nil, err
	}
	n := uint32(len(raw))
	if n == 0 {
		return big.NewInt(0), nil
	}
	if raw[0]&0x80 != 0 {
		return nil, fmt.Errorf("negative mpint")
	}
	return new(big.Int).SetBytes(raw), nil
}
