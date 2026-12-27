package acme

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
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	certcrypto "cryptyd/internal/crypto"
)

// MockServer is an in-process RFC 8555 + ARI ACME server used by tests.
type MockServer struct {
	Server *httptest.Server

	mu            sync.Mutex
	nonces        map[string]bool
	accounts      map[string]*mockAccount
	orders        map[string]*mockOrder
	authzs        map[string]*mockAuthz
	challenges    map[string]*mockChallenge
	certs         map[string][]byte
	renewals      map[string]*RenewalInfo
	replaced      map[string]bool
	caKey         crypto.Signer
	caCert        *x509.Certificate
	caCertPEM     []byte
	serial        int64
	injectBadOnce atomic.Bool
	HTTP01Port    int
	HTTP01Delay   time.Duration
	DNS           DNSLookup
	AutoValidate  bool
	OrdersCreated int
	LastNewOrder  NewOrderRequest
	FailNextOrder bool
}

type mockAccount struct {
	KID string
	Key crypto.PublicKey
	JWK map[string]string
	Acc Account
}

type mockOrder struct {
	Order
	AccountKID string
	AuthzIDs   []string
	CertID     string
	CSRDER     []byte
}

type mockAuthz struct {
	Authorization
	OrderID     string
	ChallengeID string
	AccountKID  string
}

type mockChallenge struct {
	Challenge
	AuthzID    string
	AccountKID string
}

type DNSLookup interface {
	LookupTXT(name string) ([]string, error)
}

func NewMockServer() (*MockServer, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Cryptyd Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, caKey.Public(), caKey)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	m := &MockServer{
		nonces:     map[string]bool{},
		accounts:   map[string]*mockAccount{},
		orders:     map[string]*mockOrder{},
		authzs:     map[string]*mockAuthz{},
		challenges: map[string]*mockChallenge{},
		certs:      map[string][]byte{},
		renewals:   map[string]*RenewalInfo{},
		replaced:   map[string]bool{},
		caKey:      caKey,
		caCert:     caCert,
		caCertPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		serial:     100,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/directory", m.handleDirectory)
	mux.HandleFunc("/new-nonce", m.handleNonce)
	mux.HandleFunc("/new-account", m.handleNewAccount)
	mux.HandleFunc("/new-order", m.handleNewOrder)
	mux.HandleFunc("/authz/", m.handleAuthz)
	mux.HandleFunc("/challenge/", m.handleChallenge)
	mux.HandleFunc("/order/", m.handleOrder)
	mux.HandleFunc("/cert/", m.handleCert)
	mux.HandleFunc("/revoke", m.handleRevoke)
	mux.HandleFunc("/renewal-info/", m.handleRenewalInfo)
	mux.HandleFunc("/acct/", m.handleAccount)
	m.Server = httptest.NewServer(mux)
	return m, nil
}

func (m *MockServer) Close() { m.Server.Close() }

func (m *MockServer) URL() string { return m.Server.URL }

func (m *MockServer) DirectoryURL() string { return m.Server.URL + "/directory" }

func (m *MockServer) InjectBadNonceOnce() { m.injectBadOnce.Store(true) }

func (m *MockServer) SetRenewalInfo(certID string, info *RenewalInfo) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.renewals[certID] = info
}

func (m *MockServer) handleDirectory(w http.ResponseWriter, r *http.Request) {
	base := m.Server.URL
	writeJSON(w, http.StatusOK, Directory{
		NewNonce:    base + "/new-nonce",
		NewAccount:  base + "/new-account",
		NewOrder:    base + "/new-order",
		RevokeCert:  base + "/revoke",
		RenewalInfo: base + "/renewal-info",
		Meta: DirectoryMeta{
			TermsOfService: "https://letsencrypt.org/documents/LE-SA-v1.8-July-06-2026.pdf",
			Website:        "https://letsencrypt.org",
			CAAIdentities:  []string{"letsencrypt.org"},
			Profiles: map[string]string{
				"classic":    "https://letsencrypt.org/docs/profiles#classic",
				"tlsserver":  "https://letsencrypt.org/docs/profiles#tlsserver",
				"shortlived": "https://letsencrypt.org/docs/profiles#shortlived",
			},
		},
	})
}

func (m *MockServer) handleNonce(w http.ResponseWriter, r *http.Request) {
	m.issueNonce(w)
	w.WriteHeader(http.StatusOK)
}

func (m *MockServer) handleNewAccount(w http.ResponseWriter, r *http.Request) {
	hdr, payload, pub, err := m.parseJWS(r, true)
	if err != nil {
		m.writeJWSError(w, err)
		return
	}
	_ = hdr
	var req struct {
		Contact              []string `json:"contact"`
		TermsOfServiceAgreed bool     `json:"termsOfServiceAgreed"`
		OnlyReturnExisting   bool     `json:"onlyReturnExisting"`
	}
	_ = json.Unmarshal(payload, &req)
	tp, _ := certcrypto.Thumbprint(pub)
	m.mu.Lock()
	acc, exists := m.accounts[tp]
	m.mu.Unlock()
	if req.OnlyReturnExisting {
		if !exists {
			m.issueNonce(w)
			writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:accountDoesNotExist", "account does not exist")
			return
		}
		m.issueNonce(w)
		w.Header().Set("Location", acc.KID)
		writeJSON(w, http.StatusOK, acc.Acc)
		return
	}
	if !req.TermsOfServiceAgreed {
		m.issueNonce(w)
		writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:userActionRequired", "terms of service must be agreed")
		return
	}
	if !exists {
		jwk, _ := certcrypto.JWK(pub)
		acc = &mockAccount{
			KID: m.Server.URL + "/acct/" + tp,
			Key: pub,
			JWK: jwk,
			Acc: Account{Status: "valid", Contact: req.Contact, TermsOfServiceAgreed: true},
		}
		m.mu.Lock()
		m.accounts[tp] = acc
		m.mu.Unlock()
	}
	m.issueNonce(w)
	w.Header().Set("Location", acc.KID)
	writeJSON(w, http.StatusCreated, acc.Acc)
}

func (m *MockServer) handleNewOrder(w http.ResponseWriter, r *http.Request) {
	acc, payload, err := m.requireAccount(r)
	if err != nil {
		m.writeJWSError(w, err)
		return
	}
	if m.FailNextOrder {
		m.FailNextOrder = false
		m.issueNonce(w)
		writeProblem(w, http.StatusForbidden, "urn:ietf:params:acme:error:rejectedIdentifier", "forced test failure")
		return
	}
	var req NewOrderRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		m.issueNonce(w)
		writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", err.Error())
		return
	}
	m.mu.Lock()
	m.OrdersCreated++
	m.LastNewOrder = req
	orderID := fmt.Sprintf("ord-%d", m.OrdersCreated)
	order := &mockOrder{
		AccountKID: acc.KID,
		Order: Order{
			Status:      "pending",
			Expires:     time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
			Identifiers: req.Identifiers,
			Finalize:    m.Server.URL + "/order/" + orderID + "/finalize",
			Profile:     req.Profile,
			Replaces:    req.Replaces,
			URL:         m.Server.URL + "/order/" + orderID,
		},
	}
	for i, id := range req.Identifiers {
		authzID := fmt.Sprintf("%s-authz-%d", orderID, i)
		chalID := fmt.Sprintf("%s-chal-%d", orderID, i)
		value := strings.TrimPrefix(id.Value, "*.")
		wildcard := strings.HasPrefix(id.Value, "*.")
		authz := &mockAuthz{
			OrderID:     orderID,
			ChallengeID: chalID,
			AccountKID:  acc.KID,
			Authorization: Authorization{
				Identifier: Identifier{Type: "dns", Value: value},
				Status:     "pending",
				Expires:    time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
				Wildcard:   wildcard,
				URL:        m.Server.URL + "/authz/" + authzID,
				Challenges: []Challenge{
					{Type: "http-01", URL: m.Server.URL + "/challenge/" + chalID + "-http", Status: "pending", Token: randToken()},
					{Type: "dns-01", URL: m.Server.URL + "/challenge/" + chalID + "-dns", Status: "pending", Token: randToken()},
				},
			},
		}
		m.authzs[authzID] = authz
		for _, ch := range authz.Challenges {
			suffix := "http"
			if ch.Type == "dns-01" {
				suffix = "dns"
			}
			m.challenges[chalID+"-"+suffix] = &mockChallenge{Challenge: ch, AuthzID: authzID, AccountKID: acc.KID}
		}
		order.AuthzIDs = append(order.AuthzIDs, authzID)
		order.Authorizations = append(order.Authorizations, authz.URL)
	}
	m.orders[orderID] = order
	m.mu.Unlock()
	m.issueNonce(w)
	w.Header().Set("Location", order.URL)
	writeJSON(w, http.StatusCreated, order.Order)
}

func (m *MockServer) handleAuthz(w http.ResponseWriter, r *http.Request) {
	if _, _, err := m.requireAccount(r); err != nil {
		m.writeJWSError(w, err)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/authz/")
	m.mu.Lock()
	authz, ok := m.authzs[id]
	m.mu.Unlock()
	if !ok {
		m.issueNonce(w)
		writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "authz not found")
		return
	}
	m.issueNonce(w)
	writeJSON(w, http.StatusOK, authz.Authorization)
}

func (m *MockServer) handleChallenge(w http.ResponseWriter, r *http.Request) {
	acc, _, err := m.requireAccount(r)
	if err != nil {
		m.writeJWSError(w, err)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/challenge/")
	m.mu.Lock()
	ch, ok := m.challenges[id]
	m.mu.Unlock()
	if !ok {
		m.issueNonce(w)
		writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "challenge not found")
		return
	}
	if err := m.validateChallenge(acc, ch); err != nil {
		m.mu.Lock()
		ch.Status = "invalid"
		ch.Error = &Problem{Type: "urn:ietf:params:acme:error:unauthorized", Detail: err.Error()}
		if authz := m.authzs[ch.AuthzID]; authz != nil {
			authz.Status = "invalid"
			m.updateAuthzChallenges(authz)
		}
		m.mu.Unlock()
	} else {
		m.mu.Lock()
		ch.Status = "valid"
		ch.Validated = time.Now().UTC().Format(time.RFC3339)
		if authz := m.authzs[ch.AuthzID]; authz != nil {
			authz.Status = "valid"
			m.updateAuthzChallenges(authz)
			m.maybeReadyOrder(authz.OrderID)
		}
		m.mu.Unlock()
	}
	m.issueNonce(w)
	writeJSON(w, http.StatusOK, ch.Challenge)
}

func (m *MockServer) handleOrder(w http.ResponseWriter, r *http.Request) {
	acc, payload, err := m.requireAccount(r)
	if err != nil {
		m.writeJWSError(w, err)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/order/")
	finalize := strings.HasSuffix(path, "/finalize")
	orderID := strings.TrimSuffix(path, "/finalize")
	m.mu.Lock()
	order, ok := m.orders[orderID]
	m.mu.Unlock()
	if !ok || order.AccountKID != acc.KID {
		m.issueNonce(w)
		writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "order not found")
		return
	}
	if finalize {
		var req struct {
			CSR string `json:"csr"`
		}
		if err := json.Unmarshal(payload, &req); err != nil {
			m.issueNonce(w)
			writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", err.Error())
			return
		}
		csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
		if err != nil {
			m.issueNonce(w)
			writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", "invalid csr encoding")
			return
		}
		if err := m.issueCert(order, csrDER); err != nil {
			m.issueNonce(w)
			writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", err.Error())
			return
		}
	}
	m.issueNonce(w)
	writeJSON(w, http.StatusOK, order.Order)
}

func (m *MockServer) handleCert(w http.ResponseWriter, r *http.Request) {
	if _, _, err := m.requireAccount(r); err != nil {
		m.writeJWSError(w, err)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/cert/")
	m.mu.Lock()
	pemBytes, ok := m.certs[id]
	m.mu.Unlock()
	if !ok {
		m.issueNonce(w)
		writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "cert not found")
		return
	}
	m.issueNonce(w)
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.Header().Set("Link", fmt.Sprintf(`<%s/cert/ca>;rel="up"`, m.Server.URL))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pemBytes)
}

func (m *MockServer) handleRevoke(w http.ResponseWriter, r *http.Request) {
	_, payload, err := m.requireAccountAllowJWK(r)
	if err != nil {
		m.writeJWSError(w, err)
		return
	}
	var req RevokeRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		m.issueNonce(w)
		writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", err.Error())
		return
	}
	m.issueNonce(w)
	w.WriteHeader(http.StatusOK)
}

func (m *MockServer) handleRenewalInfo(w http.ResponseWriter, r *http.Request) {
	certID := strings.TrimPrefix(r.URL.Path, "/renewal-info/")
	m.mu.Lock()
	info, ok := m.renewals[certID]
	m.mu.Unlock()
	if !ok {
		now := time.Now().UTC()
		info = &RenewalInfo{SuggestedWindow: SuggestedWindow{Start: now.Add(30 * 24 * time.Hour), End: now.Add(31 * 24 * time.Hour)}}
	}
	w.Header().Set("Retry-After", "21600")
	writeJSON(w, http.StatusOK, info)
}

func (m *MockServer) handleAccount(w http.ResponseWriter, r *http.Request) {
	acc, _, err := m.requireAccount(r)
	if err != nil {
		m.writeJWSError(w, err)
		return
	}
	m.issueNonce(w)
	writeJSON(w, http.StatusOK, acc.Acc)
}

func (m *MockServer) validateChallenge(acc *mockAccount, ch *mockChallenge) error {
	if m.AutoValidate {
		return nil
	}
	m.mu.Lock()
	authz := m.authzs[ch.AuthzID]
	m.mu.Unlock()
	if authz == nil {
		return fmt.Errorf("missing authorization")
	}
	keyAuth, err := certcrypto.KeyAuthorization(ch.Token, acc.Key)
	if err != nil {
		return err
	}
	switch ch.Type {
	case "http-01":
		if m.HTTP01Delay > 0 {
			time.Sleep(m.HTTP01Delay)
		}
		port := m.HTTP01Port
		if port == 0 {
			port = 80
		}
		host := authz.Identifier.Value
		url := fmt.Sprintf("http://127.0.0.1:%d/.well-known/acme-challenge/%s", port, ch.Token)
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		got := strings.TrimSpace(string(body))
		if got != keyAuth {
			return fmt.Errorf("http-01 key authorization mismatch")
		}
		return nil
	case "dns-01":
		if m.DNS == nil {
			return fmt.Errorf("dns lookup not configured")
		}
		name := "_acme-challenge." + authz.Identifier.Value
		txts, err := m.DNS.LookupTXT(name)
		if err != nil {
			return err
		}
		want := certcrypto.DNS01Value(keyAuth)
		for _, txt := range txts {
			if txt == want {
				return nil
			}
		}
		return fmt.Errorf("dns-01 TXT value not found")
	default:
		return fmt.Errorf("unsupported challenge")
	}
}

func (m *MockServer) issueCert(order *mockOrder, csrDER []byte) error {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return err
	}
	if err := csr.CheckSignature(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.serial++
	serial := big.NewInt(m.serial)
	// Ensure some serials have the high bit set so ARI DER leading-zero handling is exercised.
	if m.serial%2 == 0 {
		serial = new(big.Int).SetBytes([]byte{0x87, 0x65, 0x43, 0x21, byte(m.serial)})
	}
	names := make([]string, 0, len(order.Identifiers))
	for _, id := range order.Identifiers {
		names = append(names, id.Value)
	}
	validity := 90 * 24 * time.Hour
	if order.Profile == "tlsserver" {
		validity = 45 * 24 * time.Hour
	}
	if order.Profile == "shortlived" {
		validity = 160 * time.Hour
	}
	tmpl := &x509.Certificate{
		SerialNumber:   serial,
		Subject:        pkix.Name{CommonName: names[0]},
		DNSNames:       names,
		NotBefore:      time.Now().Add(-time.Minute),
		NotAfter:       time.Now().Add(validity),
		KeyUsage:       x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		AuthorityKeyId: m.caCert.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.caCert, csr.PublicKey, m.caKey)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	certID := orderIDFromURL(order.URL)
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), m.caCertPEM...)
	m.certs[certID] = chain
	order.CSRDER = csrDER
	order.CertID = certID
	order.Status = "valid"
	order.Certificate = m.Server.URL + "/cert/" + certID
	if order.Replaces != "" {
		m.replaced[order.Replaces] = true
	}
	_ = leaf
	return nil
}

func (m *MockServer) maybeReadyOrder(orderID string) {
	order := m.orders[orderID]
	if order == nil {
		return
	}
	for _, id := range order.AuthzIDs {
		if m.authzs[id].Status != "valid" {
			return
		}
	}
	if order.Status == "pending" {
		order.Status = "ready"
	}
}

func (m *MockServer) updateAuthzChallenges(authz *mockAuthz) {
	for i, ch := range authz.Challenges {
		suffix := "http"
		if ch.Type == "dns-01" {
			suffix = "dns"
		}
		id := authz.ChallengeID + "-" + suffix
		if stored := m.challenges[id]; stored != nil {
			authz.Challenges[i] = stored.Challenge
		}
	}
}

func (m *MockServer) writeJWSError(w http.ResponseWriter, err error) {
	m.issueNonce(w)
	if err == errBadNonce {
		writeProblem(w, http.StatusBadRequest, ErrBadNonce, "JWS has an invalid anti-replay nonce")
		return
	}
	writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", err.Error())
}

func (m *MockServer) requireAccount(r *http.Request) (*mockAccount, []byte, error) {
	hdr, payload, pub, err := m.parseJWS(r, false)
	if err != nil {
		return nil, nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, acc := range m.accounts {
		if acc.KID == hdr.KID {
			return acc, payload, nil
		}
	}
	if pub != nil {
		tp, _ := certcrypto.Thumbprint(pub)
		if acc, ok := m.accounts[tp]; ok {
			return acc, payload, nil
		}
	}
	return nil, nil, fmt.Errorf("unknown account")
}

func (m *MockServer) requireAccountAllowJWK(r *http.Request) (*mockAccount, []byte, error) {
	hdr, payload, pub, err := m.parseJWS(r, true)
	if err != nil {
		return nil, nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if hdr.KID != "" {
		for _, acc := range m.accounts {
			if acc.KID == hdr.KID {
				return acc, payload, nil
			}
		}
	}
	if pub != nil {
		return &mockAccount{Key: pub}, payload, nil
	}
	return nil, nil, fmt.Errorf("unknown account")
}

func (m *MockServer) parseJWS(r *http.Request, allowJWK bool) (jwsHeader, []byte, crypto.PublicKey, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return jwsHeader{}, nil, nil, err
	}
	var jb jwsBody
	if err := json.Unmarshal(body, &jb); err != nil {
		return jwsHeader{}, nil, nil, err
	}
	protected, err := decodeB64(jb.Protected)
	if err != nil {
		return jwsHeader{}, nil, nil, err
	}
	var hdr jwsHeader
	if err := json.Unmarshal(protected, &hdr); err != nil {
		return jwsHeader{}, nil, nil, err
	}
	if hdr.URL != "" && !strings.HasSuffix(hdr.URL, r.URL.Path) && hdr.URL != m.Server.URL+r.URL.Path {
		// Accept absolute URLs that end with the path.
		if !strings.Contains(hdr.URL, r.URL.Path) {
			return hdr, nil, nil, fmt.Errorf("url mismatch")
		}
	}
	if m.injectBadOnce.CompareAndSwap(true, false) {
		return hdr, nil, nil, errBadNonce
	}
	if !m.consumeNonce(hdr.Nonce) {
		return hdr, nil, nil, errBadNonce
	}
	var pub crypto.PublicKey
	if hdr.JWK != nil {
		if !allowJWK && hdr.KID == "" {
			// newAccount uses JWK; other requests should use kid. Allow JWK for revoke-by-key.
		}
		pub, err = jwkToPublic(hdr.JWK)
		if err != nil {
			return hdr, nil, nil, err
		}
	} else if hdr.KID != "" {
		m.mu.Lock()
		for _, acc := range m.accounts {
			if acc.KID == hdr.KID {
				pub = acc.Key
				break
			}
		}
		m.mu.Unlock()
		if pub == nil {
			return hdr, nil, nil, fmt.Errorf("unknown kid")
		}
	} else {
		return hdr, nil, nil, fmt.Errorf("missing jwk/kid")
	}
	if err := verifyJWS(pub, jb); err != nil {
		return hdr, nil, nil, err
	}
	var payload []byte
	if jb.Payload != "" {
		payload, err = decodeB64(jb.Payload)
		if err != nil {
			return hdr, nil, nil, err
		}
	}
	return hdr, payload, pub, nil
}

var errBadNonce = fmt.Errorf("bad nonce")

func (m *MockServer) consumeNonce(nonce string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.nonces[nonce] {
		return false
	}
	delete(m.nonces, nonce)
	return true
}

func (m *MockServer) issueNonce(w http.ResponseWriter) {
	nonce := randToken()
	m.mu.Lock()
	m.nonces[nonce] = true
	m.mu.Unlock()
	w.Header().Set("Replay-Nonce", nonce)
	w.Header().Set("Cache-Control", "no-store")
}

func jwkToPublic(jwk map[string]string) (crypto.PublicKey, error) {
	switch jwk["kty"] {
	case "EC":
		x, err := decodeB64(jwk["x"])
		if err != nil {
			return nil, err
		}
		y, err := decodeB64(jwk["y"])
		if err != nil {
			return nil, err
		}
		var curve elliptic.Curve
		switch jwk["crv"] {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return nil, fmt.Errorf("unsupported crv")
		}
		return &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
	case "RSA":
		n, err := decodeB64(jwk["n"])
		if err != nil {
			return nil, err
		}
		e, err := decodeB64(jwk["e"])
		if err != nil {
			return nil, err
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	default:
		return nil, fmt.Errorf("unsupported kty")
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeProblem(w http.ResponseWriter, status int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Problem{Type: typ, Detail: detail, Status: status})
}

func randToken() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func orderIDFromURL(u string) string {
	parts := strings.Split(strings.TrimRight(u, "/"), "/")
	return parts[len(parts)-1]
}

func (m *MockServer) ParseIssued(certID string) (*x509.Certificate, error) {
	m.mu.Lock()
	pemBytes := m.certs[certID]
	m.mu.Unlock()
	certs, err := certcrypto.ParseCertificatesPEM(pemBytes)
	if err != nil {
		return nil, err
	}
	return certs[0], nil
}

// silence unused imports if build tags change
var _ = sha256.Sum256
var _ = net.JoinHostPort
