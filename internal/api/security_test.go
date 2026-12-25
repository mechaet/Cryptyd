package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"cryptyd/internal/engine"
	"cryptyd/internal/logging"
	"cryptyd/internal/mcp"
	"cryptyd/internal/store"
)

func TestQueryTokenRejectedAndCookieExchange(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	log := logging.New()
	eng := engine.New(st, log)
	srv := &Server{Engine: eng, Store: st, Log: log, Demo: true}
	h := srv.Handler()

	req := httptest.NewRequest(http.MethodGet, "/api/status?token="+st.APIToken(), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("query token status = %d", rec.Code)
	}

	codeReq := httptest.NewRequest(http.MethodPost, "/api/auth/code", nil)
	codeReq.Header.Set("Authorization", "Bearer "+st.APIToken())
	codeRec := httptest.NewRecorder()
	h.ServeHTTP(codeRec, codeReq)
	if codeRec.Code != http.StatusOK {
		t.Fatalf("code status = %d %s", codeRec.Code, codeRec.Body.String())
	}
	var body struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(codeRec.Body.Bytes(), &body)
	exReq := httptest.NewRequest(http.MethodPost, "/api/auth/exchange", bytes.NewReader([]byte(`{"code":"`+body.Code+`"}`)))
	exReq.Header.Set("Content-Type", "application/json")
	exRec := httptest.NewRecorder()
	h.ServeHTTP(exRec, exReq)
	if exRec.Code != http.StatusOK {
		t.Fatalf("exchange status = %d %s", exRec.Code, exRec.Body.String())
	}
	cookie := exRec.Result().Cookies()
	if len(cookie) == 0 || !cookie[0].HttpOnly || cookie[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie = %+v", cookie)
	}
	statusReq := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	statusReq.AddCookie(cookie[0])
	statusRec := httptest.NewRecorder()
	h.ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("cookie auth status = %d %s", statusRec.Code, statusRec.Body.String())
	}
}

func TestGeneralSettingsSavePreservesMCPTLSPaths(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := st.Settings()
	cfg.MCPTLSCertPath = "/etc/cryptyd/mcp.crt"
	cfg.MCPTLSKeyPath = "/etc/cryptyd/mcp.key"
	if err := st.SaveSettings(cfg); err != nil {
		t.Fatal(err)
	}
	log := logging.New()
	srv := &Server{Engine: engine.New(st, log), Store: st, Log: log, Demo: true}
	body := `{"environment":"staging","httpBind":"127.0.0.1","httpPort":80,"apiBind":"127.0.0.1","apiPort":8447,"dnsTimeoutSec":120,"dnsDelaySec":5,"ariEnabled":true,"defaultKeyAlg":"ecdsa-p256","defaultProfile":"auto","theme":"dark"}`
	req := httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer "+st.APIToken())
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("settings save status = %d %s", rec.Code, rec.Body.String())
	}
	got := st.Settings()
	if got.MCPTLSCertPath != "/etc/cryptyd/mcp.crt" || got.MCPTLSKeyPath != "/etc/cryptyd/mcp.key" {
		t.Fatalf("MCP TLS paths wiped: %+v", got)
	}
}

func TestCookieMutationsRequireMatchingOrigin(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	log := logging.New()
	srv := &Server{Engine: engine.New(st, log), Store: st, Log: log, Demo: true}
	h := srv.Handler()

	codeReq := httptest.NewRequest(http.MethodPost, "/api/auth/code", nil)
	codeReq.Header.Set("Authorization", "Bearer "+st.APIToken())
	codeRec := httptest.NewRecorder()
	h.ServeHTTP(codeRec, codeReq)
	var body struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(codeRec.Body.Bytes(), &body)
	exReq := httptest.NewRequest(http.MethodPost, "/api/auth/exchange", bytes.NewReader([]byte(`{"code":"`+body.Code+`"}`)))
	exReq.Header.Set("Content-Type", "application/json")
	exRec := httptest.NewRecorder()
	h.ServeHTTP(exRec, exReq)
	cookie := exRec.Result().Cookies()[0]

	mutate := func(origin string) int {
		req := httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader([]byte(`{"environment":"staging","httpBind":"127.0.0.1","httpPort":80,"apiBind":"127.0.0.1","apiPort":8447}`)))
		req.Host = "127.0.0.1:8447"
		req.Header.Set("Content-Type", "application/json")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := mutate(""); code != http.StatusForbidden {
		t.Fatalf("missing Origin status = %d", code)
	}
	if code := mutate("http://127.0.0.1:9999"); code != http.StatusForbidden {
		t.Fatalf("cross-port Origin status = %d", code)
	}
	if code := mutate("http://127.0.0.1:8447"); code != http.StatusOK {
		t.Fatalf("matching Origin status = %d", code)
	}
}

func TestMCPBindValidation(t *testing.T) {
	if err := mcp.ValidateMCPBind("127.0.0.1:8448", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := mcp.ValidateMCPBind("100.64.1.2:8448", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := mcp.ValidateMCPBind("0.0.0.0:8448", "", ""); err == nil {
		t.Fatal("expected non-loopback HTTP bind rejection")
	}
	if err := mcp.ValidateMCPBind("0.0.0.0:8448", "/tmp/cert.pem", "/tmp/key.pem"); err != nil {
		t.Fatal(err)
	}
}
