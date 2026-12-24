package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cryptyd/internal/actor"
	"cryptyd/internal/engine"
	"cryptyd/internal/logging"
	"cryptyd/internal/store"
)

func TestGUIActionsLogUsernameAndSanitizeActor(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := st.Settings()
	cfg.CloudflareToken = "cf-secret-token-value"
	if err := st.SaveSettings(cfg); err != nil {
		t.Fatal(err)
	}
	log := logging.New()
	eng := engine.New(st, log)
	srv := &Server{Engine: eng, Store: st, Log: log, Demo: true}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	apiToken := st.APIToken()
	username := `CORP\gui.admin`
	do := func(method, path string, body any, actorHeader string) *http.Response {
		var rdr *bytes.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		req.Header.Set("X-Cryptyd-Token", apiToken)
		if actorHeader != "" {
			req.Header.Set("X-Cryptyd-Actor", actorHeader)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	res := do(http.MethodGet, "/api/whoami", nil, username)
	var who map[string]any
	_ = json.NewDecoder(res.Body).Decode(&who)
	res.Body.Close()
	if who["username"] != username {
		t.Fatalf("whoami: %v", who)
	}

	res = do(http.MethodPost, "/api/certificates", map[string]any{
		"name": "www.example.com", "hostnames": []string{"www.example.com"}, "challenge": "http-01",
	}, username)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create status %d", res.StatusCode)
	}
	var created store.Certificate
	_ = json.NewDecoder(res.Body).Decode(&created)
	res.Body.Close()

	res = do(http.MethodPut, "/api/certificates/"+created.ID, map[string]any{
		"name": "www.example.com", "hostnames": []string{"www.example.com"}, "challenge": "http-01",
	}, username)
	res.Body.Close()
	res = do(http.MethodPost, "/api/certificates/"+created.ID+"/issue", nil, username)
	res.Body.Close()
	res = do(http.MethodPost, "/api/certificates/"+created.ID+"/deploy", nil, username)
	res.Body.Close()
	res = do(http.MethodPost, "/api/certificates/"+created.ID+"/revoke", map[string]any{"reason": 0}, username)
	res.Body.Close()
	res = do(http.MethodPut, "/api/settings", map[string]any{
		"environment": "staging", "httpBind": "0.0.0.0", "httpPort": 80, "apiBind": "127.0.0.1", "apiPort": 8447,
		"cloudflareToken": "********", "dnsTimeoutSec": 120, "dnsDelaySec": 5, "ariEnabled": true, "renewFreshKey": true,
		"defaultKeyAlg": "ecdsa-p256", "defaultProfile": "auto",
	}, username)
	res.Body.Close()
	res = do(http.MethodPut, "/api/mcp", map[string]any{"enabled": true, "bind": "", "allowPrivateKeyDelivery": false}, username)
	res.Body.Close()
	res = do(http.MethodPost, "/api/mcp/tokens", map[string]any{"name": "cursor-agent"}, username)
	var mcpPayload map[string]any
	_ = json.NewDecoder(res.Body).Decode(&mcpPayload)
	res.Body.Close()
	tokens, _ := mcpPayload["tokens"].([]any)
	var tokenID string
	for _, item := range tokens {
		tok, _ := item.(map[string]any)
		if tok["name"] == "cursor-agent" {
			tokenID, _ = tok["id"].(string)
		}
	}
	if tokenID == "" {
		t.Fatal("created token id missing")
	}
	res = do(http.MethodPut, "/api/mcp/tokens/"+tokenID, map[string]any{"name": "ci-deployer"}, username)
	res.Body.Close()
	res = do(http.MethodPut, "/api/mcp/tokens/"+tokenID, map[string]any{"enabled": false}, username)
	res.Body.Close()
	res = do(http.MethodPut, "/api/mcp/tokens/"+tokenID, map[string]any{"enabled": true}, username)
	res.Body.Close()
	res = do(http.MethodDelete, "/api/mcp/tokens/"+tokenID, nil, username)
	res.Body.Close()
	res = do(http.MethodPost, "/api/cloudflare/test", map[string]any{"token": "********"}, username)
	res.Body.Close()
	res = do(http.MethodPost, "/api/discovery/test-ssh", map[string]any{
		"host": "linux.example.com", "username": "deploy", "privateKeyInline": "SUPER-SECRET-SSH-KEY", "passphrase": "ssh-passphrase",
	}, username)
	res.Body.Close()
	res = do(http.MethodDelete, "/api/certificates/"+created.ID, nil, username)
	res.Body.Close()

	need := []string{"certificate created", "certificate updated", "issue requested", "post-processing requested", "revoke requested", "settings updated", "MCP server settings updated", "MCP token created", "MCP token updated", "MCP token deleted", "Cloudflare connection test", "Linux SSH connection test", "certificate deleted"}
	history := st.History()
	for _, want := range need {
		found := false
		for _, h := range history {
			if h.Source == "gui" && h.Actor == username && strings.Contains(h.Detail, want) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing GUI history %q in %+v", want, history)
		}
	}

	// Sanitization and fallback. Use the handler directly so control characters
	// can be present on the inbound header before server-side sanitization.
	dirty := "CORP\\bob\n\r\t" + strings.Repeat("x", 200)
	req, err := http.NewRequest(http.MethodGet, "/api/whoami", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Cryptyd-Token", apiToken)
	req.Header["X-Cryptyd-Actor"] = []string{dirty}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	_ = json.NewDecoder(rec.Body).Decode(&who)
	got, _ := who["username"].(string)
	if strings.ContainsAny(got, "\n\r\t") || len(got) > actor.MaxLen {
		t.Fatalf("actor was not sanitized: %q", got)
	}
	res = do(http.MethodGet, "/api/whoami", nil, "")
	_ = json.NewDecoder(res.Body).Decode(&who)
	res.Body.Close()
	if who["username"] != actor.CurrentUsername() {
		t.Fatalf("fallback username %v want %s", who["username"], actor.CurrentUsername())
	}

	// MCP and GUI badges can coexist; secrets stay out of logs.
	mcpTok := st.MCPToken()
	req, err = http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_service_status","arguments":{}}}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+mcpTok)
	req.Header.Set("Content-Type", "application/json")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	sawGUI, sawMCP := false, false
	for _, h := range st.History() {
		if h.Source == "gui" && h.Actor == username {
			sawGUI = true
		}
		if h.Source == "mcp" && h.Actor != "" {
			sawMCP = true
		}
		blob, _ := json.Marshal(h)
		for _, secret := range []string{apiToken, mcpTok, "cf-secret-token-value", "SUPER-SECRET-SSH-KEY", "ssh-passphrase"} {
			if secret != "" && bytes.Contains(blob, []byte(secret)) {
				t.Fatalf("history leaked secret: %s", blob)
			}
		}
	}
	for _, e := range log.Entries("all", username) {
		if e.Source == "gui" && e.Actor == username {
			sawGUI = true
		}
	}
	if logs := log.Entries("all", "Default"); len(logs) == 0 {
		// token name filter should still be able to find MCP actor entries
	}
	for _, e := range log.Entries("all", "") {
		if e.Source == "mcp" {
			sawMCP = true
		}
		for _, secret := range []string{apiToken, mcpTok, "cf-secret-token-value", "SUPER-SECRET-SSH-KEY", "ssh-passphrase"} {
			if secret != "" && strings.Contains(e.Message, secret) {
				t.Fatalf("log leaked secret: %s", e.Message)
			}
		}
	}
	if !sawGUI || !sawMCP {
		t.Fatalf("expected GUI and MCP activity, gui=%v mcp=%v", sawGUI, sawMCP)
	}
	if filtered := log.Entries("all", username); len(filtered) == 0 {
		t.Fatal("log filter should match GUI username")
	}
}
