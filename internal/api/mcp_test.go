package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cryptyd/internal/engine"
	"cryptyd/internal/logging"
	"cryptyd/internal/store"
)

func TestMCPAPIAuthSettingsAndTools(t *testing.T) {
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

	res, err := http.Post(ts.URL+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", res.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/mcp", nil)
	req.Header.Set("X-Cryptyd-Token", st.APIToken())
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var payload map[string]any
	if err := json.NewDecoder(res.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload["enabled"] != true || payload["token"] == "" || payload["endpoint"] == "" {
		t.Fatalf("mcp settings payload: %v", payload)
	}

	mcpCall := func(method string, params any) map[string]any {
		body := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+st.MCPToken())
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s status %d", method, res.StatusCode)
		}
		var out map[string]any
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	init := mcpCall("initialize", map[string]any{})
	info := init["result"].(map[string]any)["serverInfo"].(map[string]any)
	if info["name"] != "cryptyd" {
		t.Fatalf("initialize: %v", init)
	}
	mcpCall("ping", map[string]any{})
	mcpCall("tools/list", nil)
	mcpCall("resources/list", nil)
	status := mcpCall("tools/call", map[string]any{"name": "get_service_status", "arguments": map[string]any{}})
	raw, _ := json.Marshal(status)
	if strings.Contains(string(raw), "cf-secret-token-value") || strings.Contains(string(raw), st.APIToken()) || strings.Contains(string(raw), st.MCPToken()) {
		t.Fatalf("status leaked a secret: %s", raw)
	}

	rotate, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/mcp/rotate", nil)
	rotate.Header.Set("X-Cryptyd-Token", st.APIToken())
	res, err = http.DefaultClient.Do(rotate)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("rotate status %d", res.StatusCode)
	}
}
