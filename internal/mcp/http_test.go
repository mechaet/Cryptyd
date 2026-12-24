package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPUnauthorizedAndProtocol(t *testing.T) {
	srv, st, _ := setupMCP(t)
	ts := httptest.NewServer(srv.HTTPHandler())
	defer ts.Close()

	res, err := http.Post(ts.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token status %d", res.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Authorization", "Bearer wrong-token")
	req.Header.Set("Content-Type", "application/json")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token status %d", res.StatusCode)
	}

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`
	req, _ = http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(initBody))
	req.Header.Set("Authorization", "Bearer "+st.MCPToken())
	req.Header.Set("Content-Type", "application/json")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("initialize status %d", res.StatusCode)
	}
	session := res.Header.Get("Mcp-Session-Id")
	if session == "" {
		t.Fatal("missing Mcp-Session-Id")
	}
	var init map[string]any
	if err := json.NewDecoder(res.Body).Decode(&init); err != nil {
		t.Fatal(err)
	}

	note, _ := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	note.Header.Set("Authorization", "Bearer "+st.MCPToken())
	note.Header.Set("Mcp-Session-Id", session)
	res, err = http.DefaultClient.Do(note)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("notification status %d", res.StatusCode)
	}

	del, _ := http.NewRequest(http.MethodDelete, ts.URL, nil)
	del.Header.Set("Authorization", "Bearer "+st.MCPToken())
	del.Header.Set("Mcp-Session-Id", session)
	res, err = http.DefaultClient.Do(del)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("delete status %d", res.StatusCode)
	}
}

func TestStdioProxyFraming(t *testing.T) {
	srv, st, _ := setupMCP(t)
	ts := httptest.NewServer(srv.HTTPHandler())
	defer ts.Close()
	in := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n")
	var out bytes.Buffer
	if err := ProxyStdio(in, &out, ts.URL, st.MCPToken()); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		body, _ := io.ReadAll(&out)
		t.Fatalf("stdio proxy expected 2 lines, got %q %s", out.String(), body)
	}
	if !strings.Contains(lines[1], "list_certificates") {
		t.Fatalf("tools/list proxy failed: %s", lines[1])
	}
}
