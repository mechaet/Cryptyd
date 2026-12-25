package mcp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"cryptyd/internal/store"
)

func TestNamedTokenAuthAndActivityLogging(t *testing.T) {
	srv, st, rt := setupMCP(t)
	cursor, err := st.CreateMCPToken("cursor-agent")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetMCPTokenPolicy(cursor.ID, store.FullMCPScopes, nil); err != nil {
		t.Fatal(err)
	}
	cursor, _ = st.FindMCPTokenByName("cursor-agent")
	ci, err := st.CreateMCPToken("ci-deployer")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetMCPTokenPolicy(ci.ID, store.FullMCPScopes, nil); err != nil {
		t.Fatal(err)
	}
	ci, _ = st.FindMCPTokenByName("ci-deployer")
	ts := httptest.NewServer(srv.HTTPHandler())
	defer ts.Close()

	post := func(secret, body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(body))
		if secret != "" {
			req.Header.Set("Authorization", "Bearer "+secret)
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	res := post(cursor.Token, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("enabled token should authenticate, got %d", res.StatusCode)
	}
	used, _ := st.FindMCPTokenByName("cursor-agent")
	if used.LastUsedAt.IsZero() {
		t.Fatal("last_used_at not updated")
	}

	if _, err := st.SetMCPTokenEnabled(ci.ID, false); err != nil {
		t.Fatal(err)
	}
	res = post(ci.Token, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("disabled token status %d", res.StatusCode)
	}
	res = post("unknown-token-value", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown token status %d", res.StatusCode)
	}
	res = post("", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token status %d", res.StatusCode)
	}

	hosts := []string{"www.example.com", "example.com"}
	if err := writeTestCert(st.CertDir("exist1"), hosts, time.Now().Add(-time.Hour), time.Now().Add(40*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	_ = st.PutCert(&store.Certificate{
		ID: "exist1", Name: "www.example.com", Hostnames: hosts, Status: "active",
		Environment: "staging", NotAfter: time.Now().Add(40 * 24 * time.Hour),
		ScheduledRenewal: time.Now().Add(12 * 24 * time.Hour),
	})

	call := func(secret, name string, args any) {
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": name, "arguments": args},
		})
		res := post(secret, string(payload))
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s status %d", name, res.StatusCode)
		}
	}
	call(cursor.Token, "request_certificate", map[string]any{"domains": hosts})
	call(cursor.Token, "request_certificate", map[string]any{"domains": []string{"api.example.com"}})
	call(cursor.Token, "renew_certificate", map[string]any{"id": "exist1", "force": true})
	call(cursor.Token, "run_post_processing", map[string]any{"id": "exist1"})
	call(cursor.Token, "delete_certificate", map[string]any{"domain": "api.example.com"})
	if rt.issues == 0 {
		t.Fatal("expected issuance for the new domain")
	}

	if err := st.DeleteMCPToken(ci.ID); err != nil {
		t.Fatal(err)
	}
	res = post(ci.Token, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("deleted token status %d", res.StatusCode)
	}

	history := st.History()
	need := []string{
		"request_certificate reused",
		"request_certificate issued",
		"renew_certificate",
		"run_post_processing",
		"delete_certificate",
	}
	for _, want := range need {
		found := false
		for _, h := range history {
			if h.Actor == "cursor-agent" && strings.Contains(h.Detail, want) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("activity log missing %q for cursor-agent: %+v", want, history)
		}
	}
	failed := false
	for _, h := range history {
		if strings.Contains(h.Detail, "authentication failed") {
			failed = true
		}
		blob, _ := json.Marshal(h)
		for _, secret := range []string{cursor.Token, ci.Token, st.MCPToken(), "unknown-token-value"} {
			if secret != "" && bytes.Contains(blob, []byte(secret)) {
				t.Fatalf("history leaked a token secret: %s", blob)
			}
		}
	}
	if !failed {
		t.Fatal("failed auth attempts were not logged")
	}
	for _, entry := range srv.Log.Entries("all", "") {
		for _, secret := range []string{cursor.Token, ci.Token, st.MCPToken()} {
			if secret != "" && strings.Contains(entry.Message, secret) {
				t.Fatalf("activity log leaked token secret: %s", entry.Message)
			}
		}
	}
}
