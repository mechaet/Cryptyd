package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"cryptyd/internal/store"
)

func TestMCPRejectsArbitraryDirectoryURLs(t *testing.T) {
	srv, _, _ := setupMCP(t)
	resp, _, _ := srv.HandleJSON([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_certificate","arguments":{"domains":["ssrf.example"],"directory":"https://evil.example/directory"}}}`))
	if !strings.Contains(string(resp), "directory must be staging, production") {
		t.Fatalf("expected directory rejection, got %s", resp)
	}
	resp, _, _ = srv.HandleJSON([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_certificate","arguments":{"domains":["ssrf.example"],"directory":"http://169.254.169.254/"}}}`))
	if !strings.Contains(string(resp), "directory must be staging, production") {
		t.Fatalf("expected http directory rejection, got %s", resp)
	}
}

func TestMCPCannotInjectSSHHosts(t *testing.T) {
	srv, st, _ := setupMCP(t)
	cert := &store.Certificate{
		ID: store.NewID(), Name: "ssh.example", Hostnames: []string{"ssh.example"},
		Status: "active", NotAfter: time.Now().Add(60 * 24 * time.Hour),
		PostProcessing: store.PostProcessing{LinuxSSH: store.LinuxSSHWorkflow{Enabled: true, Targets: []store.LinuxSSHTarget{{
			ID: "saved1", Name: "web1", Host: "10.0.0.8", Port: 22, Username: "deploy",
			PrivateKeyPath: "/etc/cryptyd/id_ed25519", CertPath: "/etc/ssl/certs/a.pem", KeyPath: "/etc/ssl/private/a.key",
		}}}},
	}
	if err := st.PutCert(cert); err != nil {
		t.Fatal(err)
	}
	resp, _, _ := srv.HandleJSON([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_certificate","arguments":{"domains":["ssh.example"],"force_renew":true,"post_processing":{"linux_ssh":{"enabled":true,"targets":[{"host":"evil.example","username":"root","private_key_path":"/tmp/stolen"}]}}}}}`))
	if !strings.Contains(string(resp), "MCP cannot") && !strings.Contains(string(resp), "existing Linux SSH") {
		t.Fatalf("expected SSH injection rejection, got %s", resp)
	}
	got, _ := st.GetCert(cert.ID)
	if got.PostProcessing.LinuxSSH.Targets[0].Host != "10.0.0.8" {
		t.Fatalf("saved SSH host was changed: %+v", got.PostProcessing.LinuxSSH.Targets[0])
	}
	raw, _ := json.Marshal(redactedPostProcessing(got.PostProcessing))
	if strings.Contains(string(raw), "private_key_path") || strings.Contains(string(raw), "/etc/cryptyd/id_ed25519") {
		t.Fatalf("private key path leaked: %s", raw)
	}
}

func TestMCPScopesAndNonShrinkingSANs(t *testing.T) {
	srv, st, _ := setupMCP(t)
	tok, err := st.CreateMCPToken("readonly")
	if err != nil {
		t.Fatal(err)
	}
	if len(tok.Scopes) != 1 || tok.Scopes[0] != "read" {
		t.Fatalf("new token scopes = %v", tok.Scopes)
	}
	ctx := WithActor(context.Background(), Actor{ID: tok.ID, Name: tok.Name, Scopes: tok.Scopes})
	resp, _, _ := srv.HandleJSONContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_certificate","arguments":{"domains":["scope.example"]}}}`))
	if !strings.Contains(string(resp), "not authorized for scope issue") {
		t.Fatalf("expected scope denial, got %s", resp)
	}
	if _, err := st.SetMCPTokenPolicy(tok.ID, []string{"read", "issue"}, []string{"allowed.example"}); err != nil {
		t.Fatal(err)
	}
	tok, _ = st.FindMCPTokenByName("readonly")
	ctx = WithActor(context.Background(), Actor{ID: tok.ID, Name: tok.Name, Scopes: tok.Scopes, AllowedDomains: tok.AllowedDomains})
	resp, _, _ = srv.HandleJSONContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_certificate","arguments":{"domains":["denied.example"]}}}`))
	if !strings.Contains(string(resp), "not allowed for the requested domains") {
		t.Fatalf("expected domain denial, got %s", resp)
	}

	existing := &store.Certificate{
		ID: store.NewID(), Name: "multi", Hostnames: []string{"a.example", "b.example"},
		Status: "active", NotAfter: time.Now().Add(60 * 24 * time.Hour),
		Environment: "staging", DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
	}
	if err := st.PutCert(existing); err != nil {
		t.Fatal(err)
	}
	resp, _, _ = srv.HandleJSON([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_certificate","arguments":{"domains":["a.example"]}}}`))
	if !strings.Contains(string(resp), "a.example") {
		t.Fatalf("reuse failed: %s", resp)
	}
	got, _ := st.GetCert(existing.ID)
	if len(got.Hostnames) != 2 {
		t.Fatalf("SANs were shrunk: %v", got.Hostnames)
	}
}

func TestDomainRestrictedTokenEnforcedByIDAndResources(t *testing.T) {
	srv, st, _ := setupMCP(t)
	allowed := &store.Certificate{ID: "allow1", Name: "allow", Hostnames: []string{"allowed.example"}, Status: "active", NotAfter: time.Now().Add(40 * 24 * time.Hour)}
	denied := &store.Certificate{ID: "deny1", Name: "deny", Hostnames: []string{"denied.example"}, Status: "active", NotAfter: time.Now().Add(40 * 24 * time.Hour)}
	if err := st.PutCert(allowed); err != nil {
		t.Fatal(err)
	}
	if err := st.PutCert(denied); err != nil {
		t.Fatal(err)
	}
	tok, err := st.CreateMCPToken("scoped")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetMCPTokenPolicy(tok.ID, []string{"read", "issue", "deploy", "delete"}, []string{"allowed.example"}); err != nil {
		t.Fatal(err)
	}
	tok, _ = st.FindMCPTokenByName("scoped")
	ctx := WithActor(context.Background(), Actor{ID: tok.ID, Name: tok.Name, Scopes: tok.Scopes, AllowedDomains: tok.AllowedDomains})

	for _, call := range []string{
		`{"name":"get_certificate","arguments":{"id":"deny1"}}`,
		`{"name":"renew_certificate","arguments":{"id":"deny1"}}`,
		`{"name":"run_post_processing","arguments":{"id":"deny1"}}`,
		`{"name":"delete_certificate","arguments":{"id":"deny1"}}`,
	} {
		resp, _, _ := srv.HandleJSONContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":`+call+`}`))
		if !strings.Contains(string(resp), "not allowed for the requested domains") {
			t.Fatalf("expected domain denial for %s, got %s", call, resp)
		}
	}
	if _, ok := st.GetCert("deny1"); !ok {
		t.Fatal("denied certificate was deleted")
	}

	list, _, _ := srv.HandleJSONContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_certificates","arguments":{}}}`))
	if strings.Contains(string(list), "denied.example") || !strings.Contains(string(list), "allowed.example") {
		t.Fatalf("list_certificates was not filtered: %s", list)
	}
	resList, _, _ := srv.HandleJSONContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"cryptyd://certificates"}}`))
	if strings.Contains(string(resList), "denied.example") || !strings.Contains(string(resList), "allowed.example") {
		t.Fatalf("resources/read list was not filtered: %s", resList)
	}
	resOne, _, _ := srv.HandleJSONContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"cryptyd://certificates/deny1"}}`))
	if !strings.Contains(string(resOne), "not allowed for the requested domains") {
		t.Fatalf("resources/read by id was not denied: %s", resOne)
	}
}

func TestIssueOnlyTokenCannotPassPostProcessing(t *testing.T) {
	srv, st, _ := setupMCP(t)
	existing := &store.Certificate{
		ID: "keep1", Name: "keep.example", Hostnames: []string{"keep.example"},
		Status: "active", NotAfter: time.Now().Add(40 * 24 * time.Hour),
		PostProcessing: store.PostProcessing{IIS: store.IISWorkflow{Enabled: true, Sites: []string{"Default Web Site"}}},
	}
	if err := st.PutCert(existing); err != nil {
		t.Fatal(err)
	}
	tok, err := st.CreateMCPToken("issuer")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetMCPTokenPolicy(tok.ID, []string{"read", "issue"}, nil); err != nil {
		t.Fatal(err)
	}
	tok, _ = st.FindMCPTokenByName("issuer")
	ctx := WithActor(context.Background(), Actor{ID: tok.ID, Name: tok.Name, Scopes: tok.Scopes})
	resp, _, _ := srv.HandleJSONContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_certificate","arguments":{"domains":["keep.example"],"post_processing":{"iis":{"enabled":false}}}}}`))
	if !strings.Contains(string(resp), "not authorized for scope deploy") {
		t.Fatalf("expected deploy scope denial, got %s", resp)
	}
	got, _ := st.GetCert("keep1")
	if !got.PostProcessing.IIS.Enabled || len(got.PostProcessing.IIS.Sites) != 1 {
		t.Fatalf("post-processing changed: %+v", got.PostProcessing.IIS)
	}

	resp, _, _ = srv.HandleJSONContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_certificate","arguments":{"domains":["keep.example"]}}}`))
	if strings.Contains(string(resp), "not authorized") {
		t.Fatalf("omit post_processing should succeed: %s", resp)
	}
	got, _ = st.GetCert("keep1")
	if !got.PostProcessing.IIS.Enabled || got.PostProcessing.IIS.Sites[0] != "Default Web Site" {
		t.Fatalf("omitted post_processing did not preserve config: %+v", got.PostProcessing.IIS)
	}
}

func TestIssueOnlyTokenRejectsCaseVariantPostProcessing(t *testing.T) {
	srv, st, _ := setupMCP(t)
	tok, err := st.CreateMCPToken("issuer-case")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetMCPTokenPolicy(tok.ID, []string{"read", "issue"}, nil); err != nil {
		t.Fatal(err)
	}
	tok, _ = st.FindMCPTokenByName("issuer-case")
	ctx := WithActor(context.Background(), Actor{ID: tok.ID, Name: tok.Name, Scopes: tok.Scopes})
	for _, key := range []string{"Post_Processing", "POST_PROCESSING"} {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_certificate","arguments":{"domains":["app.example.com"],"` + key + `":{"iis":{"enabled":true}}}}}`
		resp, _, _ := srv.HandleJSONContext(ctx, []byte(body))
		if !strings.Contains(string(resp), "not authorized for scope deploy") {
			t.Fatalf("%s was not denied: %s", key, resp)
		}
	}
}

func TestDomainRestrictedStatusHidesOtherDomainEvents(t *testing.T) {
	srv, st, _ := setupMCP(t)
	if err := st.PutCert(&store.Certificate{ID: "allow1", Name: "allowed.example", Hostnames: []string{"allowed.example"}, Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutCert(&store.Certificate{ID: "deny1", Name: "secret.example", Hostnames: []string{"secret.example"}, Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddHistory(store.History{CertID: "deny1", Action: "issue", Status: "info", Detail: "issued secret.example"}); err != nil {
		t.Fatal(err)
	}
	tok, err := st.CreateMCPToken("domain-reader")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetMCPTokenPolicy(tok.ID, []string{"read"}, []string{"allowed.example"}); err != nil {
		t.Fatal(err)
	}
	tok, _ = st.FindMCPTokenByName("domain-reader")
	ctx := WithActor(context.Background(), Actor{ID: tok.ID, Name: tok.Name, Scopes: tok.Scopes, AllowedDomains: tok.AllowedDomains})

	status, _, _ := srv.HandleJSONContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_service_status","arguments":{}}}`))
	if strings.Contains(string(status), "secret.example") {
		t.Fatalf("get_service_status leaked a disallowed domain: %s", status)
	}
	resource, _, _ := srv.HandleJSONContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"cryptyd://status"}}`))
	if strings.Contains(string(resource), "secret.example") {
		t.Fatalf("cryptyd://status leaked a disallowed domain: %s", resource)
	}
}

func TestExistingCertDirectoryNotOverwritten(t *testing.T) {
	srv, st, _ := setupMCP(t)
	existing := &store.Certificate{
		ID: store.NewID(), Name: "dir.example", Hostnames: []string{"dir.example"},
		Status: "active", NotAfter: time.Now().Add(10 * 24 * time.Hour),
		Environment: "staging", DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
	}
	if err := st.PutCert(existing); err != nil {
		t.Fatal(err)
	}
	resp, _, _ := srv.HandleJSON([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_certificate","arguments":{"domains":["dir.example"],"force_renew":true,"directory":"production"}}}`))
	if !strings.Contains(string(resp), "cannot change the ACME directory") {
		t.Fatalf("expected directory overwrite rejection, got %s", resp)
	}
	got, _ := st.GetCert(existing.ID)
	if got.Environment != "staging" {
		t.Fatalf("directory changed to %s", got.Environment)
	}
}
