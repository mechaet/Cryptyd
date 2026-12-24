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

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func TestPostProcessingAPIRoundTripAndDiscovery(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	log := logging.New()
	eng := engine.New(st, log)
	srv := &Server{Engine: eng, Store: st, Log: log, Demo: true}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	token := st.APIToken()
	body := map[string]any{
		"name":         "www.example.com",
		"hostnamesRaw": "www.example.com, example.com",
		"challenge":    "http-01",
		"installStore": true,
		"postProcessing": map[string]any{
			"iis": map[string]any{
				"enabled": true, "sites": []string{"Default Web Site"},
				"bindIp": "*", "port": 443, "hostnameMode": "auto",
				"requireSni": true, "createBinding": true, "store": "My",
			},
			"rds": map[string]any{
				"enabled": true, "rdGateway": true, "rdWebAccess": true,
				"connectionBroker": "rds.example.com", "restartTsgateway": true,
			},
			"linuxSsh": map[string]any{
				"enabled": true,
				"targets": []map[string]any{{
					"host": "linux.example.com", "username": "deploy", "webServer": "apache2",
					"privateKeyInline": "SUPER-SECRET-KEY", "passphrase": "secret-pass",
					"certPath": "/etc/ssl/certs/example-fullchain.pem",
					"keyPath":  "/etc/ssl/private/example-privkey.pem",
				}},
			},
		},
	}
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/certificates", bytes.NewReader(raw))
	req.Header.Set("X-Cryptyd-Token", token)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create status %d", res.StatusCode)
	}
	var created store.Certificate
	if err := json.NewDecoder(res.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || !created.PostProcessing.IIS.Enabled || !created.PostProcessing.RDS.Enabled {
		t.Fatalf("created cert missing post-processing: %+v", created.PostProcessing)
	}

	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/certificates/"+created.ID, nil)
	req.Header.Set("X-Cryptyd-Token", token)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var got map[string]any
	if err := json.NewDecoder(res.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	pp, _ := got["postProcessing"].(map[string]any)
	iis, _ := pp["iis"].(map[string]any)
	rds, _ := pp["rds"].(map[string]any)
	if iis["enabled"] != true || rds["connectionBroker"] != "rds.example.com" {
		t.Fatalf("round trip mismatch: %+v", pp)
	}
	linux, _ := pp["linuxSsh"].(map[string]any)
	targets, _ := linux["targets"].([]any)
	if linux["enabled"] != true || len(targets) != 1 {
		t.Fatalf("linux ssh config missing: %+v", linux)
	}
	target, _ := targets[0].(map[string]any)
	if target["privateKeyInline"] != "********" || target["passphrase"] != "********" {
		t.Fatalf("linux ssh secrets were not masked: %+v", target)
	}
	if strings.Contains(string(mustJSON(got)), "SUPER-SECRET-KEY") {
		t.Fatal("API GET leaked the inline SSH private key")
	}

	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/discovery/iis-sites", nil)
	req.Header.Set("X-Cryptyd-Token", token)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var discovery map[string]any
	if err := json.NewDecoder(res.Body).Decode(&discovery); err != nil {
		t.Fatal(err)
	}
	sites, _ := discovery["sites"].([]any)
	if discovery["available"] != true || len(sites) == 0 {
		t.Fatalf("demo discovery should return sites: %+v", discovery)
	}

	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/certificates/"+created.ID+"/deploy", nil)
	req.Header.Set("X-Cryptyd-Token", token)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("deploy before issuance should fail, got %d", res.StatusCode)
	}
}
