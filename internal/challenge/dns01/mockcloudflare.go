package dns01

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
)

type MockCloudflare struct {
	Server  *httptest.Server
	Token   string
	mu      sync.Mutex
	zones   []Zone
	records map[string][]Record
	nextID  int
	Created []Record
	Deleted []string
}

func NewMockCloudflare(token string, zones []Zone) *MockCloudflare {
	m := &MockCloudflare{
		Token:   token,
		zones:   zones,
		records: map[string][]Record{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/zones", m.handleZones)
	mux.HandleFunc("/zones/", m.handleZone)
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+m.Token {
			writeCF(w, false, nil, "invalid token")
			return
		}
		mux.ServeHTTP(w, r)
	}))
	return m
}

func (m *MockCloudflare) Close() { m.Server.Close() }

func (m *MockCloudflare) URL() string { return m.Server.URL }

func (m *MockCloudflare) LookupTXT(name string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, recs := range m.records {
		for _, rec := range recs {
			if strings.EqualFold(strings.TrimSuffix(rec.Name, "."), strings.TrimSuffix(name, ".")) && rec.Type == "TXT" {
				out = append(out, rec.Content)
			}
		}
	}
	return out, nil
}

func (m *MockCloudflare) RecordCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, recs := range m.records {
		n += len(recs)
	}
	return n
}

func (m *MockCloudflare) handleZones(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Zone
	for _, z := range m.zones {
		if name == "" || strings.EqualFold(z.Name, name) {
			out = append(out, z)
		}
	}
	writeCF(w, true, out, "")
}

func (m *MockCloudflare) handleZone(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/zones/")
	parts := strings.Split(path, "/")
	if len(parts) < 2 || parts[1] != "dns_records" {
		writeCF(w, false, nil, "not found")
		return
	}
	zoneID := parts[0]
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		recs := append([]Record{}, m.records[zoneID]...)
		m.mu.Unlock()
		name := r.URL.Query().Get("name")
		if name != "" {
			filtered := recs[:0]
			for _, rec := range recs {
				if strings.EqualFold(rec.Name, name) {
					filtered = append(filtered, rec)
				}
			}
			recs = filtered
		}
		writeCF(w, true, recs, "")
	case http.MethodPost:
		var rec Record
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			writeCF(w, false, nil, err.Error())
			return
		}
		m.mu.Lock()
		m.nextID++
		rec.ID = fmt.Sprintf("rec-%d", m.nextID)
		m.records[zoneID] = append(m.records[zoneID], rec)
		m.Created = append(m.Created, rec)
		m.mu.Unlock()
		writeCF(w, true, rec, "")
	case http.MethodDelete:
		if len(parts) < 3 {
			writeCF(w, false, nil, "missing record id")
			return
		}
		id := parts[2]
		m.mu.Lock()
		recs := m.records[zoneID]
		kept := recs[:0]
		for _, rec := range recs {
			if rec.ID != id {
				kept = append(kept, rec)
			}
		}
		m.records[zoneID] = kept
		m.Deleted = append(m.Deleted, id)
		m.mu.Unlock()
		writeCF(w, true, map[string]string{"id": id}, "")
	default:
		writeCF(w, false, nil, "method not allowed")
	}
}

func writeCF(w http.ResponseWriter, success bool, result any, errMsg string) {
	w.Header().Set("Content-Type", "application/json")
	payload := map[string]any{"success": success, "result": result, "errors": []any{}}
	if !success {
		payload["errors"] = []map[string]any{{"code": 1000, "message": errMsg}}
	}
	_ = json.NewEncoder(w).Encode(payload)
}

type MockResolver struct {
	CF *MockCloudflare
}

func (m MockResolver) LookupTXT(ctx interface{ Done() <-chan struct{} }, name string) ([]string, error) {
	return m.CF.LookupTXT(name)
}
