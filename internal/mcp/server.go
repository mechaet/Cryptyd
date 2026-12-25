package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"cryptyd/internal/actor"
	"cryptyd/internal/config"
	"cryptyd/internal/deploy"
	"cryptyd/internal/logging"
	"cryptyd/internal/store"
	"cryptyd/internal/version"
	"cryptyd/internal/winsvc"
)

const ProtocolVersion = "2025-03-26"

// Runtime is the certificate lifecycle surface used by MCP tools.
type Runtime interface {
	Issue(ctx context.Context, certID string, renewal bool) error
	Deploy(ctx context.Context, certID string) (deploy.PipelineResult, error)
	Revoke(ctx context.Context, certID string, reason int) error
}

// Server implements MCP JSON-RPC methods for Cryptyd.
type Server struct {
	Store   *store.Store
	Log     *logging.Logger
	Runtime Runtime
	Runner  deploy.Runner
	Demo    bool

	mu       sync.Mutex
	sessions map[string]time.Time
}

func New(st *store.Store, log *logging.Logger, runtime Runtime) *Server {
	return &Server{
		Store:    st,
		Log:      log,
		Runtime:  runtime,
		sessions: map[string]time.Time{},
	}
}

func (s *Server) NewSession() string {
	id := store.NewID() + store.NewID()
	s.mu.Lock()
	s.sessions[id] = time.Now().UTC()
	s.mu.Unlock()
	return id
}

func (s *Server) HasSession(id string) bool {
	if id == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.sessions[id]
	return ok
}

func (s *Server) CloseSession(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[id]; !ok {
		return false
	}
	delete(s.sessions, id)
	return true
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func (s *Server) HandleJSON(raw []byte) (resp []byte, notification bool, err error) {
	return s.HandleJSONContext(context.Background(), raw)
}

func (s *Server) HandleJSONContext(ctx context.Context, raw []byte) (resp []byte, notification bool, err error) {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		out, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}})
		return out, false, nil
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		out, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32600, Message: "invalid request"}})
		return out, false, nil
	}
	if len(req.ID) == 0 || string(req.ID) == "null" {
		s.handleNotification(ctx, req)
		return nil, true, nil
	}
	result, rpcErr := s.handleMethod(ctx, req)
	msg := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	if rpcErr != nil {
		msg.Error = rpcErr
	} else {
		msg.Result = result
	}
	out, err := json.Marshal(msg)
	return out, false, err
}

func (s *Server) handleNotification(ctx context.Context, req rpcRequest) {
	switch req.Method {
	case "notifications/initialized", "initialized":
		s.audit(ctx, "", "client initialized")
	}
}

func (s *Server) handleMethod(ctx context.Context, req rpcRequest) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		s.audit(ctx, "", "initialize")
		return s.initialize(req.Params), nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": toolDefinitions()}, nil
	case "tools/call":
		return s.callTool(ctx, req.Params)
	case "resources/list":
		return s.listResources(ctx), nil
	case "resources/read":
		return s.readResource(ctx, req.Params)
	default:
		return nil, &rpcError{Code: -32601, Message: "method not found"}
	}
}

func (s *Server) initialize(params json.RawMessage) map[string]any {
	_ = params
	return map[string]any{
		"protocolVersion": ProtocolVersion,
		"capabilities": map[string]any{
			"tools":     map[string]any{},
			"resources": map[string]any{},
		},
		"serverInfo": map[string]any{
			"name":    "cryptyd",
			"version": version.Version,
		},
	}
}

func (s *Server) runtimeContext(ctx context.Context) context.Context {
	info := ActorFrom(ctx)
	return actor.With(ctx, actor.Info{Source: "mcp", Name: info.Name, ID: info.ID})
}

func (s *Server) audit(ctx context.Context, certID, format string, args ...any) {
	actor := ActorFrom(ctx)
	name := actor.Name
	if name == "" {
		name = "unknown"
	}
	msg := fmt.Sprintf("MCP · %s · "+format, append([]any{name}, args...)...)
	if s.Log != nil {
		s.Log.MCP(actor.Name, actor.ID, certID, "info", "%s", msg)
	}
	if s.Store != nil {
		_ = s.Store.AddHistory(store.History{
			CertID: certID, Action: "mcp", Status: "info", Detail: msg,
			Source: "mcp", Actor: actor.Name, ActorID: actor.ID,
		})
	}
}

func (s *Server) auditAuthFailure() {
	msg := "MCP · authentication failed"
	if s.Log != nil {
		s.Log.MCP("", "", "", "warn", "%s", msg)
	}
	if s.Store != nil {
		_ = s.Store.AddHistory(store.History{
			Action: "mcp", Status: "failed", Detail: msg, Source: "mcp",
		})
	}
}

func (s *Server) serviceStatus(ctx context.Context) map[string]any {
	certs := s.Store.ListCerts()
	actor := ActorFrom(ctx)
	restricted := len(actor.AllowedDomains) > 0
	active, expiring, failed, total := 0, 0, 0, 0
	now := time.Now()
	for _, c := range certs {
		if restricted && !s.certAllowed(ctx, c) {
			continue
		}
		total++
		switch c.Status {
		case "failed":
			failed++
		case "active":
			active++
			if !c.NotAfter.IsZero() && c.NotAfter.Sub(now) < 21*24*time.Hour {
				expiring++
			}
		}
	}
	cfg := s.Store.Settings()
	events := []map[string]any{}
	if !restricted {
		history := s.Store.History()
		recent := history
		if len(recent) > 12 {
			recent = recent[len(recent)-12:]
		}
		events = make([]map[string]any, 0, len(recent))
		for i := len(recent) - 1; i >= 0; i-- {
			h := recent[i]
			events = append(events, map[string]any{
				"time":     h.Time,
				"cert_id":  h.CertID,
				"action":   h.Action,
				"status":   h.Status,
				"detail":   h.Detail,
				"source":   h.Source,
				"actor":    h.Actor,
				"actor_id": h.ActorID,
			})
		}
	}
	endpoint := EndpointURL(cfg)
	return map[string]any{
		"name":                       version.Name,
		"version":                    version.Version,
		"service":                    winsvc.Status(),
		"environment":                cfg.Environment,
		"directory":                  config.DirectoryURL(cfg),
		"active":                     active,
		"expiring_soon":              expiring,
		"failed":                     failed,
		"total":                      total,
		"mcp_enabled":                cfg.MCPEnabled,
		"mcp_endpoint":               endpoint,
		"mcp_bind":                   cfg.MCPBind,
		"allow_private_key_delivery": cfg.MCPAllowPrivateKeyDelivery,
		"recent_events":              events,
	}
}

func EndpointURL(cfg config.Settings) string {
	if strings.TrimSpace(cfg.MCPBind) != "" {
		host, port, err := ParseBind(cfg.MCPBind)
		if err == nil {
			if host == "" || host == "0.0.0.0" || host == "::" {
				host = "127.0.0.1"
			}
			return fmt.Sprintf("http://%s:%d/mcp", host, port)
		}
	}
	bind := cfg.APIBind
	if bind == "" {
		bind = "127.0.0.1"
	}
	port := cfg.APIPort
	if port == 0 {
		port = 8447
	}
	return fmt.Sprintf("http://%s:%d/mcp", bind, port)
}

func ParseBind(raw string) (string, int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, fmt.Errorf("empty bind address")
	}
	host, portStr, err := splitHostPort(raw)
	if err != nil {
		return "", 0, err
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid MCP bind port")
	}
	return host, port, nil
}

func splitHostPort(raw string) (string, string, error) {
	if strings.HasPrefix(raw, "[") {
		end := strings.LastIndex(raw, "]")
		if end < 0 {
			return "", "", fmt.Errorf("invalid bind address")
		}
		host := raw[1:end]
		rest := raw[end+1:]
		if !strings.HasPrefix(rest, ":") {
			return "", "", fmt.Errorf("MCP bind must include a port")
		}
		return host, rest[1:], nil
	}
	if strings.Count(raw, ":") == 1 {
		parts := strings.SplitN(raw, ":", 2)
		return parts[0], parts[1], nil
	}
	if !strings.Contains(raw, ":") {
		return "", "", fmt.Errorf("MCP bind must be host:port")
	}
	return "", "", fmt.Errorf("invalid bind address")
}
