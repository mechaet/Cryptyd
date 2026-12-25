package mcp

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

const maxBody = 1 << 20

// HTTPHandler serves Streamable HTTP MCP on /mcp.
func (s *Server) HTTPHandler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.authenticate(r)
	if !ok {
		s.auditAuthFailure()
		w.Header().Set("WWW-Authenticate", `Bearer realm="cryptyd-mcp"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r = r.WithContext(WithActor(r.Context(), actor))
	if s.Store != nil && !s.Store.Settings().MCPEnabled {
		http.Error(w, "MCP server is disabled", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodPost:
		s.handlePOST(w, r)
	case http.MethodDelete:
		s.handleDELETE(w, r)
	case http.MethodGet:
		s.handleGET(w, r)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) authenticate(r *http.Request) (Actor, bool) {
	if s.Store == nil {
		return Actor{}, false
	}
	tok, ok := s.Store.AuthenticateMCP(bearerToken(r.Header.Get("Authorization")))
	if !ok {
		return Actor{}, false
	}
	return Actor{ID: tok.ID, Name: tok.Name, Scopes: tok.Scopes, AllowedDomains: tok.AllowedDomains}, true
}

func (s *Server) handlePOST(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}
	if len(body) > maxBody {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	sessionID := r.Header.Get("Mcp-Session-Id")
	var peek struct {
		Method string `json:"method"`
	}
	_ = json.Unmarshal(body, &peek)
	if peek.Method != "initialize" && sessionID != "" && !s.HasSession(sessionID) {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	resp, notification, err := s.HandleJSONContext(r.Context(), body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if peek.Method == "initialize" {
		sessionID = s.NewSession()
	}
	if sessionID != "" {
		w.Header().Set("Mcp-Session-Id", sessionID)
	}
	if notification {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(resp)
}

func (s *Server) handleDELETE(w http.ResponseWriter, r *http.Request) {
	sessionID := r.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		http.Error(w, "Mcp-Session-Id required", http.StatusBadRequest)
		return
	}
	if !s.CloseSession(sessionID) {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGET(w http.ResponseWriter, r *http.Request) {
	sessionID := r.Header.Get("Mcp-Session-Id")
	if sessionID != "" && !s.HasSession(sessionID) {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	accept := r.Header.Get("Accept")
	if accept != "" && !strings.Contains(accept, "text/event-stream") && !strings.Contains(accept, "*/*") {
		http.Error(w, "Accept must include text/event-stream", http.StatusNotAcceptable)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	if sessionID != "" {
		w.Header().Set("Mcp-Session-Id", sessionID)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(": cryptyd mcp stream\n\n"))
	flusher.Flush()
	<-r.Context().Done()
}
