package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ProxyStdio reads newline-delimited JSON-RPC from in and writes responses to out
// by forwarding each message to the Cryptyd Streamable HTTP MCP endpoint.
func ProxyStdio(in io.Reader, out io.Writer, endpoint, token string) error {
	if endpoint == "" {
		return fmt.Errorf("MCP endpoint is required")
	}
	if token == "" {
		return fmt.Errorf("MCP token is required")
	}
	client := &http.Client{Timeout: 10 * time.Minute}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), maxBody)
	sessionID := ""
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(line))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		if sid := res.Header.Get("Mcp-Session-Id"); sid != "" {
			sessionID = sid
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode == http.StatusUnauthorized {
			return fmt.Errorf("MCP unauthorized")
		}
		if res.StatusCode == http.StatusAccepted {
			continue
		}
		if res.StatusCode >= 300 {
			return fmt.Errorf("MCP HTTP %d: %s", res.StatusCode, strings.TrimSpace(string(body)))
		}
		if len(bytes.TrimSpace(body)) == 0 {
			continue
		}
		if _, err := out.Write(append(bytes.TrimSpace(body), '\n')); err != nil {
			return err
		}
	}
	if sessionID != "" {
		req, err := http.NewRequest(http.MethodDelete, endpoint, nil)
		if err == nil {
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Mcp-Session-Id", sessionID)
			if res, err := client.Do(req); err == nil {
				res.Body.Close()
			}
		}
	}
	return scanner.Err()
}

// ServeStdio handles newline-delimited JSON-RPC locally without HTTP.
func (s *Server) ServeStdio(in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), maxBody)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		ctx := context.Background()
		if tok, ok := s.Store.FirstEnabledMCPToken(); ok {
			ctx = WithActor(ctx, Actor{ID: tok.ID, Name: tok.Name})
		}
		resp, notification, err := s.HandleJSONContext(ctx, line)
		if err != nil {
			return err
		}
		if notification {
			continue
		}
		if _, err := out.Write(append(resp, '\n')); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func ClientConfigHTTP(endpoint, token string) string {
	cfg := map[string]any{
		"mcpServers": map[string]any{
			"cryptyd": map[string]any{
				"url": endpoint,
				"headers": map[string]string{
					"Authorization": "Bearer " + token,
				},
			},
		},
	}
	raw, _ := json.MarshalIndent(cfg, "", "  ")
	return string(raw)
}

func ClientConfigStdio() string {
	return ClientConfigStdioNamed("")
}

func ClientConfigStdioNamed(tokenName string) string {
	args := []string{"mcp"}
	if strings.TrimSpace(tokenName) != "" {
		args = append(args, "--token-name", tokenName)
	}
	cfg := map[string]any{
		"mcpServers": map[string]any{
			"cryptyd": map[string]any{
				"command": "cryptyd",
				"args":    args,
			},
		},
	}
	raw, _ := json.MarshalIndent(cfg, "", "  ")
	return string(raw)
}
