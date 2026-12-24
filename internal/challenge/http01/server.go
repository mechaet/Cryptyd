package http01

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

var tokenRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

type Presenter struct {
	Bind string
	Port int

	mu       sync.Mutex
	tokens   map[string]string
	server   *http.Server
	listener net.Listener
}

func New(bind string, port int) *Presenter {
	if bind == "" {
		bind = "0.0.0.0"
	}
	if port == 0 {
		port = 80
	}
	return &Presenter{Bind: bind, Port: port, tokens: map[string]string{}}
}

func ValidToken(token string) bool {
	if token == "" || strings.Contains(token, "..") || strings.ContainsAny(token, `/\`) {
		return false
	}
	return tokenRE.MatchString(token)
}

func (p *Presenter) Present(token, keyAuth string) error {
	if !ValidToken(token) {
		return fmt.Errorf("invalid ACME token")
	}
	p.mu.Lock()
	p.tokens[token] = keyAuth
	p.mu.Unlock()
	return p.ensureServer()
}

func (p *Presenter) Cleanup(token string) {
	p.mu.Lock()
	delete(p.tokens, token)
	p.mu.Unlock()
}

func (p *Presenter) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/acme-challenge/", p.serveChallenge)
	return mux
}

func (p *Presenter) serveChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	if !ValidToken(token) {
		http.NotFound(w, r)
		return
	}
	p.mu.Lock()
	keyAuth, ok := p.tokens[token]
	p.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(keyAuth))
	}
}

func (p *Presenter) ensureServer() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.server != nil {
		return nil
	}
	addr := net.JoinHostPort(p.Bind, fmt.Sprintf("%d", p.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("http-01 listen %s: %w", addr, err)
	}
	p.listener = ln
	p.server = &http.Server{
		Handler:           p.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = p.server.Serve(ln) }()
	return nil
}

func (p *Presenter) Close() error {
	p.mu.Lock()
	srv := p.server
	p.server = nil
	p.listener = nil
	p.mu.Unlock()
	if srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return srv.Shutdown(ctx)
}

func (p *Presenter) Addr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.listener == nil {
		return ""
	}
	return p.listener.Addr().String()
}
