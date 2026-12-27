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

	life     sync.Mutex
	mu       sync.Mutex
	tokens   map[string]string
	server   *http.Server
	listener net.Listener
	refs     int
	starts   int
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

// Acquire records that a certificate request currently needs the built-in
// HTTP-01 listener and starts it if it is not already running. Every successful
// Acquire must be paired with Release.
func (p *Presenter) Acquire() error {
	p.life.Lock()
	defer p.life.Unlock()

	p.mu.Lock()
	p.refs++
	already := p.server != nil
	p.mu.Unlock()
	if already {
		return nil
	}
	if err := p.listen(); err != nil {
		p.mu.Lock()
		if p.refs > 0 {
			p.refs--
		}
		p.mu.Unlock()
		return err
	}
	return nil
}

// Release drops one acquisition hold and stops the listener when no remaining
// certificate request needs it.
func (p *Presenter) Release() error {
	p.life.Lock()
	defer p.life.Unlock()

	p.mu.Lock()
	if p.refs > 0 {
		p.refs--
	}
	if p.refs > 0 || p.server == nil {
		p.mu.Unlock()
		return nil
	}
	srv := p.server
	p.server = nil
	p.listener = nil
	p.tokens = map[string]string{}
	p.mu.Unlock()
	return shutdownServer(srv)
}

func (p *Presenter) Present(token, keyAuth string) error {
	if !ValidToken(token) {
		return fmt.Errorf("invalid ACME token")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.server == nil {
		return fmt.Errorf("http-01 listener is not running")
	}
	p.tokens[token] = keyAuth
	return nil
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

func (p *Presenter) listen() error {
	addr := net.JoinHostPort(p.Bind, fmt.Sprintf("%d", p.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("http-01 listen %s: %w", addr, err)
	}
	srv := &http.Server{
		Handler:           p.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	p.mu.Lock()
	p.listener = ln
	p.server = srv
	p.starts++
	p.mu.Unlock()
	go func() { _ = srv.Serve(ln) }()
	return nil
}

func (p *Presenter) Close() error {
	p.life.Lock()
	defer p.life.Unlock()

	p.mu.Lock()
	p.refs = 0
	srv := p.server
	p.server = nil
	p.listener = nil
	p.tokens = map[string]string{}
	p.mu.Unlock()
	return shutdownServer(srv)
}

func shutdownServer(srv *http.Server) error {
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

func (p *Presenter) Running() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.server != nil
}

func (p *Presenter) Starts() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.starts
}

func (p *Presenter) Holds() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.refs
}
