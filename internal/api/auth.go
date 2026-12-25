package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const sessionCookie = "cryptyd_session"

type loginCode struct {
	expires time.Time
}

type session struct {
	expires time.Time
}

type authState struct {
	mu       sync.Mutex
	codes    map[string]loginCode
	sessions map[string]session
}

func newAuthState() *authState {
	return &authState{codes: map[string]loginCode{}, sessions: map[string]session{}}
}

func tokenEqual(got, want string) bool {
	if want == "" {
		return false
	}
	sumGot := sha256.Sum256([]byte(got))
	sumWant := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(sumGot[:], sumWant[:]) == 1
}

func randomID() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func (s *Server) auth() *authState {
	if s.authState == nil {
		s.authState = newAuthState()
	}
	return s.authState
}

func (s *Server) handleAuthCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	code, err := randomID()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to create login code"})
		return
	}
	st := s.auth()
	st.mu.Lock()
	st.codes[code] = loginCode{expires: time.Now().Add(2 * time.Minute)}
	st.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"code": code, "expires_in": 120})
}

func (s *Server) handleAuthExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	code := strings.TrimSpace(body.Code)
	st := s.auth()
	st.mu.Lock()
	entry, ok := st.codes[code]
	if ok {
		delete(st.codes, code)
	}
	st.mu.Unlock()
	if !ok || time.Now().After(entry.expires) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired login code"})
		return
	}
	sid, err := randomID()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to create session"})
		return
	}
	st.mu.Lock()
	st.sessions[sid] = session{expires: time.Now().Add(12 * time.Hour)}
	st.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   12 * 3600,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func mutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func (s *Server) originOK(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
			if u, err := url.Parse(ref); err == nil && u.Scheme != "" && u.Host != "" {
				origin = u.Scheme + "://" + u.Host
			}
		}
	}
	if origin == "" {
		return false
	}
	for _, allowed := range s.allowedOrigins(r) {
		if origin == allowed {
			return true
		}
	}
	return false
}

func (s *Server) allowedOrigins(r *http.Request) []string {
	port := "8447"
	if s.Store != nil {
		if p := s.Store.Settings().APIPort; p != 0 {
			port = strconv.Itoa(p)
		}
	}
	if r.Host != "" {
		if _, hostPort, err := net.SplitHostPort(r.Host); err == nil && hostPort != "" {
			port = hostPort
		}
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	out := []string{
		scheme + "://127.0.0.1:" + port,
		scheme + "://localhost:" + port,
		scheme + "://[::1]:" + port,
	}
	if r.Host != "" {
		out = append(out, scheme+"://"+r.Host)
	}
	return out
}

func (s *Server) sessionOK(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return false
	}
	st := s.auth()
	st.mu.Lock()
	defer st.mu.Unlock()
	sess, ok := st.sessions[c.Value]
	if !ok || time.Now().After(sess.expires) {
		delete(st.sessions, c.Value)
		return false
	}
	return true
}
