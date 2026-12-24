package logging

import (
	"fmt"
	"sync"
	"time"
)

type Entry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Message string    `json:"message"`
	CertID  string    `json:"certId,omitempty"`
	Source  string    `json:"source,omitempty"`
	Actor   string    `json:"actor,omitempty"`
	ActorID string    `json:"actorId,omitempty"`
}

type Logger struct {
	mu      sync.Mutex
	entries []Entry
	limit   int
	subs    []chan Entry
}

func New() *Logger {
	return &Logger{limit: 2000}
}

func (l *Logger) log(level, certID, format string, args ...any) {
	l.logEntry(Entry{Time: time.Now().UTC(), Level: level, Message: fmt.Sprintf(format, args...), CertID: certID})
}

func (l *Logger) logEntry(e Entry) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	l.mu.Lock()
	l.entries = append(l.entries, e)
	if len(l.entries) > l.limit {
		l.entries = l.entries[len(l.entries)-l.limit:]
	}
	subs := append([]chan Entry{}, l.subs...)
	l.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- e:
		default:
		}
	}
}

func (l *Logger) Info(format string, args ...any)  { l.log("info", "", format, args...) }
func (l *Logger) Warn(format string, args ...any)  { l.log("warn", "", format, args...) }
func (l *Logger) Error(format string, args ...any) { l.log("error", "", format, args...) }
func (l *Logger) Cert(certID, level, format string, args ...any) {
	l.log(level, certID, format, args...)
}

func (l *Logger) MCP(actor, actorID, certID, level, format string, args ...any) {
	l.Actor("mcp", actor, actorID, certID, level, format, args...)
}

func (l *Logger) Actor(source, actor, actorID, certID, level, format string, args ...any) {
	l.logEntry(Entry{
		Time:    time.Now().UTC(),
		Level:   level,
		Message: fmt.Sprintf(format, args...),
		CertID:  certID,
		Source:  source,
		Actor:   actor,
		ActorID: actorID,
	})
}

func (l *Logger) Entries(level, query string) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Entry, 0, len(l.entries))
	for _, e := range l.entries {
		if level != "" && level != "all" && e.Level != level {
			continue
		}
		if query != "" && !containsFold(e.Message, query) && !containsFold(e.CertID, query) && !containsFold(e.Actor, query) && !containsFold(e.Source, query) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func (l *Logger) Subscribe() chan Entry {
	ch := make(chan Entry, 32)
	l.mu.Lock()
	l.subs = append(l.subs, ch)
	l.mu.Unlock()
	return ch
}

func containsFold(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && (s == sub || len(s) > 0 && (containsASCIIFold(s, sub))))
}

func containsASCIIFold(s, sub string) bool {
	ls, lsub := toLower(s), toLower(sub)
	return len(lsub) == 0 || (len(ls) >= len(lsub) && (indexOf(ls, lsub) >= 0))
}

func toLower(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		b[i] = c
	}
	return string(b)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
