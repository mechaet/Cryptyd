package http01

import (
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestValidTokenRejectsTraversal(t *testing.T) {
	if ValidToken("../etc/passwd") || ValidToken("abc/def") || ValidToken("") {
		t.Fatal("expected invalid tokens to be rejected")
	}
	if !ValidToken("abc_DEF-123") {
		t.Fatal("expected valid token")
	}
}

func TestPresenterIdleUntilAcquire(t *testing.T) {
	p := New("127.0.0.1", 18080)
	defer p.Close()
	if p.Running() || p.Addr() != "" || p.Starts() != 0 {
		t.Fatalf("listener started before acquire: running=%v addr=%q starts=%d", p.Running(), p.Addr(), p.Starts())
	}
	if err := p.Present("tok_en-1", "tok_en-1.thumb"); err == nil {
		t.Fatal("present should fail while the listener is stopped")
	}
	conn, err := net.DialTimeout("tcp", "127.0.0.1:18080", 200*time.Millisecond)
	if err == nil {
		conn.Close()
		t.Fatal("idle presenter accepted a TCP connection")
	}
}

func TestHTTP01ServesKeyAuthorization(t *testing.T) {
	p := New("127.0.0.1", 18080)
	defer p.Close()
	if err := p.Acquire(); err != nil {
		t.Fatal(err)
	}
	if err := p.Present("tok_en-1", "tok_en-1.thumb"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get("http://127.0.0.1:18080/.well-known/acme-challenge/tok_en-1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "tok_en-1.thumb" {
		t.Fatalf("unexpected response %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Content-Type") != "text/plain" {
		t.Fatalf("content type %s", resp.Header.Get("Content-Type"))
	}
	resp2, err := http.Get("http://127.0.0.1:18080/.well-known/acme-challenge/../tok_en-1")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode == 200 {
		t.Fatal("path traversal should not succeed")
	}
	if err := p.Release(); err != nil {
		t.Fatal(err)
	}
	if p.Running() {
		t.Fatal("listener still running after release")
	}
}

func TestReleaseStopsListenerAfterLastHold(t *testing.T) {
	p := New("127.0.0.1", 18082)
	defer p.Close()
	if err := p.Acquire(); err != nil {
		t.Fatal(err)
	}
	if err := p.Acquire(); err != nil {
		t.Fatal(err)
	}
	if !p.Running() || p.Holds() != 2 || p.Starts() != 1 {
		t.Fatalf("expected one shared listener, running=%v holds=%d starts=%d", p.Running(), p.Holds(), p.Starts())
	}
	if err := p.Release(); err != nil {
		t.Fatal(err)
	}
	if !p.Running() || p.Holds() != 1 {
		t.Fatal("listener stopped while another acquisition still held it")
	}
	if err := p.Release(); err != nil {
		t.Fatal(err)
	}
	if p.Running() || p.Holds() != 0 {
		t.Fatal("listener still running after last release")
	}
	conn, err := net.DialTimeout("tcp", "127.0.0.1:18082", 200*time.Millisecond)
	if err == nil {
		conn.Close()
		t.Fatal("released listener still accepted a TCP connection")
	}
}

func TestAcquireListenFailureDoesNotLeakHold(t *testing.T) {
	blocker, err := net.Listen("tcp", "127.0.0.1:18083")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	p := New("127.0.0.1", 18083)
	defer p.Close()
	if err := p.Acquire(); err == nil {
		t.Fatal("expected listen failure")
	}
	if p.Running() || p.Holds() != 0 {
		t.Fatalf("failed acquire leaked state running=%v holds=%d", p.Running(), p.Holds())
	}
}
