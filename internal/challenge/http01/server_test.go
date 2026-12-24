package http01

import (
	"io"
	"net/http"
	"testing"
)

func TestValidTokenRejectsTraversal(t *testing.T) {
	if ValidToken("../etc/passwd") || ValidToken("abc/def") || ValidToken("") {
		t.Fatal("expected invalid tokens to be rejected")
	}
	if !ValidToken("abc_DEF-123") {
		t.Fatal("expected valid token")
	}
}

func TestHTTP01ServesKeyAuthorization(t *testing.T) {
	p := New("127.0.0.1", 18080)
	defer p.Close()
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
}
