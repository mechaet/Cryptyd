package actor

import (
	"strings"
	"testing"
)

func TestSanitizeActor(t *testing.T) {
	got := Sanitize("DOMAIN\\alice\n\r\t\x00bob")
	if strings.ContainsAny(got, "\n\r\t") || strings.Contains(got, "\x00") {
		t.Fatalf("control chars remained: %q", got)
	}
	if !strings.Contains(got, "DOMAIN\\alice") || !strings.Contains(got, "bob") {
		t.Fatalf("unexpected sanitized value %q", got)
	}
	long := strings.Repeat("a", 200)
	if got := Sanitize(long); len(got) != MaxLen {
		t.Fatalf("length %d", len(got))
	}
}

func TestCurrentUsernameNotEmpty(t *testing.T) {
	if CurrentUsername() == "" {
		t.Fatal("expected a username")
	}
}
