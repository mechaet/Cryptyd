package mcp

import (
	"crypto/sha256"
	"crypto/subtle"
	"strings"
)

// TokenEqual compares bearer tokens in constant time.
func TokenEqual(got, want string) bool {
	if want == "" {
		return false
	}
	sumGot := sha256.Sum256([]byte(got))
	sumWant := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(sumGot[:], sumWant[:]) == 1
}

func bearerToken(header string) string {
	header = strings.TrimSpace(header)
	if len(header) < 8 {
		return ""
	}
	if !strings.EqualFold(header[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(header[7:])
}
