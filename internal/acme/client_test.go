package acme

import (
	"context"
	"testing"

	"certpilot/internal/crypto"
)

func TestDirectoryDiscoveryAndAccount(t *testing.T) {
	mock, err := NewMockServer()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()

	key, err := crypto.GenerateKey(crypto.AlgECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(mock.DirectoryURL(), key)
	dir, err := client.Directory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if dir.NewOrder == "" || dir.RenewalInfo == "" {
		t.Fatalf("directory missing endpoints: %+v", dir)
	}
	if dir.Meta.TermsOfService == "" {
		t.Fatal("expected terms of service URL")
	}
	if _, ok := dir.Meta.Profiles["classic"]; !ok {
		t.Fatal("expected classic profile")
	}
	acc, err := client.EnsureAccount(context.Background(), "admin@example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if acc.Status != "valid" {
		t.Fatalf("account status %s", acc.Status)
	}
	if client.KID == "" {
		t.Fatal("expected account KID")
	}
	acc2, err := client.EnsureAccount(context.Background(), "admin@example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if acc2.Status != "valid" {
		t.Fatal("expected existing account reuse")
	}
	if len(mock.accounts) != 1 {
		t.Fatalf("expected a single persistent account, got %d", len(mock.accounts))
	}
}

func TestBadNonceRetry(t *testing.T) {
	mock, err := NewMockServer()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	key, _ := crypto.GenerateKey(crypto.AlgECDSAP256)
	client := NewClient(mock.DirectoryURL(), key)
	if _, err := client.Directory(context.Background()); err != nil {
		t.Fatal(err)
	}
	mock.InjectBadNonceOnce()
	if _, err := client.EnsureAccount(context.Background(), "", true); err != nil {
		t.Fatalf("expected automatic badNonce retry, got %v", err)
	}
}

func TestTOSRequired(t *testing.T) {
	mock, err := NewMockServer()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	key, _ := crypto.GenerateKey(crypto.AlgECDSAP256)
	client := NewClient(mock.DirectoryURL(), key)
	if _, err := client.EnsureAccount(context.Background(), "", false); err == nil {
		t.Fatal("expected TOS rejection")
	}
}
