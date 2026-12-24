package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMCPTokenLifecycleAndLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	legacy := "legacy-mcp-secret-value"
	state := map[string]any{
		"settings":       map[string]any{"apiPort": 8447, "environment": "staging"},
		"apiToken":       "api-token",
		"mcpToken":       legacy,
		"mcpInitialized": true,
	}
	raw, _ := json.Marshal(state)
	if err := os.WriteFile(filepath.Join(dir, "state.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	tokens := st.ListMCPTokens()
	if len(tokens) != 1 || tokens[0].Name != "Default" || !tokens[0].Enabled || tokens[0].Token != legacy {
		t.Fatalf("legacy token was not migrated: %+v", tokens)
	}

	created, err := st.CreateMCPToken("cursor-agent")
	if err != nil {
		t.Fatal(err)
	}
	if created.Name != "cursor-agent" || created.Token == "" || !created.Enabled {
		t.Fatalf("create failed: %+v", created)
	}
	if _, err := st.CreateMCPToken("cursor-agent"); err == nil {
		t.Fatal("duplicate names should be rejected")
	}
	renamed, err := st.RenameMCPToken(created.ID, "ci-deployer")
	if err != nil || renamed.Name != "ci-deployer" {
		t.Fatalf("rename failed: %+v %v", renamed, err)
	}
	disabled, err := st.SetMCPTokenEnabled(created.ID, false)
	if err != nil || disabled.Enabled {
		t.Fatalf("disable failed: %+v %v", disabled, err)
	}
	if _, ok := st.AuthenticateMCP(created.Token); ok {
		t.Fatal("disabled token should not authenticate")
	}
	if _, err := st.SetMCPTokenEnabled(created.ID, true); err != nil {
		t.Fatal(err)
	}
	got, ok := st.AuthenticateMCP(created.Token)
	if !ok || got.Name != "ci-deployer" {
		t.Fatalf("re-enabled token should authenticate: %+v %v", got, ok)
	}
	if got.LastUsedAt.IsZero() {
		t.Fatal("last_used_at was not recorded")
	}
	time.Sleep(5 * time.Millisecond)
	again, ok := st.AuthenticateMCP(created.Token)
	if !ok || !again.LastUsedAt.After(got.LastUsedAt) {
		t.Fatalf("last_used_at should advance: %v then %v", got.LastUsedAt, again.LastUsedAt)
	}
	if err := st.DeleteMCPToken(created.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.AuthenticateMCP(created.Token); ok {
		t.Fatal("deleted token should not authenticate")
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	left := reopened.ListMCPTokens()
	if len(left) != 1 || left[0].Name != "Default" || left[0].Token != legacy {
		t.Fatalf("tokens not persisted: %+v", left)
	}
	disk, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(disk), created.Token) {
		t.Fatal("deleted token secret remained on disk")
	}
}
