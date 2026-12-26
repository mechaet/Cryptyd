package main

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestRunHandsOffToSCM(t *testing.T) {
	if !useServiceDispatcher("run", true) {
		t.Fatal("run under the SCM should use the service dispatcher")
	}
	if !useServiceDispatcher("serve", true) {
		t.Fatal("serve under the SCM should use the service dispatcher")
	}
	if useServiceDispatcher("run", false) {
		t.Fatal("interactive run should stay in the foreground")
	}
}

func TestFatalDialogMessage(t *testing.T) {
	msg := fatalDialogMessage(errors.New("cannot read state.json"))
	if !strings.Contains(msg, "cannot read state.json") {
		t.Fatalf("dialog message = %q", msg)
	}
}

func TestGUIManifestRequiresAdministrator(t *testing.T) {
	raw, err := os.ReadFile("cryptyd-gui.manifest")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, `level="requireAdministrator"`) || !strings.Contains(text, `uiAccess="false"`) {
		t.Fatalf("GUI manifest missing requireAdministrator: %s", text)
	}
}
