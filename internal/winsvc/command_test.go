package winsvc

import (
	"strings"
	"testing"
)

func TestServiceInstallUsesServiceArgument(t *testing.T) {
	if ServiceCommand != "service" {
		t.Fatalf("service command = %q", ServiceCommand)
	}
	path := ServiceBinaryPath(`C:\Program Files\Cryptyd\cryptyd.exe`)
	if !strings.HasSuffix(path, " service") {
		t.Fatalf("service binary path = %q", path)
	}
	if strings.Contains(path, " run") {
		t.Fatalf("service binary path still uses run: %q", path)
	}
}
