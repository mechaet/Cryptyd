package mcp

import (
	"fmt"
	"net"
	"strings"
)

func IsLoopbackHost(host string) bool {
	host = strings.TrimSpace(strings.ToLower(host))
	return host == "" || host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func IsTailscaleCGNAT(host string) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	_, cidr, _ := net.ParseCIDR("100.64.0.0/10")
	return cidr.Contains(ip)
}

func ValidateMCPBind(bind, certPath, keyPath string) error {
	bind = strings.TrimSpace(bind)
	if bind == "" {
		return nil
	}
	host, _, err := ParseBind(bind)
	if err != nil {
		return err
	}
	if IsLoopbackHost(host) || IsTailscaleCGNAT(host) {
		return nil
	}
	if strings.TrimSpace(certPath) != "" && strings.TrimSpace(keyPath) != "" {
		return nil
	}
	return fmt.Errorf("non-loopback MCP binds require TLS certificate and key paths, unless the address is loopback or a Tailscale 100.64.0.0/10 address")
}
