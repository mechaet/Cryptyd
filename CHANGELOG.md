# Changelog

All notable changes to Cryptyd are documented in this file.

## [0.8.0] - 2026-12-25

**v0.8 is a first-pass security audit remediation release.**

This release addresses the Cryptyd 0.7 security audit. It is the first remediation pass for those findings and smaller items. It is not a claim that every residual risk has been closed.

### Security

- PowerShell deployment data is passed as JSON, and all five PowerShell single-quote characters are escaped.
- IIS bind IPs and site names are validated before deployment scripts are built.
- MCP can select only administrator-saved Linux SSH targets and no longer returns private key paths.
- UNC SSH private key paths are rejected before the key file is read.
- MCP ACME directories are limited to `staging`, `production`, or the administrator's configured `https://` custom directory. Existing certificate directories and SAN lists are not overwritten or shrunk.
- Linux SSH uploads use `umask 077`, `mktemp`, and `trap` cleanup.
- SSH deployment requires a pinned host-key fingerprint or a `known_hosts` file.
- MCP tokens now have scopes (`read`, `issue`, `deploy`, `delete`) and optional allowed domains. New tokens default to `read`.
- Non-loopback dedicated MCP binds require TLS unless the address is loopback or Tailscale `100.64.0.0/10`.
- GUI login uses a one-time code exchanged for an `HttpOnly`, `SameSite=Strict` session cookie. Normal API endpoints no longer accept `?token=`.
- Management API tokens are compared in constant time.
- GUI and `cryptyd mcp` stdio access local state read-only.
- Windows data and export directories apply restrictive ACLs and fail if those ACLs cannot be set.
- The Go toolchain was upgraded to 1.26.12 and `golang.org/x/crypto` to v0.62.0. `govulncheck ./...` reported 0 vulnerabilities.

## [0.7.0]

- Built-in MCP server with Streamable HTTP and stdio bridge.
- Named MCP Bearer tokens and per-token Activity logging.
- GUI username activity attribution.
