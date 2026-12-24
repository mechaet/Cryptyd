# Cryptyd — Grok Bot Build Prompt

Build **Cryptyd**, a Windows Let's Encrypt ACME v2 client written in Go that runs as a Windows service (`cryptyd.exe`), includes a modern desktop GUI (`cryptyd-gui.exe`) with a Light/Dark theme toggle in the top right, and packages into an NSIS Windows installer (`CryptydSetup.exe`).

## Core ACME & Compliance

- Follow all Let's Encrypt client standards: RFC 8555 ACME v2, RFC 9773 ARI (`suggestedWindow` + `replaces`), Staging/Production/custom directories, profiles, HTTP-01 (built-in listener and webroot), and Cloudflare DNS-01 (auto zone discovery, wildcard multi-TXT support, automatic cleanup).
- Support PEM/PFX export and importing into the Windows Certificate Store (`LocalMachine\My`).

## Post-Processing Workflows

Each workflow should have its own enable checkbox + **Configure** panel and be composable together on the same certificate:

1. **Local IIS website binding** (local site discovery, multi-site, IP/port, SNI/SAN auto-match).
2. **RD Web Access and Remote Desktop Gateway** (independent toggles, Connection Broker FQDN, `TSGateway` restart, temp PFX cleanup).
3. **Linux SSH deployment** for Apache2 and Nginx using a username with passwordless `sudo` and either OpenSSH PEM or native PuTTY `.ppk` (v2/v3, unencrypted or passphrase-encrypted) keys, with atomic upload, config patching, `apache2ctl configtest`/`nginx -t` validation with rollback on failure, graceful reload, and a Test SSH Connection button.

## Built-in MCP Server & Audit Logging

- Expose a Streamable HTTP MCP endpoint (`/mcp`, loopback by default with an optional dedicated bind address) plus a `cryptyd mcp` stdio bridge so agentic workflows can request, inspect, renew, and post-process certificates.
- Make `request_certificate` idempotent: if a valid certificate covering the requested domain(s) already exists, deliver it immediately without creating a duplicate ACME order; renew if expired/due; otherwise issue and deliver a new one.
- Support multiple named Bearer tokens (create, rename, enable/disable, revoke, and copy per-token client config JSON). Keep private-key PEM delivery off by default behind an explicit Settings toggle, and never expose Cloudflare, SSH, PFX, or admin secrets over MCP.
- Log all activity and order history by actor: interactive Windows username for GUI actions (`GUI: DOMAIN\username`), token name for MCP calls (`MCP: <token-name>`), and `System` for background renewals, with filtering in the Activity tab.

## Branding, Docs & Delivery

- Generate a 600×600 dark cyberpunk circuit-board logo with a glowing SSL-verified green PCB-trace "C" in the center surrounded by laser-etched web-encryption IC chips (`TLS 1.3`, `HTTPS`, `AES-256-GCM`, `X.509`, `RSA-4096`, `SHA-256`, `OCSP`, `ECDSA`, `ECDHE`, `HSTS`, `ACME`, `SHA-384`, `CHACHA20`, `P-256`), convert it to a multi-size `cryptyd.ico`, and embed it in the GUI, binaries, installer, and README.
- In `README.md`, include the logo, note that the software was built using Grok Bot and Cursor, and note that while the project is under the MIT License, copies of the original and any modifications may be distributed freely but cannot be sold or otherwise exchanged for value without permission.
- Run `go test ./...`, push cleanly to `mechaet/Cryptyd` on `main` (preserving `LICENSE`, no binaries committed), and deliver `CryptydSetup.exe` plus UI verification screenshots.
