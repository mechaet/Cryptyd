# Changelog

All notable changes to Cryptyd are documented in this file.

## [0.8.4] - 2026-12-27

**v0.8.4 starts the built-in HTTP-01 listener only while a standalone certificate request is in progress.**

- The HTTP-01 listener is not started at service or application startup and does not remain bound while Cryptyd is idle.
- DNS-01 and HTTP-01 webroot requests leave the built-in listener stopped.
- Standalone HTTP-01 issuance starts the listener for the active request and shuts it down when that request succeeds, fails, errors, or is cancelled.
- Concurrent standalone HTTP-01 requests share one listener; it stays up until the last request finishes.

## [0.8.3] - 2026-12-26

**v0.8.3 fixes silent Windows service and GUI startup failures.**

- The Windows service is registered with the `service` argument so it connects to the Service Control Manager.
- `cryptyd run` now hands off to the service dispatcher when started by the SCM, so machines previously registered with `run` recover after upgrade.
- The installer stops, re-registers, and starts the service on upgrade.
- `cryptyd-gui.exe` requests Administrator elevation and shows a Windows error dialog if startup fails.

## [0.8.2] - 2026-12-25

**v0.8.2 is a follow-up security hardening release.**

### Security

- Case-insensitive JSON `Post_Processing` deploy-scope bypass fixed. Authorization now decodes tool arguments with the same typed structs as the handlers.
- `get_service_status` and `cryptyd://status` no longer leak other domains' audit events to domain-restricted MCP tokens. Certificate counts are scoped to certificates allowed for that token.
- Windows data directory owner verification now requires `S-1-5-18` (SYSTEM) or `S-1-5-32-544` (Administrators) and fails startup otherwise.

### Upgrade & security notes

- Exported keys (`privkey.pem`, `cert.pfx`, and the PFX password file) are restricted to `SYSTEM` and `Administrators`. Services running under other Windows accounts will not have read access to exported keys in custom export folders.
- Unpinned Linux SSH targets will not deploy until a host-key fingerprint is pinned or `known_hosts` is configured.
- The local management API admin token can configure post-processing hooks and should be treated as equivalent to `SYSTEM`.

## [0.8.1] - 2026-12-25

**v0.8.1 is a second-pass security audit remediation release.**

This release addresses the Cryptyd v0.8 security re-audit. Existing migrated MCP tokens keep full access (`read`, `issue`, `deploy`, and `delete`). Administrators should review token scopes after upgrading.

### Security

- Custom export directories keep their existing permissions. Cryptyd restricts only the sensitive exported files (`privkey.pem`, `cert.pfx`, and the PFX password file).
- Domain-restricted MCP tokens are enforced when certificates are addressed by `id`, including `get_certificate`, `renew_certificate`, `run_post_processing`, `delete_certificate`, `list_certificates`, and `resources/read`.
- Saving general settings preserves the configured MCP TLS certificate and key paths.
- Editing a Linux SSH target's host, port, or username keeps newly entered key, passphrase, and fingerprint values, and does not inherit the previous stored secrets.
- Windows ACL restriction uses the universal SIDs `*S-1-5-18` and `*S-1-5-32-544`.
- The unused Linux SSH "Skip host key verification" option was removed. Deployment requires a pinned fingerprint or `known_hosts` entry.
- MCP `request_certificate` requires the `deploy` scope whenever `post_processing` is supplied. Omitting `post_processing` leaves the saved configuration unchanged.
- Cookie-authenticated state-changing API requests require a matching `Origin` or `Referer` for the Cryptyd listener.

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
