# Cryptyd

<p align="center">
  <img src="assets/cryptyd-logo.png" alt="Cryptyd Logo" width="240" />
</p>

Cryptyd is a Let's Encrypt ACME v2 client for Windows. It runs as a native Windows Service, answers HTTP-01 challenges, completes DNS-01 challenges through the Cloudflare API, and includes a desktop GUI for certificate management.

This software was built using **Grok Bot** and **Cursor**.

## Features

- RFC 8555 ACME v2 client with Let's Encrypt Production, Staging, and custom directory URLs
- ACME Renewal Information (RFC 9773) with `replaces` renewals
- ACME profile selection (`classic`, `tlsserver`, `shortlived`, or auto)
- HTTP-01 standalone listener and optional webroot mode
- Cloudflare DNS-01 with zone auto-discovery, multi-TXT support, and guaranteed cleanup
- PEM and PKCS#12 export plus optional Windows Certificate Store installation
- Post-processing workflows for IIS website binding, RD Web / RD Gateway certificates, and Linux SSH deployment to Apache2 or Nginx
- Linux SSH authentication with OpenSSH, PEM, or PuTTY `.ppk` private keys (v2 and v3), including passphrase-protected keys
- Local management API on `127.0.0.1:8447` protected by a generated token, with GUI login via a one-time code and an HttpOnly session cookie
- Light and dark GUI themes with a header toggle

## Requirements

- Windows 10/11 or Windows Server x64
- Administrator rights to install the service and bind privileged ports
- Outbound HTTPS (TCP 443) to the ACME directory
- Inbound TCP 80 for HTTP-01, unless a reverse proxy or IIS forwards `/.well-known/acme-challenge/`
- A Cloudflare API token with `Zone:Read` and `DNS:Edit` for DNS-01 / wildcards

## Install

1. Run `CryptydSetup.exe` as Administrator, or copy `cryptyd.exe` to a permanent folder.
2. Install and start the service:

```powershell
.\cryptyd.exe install
.\cryptyd.exe start
.\cryptyd.exe status
```

3. Open the GUI:

```powershell
.\cryptyd-gui.exe
```

or:

```powershell
.\cryptyd.exe gui
```

The installer registers the `Cryptyd` service, starts it, and creates Start Menu / Desktop shortcuts. The GUI opens a one-time login URL; the browser exchanges that code for a session cookie and does not keep the admin token in `localStorage`.

## First-run workflow

1. Open **Settings**.
2. Leave the environment on **Staging** until issuance works end to end.
3. Open the Terms of Service link, then check the agreement box.
4. Optionally enter a contact email.
5. For DNS-01, paste a Cloudflare API token and click **Test Cloudflare connection**.
6. Save settings.
7. On **Certificates**, click **Add certificate**, enter hostnames, and choose HTTP-01 or Cloudflare DNS-01.
8. Optionally enable **IIS Website**, **RD Web & RD Gateway**, and/or **Linux SSH (Apache2 / Nginx)**, then use **Configure** to set each workflow.
9. Use **Issue / Renew Now**. After issuance, **Details → Run post-processing** can re-apply the enabled workflows without contacting Let's Encrypt.

Wildcard names automatically switch the challenge to DNS-01.

## Service commands

| Command | Purpose |
| --- | --- |
| `cryptyd.exe install` | Install the Windows service |
| `cryptyd.exe uninstall` | Remove the Windows service |
| `cryptyd.exe start` | Start the service |
| `cryptyd.exe stop` | Stop the service |
| `cryptyd.exe status` | Show service status |
| `cryptyd.exe run` | Run in the foreground |
| `cryptyd.exe gui` | Open the desktop GUI |

Data is stored in `%ProgramData%\Cryptyd`. The management API listens only on `127.0.0.1:8447`.

## Challenge notes

- HTTP-01 must be reachable on port 80 from the public Internet. The built-in listener defaults to `0.0.0.0:80` and runs only while Cryptyd is actively requesting or renewing a standalone HTTP-01 certificate. If IIS already owns port 80, use webroot mode or forward `/.well-known/acme-challenge/` to the configured listener port.
- DNS-01 creates `_acme-challenge.<name>` TXT records with TTL 60, waits for propagation, then deletes the records even if validation fails.
- Let's Encrypt staging is the correct environment for testing. Staging certificates are not publicly trusted.

## MCP Server (Agentic Workflows)

Cryptyd includes a built-in Model Context Protocol server so Cursor, Claude Desktop, and other agents can request, inspect, renew, and post-process certificates through the Windows service.

The MCP endpoint speaks JSON-RPC 2.0 over Streamable HTTP (`2025-03-26`) at `/mcp`. By default it shares the local management listener at `http://127.0.0.1:8447/mcp`. Every `/mcp` request requires `Authorization: Bearer <mcp_token>`. Cryptyd supports multiple named Bearer tokens, separate from the GUI/API token. Create, rename, disable, and revoke them from **Settings → MCP Server**. A legacy single `mcpToken` is migrated automatically to a token named `Default`.

Optional dedicated bind addresses can be set in the same Settings card. Loopback HTTP remains available. A Tailscale CGNAT address in `100.64.0.0/10` may use HTTP. Any other non-loopback bind requires TLS certificate and key paths. New MCP tokens default to the `read` scope. Administrators can grant `issue`, `deploy`, and `delete`, and can restrict a token to exact domains or wildcards such as `*.example.com`.

Local clients can also launch the stdio bridge:

```bash
cryptyd mcp
cryptyd mcp --token-name cursor-agent
cryptyd mcp --token <secret>
```

If `--token-name` and `--token` are omitted, the stdio bridge uses the first enabled local token.

Streamable HTTP client config:

```json
{
  "mcpServers": {
    "cryptyd": {
      "url": "http://127.0.0.1:8447/mcp",
      "headers": {
        "Authorization": "Bearer <mcp_token>"
      }
    }
  }
}
```

Stdio client config:

```json
{
  "mcpServers": {
    "cryptyd": {
      "command": "cryptyd",
      "args": ["mcp", "--token-name", "cursor-agent"]
    }
  }
}
```

### Tools

- `request_certificate` — idempotent deliver-existing-or-issue-new. If a managed certificate already covers the requested domains and is valid, Cryptyd returns it with `status: "existing"` and `reused: true` without contacting Let's Encrypt. Expired certificates, certificates due for renewal, or `force_renew: true` are renewed. New domains are issued immediately.
- `list_certificates`, `get_certificate`, `renew_certificate`, `run_post_processing`, `delete_certificate`, `list_iis_sites`, `get_service_status`

Read-only resources: `cryptyd://status`, `cryptyd://certificates`, and `cryptyd://certificates/{id}`.

### Security

- MCP never returns Cloudflare API tokens, SSH private keys, SSH key paths, SSH passphrases, PFX passwords, or admin/API tokens.
- MCP can select only Linux SSH targets that an administrator already saved. It cannot create or change SSH hosts, usernames, key paths, or remote paths.
- MCP ACME directories are limited to `staging`, `production`, or the administrator's configured `https://` custom directory. Existing certificate directories and SAN lists are not overwritten or shrunk.
- Linux SSH deployment requires a pinned host-key fingerprint or a `known_hosts` file. Run **Test SSH connection**, verify the SHA-256 fingerprint, and pin it before deploying a private key.
- The GUI exchanges a one-time login code for an `HttpOnly`, `SameSite=Strict` session cookie. Normal API endpoints no longer accept `?token=`.
- Private key PEM delivery is off by default. An agent must pass `include_private_key: true` **and** an administrator must enable **Allow private key delivery over MCP** in Settings.
- Certificate resources include the public PEM chain only.
- Named MCP tokens can be disabled or deleted independently. Disabled, deleted, missing, and unknown tokens receive `401 Unauthorized`.
- Every MCP action is written to the Activity log with the calling token name, for example `MCP: cursor-agent`. Failed authentication attempts are logged without the raw Bearer secret.
- Raw MCP token values are never written to Activity logs, MCP responses, or error messages.
- GUI actions are attributed to the signed-in OS username, for example `GUI: DOMAIN\username`. `cryptyd-gui.exe` captures that username from the interactive desktop session and the management API records it on Activity and Order history. Background ARI and scheduled renewals are marked `System`.
- API tokens, MCP Bearer tokens, SSH keys, passphrases, and PFX passwords are never written to Activity or Order history.

## Build from source

```bash
go test ./...
./scripts/build-windows.sh
./scripts/build-installer.sh
```

Cross-compilation produces Windows amd64 binaries without CGO.

## Compliance

See [LETSENCRYPT_COMPLIANCE.md](LETSENCRYPT_COMPLIANCE.md) for the RFC 8555, RFC 9773, and Let's Encrypt integration requirements this client implements.

## License

This project is licensed under the **MIT License**. Copies of the original software and any modifications may be distributed freely, but they cannot be sold or otherwise exchanged for value without permission.
