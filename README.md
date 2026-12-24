# CertPilot

CertPilot is a Let's Encrypt ACME v2 client for Windows. It runs as a native Windows Service, answers HTTP-01 challenges, completes DNS-01 challenges through the Cloudflare API, and includes a desktop GUI for certificate management.

## Features

- RFC 8555 ACME v2 client with Let's Encrypt Production, Staging, and custom directory URLs
- ACME Renewal Information (RFC 9773) with `replaces` renewals
- ACME profile selection (`classic`, `tlsserver`, `shortlived`, or auto)
- HTTP-01 standalone listener and optional webroot mode
- Cloudflare DNS-01 with zone auto-discovery, multi-TXT support, and guaranteed cleanup
- PEM and PKCS#12 export plus optional Windows Certificate Store installation
- Local management API on `127.0.0.1:8447` protected by a generated token
- Light and dark GUI themes with a header toggle

## Requirements

- Windows 10/11 or Windows Server x64
- Administrator rights to install the service and bind privileged ports
- Outbound HTTPS (TCP 443) to the ACME directory
- Inbound TCP 80 for HTTP-01, unless a reverse proxy or IIS forwards `/.well-known/acme-challenge/`
- A Cloudflare API token with `Zone:Read` and `DNS:Edit` for DNS-01 / wildcards

## Install

1. Run `CertPilotSetup.exe` as Administrator, or copy `certpilot.exe` to a permanent folder.
2. Install and start the service:

```powershell
.\certpilot.exe install
.\certpilot.exe start
.\certpilot.exe status
```

3. Open the GUI:

```powershell
.\certpilot-gui.exe
```

or:

```powershell
.\certpilot.exe gui
```

The installer registers the `CertPilot` service, starts it, and creates Start Menu / Desktop shortcuts.

## First-run workflow

1. Open **Settings**.
2. Leave the environment on **Staging** until issuance works end to end.
3. Open the Terms of Service link, then check the agreement box.
4. Optionally enter a contact email.
5. For DNS-01, paste a Cloudflare API token and click **Test Cloudflare connection**.
6. Save settings.
7. On **Certificates**, click **Add certificate**, enter hostnames, and choose HTTP-01 or Cloudflare DNS-01.
8. Use **Issue / Renew Now**.

Wildcard names automatically switch the challenge to DNS-01.

## Service commands

| Command | Purpose |
| --- | --- |
| `certpilot.exe install` | Install the Windows service |
| `certpilot.exe uninstall` | Remove the Windows service |
| `certpilot.exe start` | Start the service |
| `certpilot.exe stop` | Stop the service |
| `certpilot.exe status` | Show service status |
| `certpilot.exe run` | Run in the foreground |
| `certpilot.exe gui` | Open the desktop GUI |

Data is stored in `%ProgramData%\CertPilot`. The management API listens only on `127.0.0.1:8447`.

## Challenge notes

- HTTP-01 must be reachable on port 80 from the public Internet. The built-in listener defaults to `0.0.0.0:80`. If IIS already owns port 80, use webroot mode or forward `/.well-known/acme-challenge/` to the configured listener port.
- DNS-01 creates `_acme-challenge.<name>` TXT records with TTL 60, waits for propagation, then deletes the records even if validation fails.
- Let's Encrypt staging is the correct environment for testing. Staging certificates are not publicly trusted.

## Build from source

```bash
go test ./...
./scripts/build-windows.sh
./scripts/build-installer.sh
```

Cross-compilation produces Windows amd64 binaries without CGO.

## Compliance

See [LETSENCRYPT_COMPLIANCE.md](LETSENCRYPT_COMPLIANCE.md) for the RFC 8555, RFC 9773, and Let's Encrypt integration requirements this client implements.
