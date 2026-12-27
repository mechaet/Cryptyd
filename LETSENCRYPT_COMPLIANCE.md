# Let's Encrypt and ACME Compliance

This document records how Cryptyd implements the Let's Encrypt client requirements and the ACME standards those requirements rest on. Sources reviewed:

- [Integration Guide](https://letsencrypt.org/docs/integration-guide/)
- [Rate Limits](https://letsencrypt.org/docs/rate-limits/)
- [Profiles](https://letsencrypt.org/docs/profiles/)
- [Challenge Types](https://letsencrypt.org/docs/challenge-types/)
- [Staging Environment](https://letsencrypt.org/docs/staging-environment/)
- [Revoking Certificates](https://letsencrypt.org/docs/revoking/)
- [ACME Protocol Updates](https://letsencrypt.org/docs/acme-protocol-updates/)
- [Boulder ACME divergences](https://github.com/letsencrypt/boulder/blob/main/docs/acme-divergences.md)
- RFC 8555, RFC 9773, and draft-aaron-acme-profiles

Live directory objects fetched during development:

- Production: `https://acme-v02.api.letsencrypt.org/directory`
- Staging: `https://acme-staging-v02.api.letsencrypt.org/directory`

Both directories currently advertise `renewalInfo`, `meta.termsOfService`, and `meta.profiles`. Production profiles are `classic`, `tlsserver`, and `shortlived`. Staging additionally advertises `mtcshortlived`.

## Protocol: RFC 8555 ACME v2

| Requirement | Implementation |
| --- | --- |
| Dynamic directory discovery | `GET` of the configured directory URL. Production, Staging, and custom URLs (Pebble and similar) are supported. Directory objects are cached in memory for the process lifetime of a client instance. |
| JWS | Account requests are signed with the persistent account key. `newAccount` and key-based revocation use the `jwk` header. All later requests use `kid`. Default account key is ECDSA P-256 (`ES256`). RSA account keys use `RS256`. |
| POST-as-GET | Resource fetches send a signed POST with an empty payload (`payload: ""`), not `{}`. |
| Replay-Nonce | Nonces are taken from `Replay-Nonce` response headers and from `HEAD newNonce` when the pool is empty. `urn:ietf:params:acme:error:badNonce` is retried automatically with a fresh nonce. |
| User-Agent | `Cryptyd/<version> (<os>/<arch>)` |
| One account per environment | A single account key is stored per Staging, Production, or custom directory. Cryptyd looks up an existing account with `onlyReturnExisting` before creating a new one. |
| Terms of service | `meta.termsOfService` is fetched from the directory and shown as a clickable link. Issuance is blocked until the operator sets `termsOfServiceAgreed`. |
| Contact | Optional email is sent as `mailto:` on account creation. |
| Authorization reuse | Authorizations already in `valid` status are not re-challenged. |
| Key types | Certificate keys: ECDSA P-256 (default), ECDSA P-384, RSA 2048, RSA 4096. Fresh keys are generated on renewal by default. Account keys are never reused as certificate keys. |
| SAN certificates | Multiple DNS identifiers per order, up to the profile maximum advertised by Let's Encrypt (100 for `classic`, 25 for `tlsserver` / `shortlived`). |
| Wildcards | `*.example.com` is accepted only with DNS-01. HTTP-01 is rejected for wildcard identifiers, matching Let's Encrypt challenge rules. |
| Profiles | Directory `meta.profiles` is read. A selected profile is sent as `profile` on `newOrder`. `auto` / `default` omits the field so Let's Encrypt can choose. |
| Finalize | A CSR is generated for the requested SANs and posted to the order `finalize` URL. |
| Certificate download | The issued chain is fetched with POST-as-GET. Intermediate changes are accepted from the downloaded chain; Cryptyd does not pin intermediates. |
| Revocation | `revokeCert` is implemented with RFC 5280 reason codes. The GUI defaults to unspecified (`0`). Operators should use `keyCompromise` (1), `superseded` (4), or `cessationOfOperation` (5) when those reasons apply. |
| Errors | ACME problem documents are surfaced to logs and the GUI. Boulder currently omits the account `orders` field and does not implement pre-authorization; Cryptyd does not depend on either. |

## Renewal: RFC 9773 ARI and Let's Encrypt timing

| Requirement | Implementation |
| --- | --- |
| ARI CertID | `base64url(AKI keyIdentifier) + "." + base64url(DER serial content)`, with `=` padding stripped. Serial encoding preserves the leading `0x00` required when the high bit is set. |
| Polling | RenewalInfo is fetched after issuance and then at least twice daily. `Retry-After` is honored and clamped to a minimum of one minute and a maximum of twelve hours. Long-term ARI errors fall back to a six-hour retry. |
| Suggested window | A uniform random instant inside `suggestedWindow.start` .. `suggestedWindow.end` is chosen. If that instant is already past, renewal is attempted promptly. |
| `replaces` | Renewal orders include the predecessor ARI CertID when the directory advertises `renewalInfo`, which is the Let's Encrypt path for rate-limit-exempt renewals. |
| Backstop | If ARI is unavailable, certificates renew when one third of lifetime remains. Certificates with validity under 10 days renew at half lifetime. |
| Jitter | Renewal times are randomized and shifted away from midnight UTC and the top of the hour, matching the Integration Guide advice to avoid synchronized spikes. |
| Failure handling | Renewal failures are non-fatal. Per-certificate backoff is 1 minute, 10 minutes, 100 minutes, then 24 hours. Administrators can request an immediate retry from the GUI. |

## Rate limits and retries

Cryptyd treats issuance failures as retryable operational events rather than fatal process errors.

- HTTP 429 and 503 responses honor `Retry-After` when present.
- Order, authorization, and challenge polling uses bounded backoff.
- Staging is the default environment so operators can test without consuming production duplicate-certificate and registered-domain limits.
- Account keys and issued certificates are stored durably under `%ProgramData%\Cryptyd` so restarts do not create new accounts or reissue unnecessarily.
- ARI `replaces` is sent on renewal so Let's Encrypt can apply the ARI renewal exemption.

Current Let's Encrypt production issuance limits that operators should keep in mind:

- 300 new orders per account every 3 hours
- 50 certificates per registered domain every 7 days
- 5 certificates per exact identifier set every 7 days
- 5 authorization failures per identifier per account per hour

ARI renewals are exempt from Let's Encrypt rate limits when the `replaces` value is accepted.

## Challenge types

### HTTP-01

- Built-in listener serves `GET /.well-known/acme-challenge/<token>` with body `<token>.<jwkThumbprint>` and `Content-Type: text/plain`.
- Tokens are restricted to base64url characters; path traversal and slash characters are rejected.
- Default bind is `:80`. Bind address and port are configurable for IIS / reverse-proxy deployments. Let's Encrypt HTTP-01 validation itself still occurs on port 80, possibly after redirects to ports 80 or 443.
- The built-in listener starts only for standalone HTTP-01 while a certificate is being requested or renewed, and it shuts down as soon as that request finishes. DNS-01 and webroot validation leave the listener stopped. Concurrent standalone requests share the listener until the last one completes.
- Optional webroot mode writes `<webroot>/.well-known/acme-challenge/<token>` and deletes the file after validation.
- Concurrent tokens for multiple hostnames are stored in a shared in-memory map.

### DNS-01 via Cloudflare

- API token authentication uses `Authorization: Bearer`.
- Zone ID is discovered by walking domain labels, including subdomains. A manual Zone ID override is available.
- TXT records are created at `_acme-challenge.<fqdn>` with the base64url SHA-256 of the key authorization and TTL 60.
- Apex and wildcard names in one order create multiple TXT records at the same name.
- Propagation is checked with configurable timeout and poll interval before the challenge is accepted.
- Created records are deleted in cleanup paths on both success and failure.
- **Test Cloudflare connection** verifies the token and lists accessible zones.

TLS-ALPN-01 is documented by Let's Encrypt but is not required for this client and is not implemented.

## Operational practices from the Integration Guide

- Staging is the default environment.
- Certificates and keys are stored durably and reused until renewal.
- Outbound TCP 443 is required. HTTP-01 requires inbound TCP 80. DNS-01 requires the domain's authoritative DNS to publish the TXT record.
- ToS and intermediate URLs are taken from the ACME directory / certificate download, not hardcoded as the only source of truth.
- Administrators receive failure details in the Activity log and certificate status.
- Post-renewal hooks allow IIS or other services to reload after deployment.
- Issued material is exported as `fullchain.pem`, `cert.pem`, `privkey.pem`, `chain.pem`, and `cert.pfx`, and can be imported into `LocalMachine\My`.

## Profiles

Cryptyd reads the live directory profile map rather than hardcoding availability. As of the December 2026 Let's Encrypt profiles documentation:

| Profile | Validity | Notes |
| --- | --- | --- |
| `classic` | 90 days | Default when no profile is requested |
| `tlsserver` | 45 days | Shorter authorization reuse; max 25 names |
| `shortlived` | ~160 hours | Intended for fully automated renewal |
| `mtcshortlived` | Staging only | Advertised only if the directory lists it |

Because `tlsserver` and `shortlived` lifetimes are under or near the short-lived threshold, the ARI backstop uses the half-lifetime rule when the issued certificate validity is under 10 days.

## Staging

The default directory is `https://acme-staging-v02.api.letsencrypt.org/directory`. Staging accounts are stored separately from production accounts. Staging certificates are untrusted by public clients and exist for testing.

## What this client does not do

- It does not implement ACME v1.
- It does not pin Let's Encrypt intermediates or roots.
- It does not request rate-limit overrides.
- It does not implement TLS-ALPN-01.
- `mtcshortlived` ML-DSA issuance is not implemented; the profile appears only if a future directory selection requires it, and issuance would fail closed if the local key type cannot satisfy that profile.
