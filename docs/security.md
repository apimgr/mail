# Security

Startup now generates `server.token` when missing, saves it in `secrets.yml`
with mode `0600`, and prints it once to stdout. Later starts log only a masked
form. When debug mode is enabled, every `/debug/*` diagnostics route requires
that token in an `Authorization: Bearer` header. Initial owner-token issuance
is available at `POST /api/v1/server/preferences/tokens/primary`; a valid
operator or owner Bearer token prevents duplicate issuance, and strict
rate limiting applies per owner for authenticated requests or per IP otherwise. Primary-token authorization protects token
management and linked-token lifecycle operations. Linked tokens carry an
immutable `read` or `read-write` scope; primary tokens carry `global`.
Owner API routes enforce the required scope and return
`WWW-Authenticate: Bearer error="insufficient_scope"` when it is too narrow.
Operator authorization
protects mail domains, virtual mailboxes, aliases, forwards, queue operations,
and service discovery/control. These mail records are global resources owned
by the reserved `system` owner; owner tokens do not grant mail-stack access.

Startup also generates a version 1, base64-encoded 32-byte AES key at
`server.security.encryption_key` when missing and stores it in the same
protected secrets file. Owner-token recovery data, DKIM private keys, contact
data, and security-report bodies without an active PGP key are encrypted at
rest with this key. When an active PGP key exists, report bodies use OpenPGP
encryption. AES encryption-key rotation and re-encryption of retained data
remain incomplete; PGP key rotation is documented below.

Access logs remove query parameters whose names indicate credentials or
one-time tokens (`token`, `code`, `password`, `secret`, `access_token`, and
related aliases). Request handlers still receive the original URL.

The current scaffold normalizes trailing slashes before request-ID and path
security middleware, emits the required baseline HTTP security headers,
rejects path traversal patterns, applies the configured CORS policy, and uses
a stateless
double-submit CSRF token for server-rendered POST forms. CSRF is enabled by
default and supports the configured Secure-cookie mode, frontend exemption
patterns, Bearer and WebSocket bypasses; failed validations are recorded in
`security.log` as `security.csrf_failure` without logging token values. Read, write, health,
global-burst, and failed-authentication limits are enforced; valid Bearer
tokens use per-token counters and unauthenticated requests use the source
network identity (client IP, Tor circuit, or the overlay-wide fallback).
Persisted rate-limit keys are HMAC-SHA-256 digests keyed by the installation
secret and scoped by endpoint class; existing identity-bearing keys are
rekeyed during schema initialization. Failed-authentication lockout remains
per IP. Strict token actions use per-owner buckets for authenticated owner
tokens and cookies, and per-IP buckets otherwise.
Invalid bearer credentials share a generic error message and wait at least
100 ms before the response is sent. CORS defaults to `*`
without credentials; credentialed responses require an explicitly allowed
origin. External cache fallback is not implemented, and full audit coverage
remains incomplete.

Operators can configure `server.security.allowlist` and
`server.security.blocked_ips` with individual IPs or CIDR ranges. The
allowlist takes precedence over configured and temporary blocks, removes a
matching temporary block, and bypasses rate limiting for that client.
Configured blocked addresses are denied with HTTP 403. Request-flood
detection uses the configured read, write, health, and global-burst limits;
by default, exceeding ten times a class limit within 60 seconds creates a
one-hour temporary block. Temporary blocks are persisted in the server
database, restored at startup, and expire automatically. The per-minute
`ip_block_cleanup` task removes expired records. Both automatic blocking and
alerting default to enabled. Alert email requires `auto_alert`, the
`security_alert` email event, working SMTP, and the configured admin email.
Valid bearer tokens are counted separately by endpoint class. Exceeding ten
times a class limit within 60 seconds records an abuse event and can alert the
operator; the existing per-token rate limiter responds with `429` without
blocking its shared IP.
See the [configuration guide](configuration.md) for the settings and example.
Security-report delivery sends only encrypted report content to the configured
security address; an explicitly empty security address falls back to an
admin-only summary. Future mail routes must retain operator authorization.
The application is not ready for production exposure.

The baseline response headers include `X-Content-Type-Options`,
`X-Frame-Options: SAMEORIGIN`, `X-XSS-Protection`,
`Referrer-Policy: strict-origin-when-cross-origin`,
`X-Permitted-Cross-Domain-Policies`, `Origin-Agent-Cluster`, a restrictive
`Permissions-Policy`, and a same-origin Content Security Policy. Configurable
HSTS, request reporting endpoints, and the complete policy integration from
AI.md remain incomplete.

Health routes return public project/build/runtime metadata, cached coarse
dependency checks, persisted aggregate request counters, and live in-flight
request counts. Database, cache, disk, and scheduler details stay vague;
credentials, internal paths, configuration values, and mail content must
never appear in health responses or logs. Mail-service status is available
through the operator-only service API, but health does not yet probe those
services. Tor starts in an app-scoped hidden-service process when its binary is
available. I2P defaults to enabled in an application container and can start
`i2pd` or connect to a SAM bridge. Both overlays report lifecycle state in
health; bootstrap may remain in progress for several minutes or report
unavailable when the provider cannot connect. GeoIP providers are not
implemented. This health response is not a production readiness signal.

For vulnerability reports, use GitHub's private vulnerability reporting for
the [apimgr/mail repository](https://github.com/apimgr/mail/security/advisories/new).
This is the primary channel for vulnerabilities in the repository's source
code. For a vulnerability in a deployed instance, use that instance's
`/server/security` page, which renders the configured channels and the
`security.txt` expiry. When `server.pages.contact.enabled` is true, its
security-report link opens `/server/contact?security_id=...`; the page also
links to the form without a security ID for terms violations, abusive content,
DMCA notices, and privacy requests. Setting the contact form to disabled makes
both its GET and POST routes return 404. The security API exposes the same
public contact/expiry details and validated PGP v4 key metadata, without the
private admin address. The forms without a security ID accept abuse, DMCA, and
privacy requests after a signed review-and-confirm step. Layered checks include
same-origin browser posts, single-use CAPTCHA and form tokens, honeypot and
fill-time checks, type-specific content validation, bounded in-memory quotas,
strike bans, and duplicate suppression. The simple challenge works without
JavaScript; optional reCAPTCHA and hCaptcha fail closed and are never used for
Tor or I2P requests. Generic reports are sent once as plain-text email to the
configured role address with the submitter in Reply-To; they are not stored
and receive no automatic email reply. Security reports also use the two-step
review flow: the first submission checks the CAPTCHA and returns a signed
review token without storing or delivering the report; confirmation repeats
all submitted fields with a fresh form token, review token, and checked
confirmation. The review token binds the repeated fields with an HMAC-SHA256
digest keyed by the installation secret and is single-use in a bounded
in-memory replay set. Form tokens must be at least three seconds old and no
more than twelve hours old. A process restart clears the replay sets. A
confirmed security report is stored with encrypted body and contact fields and
returns a tracking ID.
When the acknowledgment email is successfully handed to SMTP, the response
also says that a confirmation email is on its way. The email contains only the
tracking ID and a one-shot status link. If SMTP is unavailable, the response
does not promise an email. When a researcher PGP key is supplied, the receipt
contains only the tracking ID and one-shot status link and is encrypted to that
key. The status page shows triage state and does not disclose report content.
Researcher key URLs are fetched only over certificate-verified HTTPS, with
bounded redirects and response size; private, loopback, link-local, and
reserved destinations are rejected. The validated armored key is encrypted
with the report contact data and is not fetched again.
Closed reports are removed after the configured retention period by the daily
security cleanup task; open reports are retained. Status-change notices go to
the researcher when SMTP works and the encrypted contact is available; they
contain only the tracking ID and status, encrypted to the researcher's key
when supplied. PGP delivery of the full report to the configured security
contact contains the PGP-encrypted report when the active project key exists.
Without a project PGP key, the explicit security recipient receives the
AES-256-GCM ciphertext as an attachment with a warning. If the security email
is explicitly empty, the admin fallback receives summary metadata only. PGP
rotation re-encrypts retained PGP reports in
one database transaction, then installs the staged keypair with startup recovery.
The previous encrypted private key is retained for 30 days and removed by daily
security cleanup. Import accepts
one valid, expiring v4 private key only when no active key exists; an identity
mismatch requires a second typed override confirmation.
Operators can export the decrypted private key only to a new file after an
exact typed confirmation, a reason, token re-entry when not elevated, and a
one-attempt-per-hour limit per OS user. Confirmed key deletion removes active
and retired key files and marks the retained fingerprint revoked; reports
encrypted to that key become unreadable. The operator-only
`--maintenance security list [--status STATUS]` and `show TRACKING_ID`
commands show permitted metadata without decrypting report content. The
`update TRACKING_ID` command supports forward-only triage, researcher comments,
disclosure dates, severity re-triage, and opted-in acknowledgments. When the
status changes, the researcher receives a notice if SMTP is working and the
encrypted contact is available. The notice contains only the tracking ID and
status; it is PGP-encrypted to the researcher's submitted public key when one is
configured. `export TRACKING_ID` writes
the stored ciphertext only, using mode `0600` and refusing to overwrite an
existing file; `--output -` writes ciphertext to stdout. The
`/server/security/thanks` page lists public credits for disclosed reports only
when researchers opted into a name, handle, or anonymous credit.

## Public security resources

| Resource | Current status |
|---|---|
| `/server/security` and `/server/security/policy` | Server-rendered pages; the overview reflects configured public contacts, expiry, and an available PGP key |
| `GET /api/v1/server/security` | Public JSON mirror of contacts, expiry, PGP key availability/URL/fingerprint, policy, thanks, and the optional contact form URL |
| `/.well-known/security.txt` | Includes the configured GitHub, enabled security form, and public security email channels, plus expiry, policy, and a valid PGP key URL when available |
| `/.well-known/pgp-key.asc` | Serves the active ASCII-armored, valid OpenPGP v4 public key only when its fingerprint matches active database metadata; returns 404 if absent, expired, revoked, or invalid. Operators can create a keypair with `--maintenance pgp generate`, rotate it with `--maintenance pgp rotate`, publish it with `--maintenance pgp publish`, and export its public key with `--maintenance pgp export public [FILE]`. Rotation transactionally re-encrypts retained PGP reports, recovers staged files on startup, and retains the previous encrypted private key for 30 days. Keyserver retries are persisted in `config/security/keyservers.state` and run every 15 minutes. |
| `/.well-known/llms.txt` and `/llms.txt` | Served with the currently registered public API routes |
| Unknown `/.well-known/*` paths | Return the normal 404 page |

The public web manifest at `/manifest.json` describes the PWA and is not a
security disclosure channel. These discovery files are generated by the
server; they do not imply that the unfinished mail-management API is
production-ready. Remaining security work is tracked in the
[project backlog](https://github.com/apimgr/mail/blob/main/TODO.AI.md).
