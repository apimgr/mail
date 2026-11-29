# Mail

[![CI](https://github.com/apimgr/mail/actions/workflows/ci.yml/badge.svg)](https://github.com/apimgr/mail/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/apimgr/mail)](https://github.com/apimgr/mail/releases)
[![License](https://img.shields.io/github/license/apimgr/mail)](LICENSE.md)

## About

Mail is a self-hosted service for managing Postfix, Dovecot, and related mail
infrastructure. Product scope is documented in [IDEA.md](IDEA.md); [AI.md](AI.md)
is the read-only implementation specification.

## Features

The product covers mail service status and control, system and virtual
mailboxes, domains, aliases and forwarding, queue operations, spam and virus
filtering, TLS and DKIM, DNS guidance, logs, and delivery statistics. Current
implementation includes operator-protected service discovery/control,
virtual-mailbox CRUD/password/CSV import, domain CRUD and DNS/DKIM operations,
alias and forwarding CRUD, and Postfix queue operations through the API and
CLI. Mail records are global operator-managed resources under the reserved
`system` owner; owner tokens do not authorize mail-stack access. Queue actions
that need Postfix privileges require those permissions for the server process.
Tor hidden-service hosting is managed when a Tor binary is available. The I2P
eepsite defaults to enabled in application containers and disabled elsewhere;
it uses a managed `i2pd` process or an existing SAM bridge when enabled. See
the [integration guide](docs/integrations.md) for overlay behavior.
`--status` reads published Tor/I2P hostnames locally while public health and
discovery honor each overlay's `expose` setting. API/CLI discovery and
checksum-verified CLI release downloads are supported; the CLI can check and
install those releases with HTTPS verification.
Unix mail-account management, live MTA synchronization, transport and filtering
configuration and certificate management remain incomplete. Operator-only
delivery, spam/virus, and arrival-period queue statistics are available; see
[TODO.AI.md](TODO.AI.md) for the verified backlog.

## Production

Mail does not yet have a production-ready release, published container image,
or service installation package. Docker build and Compose definitions are
provided, but the application is a development scaffold and should not be
exposed to an untrusted network.

## Configuration

The current configuration package reads `server.yml`, ordered `yaml.d/`
drop-ins, and `secrets.yml`, applying defaults for implemented settings. It
generates the operator token and version 1, 32-byte AES encryption key into
`secrets.yml` with private file permissions. It protects owner-token recovery,
DKIM private-key, report-contact, and AES-fallback report-body ciphertext;
reports use the active PGP key when one is configured. PGP rotation
re-encrypts retained PGP reports and keeps the old private key for 30 days.
AES encryption-key rotation and the broader configuration contract remain
incomplete and are tracked in
[TODO.AI.md](TODO.AI.md).

The scheduled updater checks the configured stable, beta, or devel channel and
honors `server.update.defer_days`. With `auto_install: true`, only a
server process that started as root stages an eligible release; a later
privileged startup re-verifies and applies it. Non-elevated processes notify
the operator and record that installation was skipped.

## API

The scaffold includes server-rendered home, help, legal, security, and
preferences pages. The preferences page supports consent-gated theme and
language cookies, cookie-consent and CCPA controls, reset, and a stateless
cross-device sync page. A server-rendered consent banner and CSRF protection
work without JavaScript. The public shell includes a PWA manifest, a
build-stamped service worker that caches only explicitly marked public pages,
and a synthesized offline page localized from the last rendered page. A
10-second browser watchdog retries once after clearing stale worker/cache
state. `/server/healthz` negotiates HTML, JSON, and
plain text. The health payload includes project/build/runtime information,
feature states, cached dependency checks, persisted aggregate request counts,
and in-flight request counts; health does not yet probe mail daemons and is not
a production readiness signal. `/api/autodiscover` and `/api/v1` provide API
and CLI discovery. `/cli/binaries/{project}-cli-{os}-{arch}` serves only
operator-provisioned binaries whose hashes match the release manifest. API text aliases are `/api/healthz.txt` and
`/api/v1/server/healthz.txt`; JSON health routes are `/api/healthz` and
`/api/v1/server/healthz`; `/healthz` is an optional alias. Public `robots.txt`,
sitemap, feed, and AI/security discovery resources are also served. See the [API
documentation](docs/api.md) and [documentation index](docs/index.md).
Deployments under a URL prefix can set `server.baseurl` or `--baseurl`; trusted
reverse-proxy prefix headers take precedence and are used for pages, forms,
assets, discovery links, and the service worker.
Mail APIs are operator-protected and cover domains, DNS/DKIM, virtual
mailboxes, aliases, forwarding, Postfix queue operations, sanitized log reads,
and delivery, spam/virus, and period-based queue statistics. Service status
includes running/enabled state, PID, uptime, and version when the host exposes
those details. The no-JavaScript contact forms accept security, abuse, DMCA,
and privacy reports through a review-and-confirm step. Abuse and DMCA messages
go to the configured abuse contact; privacy requests go to the DPO contact.
These generic reports are sent once as plain-text email with the submitter in
Reply-To and are not stored or acknowledged by email. Security reports use the
encrypted report store. Operators can list, inspect, update triage, and export
stored ciphertext. Security reports are emailed encrypted to the configured
security contact, using an AES-256-GCM attachment when no project PGP key is
available; status changes send the researcher a notice containing only the
tracking ID and status. Live MTA synchronization and Unix mail-account
management remain incomplete. Initial owner-token issuance,
token reveal/rotation/revocation, linked-token management, and the
server-rendered token page are available. A companion `mail-cli` provides the
Cobra command tree and an interactive Bubble Tea setup/menu. It supports
server/token profiles and output preferences. CLI self-update checks and
checksum-verified installation are implemented; complete TUI preference
behavior remains tracked in [TODO.AI.md](TODO.AI.md). The
`status`, `about`, token, service, mailbox, forward, alias, domain, DNS, and DKIM
CLI operations have matching server routes. The OpenAPI document and machine-only token check are
generated from the registered API routes.
Owner identities with no resources can be purged after a configured idle
period; this is disabled by default and runs during token cleanup.
The operator-authenticated GraphQL endpoint is query-only and currently covers
mailbox, domain/DNS/DKIM, alias/forward, queue, service, and mail-health reads.
Its themed GraphiQL explorer is available at `/server/docs/graphql`, uses
locally vendored browser assets, and does not persist authorization headers.
The GraphQL schema still lacks public server-read parity and translated schema
descriptions; see [the API reference](docs/api.md) and
[GraphiQL asset notes](docs/graphql-assets.md).

## Other

The repository's [MkDocs documentation](docs/index.md) is configured for
ReadTheDocs using its default project URL. The hosted documentation project is
not confirmed as deployed, so there is no documentation badge yet. Locale
catalogs currently contain six languages: Arabic, English, French, German,
Italian, and Spanish; localization coverage is still incomplete. See the
[translation guide](docs/translating.md).

## Development

The Makefile provides `make build`, `make test`, `make release`, and
`make docker`; Go commands run inside `casjaysdev/go:latest`. Go build and
test commands must not run directly on the host. `make build` creates
unstripped debug binaries for all supported platforms. `make test` runs the CI
quality gates, enforces the 60% coverage floor, and runs the Docker smoke suite.
`make release` builds local production artifacts without publishing, and
`make docker` loads a host-platform image locally without pushing it. See the
[development documentation](docs/development.md).

## Disclaimer

The current scaffold is incomplete and is not suitable for production mail
administration. Verify behavior and service integration before relying on it.

## License

MIT. See [LICENSE.md](LICENSE.md).
