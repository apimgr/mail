# Mail documentation

Mail is a self-hosted mail infrastructure management service. Its product
scope includes Postfix, Dovecot, mail users and domains, filtering, queue
operations, and service monitoring. The current implementation includes
server information and service discovery/control, virtual mailbox CRUD and CSV
import, domain and DNS/DKIM management, alias CRUD, virtual-mailbox forwarding,
Postfix queue operations, and allow-listed service discovery/control. Mail
records are global operator-managed resources under the reserved `system`
owner; owner tokens do not grant access to mail-stack records. Remaining mail
administration features are open in the
[implementation backlog](https://github.com/apimgr/mail/blob/main/TODO.AI.md).

## What is currently available

The current server scaffold exposes server-rendered information pages and
database-aware health and application metadata routes:

- `/` (home)
- `/server/about`, `/server/privacy`, `/server/contact`, `/server/help`,
  `/server/help/mcp`, `/server/terms`, `/server/dpo`
- `/server/security`, `/server/security/policy`, `/server/security/thanks`
- `/server/security/report/{tracking_id}` for researcher status links, usable
  once per UTC day and expiring 30 days after report closure
- `/server/preferences`, `/server/preferences/sync`, `/server/docs/swagger`,
  `/server/docs/graphql`, `/server/preferences/tokens`
- `/manifest.json`, `/sw.js`, and versioned `/static/*` assets
- `/robots.txt`, `/sitemap.xml`, `/feed.xml`, `/rss.xml`, `/llms.txt`,
  `/.well-known/security.txt`, `/.well-known/llms.txt`, and
  `/.well-known/pgp-key.asc` when an active validated project key is available
- `GET /server/healthz`
- `GET /healthz` only when `server.healthz.root.enabled` is true
- `GET /api/healthz`
- `GET /api/healthz.txt`
- `GET /api/v1/server/healthz`
- `GET /api/v1/server/healthz.txt`
- `GET /api/v1/server/about`
- `GET /api/v1/server/version`
- `GET /api/autodiscover` and `/api/v1` for API and CLI discovery
- `GET /cli/binaries/{project}-cli-{os}-{arch}` for checksum-verified CLI downloads
- `GET /api/v1/services` and `/api/v1/services/{service}` (operator token)
- `POST /api/v1/services/{service}/operations` for start, stop, restart, or
  reload (operator token)
- Operator-protected virtual mailbox list/detail/create/update/delete/password
  change and CSV import under `/api/v1/users`
- Operator-protected domain list/detail/CRUD/DNS/DKIM and alias list/create/delete
- Operator-protected virtual-mailbox forwarding list/create/delete under
  `/api/v1/forwards`
- Operator-protected Postfix queue list/detail/actions and queue statistics under
  `/api/v1/queue` and `/api/v1/stats/queue`
- Operator-protected delivery and spam/virus statistics under
  `/api/v1/stats/delivery` and `/api/v1/stats/spam`, plus sanitized log reads
  under `/api/v1/logs/{component}`
- Owner-token list, reveal, creation, rotation, update, revocation, and initial
  issuance routes under `/api/v1/server/preferences/tokens`

The information routes return server-rendered HTML. The `/server/healthz`
route negotiates HTML, JSON, or plain text based on the request's `Accept`
header and client type. Health responses contain public project/build/runtime
metadata, feature states, cached checks, persisted aggregate request counters,
and in-flight request counts. Health does not probe mail daemons. Tor starts an
isolated hidden-service process when the `tor` binary is available. I2P is
enabled by default in an application container and starts a dedicated `i2pd`
process when available, with a configured SAM bridge as fallback. Overlay
health reports startup and bootstrap state; network bootstrap may take several
minutes. GeoIP providers are not implemented; health is not a production
readiness signal.
Browser pages for managing mail records, Unix mail-account management, live MTA
synchronization, transport rules, and component configuration remain
incomplete. Delivery, spam/virus, and period-based queue statistics and
operator-protected sanitized log reads are available through the API and CLI.
Postfix queue operations require the server process to have the permissions
Postfix requires.
The GraphiQL explorer at `/server/docs/graphql` uses locally served assets and
the operator-authenticated, read-only GraphQL endpoint. See the [API guide](api.md)
for its current mail query surface and limits.
Preferences use CSRF-protected POST forms without JavaScript; theme and
language persistence requires cookie consent. The sync page supports
shareable preference exports and imports. The public shell includes a consent
banner, installable manifest, and a network-first service worker. The worker
caches only public HTML responses explicitly marked by the server and uses a
synthesized, translated offline page when no cached public page is available.
The HTML response sets a device-local build stamp only on successful top-level
navigations; a changed stamp sends `Clear-Site-Data` for cache and storage so
stale app assets are purged.
Owner idle purge is disabled by default. When configured, token cleanup removes
only owners past the idle threshold that have no resources; the reserved system
owner and owners with resources are preserved.

## Guides

- [Installation](installation.md)
- [Configuration](configuration.md)
- [API](api.md)
- [CLI](cli.md)
- [Security](security.md)
- [Integrations](integrations.md)
- [Development](development.md)
- [Translation](translating.md)
