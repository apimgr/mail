# Implementation backlog

This list records verified implementation gaps against AI.md and IDEA.md. It
is not a claim that these features are implemented. Do not remove an item until
its implementation is complete and committed.

## Product foundation

- [ ] Complete the mandatory project structure from AI.md PART 3. Go packages
  and the server entrypoint now live under `src/`; `src/common/i18n` provides
  the shared locale catalog and `src/common/theme` the unified theme palette.
  `src/client/` includes a Cobra command tree and Bubble Tea setup/menu for
  IDEA's mail API. Remaining TUI requirements, other shared
  packages, `src/swagger`, remaining GraphQL schema parity, and other required structure are
  incomplete.
- [ ] Complete the runtime initialization, configuration, CLI flags, modes,
  path handling, and platform behavior in AI.md PARTS 4–8. Built-in shell init
  and completion generation now exists for the server/client binaries, and
  `server.logs.level` follows the configured level or runtime mode. Unix manual
  `--daemon` now re-executes in a detached session; path discovery follows the
  system-manager/container precedence, private security paths are corrected,
  and PID checks now validate process identity and skip containers. Unix root
  startup now creates or validates the service identity, prepares ownership
  without recursively changing backup contents, peeks the merged startup
  settings, handles config-driven daemonization, selects port/address, prebinds
  one privileged HTTP listener, then drops privileges before logging, PID-file
  handling, full configuration loading, and mailer detection. The backup write
  probe now runs immediately after the drop; its single warning diagnostic is
  emitted to stderr before logger initialization. Dual HTTP/HTTPS listeners,
  raw-protocol socket binding, TLS listener setup, and remaining
  startup/platform behavior are incomplete.
- [ ] Finish service management, maintenance, update, and daemon CLI behavior;
  remove placeholder TODOs from production code when completed. `--status` now
  queries the local JSON health endpoint with a bounded timeout. The companion
  client exposes service, domain, user, alias, forwarding, queue, config, stats,
  logs, and health commands, with an interactive setup and API menu. Matching
  server routes and full config management remain incomplete. The server
  updater now supports stable/beta/devel channel selection, paginated release
  checks through the running version, bounded streamed binary downloads,
  SHA-256 verification, and replacement. Scheduled checks apply defer policy,
  stage updates as the service user, and let a root-started restart re-fetch
  the official checksum before replacement; failure cleanup and operator
  notifications are implemented. Supervisor restart behavior and broader
  service-manager/platform verification remain incomplete.

## Data, security, and API

- [ ] Reconcile database drivers, schemas, migrations, timeouts, and models
  with AI.md PART 10 and mail's data requirements in IDEA.md. SQLite and the
  required remote libSQL driver are registered, and libSQL requires a remote
  URL; startup now creates the declared mail tables and applies mail schema
  updates idempotently. Remote table/index name mapping and live-server
  verification are still outstanding. SQLite applies the required busy
  timeout, WAL, synchronous and foreign-key pragmas, idempotently adds the
  previous-window rate-limit counter, creates persistent `server_state`, and
  migrates legacy rate-limit keys to installation-secret HMAC digests. The
  full read/write store split, migration strategy, retry/backup behavior and
  mail models remain incomplete.
- [ ] Implement the API token model, authorization, audit/security logging,
  rate limits, and middleware required by AI.md PART 11. This includes the
  owner and linked-token lifecycle, `/server/preferences/tokens` page, API
  mirrors, token restore/reveal/rotate/revoke behavior, and API/MCP bearer
  authorization. Transactional owner/primary-token persistence, active-token
  lookup, initial-token issuance, strict per-IP limiting, auditing, unbiased
  token generation, hashing and AES-GCM helpers now exist. The initial token
  endpoint returns the secret once and persists an encrypted recovery copy.
  The API token-list endpoint returns masked metadata with primary-token
  Bearer authorization; primary reveal decrypts only on request, audits it,
  and sets `no-store`. Primary restore/reveal/rotate/revoke and linked-token
  create/reveal/rotate/update/revoke now exist in the server-rendered page and
  API. The API/MCP bearer authorization model for other resources remains
  incomplete. Linked-token scopes now persist through the database and token
  API, and route middleware enforces read, read-write, or global scope.
  Global read/write/health/burst limits now use per-token buckets for valid
  Bearer credentials and per-IP buckets otherwise; persisted bucket keys are
  HMAC-SHA-256 digests scoped by endpoint class, and legacy identity-bearing
  keys are rekeyed at startup. Failed-authentication lockout is enforced per
  IP. Strict token action limits now use per-owner buckets for authenticated
  owner tokens and cookies. External-cache integration remains incomplete.
  Valid owner-token resolution now updates both `api_tokens.last_used_at` and
  `owners.last_seen_at` transactionally.
  Legacy token rows receive UUIDv7 public identifiers without losing their
  prior numeric key. The preserved legacy key still needs final schema
  reconciliation; full middleware authorization and rate-limit cache fallback
  remain incomplete. Startup creates the version 1
  32-byte AES key in `secrets.yml`; generated DKIM private keys and security
  report bodies/contact data now use AES-256-GCM encryption at rest when PGP
  report encryption is unavailable. Encryption coverage for other sensitive
  data and AES encryption-key rotation/re-encryption remain incomplete.
  Startup now generates a base62 `server.token`, writes it atomically to
  `secrets.yml` with mode `0600`, migrates it out of `server.yml` and drop-ins,
  and prints it only on generation. The AES key is also generated there and
  audited by key name only. Secret rotation, operator-token audit coverage and
  the rest of secret-file lifecycle remain incomplete.
  CORS now has wildcard-by-default,
  explicit-origin credentials, `DOMAIN` and trusted-proxy origin resolution,
  preflight handling, and regression tests; it still needs the full global
  middleware and security-policy integration. The MCP transport now validates
  the configured protocol headers and dispatches route-derived tools through
  existing handlers. `/server/help/mcp` and its API mirror now show a resolved
  endpoint, connection snippets, token guidance, live standard-token tools,
  protocol limits, troubleshooting, and configurable Mail guidance. The tool
  registry still needs complete request/response schemas, and the endpoint
  needs a full spec review for OAuth-dependent behavior. A rate-limited machine-only
  `/server/auth/check` now returns the validated operator or owner token kind.
- [ ] Finish debug-mode alignment in AI.md PART 6. `/debug/*` is now absent
  unless enabled and its pprof, expvar, sanitized config, route, cache,
  database, scheduler, memory, goroutine, and themed-error endpoints require
  the operator Bearer token. The CLI flag/environment precedence is covered;
  remaining mode flag parsing, runtime redaction review, and end-to-end
  diagnostics coverage are incomplete.
- [ ] Complete the public guest-token and cookie-consent flows from AI.md
  PARTS 8, 12, and 16. CSRF settings, hidden form tokens, validated-token
  render context, Bearer/WebSocket/exempt-path bypasses, and failure logging
  now follow the frontend contract. Consent banner/state, CCPA controls,
  consent-gated theme/language writes, reset and initial preference-sync
  routes now exist. Owner and linked-token management, scope selection,
  restore, reveal, rotation, and revocation are available on the
  token-management page; the
  public guest-token lifecycle and remaining cookie contract still need work.
  Preference sync still needs the full validation/redirect/cookie-attribute
  contract, API parity and complete edge-case coverage.
- [ ] Complete health, version, API, and content negotiation per AI.md PARTS
  13–14. The health payload now has canonical fields and JSON/text/API
  negotiation; the page renders project/build/runtime/features/checks/stats,
  uses human-readable values, and has translated labels. The `.txt` API
  aliases are registered and override `Accept`. Health and version endpoints
  now use linker-injected version/commit values and the UTC build date derived
  from `BuildEpoch`; focused tests and the rebuilt production image confirm
  those fields match `--version`. Privacy, DPO, and disclosure
  policy JSON mirrors are present; help also has a Markdown mirror and a
  registered-page list. Health now reads the project title, tagline, and
  description from `server.branding`, and reports the required cache fallback
  field. External-cache fallback and GeoIP provider/dataset checks remain
  incomplete. Database, disk, and scheduler are already core checks. I2P
  provider state is already reported; Tor lifecycle state now maps separately
  from the four-word public status, and Tor has no provider field in the current
  health contract. A shared registry now mounts
  current API routes and generates
  OpenAPI JSON at `/api/v1/server/swagger` and `/api/swagger`; its schemas and
  metadata remain incomplete. GraphQL now has an operator-authenticated, query-only endpoint, bounded query depth/size, and a vendored themed GraphiQL page; its schema still omits public server reads and future mail routes, and GraphQL type/field descriptions are not translated. Current public checks confirm configured directory presence and
  scheduler state; a separate operator-only mail health route reports
  detected component states. Aggregate request counters now persist in `server.db` with
  minute-batched writes and shutdown flushing; in-flight HTTP requests are
  tracked at the outer handler. Public-page API mirrors beyond privacy/DPO/
  policy/help, full route metadata and the rest of PART 14 are missing.
- [ ] Implement every mail route listed in IDEA.md, including validation,
  database persistence, system integration, safe config updates, and error
  responses. Operator-protected, paginated domain list, read, create, update,
  delete, and public-only DKIM read/key generation now exist, with opaque UUIDv7 IDs,
  system ownership, input validation, dependency-safe deletion, and direct
  lifecycle/DNS persistence tests. Domain renames transactionally update
  configured mail-server domain mappings. The DNS endpoint returns configured
  MX/SPF/DKIM/DMARC records and identifies missing
  record types; safe DNS derivation from complete mail-service configuration
  remains. Operator-only alias list/create/delete routes now use opaque UUIDv7
  IDs with bounded pagination, and the alias schema stores the reserved
  `system/system` owner for existing and new records; live MTA integration and
  user-facing workflows remain. Fresh domain, mailbox, alias, and forward
  schemas and the persisted mail-server, DKIM/SPF/DMARC/PGP, queue/delivery log,
  statistics, sieve, and archive tables now reference `owners(id)` from
  `owner_id` and have owner indexes. Legacy mail tables missing that column
  receive nullable foreign-key columns and are backfilled to the reserved
  `system` owner without table rebuilds. Legacy domain tables with a non-text
  `owner_id` retain that column and gain a nullable foreign-key `owner_ref`;
  domain CRUD uses the canonical reference, and the prior numeric values stay
  intact. Tests verify all fresh mail-table foreign keys/indexes and legacy backfills for
  domains, mailboxes, aliases, and forwards. Operator-protected
  virtual-mailbox list/detail, create/update/delete, and password-change routes
  return opaque UUIDv7 IDs and byte quotas without password verifiers;
  password values are stored as Argon2id verifiers. The operator-only CSV
  import accepts bounded `text/csv` with a fixed header and per-row results;
  the CLI imports from a file. Operator-only forwarding list/create/delete
  routes now support bounded pagination, multiple destinations, local-copy
  behavior, and opaque UUIDv7 IDs. System-user management, live MTA
  synchronization, transport rules, and log management remain incomplete;
  sanitized operator log reads and service operation requests now have matching
  API handlers. Runtime
  configuration APIs are excluded by AI.md PART 3's file-only configuration
  rule. Operator-only queue listing/detail, flush/hold/release/delete,
  flush-all, and current queue counts now use Postfix's bounded command
  interface. Queue statistics filter currently queued messages by arrival period
  and report counts, bytes, and Postfix state. Operator-only delivery and spam statistics aggregate persisted
  delivery-log and hourly/daily counts for documented periods; tests cover
  period validation, aggregation granularity, inclusion of the first partial
  hour, and rejection of owner tokens. OpenAPI exposes delivery/spam period
  parameters and typed response fields; queue statistics expose and test the
  same period parameter and typed response fields.
  IDEA.md identifies mail infrastructure records as system-owned per
  AI.md's operator/owner model.
- [ ] Implement TLS/certificate management and required discovery behavior
  from AI.md PART 15.

## Browser and mail features

- [ ] Complete AI.md PART 16's server-rendered page behavior. The base shell and
  initial home, about, privacy, contact, help, legal, security, preferences,
  health, and API reference status pages now exist. The DPO page now reflects
  configured DPO/general contact details. The shared public layout, service
  worker template, manifest, and static assets
  now use AI.md's `src/server/template/` and `src/server/static/` locations.
  Shared head, script, navigation, header, and footer partials are implemented.
  Every rendered route in the page registry now selects a dedicated page
  template, including home, About, Privacy, Terms, Contact, Help, MCP Help,
  Preferences, Sync, Tokens, GraphQL, Swagger, Security Overview, policy,
  acknowledgments, report status, DPO, health, and themed errors. The health
  page shares its runtime result
  across HTML/text/JSON, and the privacy page renders its
  configured data, cookies, retention, tracking, third parties, rights and
  CCPA controls. Built-in collection, usage, and security text now uses the
  six-locale catalog in both the privacy page and the privacy API; the sold-data
  notice and consent-banner accessible name are localized too. DPO and
  disclosure policy pages now reflect configuration;
  the help page accepts configured Markdown and publishes its registered links.
  Other information pages remain scaffold content. The
  contact workflows, the full configurable page-content integration (about,
  privacy, terms, header and footer support localized safe rendering, but config
  validation, hot reload and warning/default behavior are incomplete), and
  the complete security-report flow remains incomplete.
  Trusted-proxy baseurl detection and prefixing are implemented for incoming
  routes, redirects, assets, manifest/service-worker URLs, server-rendered links,
  and generated public URLs, with regression coverage for trusted and untrusted
  proxy headers. Remaining reverse-proxy work is limited to the other URL-variable
  consumers and any uncovered route families; verify those against PART 12 before
  marking the proxy requirement complete.
  The contact chooser now shows the required abuse/DMCA/privacy choices and the
  two informational sections, publishes only the configured abuse or general
  address, and keeps admin contact private. The chooser works without form
  controls or JavaScript. Type-specific abuse/DMCA/privacy forms, their common
  submission validation and delivery, and the contact API mirror remain
  incomplete. Security form tokens now use the AI.md timestamp/nonce/HMAC format,
  enforce the default three-second minimum and twelve-hour maximum fill time,
  and reject replays with a bounded per-process nonce set. The rest of the
  contact anti-spam layers and fresh-token API error responses remain incomplete.
  The security report form and status lookup exist; its enabled
  switch now gates GET, POST, API discovery, and advertised URLs. The security API and security.txt
  expose only configured public channels, expiry, and a validated PGP v4
  fingerprint/key URL; `/server/security` renders those channels and links.
  Nonsecurity contact workflows and broader security-role transports remain
  incomplete. PGP v4
  key generation, public export, keyserver publication,
  and timestamped publication metadata are implemented. Retry state is durable
  in `config/security/keyservers.state` and the scheduler retries due entries.
  Private-key export, confirmed deletion, and identity-checked key import are
  implemented. PGP rotation transactionally re-encrypts retained reports and
  recovers staged files at startup; security cleanup removes the retired
  encrypted private key after 30 days. Researcher acknowledgments now advertise email only after
  SMTP accepts the message; submitted researcher keys receive a PGP-encrypted
  tracking ID and status link. Closed-report retention cleanup follows the configured days.
  Maintenance security list/show now display only permitted metadata and the
  researcher comment, with a validated list status filter. Maintenance update
  now performs forward-only status changes, comment/date/severity updates,
  closure timestamps, and opt-in hall-of-fame insertion transactionally;
  maintenance export writes only stored ciphertext with mode `0600` and refuses
  to overwrite files. Security-report submissions send full reports to the
  security address encrypted with the active project PGP key, or as an
  AES-256-GCM attachment with a warning when no key exists. An explicitly empty
  security address falls back to a summary-only admin email. Status changes
  email the researcher with only tracking ID and status. The wrapped project
  gate has passed; remaining disclosure requirements are incomplete.
  The shared page registry covers the current server-rendered GET routes and
  drives sub-page routes, hub/footer links, the help API list, and sitemap
  inclusion. Feature-enabled predicates control route registration and sitemap
  inclusion. `TestRegisteredPageHTMLConformance` renders each enabled registry
  page and 404 page and checks the shared-shell, accessibility, control, and
  internal-link requirements; expand it where PART 16 has requirements not yet
  asserted by the current test.
  State-changing web routes are action routes and do not
  belong in the page registry; privileged mail operations are API/CLI-only
  because this API project has no browser credential. The API registry covers
  current routes but is not build-generated and lacks exact schemas and
  route-drift tests.
  Consent controls and the first sync
  page are present but still need the full AI.md behavior. The token page
  supports owner/linked token workflows, restore, reveal, rotation, and
  revocation, but full route parity and the remaining credential lifecycle
  requirements are still incomplete. A first
  generated sitemap and configurable `web.robots` allow/deny rules now exist;
  the remaining page-registry requirements, full SEO metadata and discovery
  contract are still incomplete.
- [ ] Complete the shared shell: final navigation and route parity, complete
  theme persistence/contrast review, mobile and RTL review, SEO edge cases,
  error/maintenance states, and full no-JavaScript behavior from PART 16.
  First middleware now canonicalizes trailing slashes; CORS, robots allow/deny
  and sitemap filtering are implemented with tests. A rendered-page conformance
  test now checks the current page set for the shared shell, controls, CSRF,
  duplicate attributes, scripts, styles, tables, and internal route links. The
  header theme form now appears on Preferences and labels its next mode, but the
  full registry-driven test matrix and complete SEO/middleware integration
  remain. The template-level behavior has been tested across the current page
  registry; full exact PART 16 route/SEO and middleware assertions remain to be
  reconciled requirement by requirement.
- [ ] Complete embedded locales with exact key parity validation, CLDR plural
  handling, localized formats, and full accessibility coverage from PART 30.
  The shared registry and embed loader now verify all six locale files and key
  parity, provide English fallback, named interpolation and CLDR plural
  selection, and drive the SSR language selector. Human-readable output across
  the whole server/client/API, broader plural message coverage, other
  localized dates, and complete WCAG review remain outstanding. The shared
  formatter now renders health uptime plurals, locale-aware health counts, and
  localized dates in health/privacy views. The preferences language selector
  now labels Automatic with the negotiated language and marks each native-name
  option with its language tag.
- [ ] Implement component detection and mail service control for supported
  platforms without assuming optional daemons are installed. An allow-listed
  discovery/status API, operator-only component health summary and
  service-manager operations now exist for supported Linux and FreeBSD hosts;
  package-name mappings cover Alpine, Debian-family, RHEL-family, and FreeBSD.
  Bounded service-specific version probes now cover the components with known
  commands; service status includes process IDs and uptime when the host
  manager exposes them. Broader platform coverage, per-service health probes, and
  end-to-end control verification remain.
- [ ] Implement virtual/system users, forwards, transports, queue operations,
  and configuration validation. Operator-only virtual mailbox CRUD/password/
  CSV import, domain CRUD/DNS/DKIM guidance, alias list/create/delete, and
  virtual-mailbox forward list/create/delete have persisted API paths and CLI
  commands. Postfix queue list/detail, flush/hold/release/delete, flush-all, and
  queue counts now have operator-protected API and CLI paths; privileged queue
  mutations still require a suitable runtime permission. System-user
  management, live MTA synchronization, transport rules, and configuration
  management remain incomplete.
- [ ] Implement spam/virus integrations, DKIM key management, TLS, log
  rotation/management,
  delivery statistics, alerts, and backup/restore according to IDEA.md and
  AI.md PARTS 17–24.
- [ ] Implement scheduler persistence, catch-up behavior, health checks,
  certificate tasks, GeoIP, metrics, and backups required by AI.md PARTS
  18–21. Task state and execution history now persist in `server.db`, stale
  `running` tasks recover as `interrupted`, and the default one-hour catch-up
  window dispatches recent missed runs. The scheduler now loads configured
  timezone, catch-up window, task schedules and enabled flags; it preserves
  required tasks as enabled. Five-field cron and interval parsing use embedded
  timezone data and the America/New_York default. The token
  cleanup task now removes expired CAPTCHA challenges from `server.db` using
  the required indexed table. The obsolete session-cleanup task and new
  `admin_sessions` table creation were removed to match the token-only identity
  model. Fourteen baseline tasks are registered and per-task enabled/schedule
  policy, one-hour-default execution deadlines, and exponential retries are
  implemented. I2P health registers only when I2P is enabled; Tor health now
  registers only when its executable is available and restarts unhealthy Tor.
  `ip_block_cleanup` removes expired temporary blocks every minute. Configured
  trusted allowlists, permanent CIDR blocks, and persisted temporary request-
  flood blocks with audit and optional email alerts are implemented. Token-
  scoped API-abuse detection, throttling, and optional alerts are implemented.
  Retired PGP key cleanup, configured log rotation, and disk-space monitoring
  are implemented.
  Disk alerts deduplicate by filesystem volume, repeat at the configured
  interval, and clear after recovery. Log rotation always calculates its
  schedule in UTC and rejects stale persisted future timestamps produced by
  earlier local-time scheduling while preserving eligible catch-up runs. Retry
  attempts now persist with task state and restore when the configured schedule
  matches.
  Configured owner idle purge now removes only non-system owners beyond the
  retention threshold when they have no resources; resource counts are shared
  with token management and token cleanup tests cover the behavior. Functional
  providers for certificate, GeoIP, blocklist, CVE, and daily/hourly backups
  remain incomplete.

## Build, packaging, and release

- [ ] Complete build and release alignment from AI.md PART 25. The Makefile now
  has only the six required targets; `build` creates symbol-preserving,
  unoptimized binaries for the local platform and all eight targets, `release`
  builds production artifacts locally without publishing, and `docker` loads
  the host image without pushing. The wrapped `make test` passed and exercised
  the full debug build matrix. `make release` built all artifacts and both
  checksum manifests verified every artifact. `make docker` built and loaded
  the host image locally; its required runtime-tool command check passed.
- [ ] Complete container integration from AI.md PART 26: devel/release image
  publishing, privilege setup/drop, service-aware startup, and Valkey
  integration. Dockerfiles, Compose files, OCI annotations, and the basic
  isolated Docker test harness now exist. Both production and development
  Dockerfiles build successfully; the production image contains the required
  runtime tools. Production health now reports live Tor and I2P lifecycle
  states and hides hostnames unless the matching exposure setting is enabled.
  The latest Docker smoke run skipped Tor bootstrap because this network could
  not reach the Tor network; I2P reached a healthy managed-provider state in the
  production image probe. CI image publishing and remaining service/Valkey
  integration are incomplete.
- [ ] Finish CI and release alignment from AI.md PART 27: verify the workflows
  on every provider, satisfy CODEOWNERS and branch-protection rules, complete
  the release flow, and resolve post-push CI results. GitHub private
  vulnerability reporting, secret scanning, and push protection are enabled;
  CI/security workflows and public community files now exist. Coverage uses
  `-test.gocoverdir` plus `go tool covdata textfmt` in the test job across all
  five providers; `act --list` accepts every GitHub workflow, the CI action-pin
  policy is locally verified, and ShellCheck passes. The artifact assertion
  now checks for eight server and eight CLI binaries. Hosted CI, Devel Build,
  and Docker runs for commits `ea0b1e6b8aba` and `38340712232b` completed
  successfully; post-push checks for the latest code commit still need
  verification. Provider release workflows and branch-protection verification
  remain.
- [ ] Expand the unit, integration, browser, and cross-platform coverage
  required by AI.md PART 28. The latest wrapped `make test` gate passed with 60.4%
  statement coverage; the Docker server/client smoke suite now sets a reserved
  test `DOMAIN` and passed. Tor bootstrap was skipped because the current
  network cannot reach Tor; the suite verified I2P and the app health contract.
  Incus and browser E2E coverage and tests for
  complete product behavior are missing. Production and development image
  builds and all three Compose config checks pass. The production image's
  required runtime-tool check passes; complete healthy Tor bootstrap remains
  unverified on this network.

## Documentation and compliance

- [ ] Expand the new ReadTheDocs pages so they document every shipped browser,
  CLI, API, configuration, and integration behavior as implementation lands.
- [ ] Finish reviewing the `.claude/rules/` summaries against their assigned
  AI.md PARTs. All 13 now include the required structural sections, and stale
  Docker, CI-provider, test-validation, route-exception, and template-issue
  guidance was corrected; each rule still needs a detailed per-PART coverage
  review.
- [ ] Reconcile remaining repository files with AI.md FINAL CHECKPOINT,
  including service files, complete PWA assets/update recovery, workflows, and
  deployment artifacts. The installable manifest, public-only service-worker
  page cache, translated synthesized offline page, one-retry watchdog,
  versioned static assets, top-level build-stamp cache purge, robots/sitemap/feed,
  security.txt, llms.txt, and conditional `/.well-known/pgp-key.asc` serving now
  exist; PGP key creation and the remaining discovery plumbing remain. Full icon variants, robust
  update/recovery behavior, metadata, and browser verification remain.
- [ ] Keep README.md and docs/ synchronized after every feature change.
