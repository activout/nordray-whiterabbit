# Nordray White Rabbit — Agent & Developer Instructions

## Project overview

**Nordray White Rabbit** is an open source broker that keeps the bunny.net API key out of CI/CD. bunny.net has no OIDC,
and its scoped API keys cannot follow sites, PR previews or body fields; White Rabbit holds a scoped key server side and gives GitHub Actions and
Forgejo Actions jobs short-lived, capability-limited virtual credentials based on their own OIDC tokens.

Root .NET namespace: `Nordray.WhiteRabbit`

White Rabbit:
- exchanges a CI job's OIDC token (or a `rabbit` CLI login code) for a short-lived session
- matches CI identities against owner-created workload bindings (repository, ref, workflow, event → capabilities)
- maps each supported bunny.net endpoint to an internal capability
- proxies allowed requests to bunny.net from the server side with the owner's own key
- keeps bunny credentials on the server side only
- denies everything not explicitly supported

It is not a general OIDC provider: there are no third-party OIDC clients, no consent screen and no Dex.

---

## Repository layout

```
/src
  Nordray.WhiteRabbit.Web            ASP.NET Core host — CLI API, sign-in pages, proxy pipeline
  Nordray.WhiteRabbit.Core           Domain types — BunnyOperation, capabilities, bindings, login codes
  Nordray.WhiteRabbit.Infrastructure Email (Mailjet), libSQL (Activout.DatabaseClient), DAOs, migrations
  Nordray.WhiteRabbit.Proxy          YARP configuration, credential injection, audit middleware
  Nordray.WhiteRabbit.Bunny          BunnyOperationRegistry, BunnyCredentialKind
/tests
  Nordray.WhiteRabbit.Tests.Unit
  Nordray.WhiteRabbit.Tests.Integration
/cli                                 rabbit, the Go command-line client
/examples/ci                         GitHub Actions and Forgejo Actions workflows
```

---

## Technology stack

| Concern | Library / Tool |
|---|---|
| Web host | ASP.NET Core |
| Request forwarding | YARP (`Microsoft.ReverseProxy`) |
| Database access | Activout.DatabaseClient + `LibSqlGateway` (`Activout.DatabaseClient.LibSql`) on `Nelknet.LibSQL.Data`. Never EF Core |
| Email | Mailjet (`Mailjet.Api`) |
| CI token validation | `Microsoft.IdentityModel` (`JsonWebTokenHandler`, OIDC discovery for JWKS) |
| Unit tests | xUnit |
| HTTP mocking in tests | `RichardSzalay.MockHttp` (preferred for all HTTP client mocking) |
| Other mocking | Moq (use only when mockhttp is insufficient) |

---

## Architecture

White Rabbit is a single container. It handles:
- one-time email code login for the owner, and the `rabbit` CLI's loopback login (`/cli/login`, PKCE S256)
- validation of GitHub/Forgejo Actions OIDC tokens and workload binding matching
- opaque sessions (`wrs_…`) and virtual credentials (`wrk_…`), stored as hashes only
- operation registry and capability checks
- YARP-based request forwarding with the owner's bunny.net key injected server side
- audit logging

```
CI job (OIDC token)        rabbit CLI (browser + emailed code)
        |                          |
        +------------+-------------+
                     v
  Nordray.WhiteRabbit (container, port 8080)
        |
        +-----> bunny.net APIs (https://api.bunny.net)
        |
        +-----> libSQL (local file / Bunny Database)
```

---

## Bunny integration rules

- **Base URL:** `https://api.bunny.net`, plus Edge Storage (`<region>.storage.bunnycdn.com`) for the files of a Bunny Site's own storage zone only (`sites.file.*`, `CredentialKind = StorageZonePassword`). Do not add `video.bunnycdn.com` or general storage access.
- **API families:** Core Platform (pull zones, DNS, statistics, regions), Bunny Sites (site storage zones and their files, with the pull zone operations a deploy needs), and the reviewed subset of Magic Containers (`/mc/…`) and Bunny Database (`/database/…`). Fields that hold secrets the capability does not cover (e.g. environment variable values) are listed in `RedactJsonFields` and redacted in the response.
- **Every proxied route must be listed in `BunnyOperationRegistry`.** An operation not in the registry is rejected with 404.
- **Never auto-proxy based on OpenAPI alone.** OpenAPI specs may be used as a developer productivity aid (generating candidate lists, DTOs), but the registry is the sole runtime authority.
- Bunny credentials are injected server side. They must never be returned to the client or logged.

### Operation registry types

```csharp
// src/Nordray.WhiteRabbit.Core/BunnyOperation.cs

public sealed record BunnyOperation(
    string OperationId,
    string IncomingMethod,
    string IncomingPathTemplate,
    string DestinationBaseUrl,
    string DestinationPathTemplate,
    BunnyCredentialKind CredentialKind,
    string? RequiredCapability,
    bool RequiresAuthenticationOnly,
    string ConsentTitle,
    string ConsentDescription);

public enum BunnyCredentialKind
{
    None,
    AccountApiKey,
    StorageZonePassword,
    StreamApiKey
}
```

Rules:
- `RequiredCapability` and `RequiresAuthenticationOnly` must not both be empty/false.
- `OperationId` values must be stable (they appear in audit events).
- Incoming path templates are White Rabbit's own — they are not copied blindly from bunny.
- If `CredentialKind` is not `None`, the proxy injects the correct credential before forwarding.

### Capabilities and registry entries

The capabilities and their descriptions live in `BunnyOperationRegistry` (the README's table lists them). Examples:

```
GET    /proxy/api.bunny.net/region          -> RequiresAuthenticationOnly = true
GET    /proxy/api.bunny.net/user            -> account.read
GET    /proxy/api.bunny.net/statistics      -> statistics.read
GET    /proxy/api.bunny.net/pullzone        -> sites.read   (filtered to the caller's sites)
POST   /proxy/api.bunny.net/pullzone/{id}   -> sites.deploy (the site's own zone, SiteAllowedBodyFields only)
DELETE /proxy/api.bunny.net/pullzone/{id}   -> sites.manage (or mc.manage for an app's own CDN zone)

Every capability must be usable by a CI binding; what only an operator needs (DNS, other pull zones, Shield, logs)
stays out of the registry and is done with the operator's own `bunny` CLI.
```

---

## Authorisation model

White Rabbit uses capability-based authorisation. There is no policy engine and no per-zone grant, with two exceptions: **Bunny Sites are scoped by site name, and Magic Containers apps can be scoped by app name.**
- A site's zones are named `sites-<site>-<6 characters>` by BunnyCLI (`SiteScope`). A binding with a `sites.*` capability names its sites (`--site`), and a session reaches only those; a human session reaches every site.
- The `sites.*` operations (site storage zones, site files) never reach a zone that is not a site zone, for any caller.
- Pull zone operations require a `sites.*` capability: lists are filtered to the scope, an out-of-scope zone is 404, creates must name a scoped zone (a pull zone with that site's own storage zone as origin), and only `SiteAllowedBodyFields` are accepted.
- `ScopePolicy` checks the zone (read upstream by ID with the owner's key) before forwarding; `SiteResponses` filters lists.

**Apps (`AppScope`, `AppResource` on each `/mc/apps…` operation).** A binding may name apps (`--app`); its `mc.*` then reach only those, and `mc.deploy`, `mc.env` and `mc.manage` need apps (`--app`) or an app prefix; `mc.read` alone may stay account-wide. An app addressed by ID is read upstream and must be named in the scope (404 otherwise), a create or replace must name one of them, and the app list is filtered. `mc.manage` also grants one pull zone operation (`AppCapability`): deleting the CDN pull zone Bunny made for an app's endpoint, found through the pull zone's `MagicContainersAppId`, while that app exists and is in scope.

**Pull request bindings** (`--site-prefix example-site-pr-` and/or `--app-prefix example-app-pr-`) are the only bindings that accept `pull_request`, and nothing else: no ref, exactly the `pull_request` event, no ref prefix, only `sites.*` with a site prefix and `mc.*` with an app prefix. The session's one site and/or one app is `<prefix><PR number>`, taken from the token's ref (`refs/pull/N/head` on Forgejo, `/merge` on GitHub). Fork PRs get no OIDC token from GitHub or Forgejo. A PR job may have changed its own workflow, so it must never reach anything but its own preview site.

**Preview cleanup bindings** have the same prefixes but an exact ref and other events (`push`, `schedule`), never `pull_request`. Their session's scope is `<prefix>*` (`SiteScope.AllPreviews`): the prefix and any PR number. They hold only `sites.read`, `sites.manage`, `mc.read` and `mc.manage`, and `ScopePolicy` refuses everything but GET and DELETE (`cleanup_only`). They exist because the job of a merged PR runs on the merge commit (Forgejo) or the base branch (GitHub), so its token does not name the PR.

**Deny by default.** If a route is not in the registry, return `404 Not Found`. If a route is in the registry but the client lacks the required capability, return `403 Forbidden`.

**RequiresAuthenticationOnly:** Some endpoints require only a valid virtual credential, not a specific capability. They still pass through White Rabbit and still return 401 without a credential.

**Who has which capabilities:** a human session has every capability (it is the owner's own key); a workload session has exactly its binding's; a virtual credential has the subset it was issued for (`--capabilities` or `RABBIT_CAPABILITIES` in the CLI).

Per-request decision flow:
1. Authenticate request (virtual credential in `AccessKey`; nothing else is accepted)
2. Resolve operation from registry by method + path
3. Return 404 if not found
4. Check auth-only or capability requirement; return 403 if not met. For site-aware operations, check the site scope (404 outside it)
5. Construct target URI
6. Apply header rules (see below)
7. Inject bunny credential (for a site file: that storage zone's password, looked up by `ScopePolicy`)
8. Forward via YARP
9. Write audit event

---

## Header rules

On every request forwarded to bunny.net:
- **Strip** incoming `AccessKey` header (then inject the owner's key)
- **Strip** incoming `Authorization` header
- **Strip** any `X-Remote-*` headers
- Use an allowlist for forwarded headers where practical

---

## Authentication flow (email one-time code)

Owner sign-in (cookie, used only to authorise `/cli/login`):
1. User enters email address at `/login`
2. White Rabbit generates a one-time code, stores a hash, sends the code via Mailjet
3. User enters the code at `/login/verify`
4. White Rabbit verifies the code (checks hash, expiry, not consumed) and signs the user in

CLI sign-in (`rabbit auth login`):
1. The CLI listens on `127.0.0.1:<port>` and opens `/cli/login?port=&state=&code_challenge=` (S256)
2. After the sign-in above and an explicit confirmation (POST, antiforgery), White Rabbit stores a hashed one-time
   code `wrc_…` (2 minutes) with the challenge and redirects to `http://127.0.0.1:<port>/callback?code=&state=`
3. The CLI posts `code` + `code_verifier` to `/api/cli/exchange`; the code is consumed first, then the verifier checked
4. The redirect target is always the loopback address, never a caller-supplied URL

Requirements:
- Store only hashed codes
- Expire email codes after 10 minutes
- Enforce resend cooldown
- Enforce rate limits per email and per IP
- Invalidate after successful use

---

## Data model (libSQL; see `Database/Schema/*.sql` for the authoritative schema)

### users
`Id`, `Subject`, `Email`, `DisplayName`, `CreatedUtc`, `LastLoginUtc`, `BunnyApiKey` (protected), `BunnyKeyId`,
`BunnyKeyExpiresUtc`, `BunnyUserId`, `BunnyAccountId`

### login_codes
`Id`, `Email`, `CodeHash`, `CreatedUtc`, `ExpiresUtc`, `ConsumedUtc`, `RequestIp`

### DataProtectionKeys
`FriendlyName`, `Xml` (AES-256-GCM encrypted with `DataProtection:EncryptionKey`), `CreatedUtc`

### WorkloadBindings
`Id`, `OwnerUserId`, `Issuer`, `Repository`, `RepositoryId`, `RepositoryOwnerId`, `Ref`, `RefPrefix`, `WorkflowRef`, `JobWorkflowRef`, `Environment`, `EventNames`, `Capabilities`, `Sites`, `SitePrefix`, `Apps`, `AppPrefix`, `Description`, `CreatedUtc`, `RevokedUtc`

### CliLoginCodes
`Id`, `CodeHash`, `CodeChallenge`, `UserId`, `CreatedUtc`, `ExpiresUtc`, `ConsumedUtc`

### CliSessions / VirtualCredentials
Opaque tokens stored as SHA-256 hashes only (`TokenHash`, `KeyHash`), with principal, owner, binding, lifetime and revocation. A session's `Sites` are the sites its `sites.*` capabilities reach (NULL for a human: every site), and its `Apps` the apps its `mc.*` reach (see `CliPrincipal.Apps`: every app for a human and for a binding without apps).

### SecurityEvents
Append-only audit trail; never holds tokens, keys, codes, query strings or bodies. Replaces the earlier `AuditEvents` table.

### SchemaMigrations
`Version`, `Name`, `AppliedUtc`

---

## Database access conventions (Activout.DatabaseClient)

- All database access goes through Activout.DatabaseClient DAO interfaces over `LibSqlGateway` (package `Activout.DatabaseClient.LibSql`). Never use EF Core, and never call Dapper directly on a connection: Dapper strips the `@` from parameter names and the libSQL provider rejects them. That is also why `DapperGateway` is not used.
- One provider everywhere: `LibSQLConnection` for a local file, `Data Source=:memory:` in tests (one database per connection) and Bunny Database when deployed. `DatabaseConnectionFactory` creates connections; each request shares one scoped `DbConnection`.
- Attributes live in `Activout.DatabaseClient.Attributes`: `[SqlQuery]`, `[SqlUpdate]`, `[Bind]`, `[BindProperties]`. `DatabaseClientBuilder` is in `Activout.DatabaseClient.Implementation`.
- Transactions: the DAO extends `IWithTransactions` and each method that takes part has an `IDbTransaction?` parameter; pass the transaction to every statement in it (no DAO needs one today; `ICliLoginCodeDao.ConsumeAsync` shows a single atomic statement instead).
- Use `INSERT ... RETURNING Id` with `[SqlQuery]` to get a new row's ID.
- **`SELECT COUNT(*)` must return `Task<long>`, not `Task<int>`.** SQLite returns 64-bit integers for aggregate functions.
- All column names are PascalCase so Dapper maps them to C# properties without custom conventions.
- **Timestamps are UTC `DateTime`**, stored as `yyyy-MM-dd HH:mm:ss.fff` text, so text comparison follows time order. Do not use `DateTimeOffset`: the gateway stores it with its original offset (breaking comparisons) and cannot read it back. `SqliteTypeHandlers.Register()` runs once in `AddInfrastructure`.
- Schema changes are new numbered files in `Database/Schema/` (embedded resources), applied by `DatabaseMigrator` at start-up. Never edit an applied migration; a failed one is fixed forward.

---

## UI pages

| Route | Purpose |
|---|---|
| `/login` | Email entry form |
| `/login/verify` | Code entry form |
| `/cli/login` | Confirm a `rabbit auth login`, then redirect to the CLI's loopback listener |
| `/` | Signed-in landing page pointing at the CLI |

Everything else is done with the `rabbit` CLI. Do not add a web admin UI.

## Backend endpoints

```
ANY  /proxy/api.bunny.net/{**path}  virtual credential (AccessKey: wrk_…) only
GET|PUT|DELETE /proxy/storage/{host}/{zone}/{**path}  virtual credential; a Bunny Site's files (sites.*)
GET  /api/cli/config            federation audience and capabilities (no secrets)
POST /api/cli/exchange          login code + verifier, or GitHub/Forgejo identity token -> session (wrs_…)
POST /api/cli/credentials       session -> virtual Bunny credential (wrk_…), proxy only
GET  /api/cli/whoami            session -> principal, current capabilities, has_bunny_key
POST /api/cli/revoke            revoke a credential, or the session and its credentials
GET|POST /api/admin/bindings    human session only: list/create own workload bindings
DELETE /api/admin/bindings/{id} human session only: revoke own binding
PUT|DELETE /api/admin/bunny-key human session only: store/remove own scoped bunny.net key (never returned)
GET  /api/admin/audit           human session only: own SecurityEvents (since, binding_id, limit ≤ 500)
GET  /health   process liveness
GET  /ready    database reachable and all migrations applied (503 otherwise)
```

---

## Configuration

### Secret handling rules

**Secrets are never stored in `appsettings*.json` files.** All sensitive values must be
supplied as environment variables with the `WhiteRabbit_` prefix. The prefix is stripped
and `__` maps to `:` in the config hierarchy:

```
WhiteRabbit_Mailjet__ApiKey=xxx   →   Mailjet:ApiKey
WhiteRabbit_Database__ConnectionString=xxx → Database:ConnectionString
```

`Program.cs` calls `builder.Configuration.AddEnvironmentVariables(prefix: "WhiteRabbit_")`
which loads these after `appsettings.json`, so they always win. Standard ASP.NET Core
variables (`ASPNETCORE_ENVIRONMENT`, `ASPNETCORE_URLS`) keep their normal unprefixed names.

For local development copy `.env.example` → `.env` (git-ignored) and fill in values.
Docker Compose reads `.env` automatically. When running with `dotnet watch` outside Docker,
export the variables in your shell or use a tool like `dotenv`.

### Secret environment variables

| Variable | Config key | Purpose |
|---|---|---|
| `WhiteRabbit_DataProtection__EncryptionKey` | `DataProtection:EncryptionKey` | Required. Base64 of 32 random bytes; encrypts the Data Protection key ring stored in the database |
| `WhiteRabbit_Database__ConnectionString` | `Database:ConnectionString` | Secret when it carries a Bunny Database auth token |
| `WhiteRabbit_Mailjet__ApiKey` | `Mailjet:ApiKey` | Mailjet API key (omit to fall back to SMTP) |
| `WhiteRabbit_Mailjet__SecretKey` | `Mailjet:SecretKey` | Mailjet secret key |
| `WhiteRabbit_Mailjet__FromEmail` | `Mailjet:FromEmail` | Sender address |

### Non-secret appsettings (safe to commit)

```json
{
  "Mailjet": { "FromName": "White Rabbit", "SmtpHost": "", "SmtpPort": 1025 },
  "Database": { "ConnectionString": "Data Source=./data/white-rabbit.db" },
  "Access": { "AllowedEmails": [], "AllowedDomains": [] },
  "Cli": { "LoginCodeLifetime": "00:02:00", "HumanSessionLifetime": "08:00:00", "WorkloadSessionLifetime": "01:00:00", "CredentialLifetime": "00:05:00" },
  "Federation": { "Audience": "", "MaxTokenLifetime": "02:00:00", "Issuers": [] },
  "LoginCode": { "ExpiryMinutes": 10, "ResendCooldownSeconds": 60 },
  "RateLimit": { "RequestsPerEmailPerHour": 5, "RequestsPerIpPerHour": 20 }
}
```

---

## Testing conventions

- **Framework:** xUnit for all test projects.
- **HTTP mocking:** Use `RichardSzalay.MockHttp` (`MockHttpMessageHandler`) for any HTTP client interactions in tests. This is the preferred approach for faking bunny.net or Mailjet HTTP calls.
- **Other mocking:** Use Moq only when mockhttp is insufficient (e.g., non-HTTP dependencies like database repositories or clock abstractions).
- Do not use `[Fact]` + `Assert.True(false)` placeholder tests — write real assertions.

### Unit test targets (Nordray.WhiteRabbit.Tests.Unit)
- `BunnyOperationRegistry` — lookup by method + path, missing route returns null
- Capability check logic — has capability, missing capability, auth-only passthrough
- Login code generation and validation — expiry, already consumed, hash mismatch
- Credential selection logic — correct credential type per `BunnyCredentialKind`
- Binding rules — exact matching, forbidden events, GitHub-only claims, pull request bindings (`pull_request` → `<prefix><PR number>`)
- Site scope — zone names, PR refs, list filtering

### Integration test targets (Nordray.WhiteRabbit.Tests.Integration)
- `POST /auth/email/request-code` — creates login_codes row, sends email
- `/login` + `/login/verify` — codes sent only to allowed addresses
- `/cli/login` → loopback redirect → `/api/cli/exchange` with the verifier; reused, expired or wrong-verifier codes denied
- CI token exchange — matching binding gets a session; forged or overbroad claims denied and audited
- Allowed proxy request — forwarded to bunny.net with credential injected
- Denied proxy request (no capability) — 403 returned
- Unsupported route — 404 returned
- Request without a virtual credential — 401 returned
- Audit event creation — SecurityEvents row written for every proxy decision, exchange, credential and admin change

---

## Security rules

These are mandatory and must not be weakened:

1. Deny by default — reject any route not in the registry
2. Never expose bunny credentials to clients (never log, never return in response)
3. Rate limit login code requests (per email and per IP)
4. Rate limit code verification attempts
5. Expire login codes after 10 minutes
6. Store only hashed login codes
7. Strip dangerous headers (`AccessKey`, `Authorization`, `X-Remote-*`)
8. Validate redirect and callback URIs carefully
9. Log all security-relevant events in SecurityEvents
10. Never auto-proxy a newly discovered bunny endpoint

Additional protections:
- CSRF protection on all web forms
- Secure, HttpOnly, SameSite=Strict cookies
- Strict HTTPS in production
- Input validation on all route parameters

---

## Bunny credential injection

Each owner's bunny.net key is a **scoped API key** (`bnyscpd_…`). `rabbit admin key set` reads the account API key
locally (stdin or `BUNNYNET_API_KEY`), reads `/user`, creates the scoped key at bunny.net (`POST /apikey/scoped`) with
the union of every capability's `BunnyPermissions` (from `/api/cli/config`, each product's resources `*`, optional
expiry and IP allowlist), stores it with `PUT /api/admin/bunny-key` and deletes the scoped key it replaced. The account
key never reaches White Rabbit. The server refuses keys without the `bnyscpd_` prefix and scoped keys that can list
scoped keys (`GET /apikey/scoped` succeeds only for "Grant all"). Keys stored before this stay usable and `whoami`
reports them as `bunny_key: account`.

The key is protected with ASP.NET Data Protection (purpose `BunnyApiKey.v1`, key ring in the database) and stored in
`Users.BunnyApiKey`, with `BunnyKeyId`, `BunnyKeyExpiresUtc` and the account's `BunnyUserId`/`BunnyAccountId`.
`BunnyProxyGate` decrypts it per request for operations with `CredentialKind = AccountApiKey` and sets it as
`AccessKey`. bunny's `/user` refuses scoped keys, so `core.user.get` is answered locally with the stored ids. A 401
from bunny.net becomes `401 bunny_key_rejected` (audited with the upstream status). The key must:
- never be written to logs or SecurityEvents
- never be returned in any HTTP response body or header (`whoami` reports `has_bunny_key`, `bunny_key`, the key's id
  and expiry)

When adding an operation, add the scoped key permission it needs (bunny's endpoint docs list it as "Scoped API key
permissions") to its capability's `BunnyPermissions`; owners pick it up the next time they run `rabbit admin key set`.
Scoped keys are refused by `/user`, `/apikey/scoped*`, `/database/v1/config*` and `/database/v1/live/live_db`
(checked 2026-12-04).

`StorageZonePassword` is used for the files of a site's storage zone: `ScopePolicy` looks the zone up by name with the
owner's key, injects its password as `AccessKey` and sends the request to the zone's own region host. Zone passwords
(`Password`, `ReadOnlyPassword`) and pull zone secrets (`ZoneSecurityKey`, `AWSSigningKey`, `AWSSigningSecret`,
`LogForwardingToken`, `Hostnames[].CertificateKey`) are redacted in every response. `StreamApiKey` is reserved.

rabbit's forwarder is BunnyCLI's `HTTPS_PROXY` (local key as the proxy password). It terminates TLS for the Edge
Storage hosts only, with a CA created for that run (`NODE_EXTRA_CA_CERTS`, name-constrained to `storage.bunnycdn.com`),
and sends those requests to `/proxy/storage/<host>/<zone>/<path>`. Every other CONNECT is tunnelled unchanged.

---

## Out of scope

- Automatic OpenAPI-driven proxy generation
- Generic proxy configuration outside the registry
- OpenFGA, or resource-level scoping beyond Bunny Sites' site names
- Third-party OIDC clients, a consent screen, or an OIDC provider (Dex was removed on purpose)
- A web admin UI (the `rabbit` CLI is the admin interface)
- Password login or social login
- Support for `video.bunnycdn.com`, or Edge Storage beyond the files of a Bunny Site's own storage zone

---

## Local development (Docker Compose)

Services:
- `white-rabbit` — the ASP.NET Core app on port 8080
- `mailpit` — local SMTP/web UI for email testing

Persistent volumes:
- `./data/white-rabbit/white-rabbit.db` — local libSQL database file

