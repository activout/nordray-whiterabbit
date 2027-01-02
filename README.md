# Nordray White Rabbit

**Keep your bunny.net API key out of CI/CD.**

An open source project by [**Nordray**](https://nordray.eu) and [**Activout**](https://activout.se).

bunny.net has no OIDC. Put an API key in a CI secret and every workflow, and anyone who can edit one, holds it for as
long as it lives. bunny.net's scoped API keys limit a key to products and resource IDs, but not to a site by name, a
preview per pull request or the fields a deploy may change, and they still return zone passwords. White Rabbit keeps a
scoped key on its server. GitHub Actions and
Forgejo Actions jobs sign in with their own OIDC token and get a five-minute credential that can do only what you
allowed that workflow, for example `mc.read` + `mc.deploy` and nothing else.

White Rabbit is for CI/CD. In your development environment, use BunnyCLI with your own key (`bunny login`); there
rabbit sets up bindings and lets you try a workflow's commands with exactly its capabilities before you push.

No bunny.net account yet? Sign up at [bunny.net](https://bunny.net?ref=ch5ir79hyc) (affiliate link: Activout gets a commission, you pay the same price).

## Get started

**1. Install `rabbit`** and [BunnyCLI](https://www.npmjs.com/package/@bunny.net/cli), which rabbit runs for you:

```sh
curl -fsSL https://raw.githubusercontent.com/activout/nordray-whiterabbit/main/scripts/install-rabbit.sh | sh
npm i -g @bunny.net/cli
```

**2. Install the agent skill, before anything else.** It teaches Claude Code, Codex, Gemini CLI, Copilot and OpenCode
how to use rabbit: which capabilities a command needs, how to set up bindings and how to move a workflow off its API
key. With it, your agent can do the rest of this list with you.

```sh
rabbit skill install    # rerun after upgrading rabbit
```

**3. Sign in and store your bunny.net key, once:**

```sh
rabbit env add prod https://whiterabbit.example.com   # your White Rabbit server
rabbit auth login                                      # browser + emailed one-time code
rabbit admin key set                                   # hidden prompt for your account API key (or BUNNYNET_API_KEY)
```

`rabbit admin key set` never sends your account API key to White Rabbit. It uses it on your machine to create a bunny.net
scoped API key with only the permissions White Rabbit's capabilities need (pull zones, storage zones, Magic Containers
apps and databases: no DNS, Shield, Edge Scripts, Stream, billing or key management) and stores that. Add
`--expiry 90d` (or `1y`, or a date; the default is `never`) and `--allow-ip` with your server's outgoing address to
limit it further. Run it again to replace the key; the old one is deleted at bunny.net. `rabbit auth whoami` shows the
key and its expiry, and warns two weeks before it expires. An expired or deleted key gives `401 bunny_key_rejected`.

**4. Try a workflow's commands through rabbit.** Everything after `--` goes to `bunny` unchanged, limited to the
capabilities you name, as a CI job would be:

```sh
rabbit --capabilities mc.read -- apps list
rabbit --capabilities sites.read -- sites list
```

**5. Let a CI workflow in.** A binding allows one workflow of one repository a set of capabilities:

```sh
rabbit admin bindings add --issuer github --repository OWNER/REPO --repository-id 123456789 \
  --ref refs/heads/main --workflow .github/workflows/deploy.yml \
  --app my-app --capability mc.read --capability mc.deploy --description "Deploy"
```

It prints the lines the workflow needs. Replace `bunny …` with `rabbit -- …`, check the run with
`rabbit admin audit --since 1h`, then delete the `BUNNYNET_API_KEY` secret. Examples: [`examples/ci`](examples/ci) and
[Moving a workflow](docs/migrating.md).

All commands and options: [`cli/README.md`](cli/README.md).

## Capabilities

Only what a CI job needs is allowed; everything else is refused. Every capability can be used in a binding.
Account-wide settings (DNS, other pull zones, Shield, logs) stay with your own `bunny` CLI.

| Area | Operations | Capabilities |
|---|---|---|
| Regions | List regions | (sign-in only) |
| Account | Account details (`bunny whoami`) | `account.read` |
| Statistics | Account statistics | `statistics.read` |
| Bunny Sites | Read your sites: their zones, state and files | `sites.read` |
| Bunny Sites | Deploy: upload and delete files, publish (edge rules, cache settings), purge | `sites.deploy` |
| Bunny Sites | Create and delete sites with their zones, e.g. per-PR previews | `sites.manage` |
| Magic Containers | List and get apps, containers, regions, registries | `mc.read` |
| Magic Containers | Change a container's image, deploy, restart | `mc.deploy` |
| Magic Containers | Set a container's environment variables | `mc.env` |
| Magic Containers | Create, replace and delete apps (e.g. preview deployments) | `mc.manage` |
| Bunny Database | List, get and inspect databases | `db.read` |
| Bunny Database | Create a database access token | `db.token` |

- **Secrets stay hidden.** Environment variable values, registry passwords, pull zone keys and storage zone passwords
  come back as `[redacted by White Rabbit]`. `mc.env` can still add, change and remove variables without reading them.
- **`mc.deploy` changes only the image**, nothing else on the container.
- **Pull zones only as part of a site.** The pull zone operations a site deploy needs work only on the site's own
  zones (`sites-<site>-…`), and only the fields a deploy sets; an app's own CDN zone may be deleted with `mc.manage`.
- **Magic Containers apps are scoped by name.** `mc.deploy`, `mc.env` and `mc.manage` in a binding need `--app NAME`,
  or `--app-prefix` for pull requests; `mc.read` alone may read every app.
- **`account.read` shows a CI job only the account's `Id` and `AccountId`**, not the owner's contact or billing
  details. bunny.net's `/user` refuses scoped keys, so White Rabbit answers it itself with the ids `rabbit admin key set`
  read.
- **bunny.net refuses three `db.read` calls to scoped keys** (database config, limits and live status), even with every
  `Database` permission. Listing and reading databases and `db.token` work.
- **`db.token` can issue a token for any database.** Scoping databases by name, and creating and deleting them for
  pull requests, is planned.
- **`sites.*` reach only the sites a binding names** (`--site`), or one preview site per pull request
  (`--site-prefix`). Site files are uploaded without the CI job ever holding the storage zone password.
- **Not supported:** DNS, pull zones outside Bunny Sites, custom domains for sites, Shield, Edge Storage files outside Bunny Sites, Stream, logs and log forwarding, and registry changes. Use your own `bunny` CLI for them.

## Preview sites for pull requests

Every pull request can get its own temporary copy of a Bunny Site, at its own URL, before anything is merged, like
Firebase Hosting's preview channels or Netlify's deploy previews. The PR's job creates `example-site-pr-<N>` on its
first run, deploys every push to it and posts the URL on the PR; a cleanup job deletes the site once the PR is closed. Reviewers look at the
real result, not a screenshot, and production is never touched.

Until now that meant giving every PR job the account key. With White Rabbit it takes a **pull request binding**
(`--site-prefix example-site-pr-`): each `pull_request` job reaches exactly one site, `<prefix><PR number>`, with the
number taken from the job's own OIDC token. A PR job can change its own workflow, but it still reaches nothing except
its own preview. Pull requests from forks get no OIDC token on GitHub or Forgejo, so they never get a preview. Cleanup runs on `main` with its own binding, which can only read and delete previews.
The same works for a Magic Containers app (`--app-prefix example-app-pr-`): each PR gets its own app with the PR's
image. Bindings and workflow steps: [preview sites](docs/migrating.md#bunny-sites-and-preview-sites),
[preview apps](docs/migrating.md#preview-apps-for-pull-requests).

## Why you can trust it

- **Your account key never leaves your machine.** White Rabbit holds only a scoped key without DNS, Shield, scripts,
  Stream, billing or key management. It is stored encrypted, injected into requests to `api.bunny.net`, and never
  returned or logged. Account keys and scoped keys with "Grant all permissions" are refused.
- **Deny by default.** Unknown operations get 404, missing capabilities 403.
- **Exact matching for CI.** A job gets in only if issuer, repository, workflow and event match a binding you created.
  Pull request jobs get in only through a pull request binding, which reaches just their own preview site or app.
- **Short-lived.** Credentials last 5 minutes, CI sessions 1 hour, your own sessions 8 hours.
- **No passwords.** Sign-in is by emailed one-time code, rate limited.
- **Audited.** Every sign-in, credential and proxied call is recorded: `rabbit admin audit`.

## Run your own server

White Rabbit is one container (`ghcr.io/activout/nordray-whiterabbit`), made for
[bunny.net Magic Containers](https://bunny.net/magic-containers/?ref=ch5ir79hyc) (affiliate link) and Bunny Database. See
[Deploying White Rabbit](docs/deploy.md).

### Bunny Shield in front of the server

If the server's pull zone has Bunny Shield with the WAF on, some of BunnyCLI's request bodies look like attacks to the
OWASP rules. `bunny sites create` sets HTTPS on the site's hostname with `{"Hostname": …, "ForceSSL": true}`, and
`hostname` is a Unix and a Windows command. These rules block it:

| Rule | Name |
|---|---|
| 932235, 932236 | Remote Command Execution: Unix Command Injection |
| 932370, 932380 | Remote Command Execution: Windows Command Injection |

Shield then answers 403 with an HTML page before White Rabbit sees the request, so it is missing from
`rabbit admin audit`. rabbit reports it as `blocked by Bunny Shield` (`blocked_by_shield`). Disable those rules in the
Shield zone (`wafDisabledRules`), or find a different rule in the zone's event log: the log names the rule and the
part of the request it matched. White Rabbit still checks every request against its own registry and capabilities.

## Contributing

Architecture, API, security details and local development: [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. Made by [Nordray](https://nordray.eu) and [Activout](https://activout.se).
