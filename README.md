# Nordray White Rabbit

**Keep your bunny.net API key out of CI/CD.**

An open source project by [**Nordray**](https://nordray.eu) and [**Activout**](https://activout.se).

bunny.net has one all-powerful account API key and no OIDC or scoped keys. Put it in a CI secret and every workflow,
and anyone who can edit one, controls your whole account. White Rabbit keeps the key on its server. GitHub Actions and
Forgejo Actions jobs sign in with their own OIDC token and get a five-minute credential that can do only what you
allowed that workflow, for example `mc.read` + `mc.deploy` and nothing else.

The same works at your terminal, so an AI agent can run BunnyCLI without ever seeing the key.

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
rabbit admin key set                                   # hidden prompt; never shown again
```

**4. Run BunnyCLI through rabbit.** Everything after `--` goes to `bunny` unchanged:

```sh
rabbit -- whoami
rabbit -- api GET /pullzone
rabbit --capabilities dns.read -- api GET /dnszone   # limit what one command, or agent, may do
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

Only these operations are allowed; everything else is refused.

| Area | Operations | Capabilities |
|---|---|---|
| Regions | List regions | (sign-in only) |
| Account | Account details (`bunny whoami`) | `account.read` |
| Statistics | Account statistics | `statistics.read` |
| Pull Zones | List, get, create, update, delete, purge, edge rules, force HTTPS | `pullzone.read`, `pullzone.write` |
| Bunny Sites | Read your sites: their zones, state and files | `sites.read` |
| Bunny Sites | Deploy: upload and delete files, publish, purge | `sites.deploy` |
| Bunny Sites | Create and delete sites, e.g. per-PR previews | `sites.manage` |
| DNS Zones | List, get, create, update, delete | `dns.read`, `dns.write` |
| Magic Containers | List and get apps, containers, regions, registries | `mc.read` |
| Magic Containers | Change a container's image, deploy, restart | `mc.deploy` |
| Magic Containers | Set a container's environment variables | `mc.env` |
| Magic Containers | Create, replace and delete apps (e.g. preview deployments) | `mc.manage` |
| Bunny Database | List, get and inspect databases | `db.read` |
| Bunny Database | Create and delete databases | `db.manage` |
| Bunny Database | Create a database access token | `db.token` |

- **Secrets stay hidden.** Environment variable values, registry passwords, pull zone keys and storage zone passwords
  come back as `[redacted by White Rabbit]`. `mc.env` can still add, change and remove variables without reading them.
- **`mc.deploy` changes only the image**, nothing else on the container.
- **CI bindings stay narrow.** A binding cannot hold `dns.read`, `dns.write`, `pullzone.read`, `pullzone.write` or
  `db.manage`: they reach every domain, pull zone or database on the account. `mc.deploy`, `mc.env` and `mc.manage`
  need the apps they reach (`--app`, or `--app-prefix` for pull requests). `account.read` shows a CI job only the
  account's `Id` and `AccountId`, not the owner's contact or billing details. People keep all of these in their own
  sessions.
- **Magic Containers apps can be scoped by name.** A binding with `--app NAME` reaches only those apps; without
  `--app`, `mc.manage` can delete any app on the account. `db.manage` can delete any database.
- **`sites.*` reach only the sites a binding names** (`--site`), or one preview site per pull request
  (`--site-prefix`). Site files are uploaded without the CI job ever holding the storage zone password.
- **Not supported:** Edge Storage files outside Bunny Sites, custom domains for sites, Shield (WAF, rate limits, access lists: account security, not for CI), Stream, log forwarding and registry changes.

## Preview sites for pull requests

Every pull request can get its own temporary copy of a Bunny Site, at its own URL, before anything is merged, like
Firebase Hosting's preview channels or Netlify's deploy previews. The PR's job creates `example-site-pr-<N>` on its
first run, deploys every push to it and posts the URL on the PR; closing the PR deletes the site. Reviewers look at the
real result, not a screenshot, and production is never touched.

Until now that meant giving every PR job the account key. With White Rabbit it takes a **pull request binding**
(`--site-prefix example-site-pr-`): each `pull_request` job reaches exactly one site, `<prefix><PR number>`, with the
number taken from the job's own OIDC token. A PR job can change its own workflow, but it still reaches nothing except
its own preview. Pull requests from forks get no OIDC token on GitHub or Forgejo, so they never get a preview.
The same works for a Magic Containers app (`--app-prefix example-app-pr-`): each PR gets its own app with the PR's
image. Bindings and workflow steps: [preview sites](docs/migrating.md#bunny-sites-and-preview-sites),
[preview apps](docs/migrating.md#preview-apps-for-pull-requests).

## Why you can trust it

- **Your key never leaves the server.** It is stored encrypted, injected into requests to `api.bunny.net`, and never
  returned or logged.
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
