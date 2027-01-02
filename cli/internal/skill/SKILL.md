---
name: rabbit
description: Give CI/CD jobs (GitHub Actions, Forgejo Actions) access to bunny.net through a Nordray White Rabbit server instead of the bunny.net API key, manage their workload bindings (`rabbit admin bindings`), and try a workflow's BunnyCLI commands locally with exactly its capabilities. Use when the user works with bunny.net through White Rabbit or rabbit, signs in to a White Rabbit environment, asks which capabilities a command needs, sets up a GitHub Actions or Forgejo Actions job to use rabbit, moves an existing workflow off its bunny.net API key, deploys a White Rabbit server on bunny.net, or adds, lists or removes a binding.
---

# rabbit

**Use rabbit in CI/CD, and `bunny` in the development environment.** A CI job never holds the bunny.net API key:
`rabbit -- <bunny arguments>` runs the official BunnyCLI (`bunny`) through a White Rabbit server, which allows only the
operations in its registry, with the capabilities of the job's binding. Locally, the developer uses `bunny` with their
own key (`bunny login`); rabbit is for setting up bindings and for trying a workflow's commands with the capabilities
it will get (`--capabilities`) before pushing. Details: `cli/README.md` in github.com/activout/nordray-whiterabbit.
This file comes with rabbit: `rabbit skill install` updates it to match the installed version.

## Rules for the agent

- **In a workflow, use `rabbit -- …`, never `bunny …` with a key.** Never add `BUNNYNET_API_KEY` to CI.
- **Locally, everyday work is `bunny`** with the user's own profile (DNS, domains, Shield, logs, anything not in the
  registry). Use `rabbit` locally to manage bindings, read the audit, and try a workflow's commands with its
  capabilities. Never ask for, read or pass the bunny.net API key, and never use `--api-key` with rabbit (it refuses it).
- **Sign-in is the user's.** `rabbit auth login` opens a browser for an emailed one-time code. Suggest the exact
  command with the `!` prefix so the user runs it. The session may use every capability, so run BunnyCLI with
  `--capabilities` (or `RABBIT_CAPABILITIES`) set to the fewest the task needs.
- **The bunny.net API key is the user's too.** Only the user runs `rabbit admin key set`; it reads the account key from
  a hidden prompt, stdin or `BUNNYNET_API_KEY`, creates a scoped key from it and stores only that. Never put the key in
  a command, file or message.
- **Bindings change who can act on the user's Bunny account.** Show the full `rabbit admin bindings add` or `rm`
  command and get the user's confirmation before running it. Admin commands work only in an interactive session.
- **Never print a credential.** `RABBIT_DEBUG=1` logs only method, path and status. It is safe to use.
- **Check the environment first:** `rabbit auth status`. Interactive commands print the server they use. With
  several environments and none selected, rabbit refuses to guess: use `--env NAME`.

## Everyday use

```sh
rabbit env add test https://whiterabbit.example.com   # once per server; URLs only, never credentials
rabbit env use test
! rabbit auth login                                    # the user runs this: browser + emailed code, session for 8 h
! rabbit admin key set                                 # the user runs this once: stores a scoped key made from their account key
rabbit auth whoami                                     # who, which server, whether a key is stored, until when
rabbit --capabilities mc.read -- apps list             # try a CI command with its capabilities; after -- goes to bunny
rabbit auth logout
```

There are no refresh tokens: sign in again when the session expires.

## Capabilities

| Capability | Allows | Typical commands |
|---|---|---|
| (sign-in only) | List regions | `rabbit -- api GET /region` |
| `account.read` | Account ID (a CI job sees only `Id` and `AccountId`) | `bunny whoami`, `bunny apps deploy` (account ID = registry namespace) |
| `statistics.read` | Account traffic and billing statistics | `api GET /statistics` |
| `mc.read` | Read apps, containers, regions, registries. Environment values are **redacted** | `apps list`, `apps show` |
| `mc.deploy` | Change a container's image, deploy, restart | the deploy step of a pipeline |
| `mc.env` | Replace environment variables (current values are never shown) | `apps env set/remove` |
| `mc.manage` | Create, replace (`PUT /mc/apps/{id}`) and delete apps | preview deployments, a deploy that sends the whole app |
| `db.read` | Read databases, limits, regions, status | `db list`, `db show` |
| `db.token` | Create database tokens | `db tokens create`, `db shell` |
| `sites.read` | Read your Bunny Sites, their zones, deploys and files | `sites show`, `sites list`, `sites deployments list` |
| `sites.deploy` | Upload and delete site files, publish a deploy, purge | `sites deploy`, `sites deployments prune/publish` |
| `sites.manage` | Create and delete sites (`sites create` also needs `sites.read` and `sites.deploy`) | `sites create`, `sites delete` (per-PR previews) |

Every capability can be used in a binding. Scopes:
- `mc.deploy`, `mc.env` and `mc.manage` need `--app NAME` (those apps only) or `--app-prefix` (one preview app per
  PR). `mc.read` alone may read every app. With an app, `mc.manage` may also delete that app's CDN pull zone, while
  the app exists.
- `db.read` and `db.token` reach every database (scoping by name is planned).
- `sites.*` reach only the sites a binding names with `--site`, or one preview site per PR with `--site-prefix`. A human
session reaches every site. A site's zones are `sites-<site>-<suffix>`; a site imported with `--from-zone` keeps
other names and is out of reach: recreate it with `bunny sites create` (deploy, then move its domain), or leave its
workflow on the key.

Not possible through rabbit:
- `storage files` on a zone that is not a Bunny Site's (it needs the zone password);
- DNS, pull zones outside Bunny Sites, `sites domains`, Shield, creating or deleting databases: use your own `bunny`;
- reading environment values (shown as `[redacted by White Rabbit]`);
- logs and log forwarding;
- any operation missing from the registry.

## When something fails

| Symptom | Meaning |
|---|---|
| `✖ Not found.` / 404 | The operation is not in White Rabbit's registry. Run with `RABBIT_DEBUG=1` to see the path, then report it; don't work around it with the real key |
| 403 `capability_not_granted` (`required: X`) | Add `X` to `--capabilities`, or to the CI binding |
| No session / expired | `! rabbit auth login` again |
| 403 `bunny_api_key_not_configured` | The user stores their key: `! rabbit admin key set` |
| 401 `bunny_key_rejected` | bunny.net refused the stored scoped key (expired or deleted): `! rabbit admin key set` |
| 403 from bunny on database config, limits or status | bunny.net refuses these to scoped keys; nothing rabbit can fix |
| CI: 401 `no_matching_binding` | No binding matches the job's repository, ref, workflow or event |
| CI: 401 `event_not_allowed` | A `pull_request` job without a pull request binding (`--site-prefix`), or from another workflow |
| 404 on a site, zone or site file | Outside the session's sites: check the binding's `--site` / `--site-prefix` |
| 403 `blocked_by_shield` (rabbit says "blocked by Bunny Shield") | Bunny Shield's WAF in front of the server refused the request, most likely a false positive; the server's operator disables the rule (README: "Bunny Shield in front of the server"). Not missing capabilities |

`rabbit admin audit --since 1h` (interactive session only) shows what was allowed or denied, with the reason, for the
user and their CI bindings. A CI exchange denied as `no_matching_binding` has no owner yet, so it is not listed.

BunnyCLI 0.22.0–0.24.0 drop the `/mc` and `/database` prefixes under `BUNNYNET_API_URL` (0.25.0 keeps them). rabbit's forwarder restores them,
so this is not an error, but `bunny api` calls must include the prefix (`api GET /mc/apps`).

## CI: GitHub Actions and Forgejo Actions

A CI job does not request capabilities. It gets exactly those of the binding that matches it.

1. The job needs an OIDC token:
   - GitHub: `permissions: id-token: write`;
   - Forgejo: `enable-openid-connect: true` on the job (`permissions` has no effect).
2. The server URL goes in `RABBIT_SERVER` (the action's `server:` input sets it). The token audience comes from the server.
3. Install rabbit and its tested BunnyCLI with the action `activout/setup-whiterabbit@vX.Y.Z` (on Forgejo
   `https://github.com/activout/setup-whiterabbit@vX.Y.Z`), input `server:` for `RABBIT_SERVER`, then run `rabbit -- …`.

Complete workflows: `examples/ci/github-actions.yml` and `examples/ci/forgejo-actions.yml`. No secret goes into the repository.
`rabbit admin bindings add` prints these lines for the new binding's workflow; copy them rather than writing your own.

### Moving an existing workflow to rabbit

1. Read the workflow and list every Bunny call: `bunny …`, curl or other HTTP with `AccessKey`, actions that take
   the key (e.g. `BunnyWay/actions/*`). Map each to a capability from the table. If one has no capability (e.g.
   `storage files` on a non-site zone, or a 404 with `RABBIT_DEBUG=1`), tell the user and leave that step on its key; don't widen anything.
2. Propose one binding with exactly those capabilities and the workflow's ref and trigger events; get the user's
   confirmation, then run `rabbit admin bindings add`.
3. Edit the workflow:
   - add the OIDC permission and the `setup-whiterabbit` step from the printed lines;
   - `bunny X` becomes `rabbit -- X`; curl calls become `rabbit -- api METHOD /path` (with `/mc` or `/database`);
   - remove `BUNNYNET_API_KEY` / `--api-key` / `AccessKey` from the workflow.
4. Open the change as a PR. It runs only from the bound ref, so the user merges and runs it, then checks
   `rabbit admin audit --since 1h`. Only after a green run does the user delete the repository's Bunny key secret.

Things that trip up a move (`docs/migrating.md` in the repository has the full recipes):
- **Preview apps for pull requests.** The same for Magic Containers: a pull request binding with
  `--app-prefix NAME-pr-` and `mc.read` + `mc.manage` lets each PR create or replace `NAME-pr-<N>`; a cleanup job
  with a cleanup binding (below)
  deletes the app's CDN pull zone first (`containerTemplates[0].endpoints[0].pullZoneId`), then the app. Drop
  `bunny whoami` steps from such workflows: `account.read` is not allowed on a pull request binding.
- **Preview sites for pull requests.** Like Firebase Hosting's preview channels: each PR gets its own temporary site
  `NAME-pr-<N>` at its own URL, deployed on every push and deleted after the PR closes, so reviewers see the result
  before merging. The PR's jobs use a pull request binding (`--site-prefix NAME-pr-`), which reaches only that one
  site, so the job needs no key and cannot touch production. Fork PRs get no token, so no preview.
- **Bunny Sites.** Replace `BunnyWay/actions/deploy-site` (it takes the key) with
  `rabbit -- sites deploy DIR --site NAME --force --output json` (`.production` is the URL, `.id` the deploy ID).
  Production: a binding with `--site NAME` and `sites.read` + `sites.deploy`. Previews and their cleanup: one
  binding per workflow with `--site-prefix NAME-pr-`; previews need `sites.manage` to create, cleanup to delete.
  Cleanup must run on `main` (`push` and `schedule`) with a cleanup binding, **not** on `pull_request` `closed`: after
  a merge that job's token does not name its PR and is refused. Recipe: `docs/migrating.md`.
- **Deploys.** A "create or update the app" step (`POST /mc/apps`, `PUT /mc/apps/{id}` with the whole app, often with
  environment values from CI secrets) needs `mc.manage`. Usually better: `mc.read` + `mc.deploy`, and patch only the
  image (`PATCH /mc/apps/{id}/containers/{cid}` with `imageTag`, `imageRegistryId`, `imageNamespace`, `imageName`);
  the app and its environment are set once by hand. Say which you chose and why.
- **Database tokens.** A step that uses a stored database token can mint one per run with `db.read` + `db.token`:
  `rabbit -- db tokens create --expiry 1h --no-save --force --output json | jq -r .token`, then `::add-mask::` it.
  Always pass `--expiry` (the default never expires). The database comes from the `db_…` ID or from
  `BUNNY_DATABASE_URL` in a `.env` file; rabbit removes `BUNNY_*` environment variables before BunnyCLI starts.
  `rabbit -- db migrations apply --force` without `--token` mints its own 30-minute token.
- **The workflow path.** `--workflow` is the path the forge runs: Codebahn and other Forgejo servers run
  `.github/workflows/` when there is no `.forgejo/workflows/`.
- **Tags.** A deploy on `v*` tags needs a binding with `--ref-prefix refs/tags/v` instead of `--ref`; the repository's
  tag protection then decides who may push such a tag.

## Bindings

A binding lets matching CI jobs act **on behalf of the user who created it**, with that user's stored Bunny key and
only the listed capabilities.

```sh
rabbit admin bindings list

# GitHub: the numeric IDs make the binding survive renames. Get them with
#   gh api repos/OWNER/REPO --jq '.id, .owner.id'
rabbit admin bindings add --issuer github --repository OWNER/REPO \
  --repository-id 123456789 --repository-owner-id 987654 \
  --ref refs/heads/main --workflow .github/workflows/deploy.yml \
  --app my-app-test --capability mc.read --capability mc.deploy --description "Deploy to test"

# Forgejo: matched by name (Forgejo tokens carry no repository ID).
rabbit admin bindings add --issuer codebahn --repository OWNER/REPO \
  --ref refs/heads/main --workflow .forgejo/workflows/deploy.yml \
  --app my-app-test --capability mc.read --capability mc.deploy --description "Deploy to test"

rabbit admin bindings rm 3
```

- `--issuer` is a trusted issuer name configured on the server (e.g. `github`, `codebahn`).
- `--ref` is optional and exact (`refs/heads/…` or `refs/tags/…`).
  - With it, only that branch or tag matches.
  - Without it, the workflow matches from any branch or tag.
  - `--ref-prefix PREFIX` instead of `--ref`: only refs that start with it, e.g. `refs/tags/v` for release tags. No
    wildcards: `refs/tags/v`, not `refs/tags/v*`. Prefer it to no ref at all.
  - **Before leaving it out**, ask the user how the repository protects the refs that can run the workflow: who may
    push branches and tags, rulesets, or on GitHub a protected environment (add `--environment`). Anyone who can push
    any branch can otherwise change the workflow there and use the binding.
- `--workflow` takes the workflow file path. The binding stores `<repository>/<path>@<ref>`, and the job's
  `workflow_ref` must match it exactly.
- `--event` defaults to `push` and `workflow_dispatch`. `pull_request` is refused except on a pull request binding.
- `--site NAME` (repeatable) names the Bunny Sites the binding's `sites.*` capabilities reach; required with `sites.*`.
- `--app NAME` (repeatable) limits the binding's `mc.*` to those apps. Prefer it for every container deploy.
- `--app-prefix PREFIX` makes a pull request binding for preview apps: each job reaches only the app
  `<prefix><PR number>`. It can be combined with `--site-prefix` in one binding.
- `--site-prefix PREFIX` makes a pull request binding: only `pull_request` jobs (the default event then), no `--ref`, only
  `sites.*`, and each job reaches exactly the site `<prefix><PR number>`. Fork PRs get no OIDC token at all.
- A prefix with `--ref refs/heads/main` and `--event push --event schedule` makes a cleanup binding: it reaches every
  `<prefix><PR number>`, only to read and delete (`sites.read`, `sites.manage`, `mc.read`, `mc.manage`).
- GitHub only: `--environment` and `--job-workflow-ref` narrow the binding further.
- **There is no edit.** To change a binding, `rm` the old one and add the new one; two bindings that both match a job
  are refused as ambiguous.

Good bindings:
- one per repository and workflow, with a ref unless the workflow must run from several refs;
- only the capabilities that workflow uses, typically `mc.read` + `mc.deploy` with `--app` for a container deploy;
- `mc.deploy`, `mc.env` and `mc.manage` only with `--app` or `--app-prefix` (the server refuses them without);
- `mc.manage` and `db.token` only when the workflow really creates or deletes things or issues tokens;
- removed when the workflow is retired.

## Deploying a White Rabbit server on bunny.net

Follow "Deploy on bunny.net, step by step" in `docs/deploy.md` (github.com/activout/nordray-whiterabbit). In
short: a Bunny Database and its token, an encryption key, a Magic Containers app with one instance running a pinned
digest of `ghcr.io/activout/nordray-whiterabbit` on port 8080, the `Federation__*` settings for the CI issuers, a
hostname with HTTPS, then `/ready` returns 200.

- This is the one step that needs the bunny.net API key itself, so the user runs BunnyCLI with their own key. Prefer
  the SE region unless the user says otherwise.
- Secrets (encryption key, database token, Mailjet keys) never go into a command line, a file in the repository or
  a message: write them through files in `mktemp -d` and post them with curl and a header file, or use the user's
  secrets loader.
- Remind the user to store the encryption key safely: without it the stored bunny.net keys are lost.
