# Moving a workflow to White Rabbit

The rabbit agent skill (`rabbit skill install`) knows these steps; you can ask your agent to do the move.

1. Find what the job does with Bunny: BunnyCLI, curl with `AccessKey`, or an action that takes the key. Map each call
   to its capability ([table](../README.md#capabilities)). An operation that is not supported stays where it is.
2. `rabbit admin bindings add` for that repository and workflow with only those capabilities. It prints the lines the
   workflow needs: the OIDC permission (GitHub `id-token: write`, Forgejo `enable-openid-connect: true`),
   `RABBIT_SERVER`, and installing BunnyCLI and a pinned rabbit.
3. Replace `bunny …` with `rabbit -- …` and curl calls with `rabbit -- api METHOD /path`. Run the workflow from the
   bound ref, check `rabbit admin audit --since 1h`, then delete the `BUNNYNET_API_KEY` secret from the repository.

Complete workflows: [`examples/ci`](../examples/ci).

## Deploy a new image

A deploy that only changes the image needs `mc.read` + `mc.deploy`, not `mc.manage`. Find the app, the registry and
the container, then patch only the image fields:

```sh
APP_ID=$(rabbit -- api GET /mc/apps --output json | jq -r --arg n "$APP_NAME" '.items[] | select(.name == $n) | .id')
REGISTRY_ID=$(rabbit -- api GET /mc/registries --output json | jq -r '.items[] | select(.hostName == "codebahn.net" and .isPublic == false) | .id')
CONTAINER_ID=$(rabbit -- api GET "/mc/apps/$APP_ID" --output json | jq -r '.containerTemplates[] | select(.name == "web") | .id')
rabbit -- api PATCH "/mc/apps/$APP_ID/containers/$CONTAINER_ID" --output json \
  --body "$(jq -n --arg tag "$TAG" --arg r "$REGISTRY_ID" '{imageTag: $tag, imageRegistryId: $r, imageNamespace: "acme", imageName: "app"}')"
```

A workflow that creates or replaces the whole app (`POST /mc/apps`, `PUT /mc/apps/{id}`) needs `mc.manage`, which
also lets it delete any app. When it sends environment values from CI secrets, prefer creating the app and its
environment once by hand and patching only the image.

## Bunny Sites and preview sites

`BunnyWay/actions/deploy-site` takes the key, so call BunnyCLI through rabbit instead. Its JSON has the deploy ID
(`.id`) and the URL (`.production`). A site with [previews](../README.md#preview-sites-for-pull-requests) has three
bindings, one per workflow:

```sh
# Production: v* tags deploy the site itself.
rabbit admin bindings add --issuer codebahn --repository acme/example-site --workflow .github/workflows/deploy-production.yml \
  --site example-site --capability sites.read --capability sites.deploy --description "example-site production"
# Previews: each pull request creates and updates example-site-pr-<N>.
rabbit admin bindings add --issuer codebahn --repository acme/example-site --workflow .github/workflows/deploy-preview.yml \
  --site-prefix example-site-pr- --capability sites.read --capability sites.deploy --capability sites.manage --description "example-site previews"
# Cleanup: a job on main deletes the previews of closed pull requests. It can only read and delete previews.
rabbit admin bindings add --issuer codebahn --repository acme/example-site --ref refs/heads/main \
  --workflow .github/workflows/deploy-cleanup.yml --event push --event schedule --event workflow_dispatch \
  --site-prefix example-site-pr- --capability sites.read --capability sites.manage --description "example-site preview cleanup"
```

The preview job (`on: pull_request`, types `opened`, `synchronize`, `reopened`):

```sh
SITE="example-site-pr-$PR_NUMBER"
rabbit -- sites show "$SITE" > /dev/null 2>&1 || rabbit -- sites create "$SITE" --region SE --no-link --output json
URL=$(rabbit -- sites deploy dist --site "$SITE" --force --output json | jq -r .production)
# then post or update "$URL" as a PR comment with the job's own token
```

The cleanup job runs on `push` to `main` and on a `schedule`, not when a pull request closes: after a merge, such a job
runs on the merge commit (Forgejo) or the base branch (GitHub), so its token does not say which pull request it was and
White Rabbit refuses it. The schedule also catches pull requests closed without a merge.

```yaml
on:
  push:
    branches: [main]
  schedule:
    - cron: "17 3 * * *"
  workflow_dispatch:
```

```sh
set -euo pipefail
PREFIX=example-site-pr-
sites=$(rabbit -- sites list --output json | jq -r --arg p "$PREFIX" '.[].name | select(startswith($p))')
for site in $sites; do
  # API_URL, REPO and TOKEN are github.api_url, github.repository and the job's own token.
  state=$(curl -fsS -H "Authorization: token $TOKEN" "$API_URL/repos/$REPO/pulls/${site#"$PREFIX"}" | jq -r .state)
  if [ "$state" = closed ]; then rabbit -- sites delete "$site" --force; fi
done
```

GitHub and Forgejo both set `github.api_url` and `github.repository` and have this `/pulls/<N>` endpoint, so the job is the
same on both. The job's token must be able to read pull requests (GitHub: `pull-requests: read`).

Don't hide errors with `2>/dev/null`: a refused job then looks like a site that does not exist.

Production is the same `sites deploy` with `--site example-site`.

- Custom domains (`bunny sites domains`) and DNS stay manual, with your own `bunny` CLI: they reach the whole account,
  so White Rabbit does not offer them.
- Sites imported with `bunny sites create --from-zone` keep their old zone names, so the `sites.*` capabilities cannot
  reach them. Recreate such a site with `bunny sites create`, deploy it and move its domain, or keep its workflow on
  the key.

## Preview apps for pull requests

The same as preview sites, for a Magic Containers app: each PR creates or replaces its own app `example-app-pr-<N>`
with the PR's image, and a cleanup job on `main` deletes it once the PR is closed (as for preview sites, above). The production deploy names its app.

```sh
rabbit admin bindings add --issuer codebahn --repository acme/example-app --workflow .github/workflows/deploy.yml \
  --app example-app-master --capability mc.read --capability mc.manage --description "example-app production"
rabbit admin bindings add --issuer codebahn --repository acme/example-app --workflow .github/workflows/deploy.yml \
  --app-prefix example-app-pr- --capability mc.read --capability mc.manage --description "example-app previews"
rabbit admin bindings add --issuer codebahn --repository acme/example-app --ref refs/heads/main \
  --workflow .github/workflows/cleanup.yml --event push --event schedule --event workflow_dispatch \
  --app-prefix example-app-pr- --capability mc.read --capability mc.manage --description "example-app preview cleanup"
```

One workflow may serve both production (`push` of a tag) and previews (`pull_request`): the two bindings never match
the same job. Cleanup runs on `main` like the one for sites. It deletes the app's CDN pull zone **before** the app,
because the pull zone can only be checked against its app while the app exists:

```sh
set -euo pipefail
PREFIX=example-app-pr-
apps=$(rabbit -- api GET /mc/apps --output json | jq -r --arg p "$PREFIX" '.items[] | select(.name | startswith($p)) | "\(.id) \(.name)"')
while read -r id name; do
  [ -n "$id" ] || continue
  state=$(curl -fsS -H "Authorization: token $TOKEN" "$API_URL/repos/$REPO/pulls/${name#"$PREFIX"}" | jq -r .state)
  [ "$state" = closed ] || continue
  zone=$(rabbit -- api GET "/mc/apps/$id" --output json < /dev/null | jq -r '.containerTemplates[0].endpoints[0].pullZoneId // empty')
  [ -z "$zone" ] || rabbit -- api DELETE "/pullzone/$zone" --output json < /dev/null
  rabbit -- api DELETE "/mc/apps/$id" --output json < /dev/null
done <<< "$apps"
```

A preview app usually needs the same environment values as production (database credentials from CI secrets). They go
in the app's body as before; White Rabbit only checks the app's name.

## A short-lived database token

For example for a script that writes to a Bunny Database. Needs `db.read` + `db.token`:

```sh
echo "BUNNY_DATABASE_URL=$BUNNY_DATABASE_URL" > .env   # or pass the db_… ID as an argument
BUNNY_DATABASE_AUTH_TOKEN=$(rabbit -- db tokens create --expiry 1h --no-save --force --output json | jq -r .token)
echo "::add-mask::$BUNNY_DATABASE_AUTH_TOKEN"
export BUNNY_DATABASE_AUTH_TOKEN
```

- Always pass `--expiry`: without it the token is full access and never expires, so every run leaves one behind.
- rabbit removes `BUNNY_*` variables before it starts BunnyCLI, and BunnyCLI finds the database from a `.env` file
  (matched exactly against the URLs Bunny lists), not from the environment.
- With `--output json` only the JSON (`token`, `expires_at`, `db_id`, `authorization`) goes to stdout.
- `rabbit -- db migrations apply --force` without `--token` creates its own 30-minute token, with the same capabilities.
