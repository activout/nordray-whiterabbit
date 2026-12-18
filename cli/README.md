# rabbit

`rabbit` runs bunny.net's official [BunnyCLI](https://github.com/BunnyWay/cli) (`bunny`) through a
[Nordray White Rabbit](../README.md) server, so CI jobs never hold the real bunny.net API key. Locally, use `bunny`
with your own key; use rabbit to manage bindings and to try a workflow's commands with its capabilities.

```sh
rabbit env add prod https://whiterabbit.example.com
rabbit auth login            # browser sign-in (OIDC + PKCE), session kept in the OS credential store
rabbit auth whoami
rabbit -- whoami             # everything after -- goes to BunnyCLI, unchanged
rabbit --capabilities sites.read -- sites list
rabbit -- --help             # BunnyCLI's help, not rabbit's
```

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/activout/nordray-whiterabbit/main/scripts/install-rabbit.sh | sh -s -- v0.1.0
```

The script downloads the release archive and `SHA256SUMS` from GitHub Releases, and refuses to install if the
checksum is missing or wrong. Pin a version in CI. Windows: download the zip from the release page.

BunnyCLI must be installed separately (`npm i -g @bunny.net/cli`, or its install script); rabbit never downloads it.
On Windows, rabbit runs the native `bunny.exe` that npm installs next to its `bunny.cmd` launcher, never the launcher through `cmd.exe`; set `RABBIT_BUNNY` to `bunny.exe` if it is elsewhere.
In GitHub Actions or Forgejo Actions, use the action [`activout/setup-whiterabbit`](https://github.com/activout/setup-whiterabbit)
instead: each tag installs that rabbit release and the BunnyCLI version it was tested with. That version is recorded
only in `TESTED_BUNNY_CLI_VERSION` in [`action/action.yml`](../action/action.yml); input `bunny-cli-version`
overrides it, e.g. for a BunnyCLI security fix.

## How it works

1. **Authenticate.**
   - Interactively, `rabbit auth login` opens White Rabbit's `/cli/login` in the system browser. After the emailed one-time code and a confirmation, White Rabbit redirects to a loopback listener on `127.0.0.1` with a one-time code bound to rabbit's PKCE (S256) challenge, so only this rabbit process can redeem it. No secret is shipped in the binary.
   - Once, store your bunny.net API key with `rabbit admin key set` (hidden prompt, or `rabbit admin key set < key.txt`). It is never taken from the command line.
   - In GitHub Actions or Forgejo Actions, rabbit requests the job's own OIDC token instead.
2. **Exchange.** The login code (with its verifier) or the CI identity token is exchanged at `/api/cli/exchange` for a White Rabbit session. An interactive session may use every capability; limit what a `rabbit -- …` command may do with `rabbit --capabilities a,b -- …` or `RABBIT_CAPABILITIES=a,b`.
   - Interactive sessions are stored only in the OS credential store (macOS Keychain, Windows Credential Manager, Secret Service on Linux). Without one, nothing is saved and the next command asks you to sign in again.
   - There are no refresh tokens: sign in again when the session expires (8 hours).
3. **`rabbit -- …`**
   - rabbit starts a forwarder on `127.0.0.1` and runs `bunny` with `BUNNYNET_API_URL` pointing at it and a one-time local key.
   - The forwarder obtains 5-minute virtual credentials from White Rabbit and renews them before they expire, so long-running commands work. It forwards each call to `<server>/proxy/api.bunny.net/…`.
   - `bunny` never sees a White Rabbit credential or a real key.
4. **The child environment.**
   - Removed: inherited `BUNNYNET_*` and `BUNNY_*` variables, CI token variables (`ACTIONS_ID_TOKEN_REQUEST_*`, `ACTIONS_RUNTIME_*`, `GITHUB_TOKEN`, `FORGEJO_TOKEN`) and `RABBIT_*`.
   - Set: `NO_PROXY`, so the local key never goes through an HTTP proxy, and `BUNNYNET_DASHBOARD_URL`, pointed at a dead address so `bunny login` cannot reach the real dashboard.
   - `--api-key` is refused.
5. **Passed through unchanged:** stdin, stdout, stderr, signals and the exit code.

**The `/database` and `/mc` prefixes.** BunnyCLI 0.22.0–0.24.0 drop them when `BUNNYNET_API_URL` is set. The forwarder restores them for the known Database and Magic Containers paths. BunnyCLI 0.25.0 keeps them, and the forwarder leaves prefixed paths alone.

**Fails closed.** These all stop rabbit before `bunny` starts:
- no session, or an expired one;
- a refused credential;
- a missing BunnyCLI;
- a server URL that is not HTTPS (plain HTTP is allowed only for `localhost`).

rabbit never falls back to talking to api.bunny.net directly.

**Commands that talk to other hosts.**
- `sites …` works with the `sites.*` capabilities. BunnyCLI uploads site files to Edge Storage itself; rabbit is its
  HTTPS proxy and terminates TLS for the Edge Storage hosts only, with a CA created for that run (set as
  `NODE_EXTRA_CA_CERTS`), and sends those requests to White Rabbit, which adds the zone password. Every other
  connection is tunnelled unchanged, through your own `HTTPS_PROXY` if you have one (`http://` or `https://`; other
  schemes are refused). `NO_PROXY` entries that would cover the Edge Storage hosts (`*`, `bunnycdn.com`, …) are left
  out for BunnyCLI, so its storage requests always go through rabbit.
- `storage files` on a zone that is not a Bunny Site's is not supported: White Rabbit never hands out zone passwords.
- `db shell` works when the session has `db.token`. White Rabbit issues the database token, and BunnyCLI then connects to the database host directly with it.

**Redacted values.** Magic Containers commands that show environment variable values (`apps env list/pull`, `apps pull`) see redacted values through rabbit; White Rabbit never returns them. `apps env set` and `apps env remove` still work with `mc.env`: they send every variable back, and White Rabbit puts the current value back wherever it finds the placeholder.

## Choosing the server

| | |
|---|---|
| `rabbit env add NAME URL`, `env use NAME`, `env list`, `env remove NAME` | Named servers in `<config dir>/rabbit/config.json` (`RABBIT_CONFIG` overrides). URLs only, never credentials |
| `--env NAME`, `--server URL` | Per command |
| `RABBIT_ENV`, `RABBIT_SERVER` | For CI or scripts |

With several environments and none selected, rabbit refuses to guess. Interactive commands always print the server they use.

## CI

| | GitHub Actions | Forgejo Actions |
|---|---|---|
| Job setting | `permissions: id-token: write` | `enable-openid-connect: true` on the job (`permissions` has no effect) |
| Detected by | `GITHUB_ACTIONS=true` | `FORGEJO_ACTIONS=true` |
| Binding matches | repository ID, workflow, events (optionally ref, owner ID, environment, reusable workflow) | repository name, workflow, events (optionally ref) |

Set `RABBIT_SERVER`. The token audience comes from the server (`/api/cli/config`). Pull-request events can never obtain a credential. A human creates the binding once:

```sh
rabbit admin bindings add --issuer github --repository acme/app --repository-id 123456789 \
  --ref refs/heads/main --workflow .github/workflows/deploy.yml --app my-app --capability mc.read --capability mc.deploy
rabbit admin bindings list
rabbit admin bindings rm 3
rabbit admin audit --since 7d --binding 3   # what that workflow did, oldest first; --json for everything
```

Leave out `--ref` to accept the workflow from any branch or tag, or use `--ref-prefix refs/tags/v` instead to accept
only refs that start with it (e.g. release tags `v1.2.3`). Then protect the refs that can run it in the repository: who
may push them, rulesets (tag protection for `v*`), or a protected GitHub environment (`--environment`).

`bindings add` prints the lines the bound workflow needs (OIDC permission, `RABBIT_SERVER`, installing BunnyCLI and this
rabbit version). See [`examples/ci`](../examples/ci) for complete workflows.

## AI agents

rabbit carries a skill for AI agents ([`internal/skill/SKILL.md`](internal/skill/SKILL.md)) that describes how to use it and
manage bindings:

```sh
rabbit skill install            # into ~/.claude/skills/ ($CLAUDE_CONFIG_DIR if set) and ~/.agents/skills/ (Codex,
                                # Gemini CLI, Copilot, OpenCode), each only if ~/.claude or ~/.agents exists; rerun after upgrading
rabbit skill install --dir DIR  # another agent's skill directory
rabbit skill print              # to stdout
```

## Other variables

`RABBIT_AUTH=ci|interactive` overrides CI detection. `RABBIT_BUNNY` is the BunnyCLI path (default: `bunny` on `PATH`).
`RABBIT_DEBUG=1` logs forwarded method, path and status, never headers or bodies.

## Development

```sh
go vet ./... && go test -race ./...
go run github.com/goreleaser/goreleaser/v2@v2.20.2 release --snapshot --clean --skip=publish
```

Releases are built by `.github/workflows/cli.yml` when a `vX.Y.Z` tag is pushed.
