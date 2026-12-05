# Setup Nordray White Rabbit

Installs [rabbit](https://github.com/activout/nordray-whiterabbit) and the [BunnyCLI](https://www.npmjs.com/package/@bunny.net/cli)
version that rabbit release was tested with. A job then runs `rabbit -- <bunny arguments>` through a White Rabbit
server, with only the capabilities of its binding, and the repository holds no bunny.net API key.

Each tag of this action is the rabbit release of the same name. `v0` follows the latest 0.x release.

## GitHub Actions

```yaml
permissions:
  contents: read
  id-token: write # rabbit exchanges the job's OIDC token

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: activout/setup-whiterabbit@v0.6.0
        with:
          server: https://whiterabbit.example.com
      - run: rabbit -- apps list
```

## Forgejo Actions (Codeberg, Codebahn, …)

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    enable-openid-connect: true # Forgejo ignores `permissions: id-token: write`
    steps:
      - uses: https://github.com/activout/setup-whiterabbit@v0.6.0
        with:
          server: https://whiterabbit.example.com
      - run: rabbit -- apps list
```

The runner needs `npm`, `curl` and `tar`. A binding on the White Rabbit server must match the job:
`rabbit admin bindings add` prints the lines for its workflow.

## Inputs

| Input | Default | |
|---|---|---|
| `server` | (none) | White Rabbit server URL, exported as `RABBIT_SERVER` |

This repository is published from `action/` in
[activout/nordray-whiterabbit](https://github.com/activout/nordray-whiterabbit); open issues and pull requests there.
