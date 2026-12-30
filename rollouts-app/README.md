# rollouts-app

test test test

Source application for the [demo-rollouts Kargo pipeline](https://github.com/akuity/sedemo-platform/tree/main/apps/demo-rollouts/kargo) and the [templated-teams](https://github.com/akuity/sedemo-platform/tree/main/templated-teams) demos.

A simple Go web app that displays a colored tile. The color changes with each image tag, making it easy to visually confirm canary weight shifts and multi-region rollouts during live demos.

## Image

Published to: `ghcr.io/akuity/sedemo-monorepo-rollouts-app`

Tags are `<build>-<color>`, with `-bad` added for a bad release:

| Tag | Behavior |
|-----|----------|
| `50-blue` | Healthy |
| `51-green-bad` | About half of requests to `/color` return a 500 |

The color and error rate are built into the image (`COLOR` and `ERROR_RATE` in the Dockerfile). `ERROR_RATE` is inverted: 85 means about 15% of requests fail.

## Releasing

Pushing a change to this directory on `main` builds a good image with the next color.

To choose the color, or to build a bad image, run [Publish new image](https://github.com/akuity/sedemo-monorepo/actions/workflows/publish-rollouts-app.yml) by hand:

```bash
gh workflow run publish-rollouts-app.yml -R akuity/sedemo-monorepo -f color=green -f bad=true
```

Each build also deletes older images and keeps the newest five tags, so keep a mix of good and bad.

## Used By

| Demo | Pipeline |
|------|----------|
| progressive-delivery | dev → staging → prod-canary, prod-auto-rollback and prod-database |
| demo-rollouts | dev → staging (PR approval) → prod (multi-region: amer-east, amer-west, emea) with Jira change management |
| templated-teams | each team gets dev → staging → prod with PR-based approval and optional Argo Rollouts canary |
