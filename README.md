# SE Demo Monorepo

This repo houses the custom applications used by Akuity teams in customer demos. Each subdirectory is either a deployable app or a supporting config directory.

## Applications

| Directory | Image | Used By |
|-----------|-------|---------|
| [`rollouts-app`](rollouts-app/) | `ghcr.io/akuity/sedemo-monorepo-rollouts-app` | [progressive-delivery](https://github.com/akuity/sedemo-platform/tree/main/apps/progressive-delivery), [demo-rollouts](https://github.com/akuity/sedemo-platform/tree/main/apps/demo-rollouts/kargo), [platform-golden-path](https://github.com/akuity/sedemo-platform/tree/main/apps/platform-golden-path) |
| [`active-active`](active-active/) | `ghcr.io/akuity/sedemo-monorepo-active-active` | [active-active](https://github.com/akuity/sedemo-platform/tree/main/apps/active-active/kargo) |
| [`verification-snow-demo`](verification-snow-demo/) | `ghcr.io/akuity/sedemo-monorepo-snow-demo` | [demo-snow](https://github.com/akuity/sedemo-platform/tree/main/apps/demo-snow/kargo) |
| [`beyond-k8s/lambda-app`](beyond-k8s/lambda-app/) | ECR: `sedemo/beyond-k8s-lambda` | [beyond-k8s](https://github.com/akuity/sedemo-platform/tree/main/apps/beyond-k8s/kargo) |
| [`beyond-k8s/fargate`](beyond-k8s/fargate/) | `ghcr.io/akuity/sedemo-monorepo-fargate-app` | [beyond-k8s](https://github.com/akuity/sedemo-platform/tree/main/apps/beyond-k8s/kargo) |

## Special Directories

### `golden-path`

One folder per app team. Each has a `platform/app-values.yaml`, and becomes a Kargo project named `golden-path-<team>`. Add or remove a team with the **Create Golden Path Team** and **Delete Golden Path Team** workflows. See [platform-golden-path](https://github.com/akuity/sedemo-platform/tree/main/apps/platform-golden-path).

`governed` and `templated` are the older versions of this and will be removed.

### `beyond-k8s`

Contains the Fargate app, Lambda app, and supporting config/env directories for the beyond-k8s demo. See [`beyond-k8s/env/README.md`](beyond-k8s/env/README.md) for AWS account and ECR details.

## Platform Repo

All Kargo pipeline definitions, Argo CD ApplicationSets, and cluster configuration live in [sedemo-platform](https://github.com/akuity/sedemo-platform).
