# gatekeeper-app

A static page for the `demo-ephemeral` demo in `sedemo-platform`. It shows the commit it was built from, and serves it at `/version.json` so Kargo can check which version is running.

| Trigger | Image tag |
|---|---|
| Push to a PR that changes this folder | `pr-<N>-<commit>` |
| Merge to `main` | `<commit>` |

A merge with `[skip ci]` in its message builds no image. Run the "Publish gatekeeper-app image" workflow to build it later.

The demo is explained in `sedemo-platform/apps/demo-ephemeral/README.md`.
