# gatekeeper-app

A static page for the `demo-ephemeral` demo in `sedemo-platform`. It shows the commit it was built from, and serves it at `/version.json` so Kargo can check which version is running.

| Trigger | Image tag |
|---|---|
| Push to a PR that changes this folder | `pr-<N>-<commit>` |
| Merge to `main` | `<commit>` |

The demo is explained in `sedemo-platform/apps/demo-ephemeral/README.md`.
