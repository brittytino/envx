# Releasing

Publish a GitHub release with a new tag such as `v0.3.1` on `main`. The `ci` workflow then tests everything, attaches the downloads and checksums and pushes the Docker image. That takes about 5 minutes; the downloads and the AWS command work once it is green.

## Website, once

GitHub repository → **Settings → Pages** → Source: **GitHub Actions**. It is then published at <https://brittytino.github.io/envx/> whenever `site/` changes on `main`.
