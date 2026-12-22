# Releasing

Publish a GitHub release with a new tag such as `v0.3.0` on `main`. The `ci` workflow then tests everything, attaches the downloads and checksums, pushes the Docker image, and publishes to npm if a token is set.

## npm, once

1. Create an account on [npmjs.com](https://www.npmjs.com/signup) with the username **`brittytino`**. The packages are named `@brittytino/…`, so the name has to match. Turn on two-factor.
2. Profile → **Access Tokens** → generate a **granular** token: read and write, scope `@brittytino`, short expiry, and allow it to bypass two-factor (needed for automation).
3. GitHub repository → **Settings → Secrets and variables → Actions** → new secret `NPM_TOKEN`.
4. Publish the next release. Seven packages appear: `@brittytino/envx` and one per system.
5. Run the `site` workflow again. The landing page then shows the npm option by itself.

After the first publish, npm's *trusted publishing* can replace the token.

To check the packages locally: `./scripts/release.sh && node scripts/npm-build.mjs 0.0.0-test && ./scripts/npm-test.sh`

## Website, once

GitHub repository → **Settings → Pages** → Source: **GitHub Actions**. It is then published at <https://brittytino.github.io/envx/> whenever `site/` changes on `main`.
