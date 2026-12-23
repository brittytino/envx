# Contribute to envx

Thank you for helping. You don't have to write code: a clear bug report, a better sentence in the guides or an answer in [Discussions](https://github.com/brittytino/envx/discussions) helps too.

## Report a problem

[Open an issue](https://github.com/brittytino/envx/issues/new/choose): what you did, what you expected, what happened, and the output of `envx version`. **Leave out values, tokens and setup links.**

Security problems don't belong in a public issue. See [SECURITY.md](SECURITY.md).

## Run it from source

You need Git and [Go](https://go.dev/dl/) 1.26 or newer. There is no other build step.

```bash
git clone https://github.com/brittytino/envx
cd envx
make run        # http://localhost:8080, with its data in ./data
make test       # vet and all tests
```

On Windows without `make`: `go run . server` and `go test ./...`.

The web app in `web/` is plain JavaScript that is packed into the program. Build again after you change it.

## Where is what?

| Folder | |
|---|---|
| `internal/server` | the API, access rules and background jobs |
| `internal/vault` | encryption |
| `internal/db` | the tables, and how they change between versions |
| `internal/cli` | the `envx` command |
| `internal/github`, `internal/hosting`, `internal/oidc` | connections to other services |
| `web` | the web app |
| `install`, `deploy` | installers and the AWS stack |

[How it is built](https://envx.tinobritty.in/docs/how-it-is-built) explains how the parts work together.

## Send a change

1. For something big, open an issue first, so that you don't work for nothing.
2. Fork the repository and make a branch. One pull request, one change.
3. Add a test. For access rules, test who may do it **and** who may not.
4. Run `gofmt` and `make test`.
5. Open the pull request, and say what it changes and why.

GitHub then runs the tests, builds the Docker image and uses it.

A few rules:

- Never put a real key into a test or a screenshot.
- Values must never end up in logs, error messages or the activity log.
- Only change the tables by adding a new step at the end of the list in `internal/db`. Existing servers have already run the older ones.
- Think twice before you add a library. One small program with few parts is the point of envx.

By sending a change you agree that it is published under the [MIT license](LICENSE). Please follow the [code of conduct](CODE_OF_CONDUCT.md).
