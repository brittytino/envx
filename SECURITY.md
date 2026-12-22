# Security

## Report a problem

Please don't write details into a public issue. Use **Security → Report a vulnerability** on [this repository](https://github.com/brittytino/envx/security), which only the maintainers can read. If that button isn't there, open an issue that says only that you found something, and we agree on a private way.

Say which version you use, what somebody could do, and how to repeat it. Only test on a server of your own.

## Versions

Fixes go into the newest release. Update with the command you installed envx with.

## What to expect of envx

- Values are encrypted on the server, and the server can decrypt them. Whoever controls the server and its master key can read everything.
- `envx run --mask` and the commit check prevent accidents. They don't stop somebody who wants to get a value out.
- There has been no outside security audit.

More: [how envx protects your secrets](docs/PLAN.md#5-security-model).
