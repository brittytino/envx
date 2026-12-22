# envx

One `.env` for your whole team. Free and open source.

```bash
npm install -D @brittytino/envx
npx envx login --web --server https://env.example.com
npx envx init --create --scan
```

```json
"scripts": { "dev": "envx run -- next dev" }
```

`envx run` starts your command with the right variables. Nothing is written to disk, and it works with any language.

This package is the command-line tool. It talks to an envx server that you host yourself:
[set one up](https://github.com/brittytino/envx#quick-start-server).

npm downloads only the ready-made program for your system (macOS, Linux, Windows; x64 and arm64).
There are no install scripts and no other dependencies.

[Documentation](https://github.com/brittytino/envx) · MIT license
