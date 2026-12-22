// Turns the binaries in dist/ into npm packages in dist/npm/.   node scripts/npm-build.mjs 0.1.1
import { chmodSync, copyFileSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';

const version = process.argv[2];
if (!/^\d+\.\d+\.\d+(-[\w.]+)?$/.test(version || '')) throw new Error('usage: npm-build.mjs <version>');
process.chdir(new URL('..', import.meta.url).pathname);

const common = {
  version, license: 'MIT', homepage: 'https://brittytino.github.io/envx/',
  repository: { type: 'git', url: 'git+https://github.com/brittytino/envx.git' },
  bugs: 'https://github.com/brittytino/envx/issues',
};
const write = (dir, pkg) => writeFileSync(`${dir}/package.json`, JSON.stringify(pkg, null, 2) + '\n');
rmSync('dist/npm', { recursive: true, force: true });

const optionalDependencies = {};
for (const [os, goos] of [['linux', 'linux'], ['darwin', 'darwin'], ['win32', 'windows']]) {
  for (const [cpu, goarch] of [['x64', 'amd64'], ['arm64', 'arm64']]) {
    const ext = os === 'win32' ? '.exe' : '';
    const dir = `dist/npm/envx-${os}-${cpu}`;
    mkdirSync(`${dir}/bin`, { recursive: true });
    copyFileSync(`dist/envx-${goos}-${goarch}${ext}`, `${dir}/bin/envx${ext}`);
    chmodSync(`${dir}/bin/envx${ext}`, 0o755);
    copyFileSync('LICENSE', `${dir}/LICENSE`);
    writeFileSync(`${dir}/README.md`, `The ${os} ${cpu} program for [@brittytino/envx](https://www.npmjs.com/package/@brittytino/envx). Install that instead.\n`);
    const name = `@brittytino/envx-${os}-${cpu}`;
    write(dir, { name, description: `envx for ${os} ${cpu}`, ...common, os: [os], cpu: [cpu], files: ['bin'], preferUnplugged: true });
    optionalDependencies[name] = version;
  }
}

const dir = 'dist/npm/envx';
mkdirSync(`${dir}/bin`, { recursive: true });
copyFileSync('npm/envx.js', `${dir}/bin/envx.js`);
copyFileSync('npm/README.md', `${dir}/README.md`);
copyFileSync('LICENSE', `${dir}/LICENSE`);
write(dir, {
  name: '@brittytino/envx', description: 'One .env for your whole team. Share environment variables across developers, servers and CI. Free and open source.',
  ...common, keywords: ['env', 'dotenv', 'environment-variables', 'secrets', 'secrets-management', 'monorepo', 'cli', 'self-hosted'],
  bin: { envx: 'bin/envx.js' }, files: ['bin'], engines: { node: '>=16' }, optionalDependencies,
});
console.log(`npm packages ${version} are in dist/npm`);
