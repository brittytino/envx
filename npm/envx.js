#!/usr/bin/env node
// Starts the native envx program that npm installed for this computer.
'use strict';
const { spawn } = require('child_process');
const os = require('os');

const pkg = `@brittytino/envx-${process.platform}-${process.arch}`;
const file = process.platform === 'win32' ? 'envx.exe' : 'envx';
let bin;
try {
  bin = require.resolve(`${pkg}/bin/${file}`);
} catch {
  console.error(`envx: the package ${pkg} is not installed.\n` +
    'If your computer is supported, reinstall without --omit=optional (or --no-optional),\n' +
    'and delete node_modules first if it was copied from another operating system.\n' +
    'Other downloads: https://github.com/brittytino/envx/releases');
  process.exit(1);
}

const child = spawn(bin, process.argv.slice(2), { stdio: 'inherit' });
child.on('error', (e) => { console.error('envx: ' + e.message); process.exit(1); });
// Ctrl+C already reaches the child through the terminal; stay alive until it has finished cleaning up.
process.on('SIGINT', () => {});
for (const s of ['SIGTERM', 'SIGHUP']) process.on(s, () => child.kill(s));
child.on('exit', (code, signal) => process.exit(signal ? 128 + (os.constants.signals[signal] || 0) : code));
