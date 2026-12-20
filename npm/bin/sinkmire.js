#!/usr/bin/env node
// Sinkmire installer front end for npm: `npx sinkmire install ...`.
//
// It downloads install.sh from the GitHub release that matches this package's
// version, checks it against the release's SHA256SUMS, and runs it as root
// (through sudo when needed). The installer then fetches the rest of that same
// release (binary, config template, uninstaller), also checksum verified.
// No dependencies; Node 18+ (built-in fetch).
'use strict';
const { spawnSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const pkg = require('../package.json');
const base = process.env.SINKMIRE_RELEASE_BASE ||
  `https://github.com/lewisjohnvillamor/sinkmire/releases/download/v${pkg.version}`;

const HELP = `sinkmire ${pkg.version} (npm installer)

  npx sinkmire install --app web=3000 --patch-nginx        nginx on the host, app on port 3000
  npx sinkmire install --traefik --domain api.example.com  Coolify / Traefik in Docker
  npx sinkmire configure --mode shadow                     change the existing install
  npx sinkmire status                                      counters of the running install
  npx sinkmire uninstall                                   remove it, proxy back to the app

install/configure take the installer's options: --app, --patch-nginx, --traefik,
--domain, --cloudflare, --allow-ip, --profile, --mode, --upstream, --upstream-timeout,
--wazuh, --dry-run. Full list: npx sinkmire install --help
Runs on the Linux server itself and needs root (it uses sudo if you are not root).`;

function fail(msg) { console.error(`sinkmire: ${msg}`); process.exit(1); }

async function download(name) {
  const res = await fetch(`${base}/${name}`, { redirect: 'follow' });
  if (!res.ok) fail(`could not download ${base}/${name} (HTTP ${res.status})`);
  return Buffer.from(await res.arrayBuffer());
}

function run(cmd, args) {
  const asRoot = typeof process.getuid === 'function' && process.getuid() === 0;
  // sudo drops the environment: pass the release base on so the installer
  // fetches the rest of the same release.
  const full = asRoot ? [cmd, args] : ['sudo', ['env', `SINKMIRE_RELEASE_BASE=${base}`, cmd, ...args]];
  const env = { ...process.env, SINKMIRE_RELEASE_BASE: base };
  const r = spawnSync(full[0], full[1], { stdio: 'inherit', env });
  if (r.error) fail(r.error.message);
  process.exit(r.status === null ? 1 : r.status);
}

async function installer(args) {
  const [script, sums] = await Promise.all([download('install.sh'), download('SHA256SUMS')]);
  const want = sums.toString('utf8').split('\n')
    .map((l) => l.trim().split(/\s+/)).find((p) => (p[1] || '').replace(/^\*/, '') === 'install.sh');
  if (!want) fail('SHA256SUMS has no entry for install.sh');
  const got = crypto.createHash('sha256').update(script).digest('hex');
  if (got !== want[0]) fail(`install.sh checksum mismatch (got ${got}, expected ${want[0]})`);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinkmire-'));
  const file = path.join(dir, 'install.sh');
  fs.writeFileSync(file, script, { mode: 0o700 });
  run('bash', [file, ...args]);
}

async function main() {
  const [cmd, ...args] = process.argv.slice(2);
  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') { console.log(HELP); return; }
  if (cmd === 'version' || cmd === '--version') { console.log(pkg.version); return; }
  if (process.platform !== 'linux') fail('run this on the Linux server you want to protect (it installs a service there)');
  switch (cmd) {
    case 'install':
    case 'configure':
      return installer(args);
    case 'status':
      return installer(['--status']);
    case 'uninstall':
      if (fs.existsSync('/opt/sinkmire/uninstall.sh')) return run('bash', ['/opt/sinkmire/uninstall.sh']);
      return fail('no /opt/sinkmire/uninstall.sh here (installed from a clone? run its ./uninstall.sh)');
    default:
      fail(`unknown command '${cmd}' (try: npx sinkmire help)`);
  }
}

main().catch((e) => fail(e && e.message ? e.message : String(e)));
