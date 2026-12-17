// plants.mjs: run the check on a clean bed and on each planted fault, and compare the finding ids we expected
// with the ones the check printed. usage: node test/plants.mjs <current bed dir> <old bed dir>
import { spawnSync } from 'node:child_process';
import { copyFileSync, readFileSync, writeFileSync, statSync, openSync, readSync, closeSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setup, start, stop, login, seed, api, publicPolicy } from './bed.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const CHECK = join(here, '..', 'check.mjs');
const [cur, old] = process.argv.slice(2);
const P1 = 8055, P2 = 8056;
let fails = 0;

function check(port, token, extra = [], label) {
  const json = join(cur, `findings-${label}.json`);
  const r = spawnSync(process.execPath, [CHECK, `http://127.0.0.1:${port}`, `out=${join(cur, `report-${label}.md`)}`, `json=${json}`, ...extra],
    { env: { ...process.env, DIRECTUS_TOKEN: token }, encoding: 'utf8' });
  const got = r.status === 2 ? [`ERROR ${r.stderr.trim()}`] : JSON.parse(readFileSync(json, 'utf8')).map(f => f.id + (f.collection ? `:${f.collection}:${f.action}` : '')).sort();
  return { exit: r.status, got, out: r.stdout.trim() };
}
function compare(label, expected, res, alsoMust) {
  const exp = expected.slice().sort();
  const ok = JSON.stringify(exp) === JSON.stringify(res.got) && (!alsoMust || alsoMust(res));
  if (!ok) fails += 1;
  console.log(`\n## ${label}\nexpected: ${exp.join(' ') || 'no findings'}\nprinted:  ${res.got.join(' ') || 'no findings'} (exit ${res.exit})\n${res.out}\nverdict:  ${ok ? 'PASS' : 'FAIL'}`);
}

console.log(`# Plant runs, ${new Date().toISOString()}, node ${process.version}`);
// Current Directus, configured the way the docs advise (rate limiter on, CORS off), seeded with 3 articles and 1 file.
setup(cur, P1);
let child = await start(cur, P1); let tok = await login(P1); await seed(P1, tok);
const version = (await api(P1, tok, 'GET', '/server/info')).data.version;
await stop(child);
copyFileSync(join(cur, 'data.db'), join(cur, 'backup-good.db'));
const size = statSync(join(cur, 'backup-good.db')).size, buf = Buffer.alloc(Math.floor(size / 2));
const fd = openSync(join(cur, 'backup-good.db'), 'r'); readSync(fd, buf, 0, buf.length, 0); closeSync(fd);
writeFileSync(join(cur, 'backup-broken.db'), buf);
console.log(`bed: Directus ${version} on 127.0.0.1:${P1}; backup-good.db ${size} bytes taken with the server stopped; backup-broken.db is its first ${buf.length} bytes`);
child = await start(cur, P1); tok = await login(P1);

compare('1. control: clean instance with its good backup and the rate probe', [], check(P1, tok, [`backup=${join(cur, 'backup-good.db')}`, 'rate-probe'], 'clean'),
  r => r.exit === 0);
compare('2. plant: broken backup (the good file cut in half)', ['BACKUP_BROKEN'], check(P1, tok, [`backup=${join(cur, 'backup-broken.db')}`], 'broken-backup'));
const pol = await publicPolicy(P1, tok);
const p1 = await api(P1, tok, 'POST', '/permissions', { policy: pol, collection: 'articles', action: 'create', fields: ['*'] });
const p2 = await api(P1, tok, 'POST', '/permissions', { policy: pol, collection: 'directus_users', action: 'read', fields: ['*'] });
const p3 = await api(P1, tok, 'POST', '/permissions', { policy: pol, collection: 'directus_files', action: 'read', fields: ['*'] });
compare('3. plant: open public role (create on articles, read on directus_users, unfiltered read on directus_files)',
  ['PUBLIC_WRITE:articles:create', 'PUBLIC_READ_SYSTEM:directus_users:read', 'PUBLIC_FILES:directus_files:read'], check(P1, tok, [], 'open-public'));
for (const p of [p1, p2, p3]) await api(P1, tok, 'DELETE', `/permissions/${p.data.id}`);
compare('4. control again: the same instance with the plant taken out', [], check(P1, tok, [], 'clean-after'), r => r.exit === 0);
await stop(child);

// An old Directus, otherwise the same bed.
setup(old, P2);
child = await start(old, P2); tok = await login(P2); await seed(P2, tok);
const oldVersion = (await api(P2, tok, 'GET', '/server/info')).data.version;
compare(`5. plant: old version (Directus ${oldVersion}; GHSA-97xr-jchp-xm3c, critical, affects every version below 12.1.0)`, ['VERSION_ADVISORIES'],
  check(P2, tok, [], 'old-version'),
  () => readFileSync(join(cur, 'report-old-version.md'), 'utf8').includes('GHSA-97xr-jchp-xm3c (critical, fixed in 12.1.0)'));
await stop(child);
console.log(`\n${fails === 0 ? 'ALL PASS' : `${fails} FAIL`}`);
process.exit(fails ? 1 : 0);
