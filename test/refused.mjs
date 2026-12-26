// refused.mjs: the check must never call a part clean when the instance refused or lacked the read behind it.
// A local stand-in holds one fault in every shape: the public role may delete items in "orders" and read directus_users.
// The control shape answers like Directus 12 to an admin token; each other shape refuses the reads the way a real server can.
// Two more runs start the check from a folder with # in its name and through a linked folder.
// usage: node test/refused.mjs [path to check.mjs]   (default: the check beside this folder). Local only: nothing leaves 127.0.0.1.
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, existsSync, rmSync, mkdirSync, copyFileSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const CHECK = resolve(process.argv[2] || join(import.meta.dirname, '..', 'check.mjs'));
const PERM = [
  { collection: 'orders', action: 'delete', permissions: null, fields: ['*'] },
  { collection: 'directus_users', action: 'read', permissions: null, fields: ['*'] },
];
const no = (code, message) => [code, { errors: [{ message }] }];
function answer(named, p, q, auth) {
  const open = named.endsWith('open'), shape = open ? named.slice(0, -4) : named;
  if (open && p === '/files') return [200, { data: [{ id: 'f1' }] }];
  if (p === '/server/info') return [200, { data: { version: shape === 'v10' ? '10.13.1' : '12.7.0', rateLimit: { points: 50, duration: 1 } } }];
  if (p === '/server/ping') return [200, 'pong'];
  if (p === '/access' || p === '/policies') {
    if (shape === 'v10') return no(404, `Route ${p} doesn't exist.`);
    if (shape === 'editor') return no(403, "You don't have permission to access this.");
    if (shape === 'busy') return no(429, 'Too many requests, retry after 1s.');
    if (shape === 'down') return no(503, 'Service unavailable');
    if (shape === 'proxy') return [200, '<!doctype html><title>Please wait</title>'];
  }
  if (p === '/access') return [200, { data: q.includes('_null') ? [{ policy: 'pub' }] : [{ role: 'r1', user: null }] }];
  if (p === '/policies') return [200, { data: [{ id: 'adm', name: 'Administrator' }] }];
  if (p === '/permissions') return [200, { data: PERM }];
  if (p === '/roles') return [200, { data: [{ id: 'r1', name: 'Administrator', parent: null }] }];
  if (p === '/users/me') return [200, { data: { id: 'u1' } }];
  if (p === '/users') return [200, { data: [{ id: 'u1', email: 'admin@example.com', status: 'active', role: 'r1', token: null }] }];
  if (p === '/files') return auth ? [200, { data: [] }] : no(403, 'forbidden');
  if (p.startsWith('/items/')) return [200, { data: [{ id: 1 }] }];
  return no(404, `Route ${p} doesn't exist.`);
}
const srv = createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const send = ([code, body]) => { res.writeHead(code, { 'content-type': typeof body === 'string' ? 'text/html' : 'application/json' }); res.end(typeof body === 'string' ? body : JSON.stringify(body)); };
  if (u.pathname === '/v1/query') return send([200, { vulns: [] }]);
  if (u.pathname.startsWith('/repos/')) return send([200, []]);
  const m = /^\/(v12|v10open|v10|editoropen|editor|busy|down|proxy)(\/.*)$/.exec(u.pathname);
  if (!m) return send(no(404, 'no shape'));
  send(answer(m[1], m[2], u.search, !!req.headers.authorization));
});
await new Promise(r => srv.listen(0, '127.0.0.1', r));
const B = `http://127.0.0.1:${srv.address().port}`;
const env = { ...process.env, DIRECTUS_TOKEN: 'stand-in', DIRECTUS_CHECK_OSV: B, DIRECTUS_CHECK_GITHUB: B };
const tmp = mkdtempSync(join(tmpdir(), 'directus-refused-'));
const run = (script, shape, name) => new Promise(done => {
  const out = join(tmp, `${name}.md`);
  const c = spawn(process.execPath, [script, `${B}/${shape}`, `out=${out}`], { env });
  let said = '', err = '';
  c.stdout.on('data', d => { said += d; }); c.stderr.on('data', d => { err += d; });
  c.on('close', code => done({ code, said: said.trim(), err: err.trim(), report: existsSync(out) ? readFileSync(out, 'utf8').replace(/\r/g, '') : null }));
});

// What a report must and must not hold, per kind of run. Each case names its reason, so a wrong verdict for the wrong reason still fails.
const FOUND = ['Anyone on the internet can delete items in orders', 'Anyone on the internet can read directus_users', 'Accounts with admin rights: 1 active (admin@example.com)'];
const CLEAN_WORDS = ['**No findings.**', 'The public role can create, update and delete nothing', 'Accounts with admin rights:'];
function judge(kind, r) {
  const why = [];
  if (r.report === null) why.push('no report written');
  else if (kind === 'found') {
    if (r.code !== 1) why.push(`exit ${r.code}, expected 1`);
    for (const w of FOUND) if (!r.report.includes(w)) why.push(`missing "${w}"`);
    if (r.report.includes('could not read')) why.push('says a part could not be read');
  } else if (kind === 'open') {
    if (r.code !== 1) why.push(`exit ${r.code}, expected 1`);
    if (!r.report.includes('## Soon: Anyone on the internet can read the file list')) why.push('the open file list is no finding');
    if (!r.report.includes('**1 finding**, 0 of them urgent. Part of the check could not read its answer')) why.push('the headline does not count it and say a part went unread');
    if (!/Public role/.test(r.report.split('## Not checked')[1] || '')) why.push('the public role is not under Not checked');
  } else {
    if (r.code !== 3) why.push(`exit ${r.code}, expected 3`);
    for (const w of CLEAN_WORDS) if (r.report.includes(w)) why.push(`calls it clean: "${w}"`);
    if (!r.report.includes('**No findings in the parts we could read.**')) why.push('headline does not say a part went unread');
    const notChecked = r.report.split('## Not checked')[1] || '';
    if (!/Public role/.test(notChecked)) why.push('the public role is not under Not checked');
    if (kind === 'refused' && !/Admin accounts: your instance did not let us read them/.test(notChecked)) why.push('the admin count is not under Not checked');
    if (kind === 'v10' && !/Directus 10\.13\.1 is older than Directus 11/.test(notChecked)) why.push('the Directus 10 line is missing');
  }
  return why;
}

const hash = join(tmp, 'a#b'); mkdirSync(hash); copyFileSync(CHECK, join(hash, 'check.mjs'));
const link = join(tmp, 'linked');
symlinkSync(hash, link, process.platform === 'win32' ? 'junction' : 'dir');
const cases = [
  ['control: Directus 12, admin token', CHECK, 'v12', 'found'],
  ['403 on /access and /policies (a token without admin rights)', CHECK, 'editor', 'refused'],
  ['429 on /access and /policies (rate limiter)', CHECK, 'busy', 'refused'],
  ['503 on /access and /policies (server failing)', CHECK, 'down', 'refused'],
  ['200 with a proxy page instead of JSON', CHECK, 'proxy', 'refused'],
  ['Directus 10.13.1 (no /access, no /policies)', CHECK, 'v10', 'v10'],
  ['403 on /access and /policies, and strangers get the file list', CHECK, 'editoropen', 'open'],
  ['Directus 10.13.1, and strangers get the file list', CHECK, 'v10open', 'open'],
  ['control from a folder named a#b', join(hash, 'check.mjs'), 'v12', 'found'],
  ['control through a linked folder', join(link, 'check.mjs'), 'v12', 'found'],
];
let fails = 0, n = 0;
console.log(`refused.mjs · ${new Date().toISOString()} · node ${process.version} · check ${CHECK}`);
for (const [label, script, shape, kind] of cases) {
  n += 1;
  const r = await run(script, shape, `case-${n}`);
  const why = judge(kind, r);
  if (why.length) fails += 1;
  console.log(`\n## ${n}. ${label}\nexpected: ${kind === 'found' ? 'exit 1, both public faults and the admin found' : kind === 'open' ? 'exit 1, the open file list found, the unread part under Not checked' : 'exit 3, nothing called clean, the unread part under Not checked'}\nprinted:  exit ${r.code} · ${r.said || '(nothing)'}${r.err ? ` · stderr: ${r.err.slice(0, 160)}` : ''}\nverdict:  ${why.length ? `FAIL (${why.join('; ')})` : 'PASS'}`);
}
srv.close();
rmSync(tmp, { recursive: true, force: true });
console.log(`\n${fails ? `FAIL: ${fails} of ${n} cases` : `ALL PASS: ${n} of ${n} cases`}`);
process.exitCode = fails ? 1 : 0;
