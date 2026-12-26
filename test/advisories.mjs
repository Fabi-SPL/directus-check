// advisories.mjs: the check must read every page of the Directus repository's advisory list, and must never call a version clean
// when that list was refused or broke off. A local stand-in plays a clean Directus 12.7.0, the OSV database and GitHub.
// GitHub's shape is copied from its live answer: at most 100 advisories a page, the next page named in the Link header.
// usage: node test/advisories.mjs [path to check.mjs]   (default: the check beside this folder). Local only: nothing leaves 127.0.0.1.
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const CHECK = resolve(process.argv[2] || join(import.meta.dirname, '..', 'check.mjs'));
const advisory = (id, range, fixed) => ({ ghsa_id: id, state: 'published', withdrawn_at: null, severity: 'high', summary: `Planted flaw ${id}`,
  html_url: `https://example.com/${id}`, vulnerabilities: [{ package: { ecosystem: 'npm', name: 'directus' }, vulnerable_version_range: range, patched_versions: fixed }] });
const OLD = Array.from({ length: 100 }, (_, i) => advisory(`GHSA-old-${i + 1}`, '< 11.0.0', '11.0.0'));
const HIT = 'GHSA-planted-hit', hit = advisory(HIT, '< 12.8.0', '12.8.0');

const PATHS = {
  '/server/info': { data: { version: '12.7.0', rateLimit: { points: 50, duration: 1 } } },
  '/policies': { data: [{ id: 'adm', name: 'Administrator' }] }, '/permissions': { data: [] },
  '/roles': { data: [{ id: 'r1', name: 'Administrator', parent: null }] }, '/users/me': { data: { id: 'u1' } },
  '/users': { data: [{ id: 'u1', email: 'admin@example.com', status: 'active', role: 'r1', token: null }] },
};
const elsewhere = createServer((req, res) => { asked.push('elsewhere'); res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify([hit])); });
let asked = [];
const srv = createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const send = (code, body, headers = {}) => { res.writeHead(code, { 'content-type': 'application/json', ...headers }); res.end(JSON.stringify(body)); };
  const osv = /^\/(up|down)\/v1\/query$/.exec(u.pathname);
  if (osv) return osv[1] === 'up' ? send(200, { vulns: [] }) : send(503, {});
  const gh = /^\/gh-(\w+)\/repos\//.exec(u.pathname);
  if (gh) {
    const [shape, second] = [gh[1], u.searchParams.has('after')];
    asked.push(second ? 'page 2' : 'page 1');
    const next = { link: `<http://${req.headers.host}${u.pathname}?per_page=100&after=abc>; rel="next"` };
    if (shape === 'one') return send(200, [hit]);
    if (shape === 'lines') return send(200, [advisory(HIT, '< 11.9.0, < 12.8.0', '11.9.0, 12.8.0')]);
    if (shape === 'refused') return send(403, { message: 'API rate limit exceeded' });
    if (shape === 'unreadable') return send(200, [advisory('GHSA-odd', 'all versions', '')]);
    if (shape === 'away') return send(200, OLD, { link: `<http://127.0.0.1:${elsewhere.address().port}/x?after=abc>; rel="next"` });
    if (!second) return send(200, OLD, next);
    if (shape === 'cut') return send(403, { message: 'API rate limit exceeded' });
    return send(200, shape === 'two' ? [hit] : [advisory('GHSA-old-101', '< 11.0.0', '11.0.0')]);
  }
  if (u.pathname === '/server/ping') { res.writeHead(200); return res.end('pong'); }
  if (u.pathname === '/access') return send(200, { data: u.search.includes('_null') ? [{ policy: 'pub' }] : [{ role: 'r1', user: null }] });
  if (u.pathname === '/files') return req.headers.authorization ? send(200, { data: [] }) : send(403, { errors: [{ message: 'forbidden' }] });
  return PATHS[u.pathname] ? send(200, PATHS[u.pathname]) : send(404, { errors: [{ message: 'no route' }] });
});
await new Promise(r => srv.listen(0, '127.0.0.1', r));
await new Promise(r => elsewhere.listen(0, '127.0.0.1', r));
const B = `http://127.0.0.1:${srv.address().port}`;
const tmp = mkdtempSync(join(tmpdir(), 'directus-advisories-'));
const run = (gh, osv, name) => new Promise(done => {
  asked = [];
  const out = join(tmp, `${name}.md`);
  const c = spawn(process.execPath, [CHECK, B, `out=${out}`], { env: { ...process.env, DIRECTUS_TOKEN: 'stand-in', DIRECTUS_CHECK_OSV: `${B}/${osv}`, DIRECTUS_CHECK_GITHUB: `${B}/gh-${gh}` } });
  let said = '';
  c.stdout.on('data', d => { said += d; }); c.stderr.on('data', d => { said += d; });
  c.on('close', code => done({ code, said: said.trim(), asked, report: existsSync(out) ? readFileSync(out, 'utf8').replace(/\r/g, '') : '' }));
});

const CLEAN = 'no published security advisory affects it', PART = '**No findings in the parts we could read.**';
// [label, GitHub's shape, OSV, exit, requests GitHub must see, words the report must hold, words it must not hold]
const cases = [
  ['control: one page, one advisory that affects 12.7.0', 'one', 'up', 1, 'page 1', [HIT, '1 published security advisory'], [CLEAN, 'could not read']],
  ['a fix in two release lines: the one above 12.7.0 is named', 'lines', 'up', 1, 'page 1', ['fixed in 12.8.0', 'Update Directus to 12.8.0 or newer'], ['11.9.0']],
  ['control: two pages, none affects it', 'none', 'up', 0, 'page 1, page 2', [CLEAN, '**No findings.**'], [HIT]],
  ['two pages, the one that affects it is number 101', 'two', 'up', 1, 'page 1, page 2', [HIT, '1 published security advisory'], [CLEAN]],
  ['page 2 is refused', 'cut', 'up', 3, 'page 1, page 2', [PART, 'GitHub gave the first 100 and then stopped (status 403)'], [CLEAN, '**No findings.**']],
  ['page 1 is refused, OSV knows nothing', 'refused', 'up', 3, 'page 1', [PART, 'GitHub did not answer (status 403)'], [CLEAN, '**No findings.**']],
  ['a range nobody can read', 'unreadable', 'up', 3, 'page 1', [PART, 'could not read the version range of GHSA-odd'], [CLEAN, '**No findings.**']],
  ['OSV is down, GitHub answers in full', 'none', 'down', 3, 'page 1, page 2', [PART, CLEAN, 'the OSV database did not answer'], ['**No findings.**']],
  ['the next page is on another host: not followed', 'away', 'up', 3, 'page 1', [PART, 'GitHub gave the first 100 and then stopped'], [CLEAN, HIT]],
];
let fails = 0;
console.log(`advisories.mjs · ${new Date().toISOString()} · node ${process.version} · check ${CHECK}`);
for (const [i, [label, gh, osv, exit, want, holds, lacks]] of cases.entries()) {
  const r = await run(gh, osv, `case-${i + 1}`);
  const why = [];
  if (r.code !== exit) why.push(`exit ${r.code}, expected ${exit}`);
  if (r.asked.join(', ') !== want) why.push(`GitHub saw "${r.asked.join(', ')}", expected "${want}"`);
  for (const w of holds) if (!r.report.includes(w)) why.push(`missing "${w}"`);
  for (const w of lacks) if (r.report.includes(w)) why.push(`says "${w}"`);
  if (why.length) fails += 1;
  console.log(`${why.length ? 'FAIL' : 'PASS'}  ${i + 1}. ${label}${why.length ? `: ${why.join('; ')}` : ` (exit ${r.code})`}`);
}
srv.close(); elsewhere.close();
rmSync(tmp, { recursive: true, force: true });
console.log(fails ? `\nFAIL: ${fails} of ${cases.length} cases` : `\nALL PASS: ${cases.length} of ${cases.length} cases`);
process.exitCode = fails ? 1 : 0;
