// readonly.mjs: proves the check never writes to the instance it reads.
// usage: node test/readonly.mjs <bed dir, already set up by plants.mjs> <clean checkout report file>
// 1. the guard refuses a POST before anything leaves the script
// 2. a recording proxy in front of the bed logs every method the check sends
// 3. every row of the bed's database is fingerprinted before and after (server stopped), beside a start and stop
//    without any check as the control
// 4. a planted mutant of the check that sends one PATCH must fail 2 and 3
// It also runs the check once from a fresh copy of the folder with the system node, for the clean checkout line.
import http from 'node:http';
import { spawn, spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync, copyFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { start, stop, login, dbHash } from './bed.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const CHECK = resolve(here, '..', 'check.mjs');
const bed = resolve(process.argv[2]); const cleanOut = process.argv[3];
const PORT = 8055, PROXY = 8065;
const log = [];
const proxy = http.createServer((req, res) => {
  log.push(req.method);
  const p = http.request({ host: '127.0.0.1', port: PORT, path: req.url, method: req.method, headers: req.headers }, pr => { res.writeHead(pr.statusCode, pr.headers); pr.pipe(res); });
  p.on('error', e => { res.writeHead(502); res.end(String(e)); }); req.pipe(p);
});
await new Promise(r => proxy.listen(PROXY, '127.0.0.1', r));
const count = () => Object.entries(log.reduce((m, x) => (m[x] = (m[x] || 0) + 1, m), {})).map(([k, v]) => `${k} ${v}`).join(', ') || 'none';
const diff = (a, b) => Object.keys({ ...a.per, ...b.per }).filter(t => a.per[t] !== b.per[t]).join(', ') || 'none';
const runAsync = (args, token) => new Promise(res => { const c = spawn(process.execPath, args, { env: { ...process.env, DIRECTUS_TOKEN: token } }); let o = '', e = ''; c.stdout.on('data', d => { o += d; }); c.stderr.on('data', d => { e += d; }); c.on('exit', s => res({ status: s, stdout: o, stderr: e })); });
const run = (file, token) => runAsync([file, `http://127.0.0.1:${PROXY}`, `out=${join(bed, 'report-ro.md')}`, `backup=${join(bed, 'backup-good.db')}`],
  token);
let fails = 0; const say = s => console.log(s);
say(`# Read-only proof, ${new Date().toISOString()}, node ${process.version}, bed ${bed}`);

let child = await start(bed, PORT); const token = await login(PORT); await stop(child);
const A = dbHash(bed);
child = await start(bed, PORT); await stop(child);
const C = dbHash(bed);
say(`\n## control: start and stop with no check\nrows before ${A.all.slice(0, 16)}, after ${C.all.slice(0, 16)}, tables changed: ${diff(A, C)}`);

say('\n## 1. the guard refuses a POST before it leaves the script');
const { instanceRequest } = await import(pathToFileURL(CHECK).href);
child = await start(bed, PORT);
let refused = '';
try { await instanceRequest(`http://127.0.0.1:${PROXY}`, '/items/articles', { method: 'POST', token }); } catch (e) { refused = e.message; }
say(`instanceRequest POST: ${refused || 'NOT refused'}; requests the proxy saw: ${count()}`);
if (!refused.startsWith('REFUSED') || log.length) fails += 1;

say('\n## 2 and 3. the real check through the proxy, all five checks and a backup');
const r = await run(CHECK, token); await stop(child); const B = dbHash(bed);
const onlyReads = log.length > 0 && log.every(m => m === 'GET' || m === 'HEAD');
say(`check exit ${r.status}: ${r.stdout.trim()} ${r.stderr.split('\n').filter(l => /stopped|Error/.test(l)).join(' ')}\nmethods the instance received: ${count()}\nrows after the check ${B.all.slice(0, 16)}, tables changed against the control: ${diff(C, B)}`);
say(`verdict: ${onlyReads && B.all === C.all ? 'PASS, only GET and HEAD, no row changed' : 'FAIL'}`);
if (!(onlyReads && B.all === C.all)) fails += 1;

say('\n## 4. plant: a mutant of the check that also sends one PATCH to /settings');
const mutant = join(here, 'mutant-check.mjs');
const src = readFileSync(CHECK, 'utf8');
const hook = "  const info = await get('/server/info');";
if (!src.includes(hook)) throw new Error('mutant hook line not found');
writeFileSync(mutant, src.replace(hook, `${hook}\n  await fetch(url + '/settings', { method: 'PATCH', headers: { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify({ project_name: 'mutant was here' }) });`));
log.length = 0; child = await start(bed, PORT);
const m = await run(mutant, token); await stop(child); const M = dbHash(bed); rmSync(mutant);
const mOnly = log.every(x => x === 'GET' || x === 'HEAD');
say(`mutant exit ${m.status}\nmethods the instance received: ${count()}\ntables changed against the run before: ${diff(B, M)}`);
say(`verdict: ${!mOnly && M.all !== B.all ? 'CAUGHT, the same test fails the mutant' : 'NOT CAUGHT'}`);
if (mOnly || M.all === B.all) fails += 1;

say('\n## clean checkout: a fresh copy of the folder, the system node, no install');
const fresh = mkdtempSync(join(tmpdir(), 'directus-check-fresh-'));
for (const f of ['check.mjs', 'README.md']) copyFileSync(resolve(here, '..', f), join(fresh, f));
child = await start(bed, PORT);
const sysNode = spawnSync('node', ['-v'], { encoding: 'utf8', shell: true }).stdout.trim();
const c = spawnSync('node', ['check.mjs', `http://127.0.0.1:${PORT}`], { cwd: fresh, env: { ...process.env, DIRECTUS_TOKEN: token }, encoding: 'utf8', shell: true });
await stop(child);
const text = `# Clean checkout run, ${new Date().toISOString()}\nfolder: a fresh temp copy holding only check.mjs and README.md; system node ${sysNode}; no npm install\ncommand: DIRECTUS_TOKEN=<login token> node check.mjs http://127.0.0.1:${PORT}\nexit ${c.status}\n${c.stdout}${c.stderr.split('\n').filter(l => !/ExperimentalWarning|trace-warnings/.test(l)).join('\n')}\n\n## the report it wrote (directus-report.md)\n${readFileSync(join(fresh, 'directus-report.md'), 'utf8')}`;
writeFileSync(cleanOut, text); rmSync(fresh, { recursive: true, force: true });
say(`exit ${c.status}, report written; full text in the clean checkout file`);
if (c.status !== 0) fails += 1;

proxy.close();
say(`\n${fails ? `${fails} FAIL` : 'ALL PASS'}`);
process.exit(fails ? 1 : 0);
