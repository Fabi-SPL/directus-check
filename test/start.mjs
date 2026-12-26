// start.mjs: when the check cannot start, it must name the cause it met and never blame the token's rights for something else.
// A local stand-in answers /server/info the way each cause does. Directus's own error shapes are copied from its answers and its error table
// (https://directus.com/docs/guides/connect/errors). Local only: nothing leaves 127.0.0.1.
// usage: node test/start.mjs [path to check.mjs]   (default: the check beside this folder)
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const CHECK = resolve(process.argv[2] || join(import.meta.dirname, '..', 'check.mjs'));
const TOKEN = 'stand-in-token-never-printed', RIGHTS = 'no admin rights';
const html = (res, code, text, headers = {}) => { res.writeHead(code, { 'content-type': 'text/html', ...headers }); res.end(text); };
const json = (res, code, body) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
const error = (code, message) => ({ errors: [{ message, extensions: { code } }] });

// [label, the server's answer, words the message must hold, words it must not hold]
const cases = [
  ['the address moves on to www', (q, r) => html(r, 301, '', { location: `https://www.example.com${q.url}` }), ['sends visitors on to https://www.example.com (status 301)'], [RIGHTS]],
  ['a login page stands in front', (q, r) => html(r, 302, '', { location: 'https://login.example.com/start?back=1' }), ['another page (status 302, https://login.example.com)'], [RIGHTS, 'back=1']],
  ['a redirect that names no address', (q, r) => html(r, 302, ''), ['another page (status 302'], [RIGHTS]],
  ['the login token ran out', (q, r) => json(r, 401, error('TOKEN_EXPIRED', 'Token expired.')), ['the token has run out (status 401)'], [RIGHTS]],
  ['a static token nobody has', (q, r) => json(r, 401, error('INVALID_CREDENTIALS', 'Invalid user credentials.')), ['refused the token (status 401, INVALID_CREDENTIALS)'], [RIGHTS, 'run out']],
  ['a token Directus cannot read', (q, r) => json(r, 403, error('INVALID_TOKEN', 'Invalid token.')), ['refused the token (status 403, INVALID_TOKEN)'], [RIGHTS]],
  ['the rate limiter', (q, r) => json(r, 429, error('REQUESTS_EXCEEDED', 'Too many requests.')), ['slow down (status 429)'], [RIGHTS]],
  ['the server is down behind its proxy', (q, r) => html(r, 503, '<h1>Service Unavailable</h1>'), ['did not answer properly (status 503)'], [RIGHTS]],
  ['some other website', (q, r) => html(r, 200, '<h1>Hello</h1>'), ['does not answer like Directus (status 200'], [RIGHTS]],
  ['another website that has no such page', (q, r) => html(r, 404, '<h1>Not found</h1>'), ['does not answer like Directus (status 404'], [RIGHTS]],
  ['control: a token without admin rights', (q, r) => json(r, 200, { data: q.url.startsWith('/server/info') ? { project: { project_name: 'x' } } : { role: { admin_access: false } } }), [RIGHTS], ['run out', 'refused the token']],
  ['nothing listens there', null, ['nothing answered at http://127.0.0.1:', 'ECONNREFUSED'], [RIGHTS]],
];
const tmp = mkdtempSync(join(tmpdir(), 'directus-start-'));
let fails = 0;
console.log(`start.mjs · ${new Date().toISOString()} · node ${process.version} · check ${CHECK}`);
for (const [i, [label, answer, holds, lacks]] of cases.entries()) {
  const srv = createServer(answer || (() => {}));
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port, out = join(tmp, `case-${i + 1}.md`);
  if (!answer) await new Promise(r => srv.close(r));
  const c = spawn(process.execPath, [CHECK, `http://127.0.0.1:${port}`, `out=${out}`], { env: { ...process.env, DIRECTUS_TOKEN: TOKEN } });
  let said = ''; c.stdout.on('data', d => { said += d; }); c.stderr.on('data', d => { said += d; });
  const code = await new Promise(r => c.on('close', r));
  if (answer) await new Promise(r => { srv.close(r); srv.closeAllConnections(); });
  const why = [];
  if (code !== 2) why.push(`exit ${code}, expected 2`);
  if (existsSync(out)) why.push('wrote a report');
  if (said.includes(TOKEN)) why.push('prints the token');
  for (const w of holds) if (!said.includes(w)) why.push(`missing "${w}"`);
  for (const w of lacks) if (said.includes(w)) why.push(`says "${w}"`);
  if (why.length) fails += 1;
  console.log(`${why.length ? 'FAIL' : 'PASS'}  ${i + 1}. ${label}${why.length ? `: ${why.join('; ')}` : ''}\n      ${said.trim().split('\n')[0].replace(/127\.0\.0\.1:\d+/g, '127.0.0.1')}`);
}
rmSync(tmp, { recursive: true, force: true });
console.log(fails ? `\nFAIL: ${fails} of ${cases.length} cases` : `\nALL PASS: ${cases.length} of ${cases.length} cases`);
process.exitCode = fails ? 1 : 0;
