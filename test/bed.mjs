// bed.mjs: our own throwaway Directus on SQLite for the plant runs. It writes to its own bed, never to anything else.
// A bed is a folder with directus installed in node_modules (npm install directus sqlite3).
import { spawn, spawnSync } from 'node:child_process';
import { writeFileSync, readFileSync, existsSync, rmSync, mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const ADMIN = { email: 'admin@example.com', password: 'bed-only-password-7' };

function cli(dir) {
  const pkg = JSON.parse(readFileSync(join(dir, 'node_modules/directus/package.json'), 'utf8'));
  const bin = typeof pkg.bin === 'string' ? pkg.bin : pkg.bin.directus;
  return resolve(dir, 'node_modules/directus', bin);
}

export function setup(dir, port, { rateLimit = true } = {}) {
  for (const f of ['data.db', 'uploads']) rmSync(join(dir, f), { recursive: true, force: true });
  mkdirSync(join(dir, 'uploads'), { recursive: true });
  mkdirSync(join(dir, 'extensions'), { recursive: true });
  writeFileSync(join(dir, '.env'), [
    'DB_CLIENT=sqlite3', 'DB_FILENAME=./data.db', `PORT=${port}`, 'HOST=127.0.0.1', `PUBLIC_URL=http://127.0.0.1:${port}`,
    'KEY=bed-key-not-secret', 'SECRET=bed-secret-not-secret-0123456789abcdef', `ADMIN_EMAIL=${ADMIN.email}`, `ADMIN_PASSWORD=${ADMIN.password}`,
    'STORAGE_LOCATIONS=local', 'STORAGE_LOCAL_ROOT=./uploads', 'EXTENSIONS_PATH=./extensions', 'TELEMETRY=false', 'LOG_LEVEL=warn',
    `RATE_LIMITER_ENABLED=${rateLimit}`, 'CORS_ENABLED=false', '',
  ].join('\n'));
  const r = spawnSync(process.execPath, [cli(dir), 'bootstrap'], { cwd: dir, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`bootstrap failed: ${r.stderr || r.stdout}`);
}

export async function start(dir, port) {
  const child = spawn(process.execPath, [cli(dir), 'start'], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; child.stdout.on('data', d => { log += d; }); child.stderr.on('data', d => { log += d; });
  for (let i = 0; i < 120; i += 1) {
    try { const r = await fetch(`http://127.0.0.1:${port}/server/ping`); if (r.ok) return child; } catch {}
    if (child.exitCode !== null) throw new Error(`directus exited: ${log.slice(-800)}`);
    await new Promise(r => setTimeout(r, 500));
  }
  child.kill(); throw new Error(`directus did not answer on ${port}: ${log.slice(-800)}`);
}

export async function stop(child) {
  if (child.exitCode !== null) return;
  await new Promise(res => { child.once('exit', res); child.kill(); });
}

export async function login(port) {
  const r = await fetch(`http://127.0.0.1:${port}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ADMIN) });
  const j = await r.json(); if (!j.data?.access_token) throw new Error(`login: ${JSON.stringify(j).slice(0, 300)}`);
  return j.data.access_token;
}

// Admin writes for setting up and planting the bed. The checker never calls these.
export async function api(port, token, method, path, body) {
  const r = await fetch(`http://127.0.0.1:${port}${path}`, { method, headers: { Authorization: `Bearer ${token}`, ...(body instanceof FormData ? {} : { 'content-type': 'application/json' }) },
    body: body === undefined ? undefined : body instanceof FormData ? body : JSON.stringify(body) });
  const t = await r.text(); if (r.status >= 300) throw new Error(`${method} ${path}: ${r.status} ${t.slice(0, 300)}`);
  return t ? JSON.parse(t) : null;
}

export async function seed(port, token) {
  await api(port, token, 'POST', '/collections', { collection: 'articles', schema: {}, meta: {},
    fields: [{ field: 'id', type: 'integer', meta: { hidden: true }, schema: { is_primary_key: true, has_auto_increment: true } }, { field: 'title', type: 'string', meta: {}, schema: {} }] });
  for (const title of ['Opening hours', 'Volunteers wanted', 'Annual report']) await api(port, token, 'POST', '/items/articles', { title });
  const fd = new FormData(); fd.append('file', new Blob(['a sample file for the bed\n'], { type: 'text/plain' }), 'sample.txt');
  await api(port, token, 'POST', '/files', fd);
}

export async function publicPolicy(port, token) {
  const a = await api(port, token, 'GET', '/access?filter[role][_null]=true&filter[user][_null]=true&fields=policy');
  return a.data[0].policy;
}

// A logical fingerprint of the bed's database: every table, every row, in a fixed order. Equal before and after
// a run means the run changed no row. Read with the server stopped.
export function dbHash(dir) {
  const db = new DatabaseSync(join(dir, 'data.db'), { readOnly: true });
  const h = createHash('sha256'); const per = {};
  for (const { name } of db.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").all()) {
    const rows = db.prepare(`SELECT * FROM "${name}"`).all().map(r => JSON.stringify(r)).sort();
    const t = createHash('sha256').update(rows.join('\n')).digest('hex').slice(0, 12);
    per[name] = `${rows.length}:${t}`; h.update(`${name}\n${rows.join('\n')}\n`);
  }
  db.close();
  return { all: h.digest('hex'), per };
}

export const exists = p => existsSync(p);
