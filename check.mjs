#!/usr/bin/env node
// check.mjs: a read-only check of one Directus instance, written by Keled (keled.de).
// It sends only GET and HEAD requests to the instance and writes one plain page for the owner.
//
// usage:  DIRECTUS_TOKEN=<admin token> node check.mjs <instance url> [backup=<file.db>] [out=<report.md>] [json=<findings.json>] [rate-probe]
//   The token is read from the environment only and never written into the report. The README shows how to set it without leaving it in your shell history.
//   backup=      a SQLite backup file of the same instance; it is copied into a scratch folder, opened there and counted.
//   rate-probe   also sends 120 quick GET requests to /server/ping to see whether the rate limiter answers 429.
// exit 0: no findings · exit 1: findings · exit 2: the check could not run · exit 3: no findings, but a part could not be read (see Not checked)
//
// Needs Node 22.13 or newer (fetch and node:sqlite are built in). No npm install.

import { writeFileSync, copyFileSync, mkdtempSync, rmSync, openSync, readSync, closeSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const DOCS = {
  bestPractices: 'https://directus.com/docs/guides/security/best-practices',
  accessControl: 'https://directus.com/docs/guides/auth/access-control',
  server: 'https://directus.com/docs/api/server',
  users: 'https://directus.com/docs/api/users',
  limits: 'https://directus.com/docs/configuration/security-limits',
  upgrading: 'https://directus.com/docs/self-hosting/upgrading',
  filesAccess: 'https://directus.com/docs/guides/files/access',
};
const OSV = process.env.DIRECTUS_CHECK_OSV || 'https://api.osv.dev';
const GITHUB = process.env.DIRECTUS_CHECK_GITHUB || 'https://api.github.com';
// System collections whose public read the Directus security checklist calls out (best practices page).
const SENSITIVE_READ = ['directus_users', 'directus_sessions', 'directus_activity', 'directus_revisions', 'directus_versions',
  'directus_settings', 'directus_permissions', 'directus_policies', 'directus_roles', 'directus_access', 'directus_flows',
  'directus_operations', 'directus_shares', 'directus_notifications'];
// The report prints the bare name: with https:// in front, GitHub and mail programs turn it into a link that goes nowhere.
const ORIGIN_NAME = 'directus-check.invalid', ORIGIN = `https://${ORIGIN_NAME}`;

// The one door to the checked instance. Anything but GET or HEAD is refused before it leaves this script.
const ALLOWED = new Set(['GET', 'HEAD']);
export async function instanceRequest(base, path, { method = 'GET', token, headers = {} } = {}) {
  if (!ALLOWED.has(method)) throw new Error(`REFUSED ${method} ${path}: this check only reads`);
  if (!path.startsWith('/')) throw new Error(`REFUSED ${path}: not a path on the instance`);
  const h = { ...headers };
  if (token) h.Authorization = `Bearer ${token}`;
  let res;
  try { res = await fetch(base + path, { method, headers: h, redirect: 'manual' }); }
  catch (e) { throw new Error(`nothing answered at ${base} (${e.cause?.code || e.cause?.message || e.message}). Is the address right, and is the server up?`); }
  let body = null;
  if (method === 'GET') { const t = await res.text(); try { body = JSON.parse(t); } catch { body = t; } }
  return { status: res.status, headers: res.headers, body };
}

function parseArgs(argv) {
  const a = { url: null, backup: null, out: 'directus-report.md', json: null, rateProbe: false };
  for (const x of argv) {
    if (x === 'rate-probe') a.rateProbe = true;
    else if (x.startsWith('backup=')) a.backup = x.slice(7);
    else if (x.startsWith('out=')) a.out = x.slice(4);
    else if (x.startsWith('json=')) a.json = x.slice(5);
    else if (/^https?:\/\//.test(x)) a.url = x.replace(/\/+$/, '');
    else throw new Error(`unknown argument ${x}`);
  }
  return a;
}

const LEVEL = { critical: 'high', high: 'high', moderate: 'medium', medium: 'medium', low: 'low' };
const RANK = { high: 3, medium: 2, low: 1 };
// The advisory's own word decides the order in the list, so a critical one stands above the high ones.
const WORD = { critical: 4, high: 3, medium: 2, low: 1 };
const word = l => (l === 'moderate' ? 'medium' : l);
function cmpVer(a, b) {
  const pa = a.split(/[.-]/).map(n => parseInt(n, 10) || 0), pb = b.split(/[.-]/).map(n => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i += 1) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  return 0;
}
// GitHub writes ranges like "< 12.1.0" or ">= 11.6.0, < 12.7.0", alternatives joined by "||".
// "< 10.13.2, < 11.1.0" is one upper end per release line, not a span: the end in the version's own major line counts, else any of them.
// true: the version is inside; false: outside; null: a part we cannot read, so we never guess.
export function inRange(version, range) {
  const alts = String(range || '').split('||').map(s => s.trim()).filter(Boolean);
  if (!alts.length) return null;
  const major = version.split('.')[0];
  let any = false;
  for (const alt of alts) {
    const parts = [];
    for (const part of alt.split(',').map(s => s.trim()).filter(Boolean)) {
      const m = /^(<=|>=|<|>|=)?\s*v?(\d+(?:\.\d+){0,2})$/.exec(part);
      if (!m) return null;
      const c = cmpVer(version, m[2]), op = m[1] || '=';
      parts.push({ upper: op[0] === '<', own: m[2].split('.')[0] === major,
        holds: { '<': c < 0, '<=': c <= 0, '>': c > 0, '>=': c >= 0, '=': c === 0 }[op] });
    }
    const own = parts.filter(p => p.own);
    if (parts.length > 1 && parts.every(p => p.upper) ? (own.length ? own : parts).some(p => p.holds) : parts.every(p => p.holds)) any = true;
  }
  return any;
}
// The repository's ranges are written by hand and some have no upper end (">10.8.0" for a flaw fixed in 11.9.3),
// so the patched versions cap them: a version at or above the newest fix, or at or above a fix in its own major line, is fixed.
export function affected(version, range, patched) {
  const fixes = String(patched || '').split(',').map(s => s.trim().replace(/^v/, '')).filter(s => /^\d+(\.\d+){0,2}$/.test(s)).sort(cmpVer);
  const major = version.split('.')[0];
  if (fixes.length && (cmpVer(version, fixes[fixes.length - 1]) >= 0 || fixes.some(p => p.split('.')[0] === major && cmpVer(version, p) >= 0))) return false;
  return inRange(version, range);
}

// Directus fills in the package of an advisory by hand. On 26 December 2026 its 91 advisories named "directus" (some with a capital D)
// or once "directus/directus", and left the package type empty twice. @directus/... are packages of their own with their own numbers.
// true: the Directus package; false: another one; null: nobody can tell, so the report says so.
export function isDirectus(pkg) {
  const name = String(pkg?.name || '').trim().toLowerCase(), type = String(pkg?.ecosystem || '').trim().toLowerCase();
  if (name === 'directus' || name === 'directus/directus') return ['npm', ''].includes(type) ? true : null;
  return name.startsWith('@') ? false : null;
}

// GitHub hands out at most 100 advisories a page and names the next page in its Link header. Every page is read. When a later
// page is refused, the advisories read so far still count and "cut" says why the list stops there. A page on another host is not followed.
export async function repositoryAdvisories() {
  const list = [], home = new URL(GITHUB).origin;
  let next = `${GITHUB}/repos/directus/directus/security-advisories?per_page=100`;
  for (let page = 1; next; page += 1) {
    try {
      if (page > 20 || new URL(next).origin !== home) throw new Error('the next page is not one this check follows');
      const r = await fetch(next, { headers: { accept: 'application/vnd.github+json' } });
      if (!r.ok) throw new Error(`status ${r.status}`);
      list.push(...await r.json());
      next = /<([^>]+)>;\s*rel="next"/.exec(r.headers.get('link') || '')?.[1];
    } catch (e) { if (page === 1) throw e; return { list, cut: e.message }; }
  }
  return { list, cut: '' };
}

// Why /server/info named no version, in the words of the one cause we can see. Only the last line is about rights.
// Directus answers 401 to a token that ran out and 403 to one it cannot read (https://directus.com/docs/guides/connect/errors).
function whyNoVersion(url, info) {
  const s = info.status, code = info.body?.errors?.[0]?.extensions?.code;
  if (s >= 300 && s < 400) {
    const named = info.headers.get('location');
    let to = ''; try { to = named ? new URL(named, `${url}/server/info`).href : ''; } catch {}
    return /\/server\/info$/.test(to) ? `${url} sends visitors on to ${to.slice(0, -'/server/info'.length)} (status ${s}). If that is your Directus too, run the check again with that address.`
      : `${url} sends every request on to another page (status ${s}${to ? `, ${new URL(to).origin}` : ''}), so something stands in front of Directus, a login page for example. Run the check from where Directus answers directly.`;
  }
  if (code === 'TOKEN_EXPIRED') return `the token has run out (status ${s}). Sign in again, take the new token and run the check again. A login token lasts 15 minutes unless ACCESS_TOKEN_TTL says otherwise.`;
  if (s === 401 || code === 'INVALID_TOKEN') return `the server refused the token (status ${s}${code ? `, ${code}` : ''}). Copy it again, or take a new one, and run the check again.`;
  if (s === 429) return `the server asked us to slow down (status 429). Wait a minute and run the check again.`;
  if (s >= 500) return `the server did not answer properly (status ${s}). Try again when it is up.`;
  if (!info.body || typeof info.body !== 'object' || (!info.body.data && !info.body.errors)) return `${url} does not answer like Directus (status ${s}, and no Directus data at /server/info). Give the address Directus itself runs under, without /admin.`;
  return `/server/info gave no version (status ${s}): this token has no admin rights. The check needs an admin token on Directus 11 or newer (${DOCS.server}).`;
}

export async function runCheck({ url, token, backup, rateProbe }) {
  const findings = [], fine = [], notChecked = [], publicReads = [], refused = [];
  const get = (p, o = {}) => instanceRequest(url, p, { token, ...o });
  const list = r => (r.body && Array.isArray(r.body.data) ? r.body.data : []);
  // A read a verdict rests on. Anything but 200 with a data list is written down as refused and returns null,
  // so a 403, a 429, a 503, a missing route or a proxy page never reads as an empty and therefore clean answer.
  const read = async (p, what) => {
    const r = await get(p);
    if (r.status === 200 && r.body && Array.isArray(r.body.data)) return r.body.data;
    refused.push({ what, line: `${p.split('?')[0]} answered status ${r.status}${r.status === 200 ? ' without a data list' : ''}` });
    return null;
  };
  const why = what => refused.filter(x => x.what === what).map(x => x.line).join('; ');

  // 1. Version and published advisories
  // Directus 10.13 and newer name the version in /server/info for an admin, Directus 9 under directus.version,
  // and Directus 10.0 to 10.12 to nobody. Roles carry admin_access up to Directus 10, so a token whose role says
  // admin_access while the version stays hidden is an admin on an old Directus, not a token without rights.
  // (/server/health names a version too, but it writes a test file to storage; the API spec names @directus/api's own.)
  const info = await get('/server/info');
  const version = info.body?.data?.version || info.body?.data?.directus?.version;
  if (!version) {
    const me = await get('/users/me?fields=role.admin_access');
    if (me.status === 200 && me.body?.data?.role?.admin_access === true) throw new Error(`this Directus names its version to no one, not even to this admin token, as Directus 10.0 to 10.12 do. It is older than Directus 11, which this check reads. Update it first (${DOCS.upgrading}).`);
    throw new Error(whyNoVersion(url, info));
  }
  // Two sources, merged by GHSA id. Directus publishes its advisories in its own GitHub repository first;
  // on 16 December 2026 OSV and GitHub's global database listed 1 advisory for 12.0.2 where the repository listed 32 (test/range.mjs).
  const byId = new Map(), answered = [];
  let whole = false; // the repository's list was read to its end and every range in it was understood
  const add = row => { const had = byId.get(row.id); if (!had || RANK[row.sev] > RANK[had.sev]) byId.set(row.id, { ...had, ...row, fixed: row.fixed || had?.fixed || '' }); };
  try {
    const r = await fetch(`${OSV}/v1/query`, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ package: { ecosystem: 'npm', name: 'directus' }, version }) });
    if (!r.ok) throw new Error(`status ${r.status}`);
    for (const v of (await r.json()).vulns || []) {
      // One OSV entry can list several packages (@directus/api counts 32.x); only the directus package's own fix is a Directus version.
      const fixed = (v.affected || []).filter(x => x.package?.name === 'directus' && x.package?.ecosystem === 'npm')
        .flatMap(x => x.ranges || []).flatMap(x => x.events || []).map(e => e.fixed).filter(Boolean);
      const id = (v.aliases || []).concat(v.id).find(x => x.startsWith('GHSA-')) || v.id;
      const said = String(v.database_specific?.severity || '').toLowerCase();
      add({ id, sev: LEVEL[said] || 'medium', label: said || 'severity not given', fixed: fixed.sort(cmpVer).pop() || '',
        summary: (v.summary || '').trim(), link: `https://osv.dev/vulnerability/${v.id}` });
    }
    answered.push('the OSV database');
  } catch (e) { notChecked.push(`Security advisories: the OSV database did not answer (${e.message}).`); }
  try {
    const { list, cut } = await repositoryAdvisories();
    const unread = [], other = new Set();
    for (const a of list) {
      if (a.state !== 'published' || a.withdrawn_at) continue;
      for (const v of a.vulnerabilities || []) {
        const ours = isDirectus(v.package);
        if (ours === null) other.add(`${a.ghsa_id} (${[v.package?.ecosystem, v.package?.name].filter(Boolean).join(' ') || 'no package named'})`);
        if (!ours) continue;
        const hit = affected(version, v.vulnerable_version_range, v.patched_versions);
        if (hit === null) { unread.push(`${a.ghsa_id} (${v.vulnerable_version_range})`); continue; }
        if (hit) add({ id: a.ghsa_id, sev: LEVEL[String(a.severity).toLowerCase()] || 'medium', label: String(a.severity || 'severity not given').toLowerCase(),
          // "10.13.2, 11.1.0" names one fix per release line; the first one above the installed version is the one to take.
          fixed: String(v.patched_versions || '').split(',').map(s => s.trim().replace(/^\D+/, '')).filter(s => s && cmpVer(s, version) > 0).sort(cmpVer).shift() || '',
          summary: (a.summary || '').trim(), link: a.html_url });
      }
    }
    if (unread.length) notChecked.push(`Security advisories: we could not read the version range of ${unread.join(', ')}; read them yourself.`);
    if (other.size) notChecked.push(`Security advisories: we could not tell which package ${[...other].join(', ')} means; read ${other.size === 1 ? 'it' : 'them'} yourself.`);
    if (cut) notChecked.push(`Security advisories: GitHub gave the first ${list.length} and then stopped (${cut}), so the ones after those are missing here. It allows 60 unsigned requests an hour.`);
    whole = !cut && !unread.length && !other.size;
    answered.push('the Directus repository on GitHub');
  } catch (e) { notChecked.push(`Security advisories: GitHub did not answer (${e.message}); it allows 60 unsigned requests an hour.`); }
  const rows = [...byId.values()].map(r => ({ ...r, label: word(r.label) })).sort((a, b) => (WORD[b.label] || RANK[b.sev]) - (WORD[a.label] || RANK[a.sev]) || a.id.localeCompare(b.id));
  const advisories = rows.map(r => `${r.id} (${r.label}${r.fixed ? `, fixed in ${r.fixed}` : ''}): ${r.summary.replace(/\.$/, '')}. ${r.link}`);
  const tally = Object.entries(rows.reduce((n, r) => ({ ...n, [r.label]: (n[r.label] || 0) + 1 }), {})).map(([l, n]) => `${n} ${l}`).join(', ');
  if (rows.length === 0 && whole) fine.push(`Directus ${version}: no published security advisory affects it (read from ${answered.join(' and ')}, npm package directus).`);
  else if (rows.length) {
    const target = rows.map(r => r.fixed).filter(Boolean).sort(cmpVer).pop();
    findings.push({ id: 'VERSION_ADVISORIES', level: rows[0].sev,
      title: `Directus ${version} has ${rows.length} published security advisor${rows.length === 1 ? 'y' : 'ies'}`,
      why: 'Each advisory describes a flaw that attackers can read about as well as you. Until you update, the fix exists only on paper.',
      todo: `Update Directus to ${target || 'the newest release'} or newer, after a backup that you have restored once. By severity: ${tally}. Each one is listed at the end of this page.`,
      source: [DOCS.upgrading] });
  }

  // 2. What the public role can read and write. Directus 11 moved permissions from roles into policies;
  // this check reads the policy layout only, so on Directus 10 it says so instead of reporting an empty role.
  const policies = parseInt(version, 10) >= 11;
  if (!policies) notChecked.push(`Public role and admin accounts: Directus ${version} is older than Directus 11, which this check is built for: it keeps permissions on roles, the layout before the policies of Directus 11. Open Settings, User Roles, Public and check create, update, delete and the system collections by hand, and Settings, User Roles for every role with admin access.`);
  let perms = null;
  if (policies) {
    const pubAccess = await read('/access?filter[role][_null]=true&filter[user][_null]=true&fields=policy&limit=-1', 'public');
    const pubPolicies = pubAccess && [...new Set(pubAccess.map(x => (typeof x.policy === 'object' ? x.policy?.id : x.policy)).filter(Boolean))];
    perms = !pubAccess ? null : pubPolicies.length ? await read(`/permissions?filter[policy][_in]=${pubPolicies.join(',')}&fields=collection,action,permissions,fields&limit=-1`, 'public') : [];
  }
  const unfiltered = p => !p.permissions || Object.keys(p.permissions).length === 0;
  for (const p of perms || []) {
    if (['create', 'update', 'delete'].includes(p.action)) {
      findings.push({ id: 'PUBLIC_WRITE', level: 'high', collection: p.collection, action: p.action,
        title: `Anyone on the internet can ${p.collection === 'directus_files' && p.action === 'create' ? 'upload files' : `${p.action} items in ${p.collection}`}`,
        why: 'The public role applies to every request that carries no login, bots included. Whatever it may change, a stranger may change.',
        todo: `In Settings, User Roles, Public, open each policy and switch off ${p.action} on ${p.collection}, unless a form on your site truly needs it; then limit it with an item rule and field presets.`,
        source: [DOCS.accessControl, DOCS.bestPractices] });
    } else if (p.action === 'read') {
      publicReads.push(p.collection);
      if (SENSITIVE_READ.includes(p.collection)) {
        findings.push({ id: 'PUBLIC_READ_SYSTEM', level: 'high', collection: p.collection, action: 'read',
          title: `Anyone on the internet can read ${p.collection}`,
          why: `${p.collection} is a system collection. Directus's own security checklist asks for read access on it to stay with administrators, or be scoped to the user's own rows.`,
          todo: `Switch off read on ${p.collection} in every public policy.`, source: [DOCS.bestPractices] });
      } else if (p.collection === 'directus_files' && unfiltered(p)) {
        findings.push({ id: 'PUBLIC_FILES', level: 'high', collection: p.collection, action: 'read',
          title: 'Anyone on the internet can list and download every file',
          why: 'Read on directus_files opens both the file list and the file contents. Exports made in the File Library land there too.',
          todo: 'Give the public policy read on directus_files only with a filter, for example a folder that holds the public pictures, and move everything else out of it.',
          source: [DOCS.bestPractices, DOCS.filesAccess] });
      }
    }
  }
  // Read from outside, without the token, what the public really gets.
  const observed = [];
  for (const c of [...new Set(publicReads)].filter(c => !c.startsWith('directus_')).slice(0, 20)) {
    const r = await instanceRequest(url, `/items/${encodeURIComponent(c)}?limit=1`);
    observed.push(`${c}: ${r.status === 200 ? 'readable without login' : `status ${r.status}`}`);
  }
  const filesOut = await instanceRequest(url, '/files?limit=1&fields=id');
  observed.push(`file list: ${filesOut.status === 200 ? 'readable without login' : `status ${filesOut.status}`}`);
  // With the public permissions read, the finding above says it. Without them, what a stranger just got still counts.
  if (!perms && filesOut.status === 200 && list(filesOut).length) findings.push({ id: 'PUBLIC_FILES', level: 'medium', collection: 'directus_files', action: 'read',
    title: 'Anyone on the internet can read the file list',
    why: 'We asked for it without a login and got an entry. We could not read the rule behind it, so this may be every file or only the ones meant for the public.',
    todo: 'Open the address of your project with /files at the end in a private window. If it names a file that is not meant for everyone, limit what the public may read in directus_files to a folder that holds the public pictures.',
    source: [DOCS.bestPractices, DOCS.filesAccess] });
  const oneFile = list(await get('/files?limit=1&fields=id'))[0];
  if (oneFile) {
    const a = await instanceRequest(url, `/assets/${oneFile.id}`, { method: 'HEAD' });
    observed.push(`one stored file: ${a.status === 200 ? 'downloadable without login' : `status ${a.status}`}`);
  }
  if (perms && !findings.some(f => f.id.startsWith('PUBLIC'))) fine.push(`The public role can create, update and delete nothing, and reads no system collection and no unfiltered file list. Read without login: ${observed.join('; ')}.`);
  else if (policies && !perms) notChecked.push(`Public role: your instance did not let us read its public permissions (${why('public')}), so we say nothing about them rather than guess. Run again with an admin token, or when the server is not busy. Read without login: ${observed.join('; ')}.`);

  // 3. Users and tokens with admin rights
  const adminPolicies = policies ? (await read('/policies?filter[admin_access][_eq]=true&fields=id,name&limit=-1', 'admins'))?.map(p => p.id) : null;
  const adminAccess = !adminPolicies ? null : adminPolicies.length ? await read(`/access?filter[policy][_in]=${adminPolicies.join(',')}&fields=role,user&limit=-1`, 'admins') : [];
  const roles = adminAccess && await read('/roles?fields=id,name,parent&limit=-1', 'admins');
  const users = roles && await read('/users?fields=id,email,status,role,token&limit=-1', 'admins');
  if (policies && !users) notChecked.push(`Admin accounts: your instance did not let us read them (${why('admins')}), so we count none rather than guess.`);
  if (users) {
  const adminRoles = new Set(adminAccess.map(a => a.role).filter(Boolean));
  const parentOf = new Map(roles.map(r => [r.id, r.parent]));
  const isAdminRole = id => { for (let r = id, n = 0; r && n < 50; r = parentOf.get(r), n += 1) if (adminRoles.has(r)) return true; return false; };
  const directAdmins = new Set(adminAccess.map(a => a.user).filter(Boolean));
  const admins = users.filter(u => directAdmins.has(u.id) || isAdminRole(u.role));
  const activeAdmins = admins.filter(u => u.status === 'active');
  const me = (await get('/users/me?fields=id')).body?.data?.id;
  for (const u of activeAdmins.filter(u => u.token)) {
    findings.push({ id: 'ADMIN_STATIC_TOKEN', level: 'medium', user: u.email,
      title: `Admin account ${u.email} has a static token${u.id === me ? ' (the one this check used)' : ''}`,
      why: 'A static token never expires on its own. Whoever holds it has full control over the project until someone deletes it, while a login token runs out after a short time (ACCESS_TOKEN_TTL).',
      todo: 'Delete the token on that user (the Token field in the user page) unless a named service needs it; if one does, give that service its own account with only the rights it uses.',
      source: [DOCS.users, DOCS.limits] });
  }
  fine.push(`Accounts with admin rights: ${activeAdmins.length} active (${activeAdmins.map(u => u.email).join(', ') || 'none'}), ${admins.length - activeAdmins.length} not active. Check that each one is a person who still needs it.`);
  }

  // 4. CORS and rate limit
  const ping = await instanceRequest(url, '/server/ping', { headers: { Origin: ORIGIN } });
  const acao = ping.headers.get('access-control-allow-origin'), acac = ping.headers.get('access-control-allow-credentials');
  if (acao === '*' || acao === ORIGIN) {
    findings.push({ id: 'CORS_OPEN', level: acao === ORIGIN && acac === 'true' ? 'high' : 'medium',
      title: acao === '*' ? 'Any website may call your Directus API from a visitor\'s browser' : 'Your Directus API trusts any website that asks, logins included',
      why: `We sent a request as if from ${ORIGIN_NAME}, a site that does not exist, and the API allowed it (Access-Control-Allow-Origin: ${acao}${acac ? `, Allow-Credentials: ${acac}` : ''}). A foreign page can then read what a logged in visitor may read.`,
      todo: 'Set CORS_ORIGIN to the exact addresses of your own sites, comma separated, instead of true or *.',
      source: [DOCS.limits] });
  } else fine.push(`CORS: a request from an unknown site (${ORIGIN_NAME}) was not allowed${acao ? ` (Access-Control-Allow-Origin: ${acao})` : ' (no Access-Control-Allow-Origin header)'}.`);
  // /server/info tells an admin whether the rate limiter is on (rateLimit: false, or its points and duration),
  // see api/src/services/server.ts in the Directus repository.
  const rl = info.body?.data?.rateLimit;
  const offFinding = how => ({ id: 'RATE_LIMIT_OFF', level: 'medium', title: `The rate limiter is off (${how})`,
    why: 'Without the rate limiter one machine can send as many requests as it likes, for example password guesses. Directus ships with it off (RATE_LIMITER_ENABLED defaults to false).',
    todo: 'Set RATE_LIMITER_ENABLED=true in the server environment and restart; the defaults allow 50 requests per second per address.',
    source: [DOCS.limits, 'https://github.com/directus/directus/blob/main/api/src/services/server.ts'] });
  if (rl === false) findings.push(offFinding('the server reports rateLimit: false'));
  else if (rl && typeof rl === 'object') fine.push(`Rate limit: on, ${rl.points} requests per ${rl.duration} s per address (the server reports it).`);
  if (rl === undefined && rateProbe) {
    let hit = 0;
    for (let i = 0; i < 120 && !hit; i += 1) { const r = await instanceRequest(url, '/server/ping'); if (r.status === 429) hit = i + 1; }
    if (hit) fine.push(`Rate limit: the API answered 429 after ${hit} quick requests, so the rate limiter is on.`);
    else findings.push(offFinding('120 quick requests met no 429 answer'));
  } else if (rl === undefined) notChecked.push('Rate limit: it lives in the server environment (RATE_LIMITER_ENABLED, off by default) and is not readable through the API. Run again with rate-probe to test it with 120 quick requests, or ask your host.');

  // 5. Whether a backup restores
  if (backup) {
    const b = await checkBackup(read, backup);
    findings.push(...b.findings); fine.push(...b.fine); notChecked.push(...b.notChecked);
  } else notChecked.push('Backup: no backup file was given. Run again with backup=<file> to restore one into a scratch copy and compare row counts.');

  return { url, version, checkedAt: new Date().toISOString(), findings, fine, notChecked, advisories, partial: !policies || refused.length > 0 || !whole || answered.length < 2 };
}

async function checkBackup(read, file) {
  const out = { findings: [], fine: [], notChecked: [] };
  const head = Buffer.alloc(16); let n = 0;
  try { const fd = openSync(file, 'r'); n = readSync(fd, head, 0, 16, 0); closeSync(fd); } catch (e) {
    out.findings.push({ id: 'BACKUP_BROKEN', level: 'high', title: 'The backup file cannot be read', why: `Opening it failed: ${e.code || e.message}.`,
      todo: 'Find where your backups really land and make one you can open.', source: [DOCS.upgrading] }); return out;
  }
  if (n < 16 || head.toString('latin1') !== 'SQLite format 3\u0000') {
    out.notChecked.push('Backup: this version restores SQLite database files only; the file given is not one. A PostgreSQL or MySQL dump needs a scratch database server to restore into.');
    return out;
  }
  const dir = mkdtempSync(join(tmpdir(), 'directus-check-'));
  try {
    const copy = join(dir, 'restore.db');
    copyFileSync(file, copy);
    const { DatabaseSync } = await import('node:sqlite');
    let db;
    try {
      db = new DatabaseSync(copy, { readOnly: true });
      const ok = db.prepare('PRAGMA integrity_check').all().map(r => Object.values(r)[0]).join(' ');
      if (ok !== 'ok') throw new Error(`integrity check: ${ok.slice(0, 200)}`);
    } catch (e) {
      try { db?.close(); } catch {}
      out.findings.push({ id: 'BACKUP_BROKEN', level: 'high', title: 'The backup does not restore',
        why: `We copied it into a scratch folder and opened it as a database: ${e.message}. A backup that does not open is no backup.`,
        todo: 'Make a new backup with the server stopped (or with the database\'s own backup command) and restore it once to see that it opens.',
        source: [DOCS.upgrading] });
      return out;
    }
    const all = await read('/collections?fields=collection,schema&limit=-1', 'backup');
    if (!all) { db.close(); out.notChecked.push('Backup: it opens and passes the database check, but your instance did not let us list its collections, so we compared no row counts.'); return out; }
    const collections = all.filter(c => c.schema && !c.collection.startsWith('directus_')).map(c => c.collection);
    const rows = [];
    for (const c of collections) {
      const got = await read(`/items/${encodeURIComponent(c)}?aggregate[count]=*`, 'backup'), live = got ? Number(got[0]?.count) : null;
      let saved = null;
      try { saved = Number(db.prepare(`SELECT COUNT(*) AS n FROM "${c.replace(/"/g, '""')}"`).get().n); } catch { saved = null; }
      rows.push({ c, live, saved });
    }
    for (const [c, ep] of [['directus_users', '/users'], ['directus_files', '/files']]) {
      const got = await read(`${ep}?aggregate[count]=*`, 'backup'), live = got ? Number(got[0]?.count) : null;
      let saved = null; try { saved = Number(db.prepare(`SELECT COUNT(*) AS n FROM ${c}`).get().n); } catch { saved = null; }
      rows.push({ c, live, saved });
    }
    db.close();
    const unread = rows.filter(r => r.live === null || Number.isNaN(r.live));
    if (unread.length) out.notChecked.push(`Backup: we could not count ${unread.map(r => r.c).join(', ')} on the live project, so those tables were not compared.`);
    const counted = rows.filter(r => !unread.includes(r));
    const off = counted.filter(r => r.saved !== r.live);
    if (off.length) out.findings.push({ id: 'BACKUP_COUNTS', level: 'high', title: `The backup restores, but ${off.length} of ${counted.length} tables hold a different number of rows than the live project`,
      why: `Live against backup: ${off.map(r => `${r.c} ${r.live} against ${r.saved === null ? 'missing' : r.saved}`).join('; ')}. If the backup is from today, rows are missing from it.`,
      todo: 'Check when the backup was made and what it leaves out; a backup that does not hold every table will not bring the project back.', source: [DOCS.upgrading] });
    else if (counted.length) out.fine.push(`Backup: restored into a scratch copy, the database check says ok, and all ${counted.length} tables we counted hold the same row counts as the live project (${counted.map(r => `${r.c} ${r.live}`).join(', ')}).`);
  } finally { rmSync(dir, { recursive: true, force: true }); }
  return out;
}

export function renderReport(r) {
  const host = new URL(r.url).host;
  const order = r.findings.slice().sort((a, b) => RANK[b.level] - RANK[a.level]);
  const L = [`# Directus check for ${host}`, '', `Read on ${r.checkedAt.slice(0, 16).replace('T', ' ')} UTC, Directus ${r.version}. This check only reads; it changed nothing on your project.`, ''];
  const partial = r.partial ? ' Part of the check could not read its answer; see Not checked.' : '';
  L.push((order.length ? `**${order.length} finding${order.length === 1 ? '' : 's'}**, ${order.filter(f => f.level === 'high').length} of them urgent.` : r.partial ? '**No findings in the parts we could read.**' : '**No findings.**') + partial, '');
  for (const f of order) {
    L.push(`## ${f.level === 'high' ? 'Urgent' : f.level === 'medium' ? 'Soon' : 'When convenient'}: ${f.title}`, '', `**Why it matters:** ${f.why}`, '', `**What to do:** ${f.todo}`, '', `Source: ${f.source.join(' · ')}`, '');
  }
  L.push('## Checked and fine', '', ...r.fine.map(x => `- ${x}`), '');
  if (r.notChecked.length) L.push('## Not checked', '', ...r.notChecked.map(x => `- ${x}`), '');
  if (r.advisories?.length) L.push(`## The ${r.advisories.length} advisor${r.advisories.length === 1 ? 'y' : 'ies'}, worst first`, '', ...r.advisories.map(x => `- ${x}`), '');
  L.push('Made with a free read-only check by Keled, a studio for software and AI engineering in Germany (keled.de).', '');
  return L.join('\n');
}

// Real paths on both sides, so a folder with # in its name or a linked folder still runs the check.
const same = (a, b) => (process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b);
const isMain = (() => { try { return !!process.argv[1] && same(realpathSync(process.argv[1]), realpathSync(fileURLToPath(import.meta.url))); } catch { return false; } })();
// The exit code is set, never forced with process.exit, which on Windows can trip over a closing network handle.
async function main() {
  let a;
  try { a = parseArgs(process.argv.slice(2)); if (!a.url) throw new Error('give the instance URL'); } catch (e) {
    console.error(`${e.message}\nusage: DIRECTUS_TOKEN=<admin token> node check.mjs <instance url> [backup=<file.db>] [out=<report.md>] [json=<findings.json>] [rate-probe]`); return 2;
  }
  const token = process.env.DIRECTUS_TOKEN;
  if (!token) { console.error('set DIRECTUS_TOKEN to an admin token (a login token is best: it expires on its own)'); return 2; }
  try {
    const r = await runCheck({ url: a.url, token, backup: a.backup, rateProbe: a.rateProbe });
    writeFileSync(a.out, renderReport(r));
    if (a.json) writeFileSync(a.json, JSON.stringify(r.findings.map(({ id, level, collection, action, title }) => ({ id, level, collection, action, title })), null, 2));
    console.log(`${r.findings.length} finding(s): ${r.findings.map(f => f.id + (f.collection ? `:${f.collection}:${f.action}` : '')).join(' ') || 'none'}${r.partial ? ' (part not read, see Not checked)' : ''}. Report: ${a.out}`);
    return r.findings.length ? 1 : r.partial ? 3 : 0;
  } catch (e) { console.error(`check stopped: ${e.message}`); return 2; }
}
if (isMain) process.exitCode = await main();
