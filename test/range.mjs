// range.mjs: the advisory matcher against ranges the Directus repository really writes, beside ranges it must refuse to guess,
// then the live count for each test bed version from the Directus repository's advisories.
// usage: node test/range.mjs
import { affected } from '../check.mjs';

const cases = [
  // [version, vulnerable_version_range, patched_versions, expected]
  ['12.0.2', '< 12.1.0', '12.1.0', true], ['12.1.0', '< 12.1.0', '12.1.0', false], ['12.0.2', '<12.2.0', '12.3.1', true],
  ['12.6.5', '>= 11.6.0, < 12.7.0', '12.7.0', true], ['11.5.9', '>= 11.6.0, < 12.7.0', '12.7.0', false],
  ['12.7.0', '>= 11.6.0, < 12.7.0', '12.7.0', false],
  ['10.1.0', '< 9.0.0 || >= 10.0.0, < 10.2.0', '', true], ['9.5.0', '< 9.0.0 || >= 10.0.0, < 10.2.0', '', false],
  // ranges with no upper end, capped by the fix (GHSA-mv33-9f6j-pfmc, GHSA-849r-qrwj-8rv4 as published)
  ['12.7.0', '>10.8.0', '11.9.3', false], ['11.9.0', '>10.8.0', '11.9.3', true], ['12.7.0', '>=11.0.0', '11.3.0', false],
  // a fix backported to an older major line
  ['10.13.5', '< 11.1.0', '10.13.4, 11.1.0', false], ['11.0.5', '< 11.1.0', '10.13.4, 11.1.0', true],
  // a lower end we cannot read: the fix still settles versions above it (GHSA-7wq3-jr35-275c as published)
  ['12.0.2', '>=9.0.0-alpha.4', '11.5.0', false],
  // must come back null (unreadable), never true or false
  ['11.4.0', '>=9.0.0-alpha.4', '11.5.0', null], ['12.0.2', '', '', null], ['12.0.2', 'all versions', '', null],
];
let bad = 0;
for (const [v, r, p, want] of cases) {
  const got = affected(v, r, p);
  if (got !== want) bad += 1;
  console.log(`${got === want ? 'PASS' : 'FAIL'}  affected(${v}, "${r}", fixed "${p}") expected ${want}, got ${got}`);
}

const res = await fetch('https://api.github.com/repos/directus/directus/security-advisories?per_page=100', { headers: { accept: 'application/vnd.github+json' } });
// GitHub answers 60 unsigned requests an hour per address; past that the live read is skipped, the cases above still count.
const got = await res.json().catch(() => null);
const list = Array.isArray(got) ? got : [];
console.log(`\nlive read ${new Date().toISOString()}: status ${res.status}, ${Array.isArray(got) ? `${list.length} advisories in the Directus repository` : `no list (${got?.message || 'not JSON'}), live part skipped`}`);
for (const v of ['12.0.2', '12.7.0']) {
  const hits = new Set(), unread = [];
  for (const a of list) {
    if (a.state !== 'published' || a.withdrawn_at) continue;
    for (const x of a.vulnerabilities || []) {
      if (String(x.package?.name).toLowerCase() !== 'directus' || x.package?.ecosystem !== 'npm') continue;
      const h = affected(v, x.vulnerable_version_range, x.patched_versions);
      if (h === null) unread.push(`${a.ghsa_id} "${x.vulnerable_version_range}"`); else if (h) hits.add(`${a.ghsa_id}:${a.severity}`);
    }
  }
  console.log(`${v}: ${hits.size} advisories affect it${unread.length ? `; unreadable ranges: ${unread.join(', ')}` : ''}`);
  console.log(`  ${[...hits].join(' ')}`);
}
console.log(bad ? `\n${bad} FAIL` : '\nALL PASS');
process.exitCode = bad ? 1 : 0;
