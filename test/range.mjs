// range.mjs: the advisory matcher against ranges the Directus repository really writes, beside ranges it must refuse to guess,
// then the live count for each test bed version from the Directus repository's advisories.
// usage: node test/range.mjs
import { affected, isDirectus, repositoryAdvisories } from '../check.mjs';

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
  // one upper end per release line (GHSA-cff8-x7jv-4fm8 and GHSA-vw58-ph65-6rxp as published), then the same range with no fix named
  ['11.0.1', '<=10.13.2,<=11.0.2', '10.13.3,11.1.0', true], ['11.0.1', '< 10.13.2, < 11.1.0', '10.13.2, 11.1.0', true],
  ['10.13.1', '<=10.13.2,<=11.0.2', '10.13.3,11.1.0', true], ['10.13.3', '<=10.13.2,<=11.0.2', '10.13.3,11.1.0', false],
  ['9.26.0', '< 10.13.2, < 11.1.0', '', true], ['10.13.5', '< 10.13.2, < 11.1.0', '', false], ['11.0.1', '< 10.13.2, < 11.1.0', '', true],
  ['11.1.0', '< 10.13.2, < 11.1.0', '', false], ['12.0.2', '< 10.13.2, < 11.1.0', '', false],
  // a lower and an upper end stay one span
  ['10.9.0', '>= 11.0.0, < 11.1.0', '', false], ['11.0.1', '>= 11.0.0, < 11.1.0', '', true], ['11.1.0', '>= 11.0.0, < 11.1.0', '', false],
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

// Which package an advisory means, as Directus's own 91 advisories name it, beside names that are not Directus or that nobody can place.
for (const [type, name, want] of [['npm', 'directus', true], ['npm', 'Directus', true], ['', 'directus', true], ['', 'Directus', true], ['npm', 'directus/directus', true],
  ['npm', '@directus/storage-driver-s3', false], ['npm', '@directus/api', false], ['pip', 'directus', null], ['npm', 'directus-extension-x', null], ['npm', '', null]]) {
  const got = isDirectus({ ecosystem: type, name });
  if (got !== want) bad += 1;
  console.log(`${got === want ? 'PASS' : 'FAIL'}  isDirectus("${type}", "${name}") expected ${want}, got ${got}`);
}

// GitHub answers 60 unsigned requests an hour per address; past that the live read is skipped, the cases above still count.
const { list, cut } = await repositoryAdvisories().catch(e => ({ list: [], cut: `${e.message}, live part skipped` }));
console.log(`\nlive read ${new Date().toISOString()}: ${list.length} advisories in the Directus repository${cut ? ` (${cut})` : ', read to the end of the list'}`);
for (const v of ['11.16.1', '12.0.2', '12.7.0']) {
  const hits = new Set(), unread = [], other = [];
  for (const a of list) {
    if (a.state !== 'published' || a.withdrawn_at) continue;
    for (const x of a.vulnerabilities || []) {
      const ours = isDirectus(x.package);
      if (ours === null) other.push(a.ghsa_id);
      if (!ours) continue;
      const h = affected(v, x.vulnerable_version_range, x.patched_versions);
      if (h === null) unread.push(`${a.ghsa_id} "${x.vulnerable_version_range}"`); else if (h) hits.add(`${a.ghsa_id}:${a.severity}`);
    }
  }
  console.log(`${v}: ${hits.size} advisories affect it${unread.length ? `; unreadable ranges: ${unread.join(', ')}` : ''}${other.length ? `; package unclear: ${other.join(', ')}` : ''}`);
  console.log(`  ${[...hits].join(' ')}`);
}
console.log(bad ? `\n${bad} FAIL` : '\nALL PASS');
process.exitCode = bad ? 1 : 0;
