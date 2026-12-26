# directus-check

A small read-only check for Directus 11 and newer. It reads your instance, changes nothing on it, and writes one page in plain words: what we found, why it matters, what to do. Made by Keled, a studio for software and AI engineering in Germany (keled.de).

<a href="sample/sample-report.md"><picture><source media="(max-width: 900px) and (prefers-color-scheme: dark)" srcset="sample/sample-report-phone-dark.png"><source media="(max-width: 900px)" srcset="sample/sample-report-phone-light.png"><source media="(prefers-color-scheme: dark)" srcset="sample/sample-report-dark.png"><img src="sample/sample-report-light.png" width="838" alt="Sample report: 7 findings, 5 of them urgent. Anyone on the internet can create items in articles, read directus_users, list and download every file. Directus 12.0.2 has 32 published security advisories. The backup does not restore. Admin account old-agency@example.com has a static token. The rate limiter is off."></picture></a>

This is one real run on our own Directus 12.0.2, with seven faults planted on purpose. [Read the whole sample report](sample/sample-report.md).

## Run it

On macOS and Linux, in bash or zsh. The first line waits while you paste the token and press Enter, and shows nothing:

```
read -rs DIRECTUS_TOKEN && export DIRECTUS_TOKEN
node check.mjs https://cms.example.com
```

On Windows, in PowerShell 7:

```
$env:DIRECTUS_TOKEN = Read-Host "Admin token" -MaskInput
node check.mjs https://cms.example.com
```

That is the whole install: one file, Node 22.13 or newer, no npm packages, for Directus 11 and newer. The report lands in `directus-report.md`. It exits 0 with no findings, 1 with findings, 2 when it could not run, and 3 when it found nothing but could not read every part. Optional words after the address:

| word | what it adds |
|:-|:-|
| `backup=<file.db>` | restores a SQLite backup into a scratch copy and compares row counts with the live project |
| `out=<file>` | where the report goes |
| `json=<file>` | the findings as JSON, for scripts |
| `rate-probe` | 120 quick requests to `/server/ping`, only if the server does not report its rate limit |

Entered like this, the token never lands in your shell history, and the check never writes it into the report. Typed in front of the command (`DIRECTUS_TOKEN=... node check.mjs`) it works too, but then most shells keep it in their history. A login token is the best choice: it runs out on its own (`ACCESS_TOKEN_TTL`, https://directus.com/docs/configuration/security-limits).

## What it checks

1. **Version against published advisories.** `/server/info` tells an admin the version (https://directus.com/docs/api/server). The check reads two lists and merges them by advisory id: the advisories Directus publishes in its own repository (https://github.com/directus/directus/security/advisories) and the public OSV database (https://osv.dev). It needs both: on 16 December 2026 OSV listed 1 advisory for Directus 12.0.2, the repository 32, among them a critical one. Some repository ranges have no upper end, so the version an advisory names as fixed caps its range; a range the check cannot read is listed under Not checked, never guessed (`test/range.mjs`).
2. **What the public role may read and write.** Public permissions apply to every request without a login, bots included (https://directus.com/docs/guides/auth/access-control). Create, update or delete for the public, public read on system collections, and unfiltered public read on `directus_files` are findings, as Directus's own security checklist advises (https://directus.com/docs/guides/security/best-practices). It then asks your instance without the token what a stranger really gets. When your instance refuses a read (a token without admin rights, a busy or failing server, Directus 10, which kept permissions on roles), that part goes under Not checked and the report never calls it fine (`test/refused.mjs`).
3. **Users and tokens with admin rights.** Policies with `admin_access` (https://directus.com/docs/api/policies), reached through a role, a parent role or directly. An admin with a static token is a finding, because that token never expires (https://directus.com/docs/api/users).
4. **File access, CORS and rate limit.** File list and one file download without login (https://directus.com/docs/guides/files/access), a request from a site that does not exist to see what `CORS_ORIGIN` allows, and the rate limiter the server reports (`RATE_LIMITER_ENABLED`, off by default, https://directus.com/docs/configuration/security-limits).
5. **Whether a backup restores.** The file is copied into a scratch folder, opened as a database, checked with SQLite's integrity check, and every collection's row count is compared with the live count. Your instance is never the restore target. This version restores SQLite files; a PostgreSQL or MySQL dump needs a scratch database server and is listed under Not checked.

## What it never does

Every request to your instance goes through one function that refuses anything but GET and HEAD before the request leaves the script. We tested that three ways on our own Directus (`test/readonly.mjs`): the function refuses a POST before any network traffic, a recording proxy in front of the instance logs every method the check sends, and every row of the database is fingerprinted before and after a full run. A planted copy of the check that sends one PATCH fails the same test.

The only requests that leave for somewhere else are the advisory lookups at api.osv.dev, which carries the package name and the version, and at api.github.com, one for each 100 advisories, which carry nothing about you. GitHub answers 60 such requests an hour per address; past that, the advisories land under Not checked and the report does not call the version clean.

## Test it yourself

`test/plants.mjs` sets up our own Directus on SQLite (`npm install directus sqlite3` in a bed folder), runs the check on a clean instance, then plants an open public role, a broken backup and an old version, and compares the findings it expected with the ones printed. `test/readonly.mjs` runs the read-only proof above. `test/refused.mjs` serves one planted fault through a small local stand-in that refuses the reads the way a real server can (403, 429, 503, no route, a proxy page) and checks that no run calls the site clean. `test/range.mjs` runs the advisory matcher on ranges as Directus writes them, beside ranges it must refuse to read. `test/start.mjs` plays twelve reasons why the check cannot start (an address that moved, a login token that ran out, a server that is down, some other website) and checks that it names the right one. `test/advisories.mjs` plays GitHub's list in pages, refused, broken off or unreadable, and checks that every page is read and that no version is called clean on part of a list.

## Sources

Directus docs, read 16 December 2026: https://directus.com/docs/guides/security/best-practices · https://directus.com/docs/guides/auth/access-control · https://directus.com/docs/api/server · https://directus.com/docs/api/users · https://directus.com/docs/api/policies · https://directus.com/docs/configuration/security-limits · https://directus.com/docs/guides/files/access · https://directus.com/docs/self-hosting/upgrading. The rate limit field in `/server/info`: https://github.com/directus/directus/blob/main/api/src/services/server.ts.
