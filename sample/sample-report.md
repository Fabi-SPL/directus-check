# Directus check for localhost:8055

Read on 2026-12-17 01:44 UTC, Directus 12.0.2. This check only reads; it changed nothing on your project.

**7 findings**, 5 of them urgent.

## Urgent: Directus 12.0.2 has 32 published security advisories

**Why it matters:** Each advisory describes a flaw that attackers can read about as well as you. Until you update, the fix exists only on paper.

**What to do:** Update Directus to 12.7.0 or newer, after a backup that you have restored once. By severity: 1 critical, 12 high, 18 medium, 1 low. Each one is listed at the end of this page.

Source: https://directus.com/docs/self-hosting/upgrading

## Urgent: Anyone on the internet can create items in articles

**Why it matters:** The public role applies to every request that carries no login, bots included. Whatever it may change, a stranger may change.

**What to do:** In Settings, User Roles, Public, open each policy and switch off create on articles, unless a form on your site truly needs it; then limit it with an item rule and field presets.

Source: https://directus.com/docs/guides/auth/access-control · https://directus.com/docs/guides/security/best-practices

## Urgent: Anyone on the internet can read directus_users

**Why it matters:** directus_users is a system collection. Directus's own security checklist asks for read access on it to stay with administrators, or be scoped to the user's own rows.

**What to do:** Switch off read on directus_users in every public policy.

Source: https://directus.com/docs/guides/security/best-practices

## Urgent: Anyone on the internet can list and download every file

**Why it matters:** Read on directus_files opens both the file list and the file contents. Exports made in the File Library land there too.

**What to do:** Give the public policy read on directus_files only with a filter, for example a folder that holds the public pictures, and move everything else out of it.

Source: https://directus.com/docs/guides/security/best-practices · https://directus.com/docs/guides/files/access

## Urgent: The backup does not restore

**Why it matters:** We copied it into a scratch folder and opened it as a database: database disk image is malformed. A backup that does not open is no backup.

**What to do:** Make a new backup with the server stopped (or with the database's own backup command) and restore it once to see that it opens.

Source: https://directus.com/docs/self-hosting/upgrading

## Soon: Admin account old-agency@example.com has a static token

**Why it matters:** A static token never expires on its own. Whoever holds it has full control over the project until someone deletes it, while a login token runs out after a short time (ACCESS_TOKEN_TTL).

**What to do:** Delete the token on that user (the Token field in the user page) unless a named service needs it; if one does, give that service its own account with only the rights it uses.

Source: https://directus.com/docs/api/users · https://directus.com/docs/configuration/security-limits

## Soon: The rate limiter is off (the server reports rateLimit: false)

**Why it matters:** Without the rate limiter one machine can send as many requests as it likes, for example password guesses. Directus ships with it off (RATE_LIMITER_ENABLED defaults to false).

**What to do:** Set RATE_LIMITER_ENABLED=true in the server environment and restart; the defaults allow 50 requests per second per address.

Source: https://directus.com/docs/configuration/security-limits · https://github.com/directus/directus/blob/main/api/src/services/server.ts

## Checked and fine

- Accounts with admin rights: 2 active (admin@example.com, old-agency@example.com), 0 not active. Check that each one is a person who still needs it.
- CORS: a request from an unknown site (directus-check.invalid) was not allowed (no Access-Control-Allow-Origin header).

## The 32 advisories, worst first

- GHSA-97xr-jchp-xm3c (critical, fixed in 12.1.0): Directus public WebSocket clients gain unrestricted item access after a failed auth message. https://github.com/directus/directus/security/advisories/GHSA-97xr-jchp-xm3c
- GHSA-32cw-mf7w-gpqr (high, fixed in 12.5.0): Authenticated persistent Denial of Service via prototype pollution in CSV import. https://github.com/directus/directus/security/advisories/GHSA-32cw-mf7w-gpqr
- GHSA-3742-46gx-c8cc (high, fixed in 12.1.0): Improper path validation in TUS uploads allows writing to arbitrary storage paths. https://github.com/directus/directus/security/advisories/GHSA-3742-46gx-c8cc
- GHSA-4jw7-6mqj-vrhq (high, fixed in 12.2.0): Server-side request forgery in AI chat file downloads bypasses the outbound IP deny-list. https://github.com/directus/directus/security/advisories/GHSA-4jw7-6mqj-vrhq
- GHSA-7vcx-mhxq-9j96 (high, fixed in 12.2.0): Denial of service via image-transform endpoint accepting unvalidated target dimensions. https://github.com/directus/directus/security/advisories/GHSA-7vcx-mhxq-9j96
- GHSA-9329-5m46-qcvf (high, fixed in 12.7.0): Unauthenticated Denial of Service via a backtracking regular expression in the $NOW() filter variable. https://github.com/directus/directus/security/advisories/GHSA-9329-5m46-qcvf
- GHSA-chfm-g7r3-vv42 (high, fixed in 12.1.0): SQL injection via geometry field type in PostgreSQL/PostGIS collection creation. https://github.com/directus/directus/security/advisories/GHSA-chfm-g7r3-vv42
- GHSA-g293-vf99-xv36 (high, fixed in 12.1.0): Unthrottled system GraphQL resolvers allow anonymous DoS via alias amplification. https://github.com/directus/directus/security/advisories/GHSA-g293-vf99-xv36
- GHSA-gwvv-rr68-cmv6 (high, fixed in 12.2.0): Unauthenticated persistent Denial of Service via prototype pollution in the `deep` query parameter. https://github.com/directus/directus/security/advisories/GHSA-gwvv-rr68-cmv6
- GHSA-mcgv-x48q-r8xf (high, fixed in 12.7.0): Unauthenticated Denial of Service via quadratic logical-operator normalization in query filters. https://github.com/directus/directus/security/advisories/GHSA-mcgv-x48q-r8xf
- GHSA-mww8-4gwh-rjfw (high, fixed in 12.1.0): Missing Origin validation on WebSocket upgrades allows Cross-Site WebSocket Hijacking. https://github.com/directus/directus/security/advisories/GHSA-mww8-4gwh-rjfw
- GHSA-xjxq-pj7h-g676 (high, fixed in 12.1.0): TUS Upload Authorization Bypass Allows Cross-User File Overwrite. https://github.com/directus/directus/security/advisories/GHSA-xjxq-pj7h-g676
- GHSA-xw72-c69j-h2rj (high, fixed in 12.1.0): Directus is vulnerable to denial of service through unauthenticated Argon2 hash utility endpoints. https://github.com/directus/directus/security/advisories/GHSA-xw72-c69j-h2rj
- GHSA-2xcm-7h22-3m66 (medium, fixed in 12.4.0): Update and delete by query evaluate filters without read permissions, leaking hidden field values. https://github.com/directus/directus/security/advisories/GHSA-2xcm-7h22-3m66
- GHSA-5h38-6755-g83w (medium, fixed in 12.1.0): Path traversal in the Mail Service template engine allows arbitrary host file disclosure. https://github.com/directus/directus/security/advisories/GHSA-5h38-6755-g83w
- GHSA-6hpw-rhhq-6xq3 (medium, fixed in 12.1.0): Unauthenticated telemetry submission and settings write via pre-authorization side effects on the project owner endpoint. https://github.com/directus/directus/security/advisories/GHSA-6hpw-rhhq-6xq3
- GHSA-788p-cvgf-q973 (medium, fixed in 12.1.0): Stored cross-site scripting via unsanitized project color in the generated favicon. https://github.com/directus/directus/security/advisories/GHSA-788p-cvgf-q973
- GHSA-7h45-q5jx-7r87 (medium, fixed in 12.3.1): Directus: Share update allows reassigning user_created and role. https://osv.dev/vulnerability/GHSA-7h45-q5jx-7r87
- GHSA-8xp8-xrh2-88vr (medium, fixed in 12.3.1): Public registration sends the verification email to the submitted address instead of the matched account. https://github.com/directus/directus/security/advisories/GHSA-8xp8-xrh2-88vr
- GHSA-95f8-mvw7-gpj9 (medium, fixed in 12.5.0): File uploads can write into the extensions directory, leading to code execution in overlapping storage configurations. https://github.com/directus/directus/security/advisories/GHSA-95f8-mvw7-gpj9
- GHSA-f3mg-j7hc-hh45 (medium, fixed in 12.7.0): WebSocket and GraphQL subscription delete events disclose record IDs without read permission. https://github.com/directus/directus/security/advisories/GHSA-f3mg-j7hc-hh45
- GHSA-ff8w-8crv-9rcf (medium, fixed in 12.1.0): Resource exhaustion via unbounded GraphQL documents on the WebSocket endpoint. https://github.com/directus/directus/security/advisories/GHSA-ff8w-8crv-9rcf
- GHSA-fq27-7m2r-q6vm (medium, fixed in 12.2.0): Manual trigger Flows can be executed by unauthenticated users. https://github.com/directus/directus/security/advisories/GHSA-fq27-7m2r-q6vm
- GHSA-jvxj-w2qp-5vmx (medium, fixed in 12.4.0): IP-restricted policies bypassed via GraphQL WebSocket subscriptions. https://github.com/directus/directus/security/advisories/GHSA-jvxj-w2qp-5vmx
- GHSA-mwp7-5r98-862p (medium, fixed in 12.6.1): Sandboxed extension request URL scopes are not enforced on HTTP redirects. https://github.com/directus/directus/security/advisories/GHSA-mwp7-5r98-862p
- GHSA-mx4v-3x73-73jq (medium, fixed in 12.6.1): Open redirect in SSO login via protocol-relative URL (incomplete fix of CVE-2026-35410). https://github.com/directus/directus/security/advisories/GHSA-mx4v-3x73-73jq
- GHSA-p623-wgx3-wxp8 (medium, fixed in 12.1.0): Directus applies side effects in service overrides before permission checks, allowing unauthorized data modification. https://github.com/directus/directus/security/advisories/GHSA-p623-wgx3-wxp8
- GHSA-r9xq-xp38-j4j3 (medium, fixed in 12.2.0): Sensitive `directus_settings` fields, including plaintext AI backend authorization headers, readable by minimal `app_access` users. https://github.com/directus/directus/security/advisories/GHSA-r9xq-xp38-j4j3
- GHSA-rg58-6fqv-qrqw (medium, fixed in 12.7.0): Unauthenticated WebSocket peers can send 100 MiB frames, causing excessive memory use. https://github.com/directus/directus/security/advisories/GHSA-rg58-6fqv-qrqw
- GHSA-vxm6-54v8-hq4c (medium, fixed in 12.7.0): Quadratic regex in "ends with" validation rules allows denial of service. https://github.com/directus/directus/security/advisories/GHSA-vxm6-54v8-hq4c
- GHSA-x3q5-23vv-x5w8 (medium, fixed in 12.7.0): Authenticated Denial of Service via unbounded recursion in $CURRENT_USER filter path resolution. https://github.com/directus/directus/security/advisories/GHSA-x3q5-23vv-x5w8
- GHSA-xf86-hfpm-92xr (low, fixed in 12.3.0): AI Chat route exposes admin-only tools to non-admin users. https://github.com/directus/directus/security/advisories/GHSA-xf86-hfpm-92xr

Made with a free read-only check by Keled, a studio for software and AI engineering in Germany (keled.de).
