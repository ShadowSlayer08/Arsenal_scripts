# Arsenal "Plus Ultra" plan — enum deepening + authenticated scanner

Generated from the `arsenal-plusultra-design` research/design workflow
(11 areas, 22 agents: one researcher + one adversarial safety-vet each).
Verdict totals: **70 keep (safe, default-on) · 25 gate-required (opt-in, default OFF) · 2 reject**.

## Invariants (every item below already respects these; the build enforces them)

- **Read-only + detection-only by default.** Anything active / intrusive /
  credentialed / state-changing is behind an explicit opt-in flag, default OFF.
- **Single-target helper, never an orchestrator.** No host-list iteration, no
  cron, no cross-run state, no scan-chaining — that is Mimir's lane.
- **Portable:** nmap NSE primary + python3-stdlib fallback; curl. No pip, no
  third-party python. Optional tools (nuclei) feature-detected + gated.
- **Shared `--json`** → feeds `lib/severity.py`, `graph/`, `vulndb/`, `webapp/`.
- **Every new gate is added to `tests/run.sh`** safety-regression assertions.

## Status

- **ssh-audit — SHIPPED** (commit `f269b5e`): Terrapin (CVE-2023-48795) +
  strict-KEX, regreSSHion indicator (CVE-2024-6387), auth-method enumeration,
  host-key types + RSA sizing, product/version → vulndb/graph. Optional
  follow-ups still open: per-class algorithm *grading* (preferred algo, PQ/EtM/FS
  posture) and a structured `host_keys[]` inventory with SHA256 fp.

---

## A. Web-app enumeration — plus ultra

### webscan-lite (passive; all default-on unless noted)
- `products[]` product+version fingerprint (Server/X-Powered-By/meta/cookies) → vulndb anchor
- verbose-error / debug-console (Werkzeug/Whoops) / default-page disclosure
- JWT decode — alg:none, missing exp, role claims (decode only, never verify/crack)
- anti-CSRF token presence + form attributes (parse-only, never submit)
- expanded security headers: Referrer-Policy, Permissions-Policy, COOP/COEP/CORP, cacheable-sensitive
- CSP deep grading (object-src/base-uri/form-action, Report-Only-only, data: sources)
- SRI gaps + third-party origin inventory (markup parse only)
- passive secret / source-map leak scan (reuses heavy's SECRET_RE)
- well-known/discovery enum: OIDC config, crossdomain.xml, change-password (opt-out `--no-probe`)
- HSTS grading; HTTP methods via `Allow` only (TRACE/WebDAV, never sent); cookie grading

### webscan-heavy
- JS library version → CVE, retire.js-style (CVE-2020-11022 … jQuery/lodash/etc.) — default-on
- server/CMS fingerprint → product/version — core default-on; **`--enum-plugins` gates** noisy WP/Drupal plugin+theme enum
- DOM-XSS passive sink detection (source→sink co-occurrence, never executes JS) — default-on, `--no-dom`
- debug/stack-trace disclosure — passive on; active known-endpoint probes ride existing `--brute`
- source-map exposure; CSP deep grading; directory-listing + HTML-comment harvest — default-on
- **GATED:** curated `http-vuln-*` named-CVE probes (`--vuln-probes`); CRLF / Host-header injection (`--active`); IDOR id-mutation tester (`--idor-probe`; passive candidate listing stays on)

### http-audit
- `components[]` banner→{product,version} + offline CVE (`cve_refs`) — extraction default-on, **resolve gated `--cve`/`--vulndb`**
- CORS deep: null-origin/scheme-downgrade/preflight default-on; **sibling/suffix/prefix bypass `--cors-deep`**
- security-header VALUE grading + composite A–F grade — default-on
- HSTS depth + preload eligibility; HTTP/2+3 ALPN / TLS-version / Alt-Svc (CVE-2023-44487); redirect-chain (cleartext/cross-origin hop); cache/proxy exposure — default-on
- **GATED:** authenticated mode `--cookie`/`--header`; WebDAV/PROPFIND/TRACK method deepening (`--methods`)
- **REJECT:** cookie-flag depth — duplicate of logic already shipped in webscan-lite

---

## B. Infra enumeration — plus ultra

### smb
- unauth NTLMSSP challenge → exact OS build + AD/DNS identity (Type-1, no creds) — default-on
- SMB 3.1.1 negotiate-context + SMBGhost/SMBleed precondition (CVE-2020-0796) — default-on
- domain password & lockout policy via SAMR — default-on, suppressed by `--safe`
- SMB2 uptime/boot/ServerGUID; full NetBIOS name table + MAC — default-on
- **GATED:** authenticated `--creds USER%PASS`; RPC named-pipe surface map `--rpc-surface` (spooler/efsrpc/netlogon/drsuapi — CVE-2021-34527, CVE-2020-1472)

### ldap
- CLDAP netlogon ping → domain/forest/DC-role/RODC (single UDP datagram) — default-on, `--no-cldap`
- full naming-context + forest functional-level grading; capabilities/controls OS floor; signing-state grading refinement — default-on
- **GATED:** authenticated bind posture `--bind-dn/--bind-pw` or `--ccache` (signing + channel-binding/EPA, MachineAccountQuota, dsHeuristics, delegation, LAPS readability, adminCount — CVE-2021-42278/42287, CVE-2022-26923); anonymous deep attack-surface enum (`--no-deep-enum` opt-out)
- **REJECT:** LDAPS cert posture — ssl-audit.sh already owns chain/OCSP/CT/cert depth

### snmp
- sysObjectID + engineID vendor/product fingerprint → product/version — default-on (zero extra traffic)
- GETBULK amplification/reflector grading; sysUpTime staleness + sysContact/sysLocation PII — default-on
- **GATED:** HOST-RESOURCES-MIB software/process/user inventory, COMMUNITY-MIB/VACM disclosure, topology MIB (shared `--enumerate`); v3 USM user enum (`--enum-users`); authenticated v3 authPriv (`--v3-creds`)

### kerberos
- per-account supported-etype + salt via PA-ETYPE-INFO2 parse of PREAUTH_REQUIRED (CVE-2022-33679/37966/37967) — default-on
- preauth mechanisms (PKINIT/FAST); AS-REP roast-hash grading by etype; KDC clock skew — default-on
- **GATED:** realm etype-capability oracle via single-etype AS-REQ probing (`--etype-probe`)

### ftp
- banner → product/version (vulndb); anon **writable-dir** via MLSD `perm` (no upload); FTPS "offered-but-not-enforced"; FEAT/PBSZ/PROT/CCC grading; SITE HELP command surface; control-channel TLS grading; curated KEV banner→CVE (Serv-U CVE-2024-28995 etc.) — all default-on, detection-only
- **GATED:** authenticated `--creds USER:PASS` / `--creds-file`

### db
- version→CVE: emit product/cpe/engine (fixes a real graph_build integration gap) + optional offline `--vulndb` resolve — default-on
- new engines: **Memcached** (11211, no-auth stats + UDP amp), **CouchDB** (5984, Admin Party/_config) — default-on, GET-only
- Redis read-only primitive & ACL enum; MongoDB pre-auth topology; Elasticsearch cluster/snapshot deepening; MySQL handshake deep-decode; composite `db_grade` A–F — default-on
- **GATED:** breadth engines Oracle TNS/Cassandra/etcd/ClickHouse/InfluxDB/Neo4j (unsafe reads gated); authenticated `--creds` / sibling `db-enum-auth.sh`

---

## C. Authenticated-session scanner (the requested "second script")

### `appsec/webscan-auth.sh` — `arsenal webscan-auth` (PRIMARY new artifact)

Assesses the surface that only appears **after** authentication, given an
operator-supplied session. Deliberate companion to webscan-heavy (which already
does an authenticated *crawl* via `--cookie`/`--header`); webscan-auth adds the
authed-vs-anon *delta* and auth-only posture checks it does not.

**Session provisioning**
- `--cookie "name=v; …"` — raw Cookie (same semantics as heavy)
- `--header "Authorization: Bearer …"` (repeatable) + convenience `--bearer`
- `--cookie-jar FILE` — Netscape cookies.txt via stdlib `http.cookiejar.MozillaCookieJar`
- `--login-url` + `--login-data` — OPTIONAL automated form-login (default OFF; optional CSRF-token prefetch)
- **Live-session verification gate (always on):** fetch probe URL with + without the session; refuse to run if the session isn't actually live (exit 2 unless `--force`)

**Default-on checks (read-only: GET/HEAD/OPTIONS + one benign GraphQL introspection READ)**
1. Authenticated surface enumeration — crawl + content-discovery **delta** → `authed_only_urls[]`
2. Post-auth session-cookie hardening (HttpOnly/Secure/SameSite/`__Host-`) + JWT decode
3. CSRF-token presence / rotation — observe only, never submit
4. Authenticated security-header & cache regression — authed-vs-anon diff (+ CWE-525 cacheable-sensitive)
5. Authenticated API / GraphQL enumeration — one introspection READ + spec/endpoint mining

**Gated checks (default OFF)**
6. `--lifecycle` — logout invalidation + session-fixation indicator (logout destroys the operator's own session)
7. `--authz-diff [--session-b]` — access-control INDICATORS via authed-vs-unauth (or two-session) differential on already-discovered GET URLs only; never mutates
8. `--active` — injection indicators are **delegated**, not duplicated: prints the ready-to-run `webscan-heavy --active …` command (never auto-executes it)

**Safety model**
- Authorized-use banner → stderr, never contains the session; session never written to stdout/--json
- **SAME-ORIGIN-ONLY session attachment** (load-bearing: never leak the session to a third-party origin discovered during the crawl)
- All gated flags added to `tests/run.sh` safety-regression gate
- Single base URL only (no list iteration / cron / cross-run state — Mimir's lane)

**Integration:** shared `--json` → report/graph/webapp; proposes a `cwe_refs[]` field + a Finding→CWE loop in `graph_build.py`, and a few access-control/CSRF/session keywords in `severity.py`.

### Generalized authenticated mode across infra (all gated, default OFF, credentialed)

Same "second script" idea, per protocol — each default OFF behind creds:
`http-audit --cookie/--header` · `smb --creds` · `ldap --bind-dn/--bind-pw/--ccache` ·
`snmp --v3-creds` · `ftp --creds` · `db --creds` (or `db-enum-auth.sh`).

---

## D. Resolved defaults for the design open-questions (override anytime)

1. **Form-login scope:** simple form/JSON POST + optional CSRF prefetch only — *not* multi-step OIDC/SAML. Default OFF.
2. **Two-session authz diff:** supported, gated `--authz-diff --session-b` (operator supplies both sessions; indicator only).
3. **Injection boundary:** print-only handoff to `webscan-heavy --active` (never auto-exec — that would be tool-chaining = Mimir).
4. **Graph/severity wiring:** yes — add `cwe_refs[]` + Finding→CWE in graph_build.py and a few keywords in severity.py.
5. **Webapp console:** keep the session *out* of the local console by default (a session is a secret); don't relax the arg filter to allow raw multi-cookie session strings.
6. **Session-expiry/idle wait:** dropped for now (needs a minutes-long wait; out of scope for a point-tool).
7. **JWT depth:** flag `alg:none` and HS256-where-RS-expected as explicit indicators (decode-only).
8. **Dead-session exit code:** exit 2 (operator setup precondition) unless `--force`.

---

## E. Sequencing

- **Phase 1 — `webscan-auth.sh`** (the explicit ask): 5 default-on checks + 3 gated, live-session gate, same-origin session safety, `--json`, dispatcher registration, harness gate + a localhost authed fixture in `tests/`.
- **Phase 2 — safe default-on deepenings** across the enum scripts, one commit per script, harness-gated. (web-app: lite/heavy/http · infra: smb/ldap/snmp/kerberos/ftp/db)
- **Phase 3 — gated opt-in deepenings** + the generalized authenticated infra modes, each gate wired into `tests/run.sh`.

Every commit: `shellcheck -S warning` + `bash -n` + `py_compile` + offline harness green; push + verify CI.
