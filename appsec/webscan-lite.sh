#!/usr/bin/env bash
#
# webscan-lite.sh — fast, passive web-app posture scan (appsec)
# =============================================================================
#   A quick, read-only look at one or more web apps: a handful of requests, no
#   crawling or brute-forcing. Rolls up transport + security headers + cookies
#   + CORS + tech fingerprint + a light page inspection (title, login/forms,
#   mixed content) + a few well-known paths. For the deep version (crawl,
#   content/parameter discovery, injection indicators) use webscan-heavy.sh.
#
#   Passive "plus ultra" depth (all read-only, nothing submitted): product+
#   version fingerprint -> products[] (vulndb/graph anchor), verbose-error /
#   debug-console disclosure, JWT decode (alg:none / no-exp / role claims),
#   anti-CSRF token presence, expanded security headers (Referrer-Policy,
#   Permissions-Policy, COOP/CORP, cacheable-sensitive CWE-525), CSP deep
#   grading (object-src/base-uri/form-action/Report-Only/data:), SRI gaps +
#   third-party origin inventory, inline secret / source-map leak scan, HSTS
#   grading, methods via Allow only (TRACE/WebDAV, never sent), and extra
#   discovery probes (OIDC config, crossdomain.xml, change-password).
#
#   Read-only. Only scan apps you own or are explicitly authorized to test.
# =============================================================================
#
#   Requires: curl, python3.
#
#   Quick start:
#     ./webscan-lite.sh example.com
#     ./webscan-lite.sh https://app.example.com/login
#     ./webscan-lite.sh -f urls.txt --json
#     ./webscan-lite.sh --no-probe example.com      # skip well-known-path checks
#
set -uo pipefail

TIMEOUT=10
JSON=0
DO_PROBE=1
UA="arsenal-webscan-lite/1.0"
URLS=()
EXIT_CODE=0

if [[ -t 1 && "${NO_COLOR:-}" == "" ]]; then
    C_RST=$'\e[0m'; C_R=$'\e[31m'; C_G=$'\e[32m'; C_Y=$'\e[33m'
    C_B=$'\e[34m'; C_C=$'\e[36m'; C_BOLD=$'\e[1m'; C_DIM=$'\e[2m'
else
    C_RST=""; C_R=""; C_G=""; C_Y=""; C_B=""; C_C=""; C_BOLD=""; C_DIM=""
fi
info()    { printf '%s[*]%s %s\n'  "${C_B}" "${C_RST}" "$*" >&2; }
ok()      { printf '%s[+]%s %s\n'  "${C_G}" "${C_RST}" "$*"; }
warn()    { printf '%s[!]%s %s\n'  "${C_Y}" "${C_RST}" "$*"; }
err()     { printf '%s[x]%s %s\n'  "${C_R}" "${C_RST}" "$*" >&2; }
field()   { printf '    %s%-22s%s %s\n' "${C_DIM}" "$1" "${C_RST}" "$2"; }
section() { printf '\n%s%s== %s ==%s\n' "${C_BOLD}" "${C_C}" "$*" "${C_RST}"; }
have()    { command -v "$1" >/dev/null 2>&1; }
jesc()    { local s="${1//$'\r'/}"; s="${s//$'\t'/ }"; s="${s//$'\n'/ }"; s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; s="$(printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037\177')"; printf '%s' "$s"; }

usage() { awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; }

# ---- the passive analysis engine: all header + body grading in one pass ------
# Reads body on stdin; headers + request-derived signals via env. Emits one
# JSON object (the shared --json contract, plus products[]/jwt_findings[]).
read -r -d '' ENGINE <<'PYEOF'
import sys, os, re, html, json, base64
from urllib.parse import urlparse

URL    = os.environ.get("URL", "")
SCHEME = os.environ.get("SCHEME", "")
HOST   = os.environ.get("HOST", "")
ALLOW  = os.environ.get("ALLOW", "")
REDIR  = os.environ.get("REDIR", "n/a")
CORS   = os.environ.get("CORS", "no")
WK     = os.environ.get("WELLKNOWN", "")
HDRS   = os.environ.get("HDRS", "")
EXTRA  = [p for p in os.environ.get("EXTRA_PROBLEMS", "").split("\n") if p.strip()]
body   = sys.stdin.read()

problems = []
def add(p): problems.append(p)

# header map (last wins, lowercase keys) + raw Set-Cookie list + status line
H, cookies, status = {}, [], ""
for ln in HDRS.replace("\r", "").split("\n"):
    if ln.startswith("HTTP/"):
        status = ln.strip(); continue
    if ":" not in ln:
        continue
    k, _, v = ln.partition(":")
    k = k.strip().lower(); v = v.strip()
    if k == "set-cookie":
        cookies.append(v)
    else:
        H[k] = v
def h(n): return H.get(n.lower(), "")

csp   = h("Content-Security-Policy")
cspro = h("Content-Security-Policy-Report-Only")

# ---- security headers -------------------------------------------------------
if SCHEME == "https" and not h("Strict-Transport-Security"): add("missing HSTS")
if not csp: add("missing Content-Security-Policy")
if not h("X-Content-Type-Options"): add("missing X-Content-Type-Options: nosniff")
if not h("X-Frame-Options") and "frame-ancestors" not in csp.lower():
    add("clickjacking: no X-Frame-Options / frame-ancestors")
if not h("Referrer-Policy"): add("missing Referrer-Policy")
if not h("Permissions-Policy"): add("no Permissions-Policy (browser features unrestricted)")
if not h("Cross-Origin-Opener-Policy"): add("no Cross-Origin-Opener-Policy (COOP)")
if not h("Cross-Origin-Resource-Policy"): add("no Cross-Origin-Resource-Policy (CORP)")

# ---- CSP deep grading -------------------------------------------------------
if csp:
    low = csp.lower()
    if re.search(r"script-src[^;]*'unsafe-inline'", low): add("CSP: script-src allows 'unsafe-inline'")
    if re.search(r"script-src[^;]*'unsafe-eval'", low):   add("CSP: script-src allows 'unsafe-eval'")
    if re.search(r"(script-src|default-src)[^;]*[^a-z-]\*", low): add("CSP: wildcard * source in script-src/default-src")
    if re.search(r"(script-src|default-src)[^;]*data:", low): add("CSP: data: source allowed for scripts")
    if "object-src" not in low and "default-src" not in low: add("CSP: no object-src (plugin/embed vector)")
    elif re.search(r"object-src[^;]*\*", low): add("CSP: object-src not locked down")
    if "base-uri" not in low: add("CSP: no base-uri (base-tag injection)")
    if "form-action" not in low: add("CSP: no form-action restriction")
elif cspro:
    add("CSP present in Report-Only mode only (not enforced)")

# ---- HSTS grading -----------------------------------------------------------
hsts = h("Strict-Transport-Security")
if hsts:
    m = re.search(r"max-age=(\d+)", hsts, re.I)
    if m and int(m.group(1)) < 15552000: add("HSTS max-age under 180 days (%s)" % m.group(1))
    if "includesubdomains" not in hsts.lower(): add("HSTS without includeSubDomains")

# ---- version / tech disclosure ----------------------------------------------
server = h("Server"); powered = h("X-Powered-By")
if re.search(r"\d+\.\d+", server): add("version disclosure in Server: " + server)
if powered: add("X-Powered-By disclosure: " + powered)
aspnet = h("X-AspNet-Version") or h("X-AspNetMvc-Version")
if aspnet: add("ASP.NET version disclosure: " + aspnet)

# ---- HTTP methods (Allow header only; never sent) ---------------------------
if ALLOW:
    if re.search(r"\b(PUT|DELETE|PATCH)\b", ALLOW, re.I): add("HTTP write methods allowed: " + ALLOW)
    if re.search(r"\bTRACE\b", ALLOW, re.I): add("HTTP TRACE advertised (XST risk): " + ALLOW)
    if re.search(r"\b(PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK)\b", ALLOW, re.I):
        add("WebDAV methods advertised: " + ALLOW)

# ---- cookies: flags + JWT decode --------------------------------------------
def b64url(s):
    s = s + "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())
def decode_jwt(tok):
    try:
        parts = tok.split(".")
        return json.loads(b64url(parts[0])), json.loads(b64url(parts[1]))
    except Exception:
        return None, None
jwt_findings = []
for ck in cookies:
    cn = ck.split("=", 1)[0].strip()
    low = ck.lower()
    if "httponly" not in low: add("cookie %s: no HttpOnly" % cn)
    if SCHEME == "https" and "secure" not in low: add("cookie %s: no Secure" % cn)
    if "samesite=none" in low and "secure" not in low: add("cookie %s: SameSite=None without Secure" % cn)
    if "samesite" not in low: add("cookie %s: no SameSite attribute" % cn)
    if SCHEME == "https" and re.search(r"sess|auth|token|jwt|sid|login", cn, re.I) and not re.match(r"__(Host|Secure)-", cn):
        add("cookie %s: session cookie without a __Host-/__Secure- prefix" % cn)
    mv = re.search(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", ck)
    if mv:
        hj, pj = decode_jwt(mv.group(0))
        if hj is not None:
            alg = str(hj.get("alg", ""))
            if alg.lower() == "none": add("JWT in cookie %s uses alg:none (signature not verified)" % cn)
            if pj is not None and "exp" not in pj: add("JWT in cookie %s has no exp claim (no expiry)" % cn)
            roles = [k for k in ("role", "roles", "admin", "is_admin", "scope", "groups") if k in (pj or {})]
            jwt_findings.append("cookie %s alg=%s%s" % (cn, alg, (" claims=" + ",".join(roles)) if roles else ""))
        else:
            add("cookie %s: value looks like a JWT (undecodable)" % cn)

# ---- cacheable sensitive response (CWE-525) ---------------------------------
cc = (h("Cache-Control") + " " + h("Pragma")).lower()
sensitive = bool(cookies) or bool(re.search(r"type=[\"']?password", body, re.I)) \
    or bool(re.search(r"/(login|account|admin|api|dashboard|profile|settings)", URL, re.I))
if sensitive and "no-store" not in cc and "private" not in cc and "no-cache" not in cc:
    add("cacheable sensitive response: no Cache-Control no-store/private (CWE-525)")

# ---- body inspection --------------------------------------------------------
t = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
title = html.unescape(t.group(1).strip()[:120]) if t else ""
forms_all = re.findall(r"<form\b[^>]*>.*?</form>", body, re.I | re.S)
forms = len(re.findall(r"<form\b", body, re.I))
login = len(re.findall(r"type=[\"']?password", body, re.I))
gen = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", body, re.I)
mixed = len(re.findall(r"(?:src|href)=[\"']http://", body, re.I)) if SCHEME == "https" else 0
if gen: add("tech disclosure: generator=" + gen.group(1))
if mixed: add("mixed content: %d http:// resource(s) on an https page" % mixed)
if login and SCHEME != "https": add("login form served over cleartext http")

# ---- products[] (Server / X-Powered-By / generator / body signatures) -------
products = []
def addprod(name, ver, src):
    name = (name or "").strip()
    if not name:
        return
    seen = [(p["product"].lower(), p["version"]) for p in products]
    if (name.lower(), ver) not in seen:
        products.append({"product": name, "version": ver, "source": src})
for part in server.split():
    m = re.match(r"([A-Za-z][\w.+-]*?)/([0-9][\w.]*)", part)
    if m: addprod(m.group(1), m.group(2), "server")
if powered:
    m = re.search(r"([A-Za-z][\w.+-]*?)[/ ]([0-9][\w.]*)", powered)
    addprod(m.group(1), m.group(2), "x-powered-by") if m else addprod(powered.split()[0], "", "x-powered-by")
if aspnet: addprod("ASP.NET", aspnet, "header")
if gen:
    m = re.match(r"\s*([A-Za-z][\w .+-]*?)\s+([0-9][\w.]*)", gen.group(1))
    addprod(m.group(1), m.group(2), "generator") if m else addprod(gen.group(1), "", "generator")
for rx, nm in [(r"wp-content|wp-includes|/wp-json", "WordPress"), (r"Drupal\.settings|/sites/default/files/", "Drupal"),
               (r"/_next/static/", "Next.js"), (r"__NUXT__", "Nuxt.js"), (r"data-reactroot", "React"),
               (r"csrfmiddlewaretoken", "Django"), (r"laravel_session|/vendor/laravel", "Laravel"),
               (r"/media/jui/|Joomla!", "Joomla"), (r"/typo3conf/", "TYPO3")]:
    if re.search(rx, body, re.I): addprod(nm, "", "body")
mang = re.search(r"ng-version=[\"']([0-9.]+)", body)
if mang: addprod("Angular", mang.group(1), "body")
mjq = re.search(r"jquery[.-]([0-9]+\.[0-9]+\.[0-9]+)(?:\.min)?\.js", body, re.I)
if mjq: addprod("jQuery", mjq.group(1), "body")

# ---- verbose error / debug-console disclosure (passive) ---------------------
for rx, nm in [(r"Werkzeug Debugger|werkzeug\.debug", "Werkzeug debugger"),
               (r"Whoops, looks like|/vendor/filp/whoops", "Whoops error page"),
               (r"Traceback \(most recent call last\)", "Python traceback"),
               (r"Django Version|You're seeing this error because you have <code>DEBUG", "Django debug page"),
               (r"Server Error in .{0,40}Application|ASP\.NET is configured to show", "ASP.NET detailed error"),
               (r"Fatal error: |Warning: .{0,60} on line \d+", "PHP error/warning"),
               (r"Action Controller: Exception|ActionController::", "Rails error page"),
               (r"<title>phpinfo\(\)", "phpinfo() exposed")]:
    if re.search(rx, body, re.I): add("verbose error / debug disclosure: " + nm)

# ---- inline secret / source-map leak (conservative) -------------------------
secrets = set()
for nm, rx in [("AWS access key", r"AKIA[0-9A-Z]{16}"), ("Google API key", r"AIza[0-9A-Za-z_\-]{35}"),
               ("Slack token", r"xox[baprs]-[0-9A-Za-z-]{10,}"),
               ("private key block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
               ("hardcoded credential", r"(?i)(api[_-]?key|secret|passwd|password|access[_-]?token)[\"']?\s*[:=]\s*[\"'][A-Za-z0-9_\-]{12,}[\"']")]:
    if re.search(rx, body): secrets.add(nm)
for s in sorted(secrets): add("possible secret in HTML/inline JS: " + s)
if re.search(r"//[#@]\s*sourceMappingURL=", body) or re.search(r"\.js\.map\b", body):
    add("source map reference exposed (sourceMappingURL)")

# ---- SRI gaps + third-party origin inventory (markup parse only) ------------
thirdparty = set(); sri_missing = 0
for tag in re.findall(r"<(?:script|link)\b[^>]*>", body, re.I):
    sm = re.search(r'(?:src|href)=["\']?([^"\'> ]+)', tag, re.I)
    if not sm:
        continue
    src = sm.group(1)
    if src.startswith(("http://", "https://", "//")):
        netloc = urlparse(src if "://" in src else "http:" + src).netloc.lower()
        if netloc and netloc != HOST.lower():
            thirdparty.add(netloc)
            if "<script" in tag.lower() and "integrity=" not in tag.lower():
                sri_missing += 1
if sri_missing: add("%d external script(s) without Subresource Integrity (SRI)" % sri_missing)

# ---- anti-CSRF token presence (parse-only; never submitted) -----------------
csrf_missing = 0
for fm in forms_all:
    if re.search(r'method=["\']?post', fm, re.I) and not re.search(r"type=[\"']?password", fm, re.I):
        has_tok = re.search(r'name=["\']?(csrf|_?csrf_?token|authenticity_token|__requestverificationtoken|xsrf|csrfmiddlewaretoken)', fm, re.I) \
            or re.search(r'(csrf|xsrf|token)[^>]*type=["\']?hidden', fm, re.I)
        if not has_tok:
            csrf_missing += 1
if csrf_missing: add("%d non-login POST form(s) without an anti-CSRF token field" % csrf_missing)

# ---- merge request-derived problems from bash (CORS, redirect, exposed) -----
for p in EXTRA: add(p)

best = products[0] if products else {"product": "", "version": ""}
out = {
    "tool": "webscan-lite", "host": HOST, "url": URL, "reachable": True, "status": status,
    "server": server, "title": title, "forms": forms, "login_form": bool(login),
    "cors": CORS, "http_redirect": REDIR, "wellknown": WK,
    "product": best["product"], "version": best["version"], "products": products,
    "third_party_origins": sorted(thirdparty), "jwt_findings": jwt_findings,
    "problems": problems,
}
print(json.dumps(out))
PYEOF

# ---- text renderer: JSON on stdin -> tagged lines bash turns into colour -----
read -r -d '' RENDER <<'PYEOF'
import sys, json
try: sys.stdout.reconfigure(errors="backslashreplace")   # tolerate un-encodable page bytes (cp1252/C locale)
except Exception: pass
o = json.load(sys.stdin)
def line(*a): print("\t".join(str(x).replace("\t", " ").replace("\n", " ") for x in a))
line("FIELD", "Status", o.get("status") or "?")
if o.get("server"): line("FIELD", "Server", o["server"])
if o.get("title"): line("FIELD", "Title", o["title"])
prods = o.get("products") or []
if prods:
    line("FIELD", "Products", ", ".join(p["product"] + (" " + p["version"] if p["version"] else "") for p in prods))
tp = o.get("third_party_origins") or []
if tp: line("FIELD", "3rd-party", ", ".join(tp[:8]) + (" ..." if len(tp) > 8 else ""))
line("FIELD", "Forms", str(o.get("forms", 0)) + (" (login form present)" if o.get("login_form") else ""))
line("FIELD", "CORS", o.get("cors", "no"))
line("FIELD", "http->https", o.get("http_redirect", "n/a"))
if o.get("wellknown"): line("FIELD", "Well-known", o["wellknown"])
probs = o.get("problems") or []
if not probs:
    line("OK", "no issues detected")
else:
    for p in probs: line("WARN", p)
PYEOF

while [[ $# -gt 0 ]]; do
    case "$1" in
        -f|--file) [[ -z "${2:-}" ]] && { err "missing FILE"; exit 2; }
            while IFS= read -r l; do l="${l%%#*}"; l="${l//[[:space:]]/}"; [[ -n "$l" ]] && URLS+=("$l"); done < "$2"; shift 2 ;;
        -t|--timeout) TIMEOUT="${2:?}"; shift 2 ;;
        --no-probe)   DO_PROBE=0; shift ;;
        --json)       JSON=1; shift ;;
        -h|--help)    usage; exit 0 ;;
        -*)           err "unknown option: $1"; usage; exit 2 ;;
        *)            URLS+=("$1"); shift ;;
    esac
done
[[ ${#URLS[@]} -eq 0 ]] && { err "no URLs given"; usage; exit 2; }
have curl    || { err "curl is required"; exit 2; }
have python3 || { err "python3 is required"; exit 2; }

normalize() { local u="$1"; [[ "$u" == http://* || "$u" == https://* ]] && echo "$u" || echo "https://$u"; }
hget() { awk -v h="$1" 'tolower($0) ~ "^" tolower(h) ":" {sub(/^[^:]*:[ \t]*/,""); v=$0} END{gsub(/\r/,"",v); print v}'; }
# ranged status code for a path (fast; first byte only)
code_of() { curl -sS -o /dev/null -w '%{http_code}' --max-time "$TIMEOUT" -A "$UA" -r 0-0 "$1" 2>/dev/null; }

scan_url() {
    local raw="$1" url; url="$(normalize "$raw")"
    local scheme host base
    scheme="${url%%://*}"; host="${url#*://}"; host="${host%%/*}"; base="${scheme}://${host}"

    local hdrs body
    hdrs="$(curl -sS -L -D - -o /dev/null --max-time "$TIMEOUT" -A "$UA" "$url" 2>/dev/null)"
    body="$(curl -sS -L --max-time "$TIMEOUT" -A "$UA" --max-filesize 2000000 "$url" 2>/dev/null)"
    if [[ -z "$hdrs" ]]; then
        if [[ ${JSON} -eq 1 ]]; then printf '{"tool":"webscan-lite","host":"%s","url":"%s","reachable":false,"problems":[]}\n' "$(jesc "$host")" "$(jesc "$url")"
        else section "$url"; err "no HTTP response"; fi
        return
    fi

    # http -> https downgrade check (only meaningful for an https target)
    local redir="n/a"; local -a extra_probs=()
    if [[ "$scheme" == "https" ]]; then
        local loc; loc="$(curl -sS -I --max-time "$TIMEOUT" -A "$UA" "http://${host}/" 2>/dev/null | hget 'Location')"
        if [[ "$loc" == https://* ]]; then redir="yes"; else redir="no"; extra_probs+=("http:// does not redirect to https://"); fi
    fi

    # CORS arbitrary-origin reflection (one extra request)
    local cors="no" ch; ch="$(curl -sS -I --max-time "$TIMEOUT" -A "$UA" -H 'Origin: https://evil.arsenal-audit.example' "$url" 2>/dev/null)"
    if printf '%s' "$ch" | hget 'Access-Control-Allow-Origin' | grep -qiE 'evil\.arsenal-audit\.example'; then
        cors="reflected"
        if printf '%s' "$ch" | hget 'Access-Control-Allow-Credentials' | grep -qi true; then
            extra_probs+=("CORS reflects arbitrary Origin + credentials (data theft)")
        else
            extra_probs+=("CORS reflects arbitrary Origin")
        fi
    fi

    # advertised methods (one OPTIONS request; the Allow header is read, nothing unsafe is sent)
    local allow; allow="$(curl -sS -I -X OPTIONS --max-time "$TIMEOUT" -A "$UA" "$url" 2>/dev/null | hget 'Allow')"

    # well-known discovery + a few exposed files (soft-404 aware)
    local wellknown=""
    if [[ ${DO_PROBE} -eq 1 ]]; then
        local baseline; baseline="$(code_of "${base}/arsenal_nonexistent_baseline_9f3a2b")"
        local wk c
        for wk in "robots.txt" ".well-known/security.txt" ".well-known/openid-configuration" "crossdomain.xml" ".well-known/change-password"; do
            c="$(code_of "${base}/${wk}")"; [[ "$c" == 200 ]] && wellknown="${wellknown:+$wellknown,}${wk}"
        done
        if [[ "$baseline" != 200 && "$baseline" != 206 ]]; then
            local p; local -a exposed=()
            for p in "/.git/HEAD" "/.env" "/.svn/entries" "/config.php.bak" "/backup.zip" "/.DS_Store" "/.well-known/.well-known"; do
                c="$(code_of "${base}${p}")"; [[ "$c" == 200 || "$c" == 206 ]] && exposed+=("${p}")
            done
            [[ ${#exposed[@]} -gt 0 ]] && extra_probs+=("exposed sensitive paths: ${exposed[*]}")
        fi
    fi

    local extra=""; local ep
    for ep in "${extra_probs[@]:-}"; do [[ -z "$ep" ]] && continue; extra+="${ep}"$'\n'; done

    local result
    result="$(HDRS="$hdrs" URL="$url" SCHEME="$scheme" HOST="$host" ALLOW="$allow" \
        REDIR="$redir" CORS="$cors" WELLKNOWN="$wellknown" EXTRA_PROBLEMS="$extra" \
        python3 -c "$ENGINE" <<<"$body" 2>/dev/null)"
    [[ -z "$result" ]] && { section "$url"; err "analysis engine failed"; return; }

    # exit 1 if the object carries any problems
    printf '%s' "$result" | grep -q '"problems": *\[\]' || EXIT_CODE=1

    if [[ ${JSON} -eq 1 ]]; then
        printf '%s\n' "$result"
        return
    fi
    section "$url"
    local tag a b
    while IFS=$'\t' read -r tag a b; do
        case "$tag" in
            FIELD) field "$a" "$b" ;;
            WARN)  warn "$a" ;;
            OK)    ok "$a" ;;
        esac
    done < <(printf '%s' "$result" | python3 -c "$RENDER" 2>/dev/null)
}

[[ ${JSON} -eq 0 ]] && info "webscan-lite — ${#URLS[@]} target(s), timeout ${TIMEOUT}s"
for u in "${URLS[@]}"; do scan_url "$u"; done
exit "${EXIT_CODE}"
