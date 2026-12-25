#!/usr/bin/env bash
#
# http-audit.sh — HTTP security-header, cookie & exposure analyser
# =============================================================================
#   Fetches a URL (read-only, like a browser) and reports on:
#     * security headers  — HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
#                            Referrer-Policy, Permissions-Policy, COOP/COEP,
#                            with VALUE grading + a composite A–F posture grade
#     * components        — Server/X-Powered-By/X-AspNet/X-Generator banners
#                            parsed to product+version (graph/vulndb anchor)
#     * cookies           — Secure / HttpOnly / SameSite flags (depth: webscan-lite)
#     * transport         — HTTP->HTTPS redirect enforcement, redirect-chain
#                            cleartext/cross-origin hops, HTTP/2|3 ALPN + Alt-Svc
#     * CORS              — arbitrary-Origin reflection + null-origin +
#                            scheme-downgrade + preflight (default-on)
#     * cache/proxy       — cacheable cookie responses (CWE-525), cache/proxy hints
#     * disclosure        — Server / X-Powered-By version banners
#     * exposure          — well-known sensitive paths (.git, .env, backups, ...)
#   Only GET/HEAD/OPTIONS requests are made (TRACE only under --methods).
#   Assess sites you are authorized to.
# =============================================================================
#
#   Requires: curl.
#
#   Quick start:
#     ./http-audit.sh example.com
#     ./http-audit.sh https://example.com/app
#     ./http-audit.sh -f urls.txt
#     ./http-audit.sh --json example.com
#     ./http-audit.sh --no-probe example.com        # skip sensitive-path probes
#     ./http-audit.sh --methods https://example.com  # + OPTIONS/TRACE/WebDAV method probe
#     ./http-audit.sh --no-cors example.com          # skip the Origin-reflection checks
#
#   Gated, read-only / detection-only opt-ins (default OFF):
#     ./http-audit.sh --cookie "session=…" https://example.com/app   # authed same-origin re-probe
#     ./http-audit.sh --header "Authorization: Bearer …" https://x    # authed via header (repeatable)
#     ./http-audit.sh --cve example.com              # emit an `arsenal vulndb` handoff per versioned component
#     ./http-audit.sh --cors-deep example.com        # crafted-Origin CORS origin-validation-bypass probes
#   --cookie/--header force a SINGLE target, attach the session SAME-ORIGIN ONLY
#   (withheld on redirects to cross-origin/cleartext hops and on logout/delete URLs),
#   send only GET/HEAD/OPTIONS, and never print the session value. --cve never runs
#   the resolver or touches the network — it only prints the command for you to run.
#
#   WAF detection, CSP-weakness analysis, component fingerprint, header grading,
#   protocol/Alt-Svc and a security.txt check run automatically. The CORS checks
#   (reflection + null-origin + scheme-downgrade + preflight) run by default
#   (a few extra requests; --no-cors to skip).
#
set -uo pipefail

TIMEOUT=10
JSON=0
DO_PROBE=1
DO_CORS=1            # Origin-reflection + null + downgrade + preflight; --no-cors to skip
DO_METHODS=0         # --methods: OPTIONS listing + TRACE (XST) + WebDAV probe
UA="arsenal-http-audit/1.0"
URLS=()
EXIT_CODE=0

# --- Phase 3 gated, default-OFF modes (read-only / detection-only) -----------
AUTH=0               # flipped to 1 ONLY if --cookie/--header is supplied (authed re-probe)
COOKIE=""            # operator session cookie (same-origin only); never printed
HEADERS=()           # operator auth headers, repeatable; never printed
DO_CVE=0             # --cve/--vulndb: emit an `arsenal vulndb` handoff (NO exec, NO egress)
CORS_DEEP=0          # --cors-deep: crafted-Origin origin-validation-bypass probes
AUTH_CFG=""          # 0600 curl -K config holding the session (removed on exit)
SA=()                # per-request curl session args; sess_args() sets/resets this
SESSION_SRC=""       # mechanism label (cookie / header / cookie+header); never a value
ORIGIN_SCHEME=""     # target origin, set per-URL in audit_url; used by same_origin()
ORIGIN_HOST=""
# URLs that look state-changing: the session is withheld AND the hop is not followed
# while authenticated, so a GET can never log the operator out or mutate server state.
DANGER_RE='log[_-]?out|sign[_-]?out|logoff|end[_-]?session|/exit|delete|destroy|remove|disable|deactivate|revoke|reset|purge|unsubscribe|shutdown|drop|truncate|action=(delete|logout|remove|disable|destroy)'

# sensitive paths probed with a ranged GET (only headers/first bytes fetched)
PROBE_PATHS=("/.git/HEAD" "/.env" "/.svn/entries" "/.DS_Store" "/server-status"
             "/.well-known/security.txt" "/phpinfo.php" "/config.php.bak"
             "/backup.zip" "/.git/config" "/actuator/health" "/wp-config.php.bak")

if [[ -t 1 && "${NO_COLOR:-}" == "" ]]; then
    C_RST=$'\e[0m'; C_R=$'\e[31m'; C_G=$'\e[32m'; C_Y=$'\e[33m'
    C_B=$'\e[34m'; C_C=$'\e[36m'; C_BOLD=$'\e[1m'; C_DIM=$'\e[2m'
else
    C_RST=""; C_R=""; C_G=""; C_Y=""; C_B=""; C_C=""; C_BOLD=""; C_DIM=""
fi
info()    { printf '%s[*]%s %s\n'  "${C_B}"   "${C_RST}" "$*"; }
ok()      { printf '%s[+]%s %s\n'  "${C_G}"   "${C_RST}" "$*"; }
warn()    { printf '%s[!]%s %s\n'  "${C_Y}"   "${C_RST}" "$*"; }
err()     { printf '%s[x]%s %s\n'  "${C_R}"   "${C_RST}" "$*"; }
field()   { printf '    %s%-26s%s %s\n' "${C_DIM}" "$1" "${C_RST}" "$2"; }
section() { printf '\n%s%s== %s ==%s\n' "${C_BOLD}" "${C_C}" "$*" "${C_RST}"; }
have()    { command -v "$1" >/dev/null 2>&1; }
jesc()    { local s="${1//$'\r'/}"; s="${s//$'\t'/ }"; s="${s//$'\n'/ }"; s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; s="$(printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037\177')"; printf '%s' "$s"; }

usage() { awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        -f|--file)
            [[ -z "${2:-}" ]] && { err "missing FILE"; exit 2; }
            while IFS= read -r l; do l="${l%%#*}"; l="${l//[[:space:]]/}"; [[ -n "$l" ]] && URLS+=("$l"); done < "$2"
            shift 2 ;;
        -t|--timeout)  TIMEOUT="${2:?}"; shift 2 ;;
        --no-probe)    DO_PROBE=0; shift ;;
        --cors)        DO_CORS=1; shift ;;
        --no-cors)     DO_CORS=0; shift ;;
        --methods)     DO_METHODS=1; shift ;;
        --cookie)
            [[ -z "${2:-}" ]] && { err "missing value for --cookie"; exit 2; }
            COOKIE="$2"; shift 2 ;;
        --header)
            [[ -z "${2:-}" ]] && { err "missing value for --header"; exit 2; }
            HEADERS+=("$2"); shift 2 ;;
        --cve)         DO_CVE=1; shift ;;
        --vulndb)      DO_CVE=1; shift ;;   # alias: identical read-only handoff (resolution is handed off, never auto-run)
        --cors-deep)   CORS_DEEP=1; DO_CORS=1; shift ;;
        --json)        JSON=1; shift ;;
        -h|--help)     usage; exit 0 ;;
        -*)            err "unknown option: $1"; usage; exit 2 ;;
        *)             URLS+=("$1"); shift ;;
    esac
done
[[ ${#URLS[@]} -eq 0 ]] && { err "no URLs given"; usage; exit 2; }
have curl || { err "curl is required"; exit 2; }

# true iff $1 contains any CR/LF/TAB or C0 control (curl -K directive injection / log poisoning)
_has_ctl() { [[ "$1" != "$(printf '%s' "$1" | tr -d '\000-\037\177')" ]]; }

# --- Phase 3: engage the authenticated re-probe ONLY when a session is supplied ---
if [[ -n "$COOKIE" || ${#HEADERS[@]} -gt 0 ]]; then
    AUTH=1
    # a live session must never cross origins/hosts -> single target (a URL list is Mimir's lane)
    [[ ${#URLS[@]} -gt 1 ]] && { err "--cookie/--header attach a session SAME-ORIGIN only — give a single target URL, not a list (-f)"; exit 2; }
    # curl config files are line-oriented: a CR/LF in a value would inject new directives (output/upload-file/url)
    _has_ctl "$COOKIE" && { err "--cookie value contains a control character (refused: curl -K injection risk)"; exit 2; }
    for _h in "${HEADERS[@]:-}"; do
        [[ -z "$_h" ]] && continue
        _has_ctl "$_h" && { err "--header value contains a control character (refused: curl -K injection risk)"; exit 2; }
    done
    # mechanism label only — the VALUE is never recorded here or anywhere on stdout/JSON
    [[ -n "$COOKIE" ]] && SESSION_SRC="cookie"
    [[ ${#HEADERS[@]} -gt 0 ]] && SESSION_SRC="${SESSION_SRC:+${SESSION_SRC}+}header"
    # write the session into a 0600 curl -K config so it NEVER reaches any child argv (ps/proc-safe)
    umask 077
    AUTH_CFG="$(mktemp 2>/dev/null)" || { err "mktemp failed"; exit 2; }
    chmod 600 "$AUTH_CFG" 2>/dev/null || true
    trap 'rm -f "$AUTH_CFG"' EXIT INT TERM HUP
    _cfg_add() { local v="${1//\\/\\\\}"; v="${v//\"/\\\"}"; printf 'header = "%s"\n' "$v" >> "$AUTH_CFG"; }
    [[ -n "$COOKIE" ]] && _cfg_add "Cookie: $COOKIE"
    for _h in "${HEADERS[@]:-}"; do [[ -n "$_h" ]] && _cfg_add "$_h"; done
fi

# normalize: bare host -> https://host
normalize() { local u="$1"; [[ "$u" == http://* || "$u" == https://* ]] && echo "$u" || echo "https://$u"; }

# fetch response headers (follow redirects); prints headers of EVERY hop + FINAL
fetch_headers() {
    curl -sS -L --max-time "$TIMEOUT" -A "$UA" -D - -o /dev/null "$1" 2>/dev/null
}

# --- Phase 3 authed helpers --------------------------------------------------
# The operator session is attached to a request ONLY when that request is
# same-origin AND not state-changing, and SA is reset on EVERY call so a prior
# hop's -K authfile can never leak to a cross-origin / cleartext / logout URL.
same_origin() {                    # $1 = url; scheme AND host[:port] must equal the target origin
    local u="$1" s h
    s="${u%%://*}"; h="${u#*://}"; h="${h%%/*}"
    [[ "$s" == "$ORIGIN_SCHEME" && "$h" == "$ORIGIN_HOST" ]]
}
is_danger() { printf '%s' "$1" | grep -qiE "$DANGER_RE"; }   # $1 = url; true iff it looks state-changing
# sets global SA[]; ALWAYS resets to empty first so a prior hop's -K can never leak
# to a cross-origin / cleartext / logout URL. Session only when same-origin & not dangerous.
sess_args() { SA=(); [[ ${AUTH} -eq 1 ]] || return 0; is_danger "$1" && return 0; same_origin "$1" && SA=(-K "$AUTH_CFG"); }
resolve_url() {                    # $1 = current url, $2 = Location value -> absolute url (best-effort)
    local loc="$2"
    case "$loc" in
        http://*|https://*) printf '%s' "$loc" ;;
        //*)                printf '%s:%s' "$ORIGIN_SCHEME" "$loc" ;;
        /*)                 printf '%s://%s%s' "$ORIGIN_SCHEME" "$ORIGIN_HOST" "$loc" ;;
        *)                  printf '%s://%s/%s' "$ORIGIN_SCHEME" "$ORIGIN_HOST" "${loc#./}" ;;
    esac
}
# authed main fetch: follow redirects MANUALLY (<=5 hops), re-deciding the session
# per hop, so curl -L can never re-send the Cookie/headers across an origin boundary.
fetch_headers_auth() {
    local url="$1" hop=0 out="" block loc
    while [[ $hop -lt 5 ]]; do
        sess_args "$url"
        block="$(curl -sS --max-redirs 0 --max-time "$TIMEOUT" -A "$UA" ${SA[@]+"${SA[@]}"} -D - -o /dev/null "$url" 2>/dev/null)"
        [[ -z "$block" ]] && break
        out+="$block"$'\n'
        loc="$(printf '%s' "$block" | hget 'Location')"
        [[ -z "$loc" ]] && break
        url="$(resolve_url "$url" "$loc")"
        is_danger "$url" && break    # do not follow a state-changing redirect while authenticated
        hop=$((hop+1))
    done
    printf '%s' "$out"
}

# header value (last occurrence wins), case-insensitive name; strips CR
hget() { awk -v h="$1" 'BEGIN{IFS=":"} tolower($0) ~ "^" tolower(h) ":" {sub(/^[^:]*:[ \t]*/,""); v=$0} END{gsub(/\r/,"",v); print v}'; }

# append "product|version|source" to the global COMPONENTS array
COMPONENTS=()
add_component() {
    local name="$1" ver="$2" src="$3" c
    name="$(printf '%s' "$name" | tr -d '\r')"; [[ -z "$name" ]] && return
    for c in "${COMPONENTS[@]:-}"; do [[ "$c" == "${name}|${ver}|"* ]] && return; done
    COMPONENTS+=("${name}|${ver}|${src}")
}

audit_url() {
    local raw="$1" url; url="$(normalize "$raw")"
    local host scheme
    scheme="${url%%://*}"; host="${url#*://}"; host="${host%%/*}"
    ORIGIN_SCHEME="$scheme"; ORIGIN_HOST="$host"    # the only origin the session may be attached to

    local hdrs
    if [[ ${AUTH} -eq 1 ]]; then hdrs="$(fetch_headers_auth "$url")"; else hdrs="$(fetch_headers "$url")"; fi
    if [[ -z "$hdrs" ]]; then
        if [[ ${JSON} -eq 1 ]]; then
            printf '{"tool":"http-audit","host":"%s","url":"%s","reachable":false,"problems":["no HTTP response"]}\n' "$(jesc "$host")" "$(jesc "$url")"
        else section "$url"; err "no HTTP response"; fi
        EXIT_CODE=1; return
    fi

    local status server powered
    status="$(printf '%s' "$hdrs" | grep -aE '^HTTP/' | tail -1 | tr -d '\r')"
    server="$(printf '%s' "$hdrs" | hget 'Server')"
    powered="$(printf '%s' "$hdrs" | hget 'X-Powered-By')"

    # --- components[]: banner -> product/version (extraction only; resolve is Phase 3 --cve) ---
    COMPONENTS=()
    local aspnet xgen tok top_product="" top_version=""
    local -a _toks
    aspnet="$(printf '%s' "$hdrs" | hget 'X-AspNet-Version')"
    [[ -z "$aspnet" ]] && aspnet="$(printf '%s' "$hdrs" | hget 'X-AspNetMvc-Version')"
    xgen="$(printf '%s' "$hdrs" | hget 'X-Generator')"
    read -ra _toks <<<"$server $powered $xgen"
    for tok in "${_toks[@]:-}"; do
        [[ "$tok" =~ ^([A-Za-z][A-Za-z0-9._+-]*)/([0-9][0-9A-Za-z._-]*) ]] && add_component "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "banner"
    done
    # X-AspNet(Mvc)-Version is attacker-controlled and (unlike the banner tokens above) bypasses the
    # extraction regex — constrain it to a clean version so it can't inject into the --cve handoff string.
    [[ -n "$aspnet" && "$aspnet" =~ ^[0-9][0-9A-Za-z._-]*$ ]] && add_component "ASP.NET" "$aspnet" "header"
    if [[ ${#COMPONENTS[@]} -gt 0 && -n "${COMPONENTS[0]:-}" ]]; then
        top_product="${COMPONENTS[0]%%|*}"; local _r0="${COMPONENTS[0]#*|}"; top_version="${_r0%%|*}"
    fi

    # --- Phase 3 --cve/--vulndb: emit a resolver HANDOFF, never auto-run it. Arsenal
    #     scanners emit anchors; resolution (and any NVD egress) stays with the user /
    #     Mimir via the standalone `arsenal vulndb`/`arsenal cve` tools. These are
    #     UNVERIFIED banner leads, so they never enter problems[]/grade/EXIT_CODE.
    local cve_handoff=()
    if [[ ${DO_CVE} -eq 1 && ${#COMPONENTS[@]} -gt 0 ]]; then
        local _c _n _rv _vv
        for _c in "${COMPONENTS[@]:-}"; do
            [[ -z "$_c" ]] && continue
            _n="${_c%%|*}"; _rv="${_c#*|}"; _vv="${_rv%%|*}"
            [[ -z "$_vv" ]] && continue                      # only versioned components are resolvable
            # the handoff is a paste-ready shell command; only emit shell-safe product/version tokens
            [[ "$_n" =~ ^[A-Za-z][A-Za-z0-9._+-]*$ && "$_vv" =~ ^[0-9][0-9A-Za-z._+-]*$ ]] || continue
            cve_handoff+=("arsenal vulndb \"${_n}\" \"${_vv}\"")
        done
    fi

    # --- security headers -----------------------------------------------------
    local problems=() csp_weak=0 hsts_preload="n/a"
    declare -A H
    H[hsts]="$(printf '%s' "$hdrs" | hget 'Strict-Transport-Security')"
    H[csp]="$(printf '%s' "$hdrs" | hget 'Content-Security-Policy')"
    H[cspro]="$(printf '%s' "$hdrs" | hget 'Content-Security-Policy-Report-Only')"
    H[xfo]="$(printf '%s' "$hdrs" | hget 'X-Frame-Options')"
    H[xcto]="$(printf '%s' "$hdrs" | hget 'X-Content-Type-Options')"
    H[ref]="$(printf '%s' "$hdrs" | hget 'Referrer-Policy')"
    H[perm]="$(printf '%s' "$hdrs" | hget 'Permissions-Policy')"
    H[coop]="$(printf '%s' "$hdrs" | hget 'Cross-Origin-Opener-Policy')"

    [[ "$scheme" == "https" && -z "${H[hsts]}" ]] && problems+=("missing HSTS (Strict-Transport-Security)")
    [[ -z "${H[csp]}"  ]] && problems+=("missing Content-Security-Policy")
    [[ -z "${H[xfo]}" && "${H[csp]}" != *frame-ancestors* ]] && problems+=("missing X-Frame-Options / CSP frame-ancestors (clickjacking)")
    [[ -z "${H[xcto]}" ]] && problems+=("missing X-Content-Type-Options: nosniff")
    [[ -z "${H[ref]}"  ]] && problems+=("missing Referrer-Policy")
    [[ -z "${H[perm]}" ]] && problems+=("missing Permissions-Policy")

    # header VALUE grading (not just presence)
    [[ -n "${H[xcto]}" ]] && ! grep -qi 'nosniff' <<<"${H[xcto]}" && problems+=("X-Content-Type-Options present but not 'nosniff': ${H[xcto]}")
    [[ -n "${H[xfo]}"  ]] && ! grep -qiE 'DENY|SAMEORIGIN' <<<"${H[xfo]}" && problems+=("X-Frame-Options weak/invalid value: ${H[xfo]}")
    [[ -n "${H[ref]}"  ]] && grep -qiE 'unsafe-url|no-referrer-when-downgrade' <<<"${H[ref]}" && problems+=("Referrer-Policy leaks referrer: ${H[ref]}")

    # HSTS depth + preload eligibility
    if [[ -n "${H[hsts]}" ]]; then
        local hmax=0
        [[ "${H[hsts]}" =~ max-age=([0-9]+) ]] && hmax="${BASH_REMATCH[1]}"
        [[ "$hmax" -lt 15552000 ]] && problems+=("HSTS max-age under 180 days (${hmax})")
        grep -qi 'includeSubDomains' <<<"${H[hsts]}" || problems+=("HSTS without includeSubDomains")
        if [[ "$hmax" -ge 31536000 ]] && grep -qi 'includeSubDomains' <<<"${H[hsts]}" && grep -qi 'preload' <<<"${H[hsts]}"; then
            hsts_preload="eligible"
        else
            hsts_preload="not-eligible"
        fi
    fi

    # --- cookies (presence of core flags; depth lives in webscan-lite) --------
    local cookie_issues=() setcookies
    setcookies="$(printf '%s' "$hdrs" | grep -aiE '^Set-Cookie:')"
    if [[ -n "$setcookies" ]]; then
        while IFS= read -r ck; do
            [[ -z "$ck" ]] && continue
            local cname; cname="$(echo "$ck" | sed -E 's/^[Ss]et-[Cc]ookie:[ ]*([^=]+)=.*/\1/' | tr -d '\r')"
            echo "$ck" | grep -qi 'Secure'   || cookie_issues+=("${cname}: no Secure")
            echo "$ck" | grep -qi 'HttpOnly' || cookie_issues+=("${cname}: no HttpOnly")
            echo "$ck" | grep -qi 'SameSite' || cookie_issues+=("${cname}: no SameSite")
        done <<<"$setcookies"
    fi
    [[ ${#cookie_issues[@]} -gt 0 ]] && problems+=("cookie flags: ${cookie_issues[*]}")

    # --- transport: does http:// redirect to https:// ? ----------------------
    local http_redirect="n/a"
    if [[ "$scheme" == "https" ]]; then
        local loc
        loc="$(curl -sS -I --max-time "$TIMEOUT" -A "$UA" "http://${host}/" 2>/dev/null | hget 'Location')"
        if [[ "$loc" == https://* ]]; then http_redirect="yes"
        else http_redirect="no"; problems+=("http:// does not redirect to https://"); fi
    fi

    # --- redirect chain: cleartext / cross-origin hops (from the captured hops) ---
    local rc_cleartext="no" rc_crossorigin="no" locln
    while IFS= read -r locln; do
        locln="$(printf '%s' "$locln" | sed -E 's/^[Ll]ocation:[ ]*//' | tr -d '\r')"
        [[ -z "$locln" ]] && continue
        [[ "$scheme" == "https" && "$locln" == http://* ]] && rc_cleartext="yes"
        if [[ "$locln" == http*://* ]]; then
            local lh="${locln#*://}"; lh="${lh%%/*}"
            [[ -n "$lh" && "$lh" != "$host" ]] && rc_crossorigin="yes"
        fi
    done < <(printf '%s' "$hdrs" | grep -aiE '^Location:')
    [[ "$rc_cleartext" == "yes" ]] && problems+=("redirect chain contains a cleartext http:// hop (credential/cookie exposure)")

    # --- disclosure -----------------------------------------------------------
    echo "$server"  | grep -qE '[0-9]+\.[0-9]+' && problems+=("version disclosure in Server: ${server}")
    [[ -n "$powered" ]] && problems+=("X-Powered-By disclosure: ${powered}")

    # --- cache / proxy exposure -----------------------------------------------
    local via xcache
    via="$(printf '%s' "$hdrs" | hget 'Via')"
    xcache="$(printf '%s' "$hdrs" | hget 'X-Cache')"
    if [[ -n "$setcookies" ]]; then
        local cc; cc="$(printf '%s' "$hdrs" | hget 'Cache-Control')"
        grep -qiE 'no-store|private|no-cache' <<<"$cc" || problems+=("response sets cookies but is cacheable (no Cache-Control no-store/private) (CWE-525)")
        grep -qi 'hit' <<<"$xcache" && problems+=("cookie-bearing response served from a shared cache (X-Cache: ${xcache})")
    fi

    # --- exposure probes ------------------------------------------------------
    local exposed=()
    if [[ ${DO_PROBE} -eq 1 ]]; then
        local base="${scheme}://${host}" p code
        # Baseline: if a known-bogus path returns 200/206 the site soft-404s,
        # so probe results would be meaningless — skip and note it.
        local baseline
        sess_args "${base}/arsenal_nonexistent_baseline_9f3a2b"
        baseline="$(curl -sS -o /dev/null -w '%{http_code}' --max-time "$TIMEOUT" -A "$UA" ${SA[@]+"${SA[@]}"} \
                    "${base}/arsenal_nonexistent_baseline_9f3a2b" 2>/dev/null)"
        if [[ "$baseline" == "200" || "$baseline" == "206" ]]; then
            problems+=("exposure probing skipped: site returns 200 for missing paths (soft 404)")
        else
            for p in "${PROBE_PATHS[@]}"; do
                sess_args "${base}${p}"
                code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time "$TIMEOUT" -A "$UA" ${SA[@]+"${SA[@]}"} -r 0-0 "${base}${p}" 2>/dev/null)"
                [[ "$code" == "200" || "$code" == "206" ]] && exposed+=("${p} (${code})")
            done
            [[ ${#exposed[@]} -gt 0 ]] && problems+=("exposed paths: ${exposed[*]}")
        fi
    fi

    # --- enrichment: WAF / CSP weaknesses / security.txt / CORS / protocol ----
    local waf="" cors_reflect="false" cors_creds="false" methods_allowed="" sectxt="absent"
    # WAF — passive, from the headers already fetched (no extra request)
    if   printf '%s' "$hdrs" | grep -qiE 'cf-ray:|__cfduid|server: *cloudflare'; then waf="Cloudflare"
    elif printf '%s' "$hdrs" | grep -qiE 'x-sucuri-id|x-sucuri-cache';           then waf="Sucuri"
    elif printf '%s' "$hdrs" | grep -qiE 'akamaighost|x-akamai';                 then waf="Akamai"
    elif printf '%s' "$hdrs" | grep -qiE 'incap_ses|x-iinfo|incapsula';          then waf="Imperva Incapsula"
    elif printf '%s' "$hdrs" | grep -qiE 'barracuda';                            then waf="Barracuda"
    elif printf '%s' "$hdrs" | grep -qiE 'server: *big-?ip|x-waf-event';         then waf="F5 BIG-IP"
    fi
    # CSP weaknesses (free — header already parsed into H[csp])
    if [[ -n "${H[csp]}" ]]; then
        echo "${H[csp]}" | grep -qiE "script-src[^;]*'unsafe-inline'" && { problems+=("CSP: script-src allows 'unsafe-inline'"); csp_weak=$((csp_weak+1)); }
        echo "${H[csp]}" | grep -qiE "script-src[^;]*'unsafe-eval'"   && { problems+=("CSP: script-src allows 'unsafe-eval'"); csp_weak=$((csp_weak+1)); }
        echo "${H[csp]}" | grep -qiE "(script-src|default-src)[^;]*[^a-z-]\*" && { problems+=("CSP: wildcard * source in script-src/default-src"); csp_weak=$((csp_weak+1)); }
        echo "${H[csp]}" | grep -qiE '(script-src|default-src)[^;]*data:' && { problems+=("CSP: data: source allowed for scripts"); csp_weak=$((csp_weak+1)); }
        echo "${H[csp]}" | grep -qi 'base-uri' || problems+=("CSP: no base-uri (base-tag injection)")
        echo "${H[csp]}" | grep -qi 'form-action' || problems+=("CSP: no form-action restriction")
    elif [[ -n "${H[cspro]}" ]]; then
        problems+=("CSP present in Report-Only mode only (not enforced)")
    fi
    # security.txt (one GET)
    [[ "$(curl -sS -o /dev/null -w '%{http_code}' --max-time "$TIMEOUT" -A "$UA" "${scheme}://${host}/.well-known/security.txt" 2>/dev/null)" == "200" ]] && sectxt="present"
    # CORS: reflection + null-origin + scheme-downgrade + preflight (default-on)
    if [[ ${DO_CORS} -eq 1 ]]; then
        local ch acao acac
        ch="$(curl -sS -I --max-time "$TIMEOUT" -A "$UA" -H 'Origin: https://evil.arsenal-audit.example' "$url" 2>/dev/null)"
        acao="$(printf '%s' "$ch" | hget 'Access-Control-Allow-Origin')"
        acac="$(printf '%s' "$ch" | hget 'Access-Control-Allow-Credentials')"
        echo "$acac" | grep -qi true && cors_creds="true"
        if echo "$acao" | grep -qiE 'evil\.arsenal-audit\.example'; then
            cors_reflect="true"
            if [[ "$cors_creds" == "true" ]]; then problems+=("CORS: reflects arbitrary Origin AND allows credentials (cross-origin data theft)")
            else problems+=("CORS: reflects arbitrary Origin (Access-Control-Allow-Origin)"); fi
        elif [[ "$acao" == "*" && "$cors_creds" == "true" ]]; then
            problems+=("CORS: wildcard origin with credentials (invalid but risky if honored)")
        fi
        # null origin (sandboxed-iframe / data-URI bypass)
        local acaon; acaon="$(curl -sS -I --max-time "$TIMEOUT" -A "$UA" -H 'Origin: null' "$url" 2>/dev/null | hget 'Access-Control-Allow-Origin')"
        [[ "${acaon,,}" == "null" ]] && problems+=("CORS: reflects Origin: null (sandbox/data-URI bypass)")
        # scheme-downgrade: does an https app trust an http:// Origin of itself?
        if [[ "$scheme" == "https" ]]; then
            local acaod; acaod="$(curl -sS -I --max-time "$TIMEOUT" -A "$UA" -H "Origin: http://${host}" "$url" 2>/dev/null | hget 'Access-Control-Allow-Origin')"
            printf '%s' "$acaod" | grep -qiF "http://${host}" && problems+=("CORS: reflects a downgraded http:// Origin of itself (${host})")
        fi
        # preflight: cross-origin DELETE/wildcard methods from an arbitrary Origin
        local chp acaop acam
        chp="$(curl -sS -I -X OPTIONS --max-time "$TIMEOUT" -A "$UA" -H 'Origin: https://evil.arsenal-audit.example' -H 'Access-Control-Request-Method: DELETE' "$url" 2>/dev/null)"
        acaop="$(printf '%s' "$chp" | hget 'Access-Control-Allow-Origin')"
        acam="$(printf '%s' "$chp" | hget 'Access-Control-Allow-Methods')"
        if printf '%s' "$acaop" | grep -qiE 'evil\.arsenal-audit\.example' && printf '%s' "$acam" | grep -qiE 'DELETE|\*'; then
            problems+=("CORS preflight permits cross-origin methods (${acam}) from an arbitrary Origin")
        fi
        # deep origin-validation-bypass probes (opt-in). Skip entirely if the server
        # already reflects ANY arbitrary Origin (handled above) — crafted hits would be
        # the SAME underlying issue and just inflate the finding count / grade.
        if [[ ${CORS_DEEP} -eq 1 && "$cors_reflect" != "true" ]]; then
            local _ho="${host%%:*}" corg dac
            for corg in \
                "https://${_ho}.arsenal-audit-evil.example" \
                "https://arsenal-audit-evil-${_ho}" \
                "https://${_ho}:1337" \
                "https://x-${_ho}"; do
                dac="$(curl -sS -I --max-time "$TIMEOUT" -A "$UA" -H "Origin: ${corg}" "$url" 2>/dev/null | hget 'Access-Control-Allow-Origin')"
                if printf '%s' "$dac" | grep -qiF "$corg"; then
                    if [[ "$cors_creds" == "true" ]]; then
                        problems+=("CORS: reflects crafted Origin '${corg}' (origin-validation bypass) AND allows credentials (cross-origin data theft)")
                    else
                        problems+=("CORS: reflects crafted Origin '${corg}' (origin-validation bypass)")
                    fi
                fi
            done
        fi
    fi
    # protocol: negotiated HTTP version + Alt-Svc advertisement (one extra GET)
    local http_version alt_svc
    sess_args "$url"
    http_version="$(curl -sS -o /dev/null -w '%{http_version}' --max-time "$TIMEOUT" -A "$UA" ${SA[@]+"${SA[@]}"} "$url" 2>/dev/null)"
    alt_svc="$(printf '%s' "$hdrs" | hget 'Alt-Svc')"
    # HTTP methods (opt-in): OPTIONS listing + TRACE (Cross-Site Tracing) + WebDAV
    if [[ ${DO_METHODS} -eq 1 ]]; then
        sess_args "$url"
        methods_allowed="$(curl -sS -I -X OPTIONS --max-time "$TIMEOUT" -A "$UA" ${SA[@]+"${SA[@]}"} "$url" 2>/dev/null | hget 'Allow')"
        echo "$methods_allowed" | grep -qiE 'PUT|DELETE' && problems+=("HTTP methods allowed: ${methods_allowed} (PUT/DELETE write methods)")
        echo "$methods_allowed" | grep -qiE 'PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK' && problems+=("WebDAV methods advertised: ${methods_allowed}")
        curl -sS -X TRACE --max-time "$TIMEOUT" -A "$UA" "$url" 2>/dev/null | grep -qiE 'TRACE / HTTP|Method: *TRACE' && problems+=("HTTP TRACE enabled (Cross-Site Tracing / XST)")
    fi

    # --- composite security-header grade (A–F) --------------------------------
    local grade hscore=0
    [[ "$scheme" == "https" && -z "${H[hsts]}" ]] && hscore=$((hscore+2))
    [[ -z "${H[csp]}" ]] && hscore=$((hscore+2))
    [[ -z "${H[xcto]}" ]] && hscore=$((hscore+1))
    [[ -z "${H[xfo]}" && "${H[csp]}" != *frame-ancestors* ]] && hscore=$((hscore+1))
    [[ -z "${H[ref]}" ]] && hscore=$((hscore+1))
    [[ -z "${H[perm]}" ]] && hscore=$((hscore+1))
    hscore=$((hscore + csp_weak))
    if   [[ $hscore -le 0 ]]; then grade="A"
    elif [[ $hscore -le 2 ]]; then grade="B"
    elif [[ $hscore -le 4 ]]; then grade="C"
    elif [[ $hscore -le 6 ]]; then grade="D"
    elif [[ $hscore -le 8 ]]; then grade="E"
    else grade="F"; fi

    [[ ${#problems[@]} -gt 0 ]] && EXIT_CODE=1

    # --- output ---------------------------------------------------------------
    if [[ ${JSON} -eq 1 ]]; then
        local pj="" first=1 p
        for p in "${problems[@]:-}"; do [[ -z "$p" ]] && continue
            [[ $first -eq 0 ]] && pj+=","; pj+="\"$(jesc "$p")\""; first=0; done
        local cj="" cfirst=1 c cname cver csrc rest
        for c in "${COMPONENTS[@]:-}"; do [[ -z "$c" ]] && continue
            cname="${c%%|*}"; rest="${c#*|}"; cver="${rest%%|*}"; csrc="${rest#*|}"
            [[ $cfirst -eq 0 ]] && cj+=","; cj+="{\"product\":\"$(jesc "$cname")\",\"version\":\"$(jesc "$cver")\",\"source\":\"$(jesc "$csrc")\"}"; cfirst=0
        done
        printf '{"tool":"http-audit","host":"%s","url":"%s","reachable":true,' "$(jesc "$host")" "$(jesc "$url")"
        printf '"status":"%s","server":"%s","http_redirect":"%s",' "$(jesc "$status")" "$(jesc "$server")" "$http_redirect"
        printf '"product":"%s","version":"%s","components":[%s],"grade":"%s",' \
            "$(jesc "$top_product")" "$(jesc "$top_version")" "$cj" "$grade"
        printf '"http_version":"%s","alt_svc":"%s","via":"%s","redirect_crossorigin":%s,' \
            "$(jesc "$http_version")" "$(jesc "$alt_svc")" "$(jesc "$via")" "$([[ "$rc_crossorigin" == yes ]] && echo true || echo false)"
        printf '"waf":"%s","cors_reflects_origin":%s,"cors_allows_credentials":%s,"security_txt":"%s",' \
            "$(jesc "$waf")" "$cors_reflect" "$cors_creds" "$sectxt"
        [[ ${DO_METHODS} -eq 1 ]] && printf '"methods_allowed":"%s",' "$(jesc "$methods_allowed")"
        [[ ${AUTH} -eq 1 ]] && printf '"authenticated":true,"session_source":"%s",' "$(jesc "$SESSION_SRC")"
        [[ ${CORS_DEEP} -eq 1 ]] && printf '"cors_deep":true,'
        if [[ ${DO_CVE} -eq 1 ]]; then
            local hj="" hfirst=1 hh
            for hh in "${cve_handoff[@]:-}"; do [[ -z "$hh" ]] && continue
                [[ $hfirst -eq 0 ]] && hj+=","; hj+="\"$(jesc "$hh")\""; hfirst=0; done
            printf '"cve_handoff":[%s],' "$hj"
        fi
        printf '"hsts":"%s","hsts_preload":"%s","csp":%s,"problems":[%s]}\n' \
            "$(jesc "${H[hsts]}")" "$hsts_preload" "$([[ -n "${H[csp]}" ]] && echo true || echo false)" "$pj"
        return
    fi

    section "$url"
    field "Status"                "${status:-?}"
    [[ -n "$server" ]]  && field "Server" "$server"
    [[ -n "$powered" ]] && field "X-Powered-By" "$powered"
    if [[ ${#COMPONENTS[@]} -gt 0 && -n "${COMPONENTS[0]:-}" ]]; then
        local disp="" c cname rest cver
        for c in "${COMPONENTS[@]}"; do cname="${c%%|*}"; rest="${c#*|}"; cver="${rest%%|*}"; disp+="${disp:+, }${cname}${cver:+ $cver}"; done
        field "Components" "$disp"
    fi
    field "Header grade"          "$grade"
    field "HSTS"                  "${H[hsts]:-MISSING}"
    [[ "$hsts_preload" != "n/a" ]] && field "HSTS preload" "$hsts_preload"
    field "Content-Security-Policy" "$([[ -n "${H[csp]}" ]] && echo present || echo MISSING)"
    field "X-Frame-Options"       "${H[xfo]:-MISSING}"
    field "X-Content-Type-Options" "${H[xcto]:-MISSING}"
    field "Referrer-Policy"       "${H[ref]:-MISSING}"
    field "Permissions-Policy"    "$([[ -n "${H[perm]}" ]] && echo present || echo MISSING)"
    field "http->https redirect"  "$http_redirect"
    [[ -n "$http_version" ]]    && field "HTTP version" "$http_version"
    [[ -n "$alt_svc" ]]         && field "Alt-Svc" "$alt_svc"
    [[ -n "$via" ]]             && field "Via (proxy/cache)" "$via"
    [[ -n "$waf" ]]             && field "WAF" "$waf"
    field "security.txt"          "$sectxt"
    [[ "$cors_reflect" == "true" ]] && field "CORS" "reflects Origin (credentials=$cors_creds)"
    [[ -n "$methods_allowed" ]] && field "Methods" "$methods_allowed"
    [[ ${AUTH} -eq 1 ]] && field "Authenticated" "session attached same-origin only (${SESSION_SRC})"
    [[ ${CORS_DEEP} -eq 1 ]] && field "CORS deep probes" "crafted-Origin bypass set"
    if [[ ${DO_CVE} -eq 1 && ${#cve_handoff[@]} -gt 0 ]]; then
        local hh; for hh in "${cve_handoff[@]}"; do field "CVE handoff" "$hh"; done
    fi
    if [[ ${#problems[@]} -eq 0 ]]; then ok "no issues detected"
    else local p; for p in "${problems[@]}"; do warn "$p"; done; fi
}

[[ ${JSON} -eq 0 ]] && info "http-audit — ${#URLS[@]} URL(s), timeout ${TIMEOUT}s"
[[ ${JSON} -eq 0 && ${AUTH} -eq 1 ]] && warn "authenticated re-probe (${SESSION_SRC}): session attached SAME-ORIGIN only, withheld on redirects/cross-origin/cleartext/logout/delete — read-only"
for u in "${URLS[@]}"; do audit_url "$u"; done
exit "${EXIT_CODE}"
