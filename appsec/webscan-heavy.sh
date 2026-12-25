#!/usr/bin/env bash
#
# webscan-heavy.sh — deep web-app scan: crawl + discovery + safe indicators
# =============================================================================
#   A thorough, still-read-only-by-default web-app scan: same-origin crawl,
#   content/path discovery, form + parameter + JS-endpoint extraction, security
#   headers / CORS / methods, and (opt-in) SAFE, detection-only injection
#   indicators — reflected-marker XSS and SQL-error-signature probes that send
#   BENIGN markers only and never execute or weaponize anything.
#
#   Default-on passive depth (parse-only, no JS executed): retire.js-style
#   JS-library -> CVE fingerprint, server/CMS product+version -> products[]
#   (graph/vulndb anchor), DOM-XSS source->sink co-occurrence (--no-dom to skip),
#   source-map exposure, CSP deep grading, directory-listing detection,
#   HTML-comment harvest, and verbose-error/stack-trace disclosure.
#
#   Heavier than webscan-lite (many requests). Honor your rules of engagement;
#   only scan apps you own or are explicitly authorized to test. Use --scope to
#   gate the target through engage/scope-guard.sh first.
# =============================================================================
#
#   Requires: curl? no — python3 (stdlib). Optional: nuclei (extra templates).
#
#   Quick start:
#     ./webscan-heavy.sh https://app.example.com
#     ./webscan-heavy.sh --depth 3 --max-pages 120 https://app.example.com
#     ./webscan-heavy.sh --no-brute https://app.example.com         # crawl only, no path discovery
#     ./webscan-heavy.sh --no-dom https://app.example.com           # skip passive DOM-XSS sink scan
#     ./webscan-heavy.sh --active https://app.example.com           # + safe injection indicators
#     ./webscan-heavy.sh --cookie "session=abc" --active https://app/  # authenticated scan
#     ./webscan-heavy.sh --header "Authorization: Bearer X" https://api/
#     ./webscan-heavy.sh --nuclei https://app.example.com           # + nuclei templates (if installed)
#     ./webscan-heavy.sh --json https://app.example.com
#
#   Gated, read-only / detection-only opt-ins (default OFF; single-target):
#     ./webscan-heavy.sh --enum-plugins https://wp.example.com      # noisy CMS plugin/theme/version enum (read-only GETs)
#     ./webscan-heavy.sh --vuln-probes  https://app.example.com     # curated named-CVE presence signatures (NO exploitation)
#     ./webscan-heavy.sh --idor-probe   'https://app/?id=1'         # active IDOR id-mutation (id listing is default-on)
#   These stay GET/HEAD-only and same-origin; --idor-probe needs a --cookie/--header
#   session to tell broken access control from public id enumeration.
#
set -uo pipefail

DEPTH=2
MAXPAGES=60
WORDLIST=""
DO_BRUTE=1
DO_ACTIVE=0
DO_DOM=1
DO_NUCLEI=0
DO_ENUM_PLUGINS=0    # --enum-plugins: noisy CMS plugin/theme/module version enum (read-only GETs)
DO_VULN_PROBES=0     # --vuln-probes: curated named-CVE inert presence/version signatures
DO_IDOR=0            # --idor-probe: active IDOR id-mutation (passive id listing stays default-ON)
COOKIE=""
HEADER=""
TIMEOUT=10
JSON=0
SCOPE=""
TARGETS=()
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
field()   { printf '    %s%-18s%s %s\n' "${C_DIM}" "$1" "${C_RST}" "$2"; }
section() { printf '\n%s%s== %s ==%s\n' "${C_BOLD}" "${C_C}" "$*" "${C_RST}"; }
have()    { command -v "$1" >/dev/null 2>&1; }

usage() { awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --depth)      DEPTH="${2:?}"; shift 2 ;;
        --max-pages)  MAXPAGES="${2:?}"; shift 2 ;;
        -w|--wordlist) WORDLIST="${2:?}"; shift 2 ;;
        --no-brute)   DO_BRUTE=0; shift ;;
        --active)     DO_ACTIVE=1; shift ;;
        --no-dom)     DO_DOM=0; shift ;;
        --nuclei)     DO_NUCLEI=1; shift ;;
        --enum-plugins) DO_ENUM_PLUGINS=1; shift ;;
        --vuln-probes)  DO_VULN_PROBES=1; shift ;;
        --idor-probe)   DO_IDOR=1; shift ;;
        --cookie)     COOKIE="${2:?}"; shift 2 ;;
        --header)     HEADER="${HEADER}${2:?}"$'\n'; shift 2 ;;
        --scope)      SCOPE="${2:?}"; shift 2 ;;
        -t|--timeout) TIMEOUT="${2:?}"; shift 2 ;;
        --json)       JSON=1; shift ;;
        -h|--help)    usage; exit 0 ;;
        -*)           err "unknown option: $1"; usage; exit 2 ;;
        *)            TARGETS+=("$1"); shift ;;
    esac
done
[[ ${#TARGETS[@]} -eq 0 ]] && { err "no target URL given"; usage; exit 2; }
have python3 || { err "python3 is required"; exit 2; }
# the gated intrusive modes are SINGLE-TARGET point tools — a multi-host KEV/CMS sweep is Mimir's lane
if [[ ${DO_ENUM_PLUGINS} -eq 1 || ${DO_VULN_PROBES} -eq 1 || ${DO_IDOR} -eq 1 ]] && [[ ${#TARGETS[@]} -gt 1 ]]; then
    err "--enum-plugins/--vuln-probes/--idor-probe are single-target — give one URL (host lists are Mimir's lane)"; exit 2
fi
[[ ${JSON} -eq 0 ]] && info "webscan-heavy — depth ${DEPTH}, max ${MAXPAGES} pages, brute=${DO_BRUTE}, active=${DO_ACTIVE}"

# optional scope-guard gate
scope_ok() {
    local t="$1"
    [[ -z "$SCOPE" ]] && return 0
    local sg; sg="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/engage/scope-guard.sh"
    [[ -x "$sg" ]] || { warn "scope-guard not found; proceeding"; return 0; }
    bash "$sg" --scope "$SCOPE" --quiet check "$t" >/dev/null 2>&1
}

read -r -d '' ENGINE <<'PYEOF' || true
import sys, os, re, json, html, time, shutil, subprocess
import urllib.request, urllib.parse, urllib.error

TARGET=os.environ["TARGET"]; DEPTH=int(os.environ["DEPTH"]); MAXPAGES=int(os.environ["MAXPAGES"])
TIMEOUT=float(os.environ["TIMEOUT"]); DO_BRUTE=os.environ["DO_BRUTE"]=="1"; DO_ACTIVE=os.environ["DO_ACTIVE"]=="1"
WORDLIST=os.environ.get("WORDLIST",""); UA="arsenal-webscan-heavy/1.0"
DO_NUCLEI=os.environ.get("DO_NUCLEI","0")=="1"
DO_ENUM_PLUGINS=os.environ.get("DO_ENUM_PLUGINS","0")=="1"
DO_VULN_PROBES=os.environ.get("DO_VULN_PROBES","0")=="1"
DO_IDOR=os.environ.get("DO_IDOR","0")=="1"
# authenticated scanning: a session Cookie and/or extra headers sent on SAME-ORIGIN requests only (see fetch())
EXTRA_HEADERS={}
if os.environ.get("COOKIE"): EXTRA_HEADERS["Cookie"]=os.environ["COOKIE"]
for _h in os.environ.get("HEADER","").split("\n"):
    if ":" in _h: _k,_v=_h.split(":",1); EXTRA_HEADERS[_k.strip()]=_v.strip()
HAS_SESSION=bool(EXTRA_HEADERS)
_csrc=[]
if os.environ.get("COOKIE"): _csrc.append("cookie")
if os.environ.get("HEADER","").strip(): _csrc.append("header")
creds_source="+".join(_csrc) or "none"   # LABEL only; the Cookie/Authorization VALUES never leave the engine

if not re.match(r"^https?://", TARGET): TARGET="https://"+TARGET
base=urllib.parse.urlparse(TARGET); origin=base.scheme+"://"+base.netloc
problems=[]; pages=[]; forms=[]; endpoints=set(); params=set(); discovered=[]; js_files=set(); secrets=set()
SECRET_RE=[("AWS access key", r"AKIA[0-9A-Z]{16}"),
           ("Google API key", r"AIza[0-9A-Za-z_\-]{35}"),
           ("Slack token", r"xox[baprs]-[0-9A-Za-z-]{10,}"),
           ("private key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
           ("JWT", r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
           ("generic api key/secret", r"(?i)(?:api[_-]?key|client[_-]?secret|access[_-]?token)[\"'\s:=]{1,4}[A-Za-z0-9_\-]{20,}")]
def scan_secrets(text, where):
    for name, rx in SECRET_RE:
        if re.search(rx, text or ""): secrets.add("%s @ %s" % (name, where))
SQL_ERR=re.compile(r"SQL syntax|mysql_fetch|ORA-\d{5}|PostgreSQL.*ERROR|SQLite3?::|ODBC SQL|Unclosed quotation|syntax error at or near", re.I)
WORDS=["admin","login","administrator","api","api/v1","api/v2","config","config.php","backup","backup.zip",
       ".git/HEAD",".env",".svn/entries","wp-admin","wp-login.php","phpmyadmin","server-status","actuator",
       "actuator/health","swagger","swagger-ui.html","openapi.json","robots.txt","sitemap.xml","test","dev",
       "staging","old","tmp","uploads","console","debug","status",".DS_Store","web.config","dump.sql"]

DO_DOM = os.environ.get("DO_DOM","1")=="1"
js_libs=[]; dom_xss=[]; comments=[]; dirlist=[]; debug_pages=[]; products=[]; sourcemaps=[]

# ---- retire.js-style JS library -> known-vuln CVE map (offline, conservative) ----
JS_LIB_RE=[("jquery", r"jquery[.-]([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
           ("jquery-ui", r"jquery-ui[.-]([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
           ("angular", r"angular(?:js)?[.-]([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
           ("bootstrap", r"bootstrap[.-]([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
           ("lodash", r"lodash[.-]([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
           ("vue", r"vue[.-]([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
           ("handlebars", r"handlebars[.-]([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
           ("moment", r"moment[.-]([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
           ("dompurify", r"(?:dompurify|purify)[.-]([0-9]+\.[0-9]+(?:\.[0-9]+)?)")]
def _vt(v):
    n=[int(x) for x in re.findall(r"\d+", v)[:3]]
    while len(n)<3: n.append(0)
    return tuple(n)
def js_cves(lib, ver):
    try: t=_vt(ver)
    except Exception: return []
    out=[]
    if lib=="jquery":
        if t<(1,9,0): out.append("CVE-2012-6708 (jQuery <1.9 selector XSS)")
        if t<(3,5,0): out.append("CVE-2020-11022/11023 (jQuery <3.5.0 htmlPrefilter XSS)")
    if lib=="jquery-ui" and t<(1,12,0): out.append("CVE-2016-7103 (jQuery UI <1.12 dialog XSS)")
    if lib=="bootstrap":
        if t<(3,4,1): out.append("CVE-2018-14040/14041/14042 (Bootstrap 3 XSS)")
        if (4,0,0)<=t<(4,3,1): out.append("CVE-2019-8331 (Bootstrap 4 tooltip XSS)")
    if lib=="lodash":
        if t<(4,17,12): out.append("CVE-2019-10744 (lodash prototype pollution)")
        if t<(4,17,21): out.append("CVE-2021-23337 (lodash template command injection)")
    if lib=="angular" and t<(1,8,0): out.append("AngularJS 1.x multiple sandbox/XSS CVEs")
    if lib=="handlebars" and t<(4,7,7): out.append("CVE-2019-19919/20920 (Handlebars prototype pollution/RCE)")
    if lib=="moment" and t<(2,29,4): out.append("CVE-2022-31129 (moment ReDoS)")
    if lib=="dompurify" and t<(2,0,17): out.append("CVE-2020-26870 (DOMPurify mXSS bypass)")
    return out
def detect_js_lib(text, where):
    for lib,rx in JS_LIB_RE:
        for m in re.finditer(rx, text or "", re.I):
            ver=m.group(1)
            if (lib,ver) in [(j["lib"],j["version"]) for j in js_libs]: continue
            js_libs.append({"lib":lib,"version":ver,"cves":js_cves(lib,ver),"where":where})

# ---- passive DOM-XSS: a tainted source AND an HTML/exec sink in one file -----
DOM_SOURCES=re.compile(r"location\.(?:hash|search|href|pathname)|document\.(?:URL|documentURI|referrer|cookie)|window\.name|\.referrer\b")
DOM_SINKS=re.compile(r"\.innerHTML\s*=|\.outerHTML\s*=|document\.write(?:ln)?\(|\.insertAdjacentHTML\(|(?<![.\w])eval\(|new Function\(|\.srcdoc\s*=|setTimeout\(\s*[\"'`]|setInterval\(\s*[\"'`]")
def scan_dom(text, where):
    if not DO_DOM or not text or where in [d["where"] for d in dom_xss]: return
    if DOM_SOURCES.search(text):
        s=DOM_SINKS.search(text)
        if s: dom_xss.append({"where":where,"sink":s.group(0).strip()[:40]})

# ---- directory listing / HTML comments / verbose-error disclosure ------------
def scan_dirlist(text, url):
    if text and re.search(r"<title>\s*Index of /|<h1>\s*Index of /|Directory listing for ", text, re.I) and url not in dirlist:
        dirlist.append(url)
COMMENT_KW=re.compile(r"TODO|FIXME|HACK|XXX|BUG|pass(?:word|wd)|secret|api[_-]?key|internal|debug|backdoor|username|localhost|staging|do not", re.I)
def scan_comments(text, where):
    for c in re.findall(r"<!--(.*?)-->", text or "", re.S):
        c=c.strip()
        if c and COMMENT_KW.search(c) and len(comments)<20:
            comments.append({"where":where,"comment":c[:160]})
DEBUG_RE=[(r"Werkzeug Debugger|werkzeug\.debug","Werkzeug debugger"),(r"Whoops, looks like","Whoops error page"),
          (r"Traceback \(most recent call last\)","Python traceback"),
          (r"You're seeing this error because you have <code>DEBUG|Django Version","Django debug page"),
          (r"Server Error in .{0,40}Application|ASP\.NET is configured to show","ASP.NET detailed error"),
          (r"Fatal error: |Warning: .{0,60} on line \d+","PHP error/warning"),
          (r"Action Controller: Exception|ActionController::","Rails error page")]
def scan_debug(text, where):
    for rx,nm in DEBUG_RE:
        if re.search(rx, text or "", re.I) and nm not in [d["type"] for d in debug_pages]:
            debug_pages.append({"where":where,"type":nm})
def scan_sourcemap(text, where):
    if text and re.search(r"//[#@]\s*sourceMappingURL=", text) and where not in sourcemaps:
        sourcemaps.append(where)

# ---- server/CMS product fingerprint -> products[] (graph/vulndb anchor) ------
CMS_RE=[(r"wp-content|wp-includes|/wp-json","WordPress"),(r"Drupal\.settings|/sites/default/files/","Drupal"),
        (r"/media/jui/|Joomla!","Joomla"),(r"/typo3conf/","TYPO3"),(r"content/themes/.*?ghost|ghost-url","Ghost"),
        (r"/_next/static/","Next.js"),(r"__NUXT__","Nuxt.js"),(r"data-reactroot","React"),(r"ng-version=","Angular")]
def addprod(name,ver,src):
    name=(name or "").strip()
    if not name or (name.lower(),ver) in [(p["product"].lower(),p["version"]) for p in products]: return
    products.append({"product":name,"version":ver,"source":src})

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None   # don't follow — we want the 3xx Location
_NOFOLLOW=urllib.request.build_opener(_NoRedirect)

def same_origin(u):
    # scheme MUST match base: an http hop on an https target is a DIFFERENT origin — attaching
    # the session there would put Cookie/Authorization on the wire in cleartext (inv 7).
    p=urllib.parse.urlparse(u); return p.scheme==base.scheme and p.netloc.lower()==base.netloc.lower()

def fetch(url, method="GET", data=None, ctype=None, anon=False):
    # Follow redirects MANUALLY (<=5 hops). The operator session (EXTRA_HEADERS) is
    # attached ONLY on a same-origin hop, so a 3xx to another origin can never re-send
    # Cookie/Authorization cross-origin (urllib's auto-follow does NOT strip them). The
    # sensitive appliance paths probed below commonly 302 to an external SSO/IdP.
    cur=url; meth=method; dat=data; ct=ctype
    status,hdrs,body=0,{},""
    for _hop in range(5):
        try:
            h={"User-Agent":UA}
            if EXTRA_HEADERS and not anon and same_origin(cur): h.update(EXTRA_HEADERS)
            if ct: h["Content-Type"]=ct
            req=urllib.request.Request(cur, method=meth, headers=h, data=dat)
            r=_NOFOLLOW.open(req, timeout=TIMEOUT)
            status=r.status; hdrs=dict(r.headers)
            body=r.read(1500000).decode("utf-8","replace")
        except urllib.error.HTTPError as e:
            status=e.code; hdrs=dict(e.headers or {})
            try: body=e.read(200000).decode("utf-8","replace")
            except Exception: body=""
            if not (300<=status<400):
                return status, hdrs, body, cur
        except Exception:
            return 0, {}, "", cur
        if 300<=status<400 and hdrs.get("Location"):
            cur=urllib.parse.urljoin(cur, hdrs.get("Location"))
            if status in (301,302,303): meth="GET"; dat=None; ct=None
            continue
        return status, hdrs, body, cur
    return status, hdrs, body, cur

def location_of(url):   # returns the Location header of a single (unfollowed) request
    try:
        h={"User-Agent":UA}
        if EXTRA_HEADERS and same_origin(url): h.update(EXTRA_HEADERS)
        r=_NOFOLLOW.open(urllib.request.Request(url, headers=h), timeout=TIMEOUT)
        return r.headers.get("Location","") or ""
    except urllib.error.HTTPError as e:
        return (e.headers.get("Location","") if e.headers else "") or ""
    except Exception:
        return ""

# ---- Phase 3 shared safety helpers (ported from the webscan-auth gold standard) ----
# never issue an ACTIVE probe against a logout / state-changing URL
DANGER_RE=re.compile(r"log[-_]?o(?:ut|ff)|sign[-_]?o(?:ut|ff)|end[-_]?session|/(?:delete|destroy|remove|disable|deactivate|revoke|reset|drop|purge|close|cancel|archive)(?:\b|/|$)|[?&]action=(?:delete|disable|remove|revoke|logout)", re.I)
# a GET is NOT side-effect-free: exclude verb-ish id endpoints from IDOR neighbour-fetching
IDOR_SKIP_RE=re.compile(r"\b(?:like|unlike|vote|follow|unfollow|subscribe|add|remove|mark|read|seen|view|increment|track|trace|confirm|apply|submit|toggle|enable|activate|approve|send|buy|checkout|pay)\b", re.I)
def similar(a,b):
    la,lb=len(a or ""),len(b or ""); return abs(la-lb)<=max(64,int(0.1*max(la,lb,1)))
ID_PARAM_NAME=re.compile(r"(?:^|_)(?:id|uid|uuid|guid|pid|gid|oid|user|account|acct|order|invoice|doc|file|num|no|ref|key|seq)$", re.I)
UUID_RE=re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# numeric trailing path segment, but ONLY with an id-ish preceding segment (not /blog/2024/ or /page/3/)
ID_PATH_CTX=re.compile(r"/(?:users?|accounts?|acct|orders?|invoices?|docs?|documents?|files?|items?|products?|posts?|messages?|tickets?|customers?|profiles?|id)/(\d{1,12})/?$", re.I)
id_params=[]
def scan_id_params():          # default-ON: parse-only over already-collected endpoints, issues NO new requests
    seenp=set()
    for u in endpoints:
        if not same_origin(u): continue          # never list a third-party origin URL
        p=urllib.parse.urlparse(u)
        for k,v in urllib.parse.parse_qsl(p.query):
            kind="numeric" if v.isdigit() else ("uuid" if UUID_RE.match(v) else "")
            if not kind and ID_PARAM_NAME.search(k) and v.isdigit(): kind="numeric"
            if kind and (u,k) not in seenp:
                seenp.add((u,k)); id_params.append({"url":u,"param":k,"kind":kind})
        m=ID_PATH_CTX.search(p.path)
        if m and not re.match(r"(?:19|20)\d{2}$", m.group(1)) and (u,"<path-id>") not in seenp:
            seenp.add((u,"<path-id>")); id_params.append({"url":u,"param":"<path-id>","kind":"numeric-path"})

def extract(url, body):
    for m in re.findall(r"""(?:href|src|action)=["']([^"'#]+)""", body, re.I):
        ab=urllib.parse.urljoin(url, m)
        if m.lower().endswith(".js"): js_files.add(ab)
        p=urllib.parse.urlparse(ab)
        if p.query:
            endpoints.add(p.scheme+"://"+p.netloc+p.path+"?"+p.query)
            for k,_ in urllib.parse.parse_qsl(p.query): params.add(k)
        yield ab
    for m in re.findall(r"""fetch\(["']([^"']+)|["'](/api/[^"'\s]+)""", body):
        u="".join(m)
        if u: endpoints.add(urllib.parse.urljoin(url,u))
    for f in re.findall(r"<form\b[^>]*>", body, re.I):
        act=re.search(r"""action=["']([^"']*)""", f, re.I); meth=re.search(r"""method=["']?(\w+)""", f, re.I)
        forms.append({"action":urllib.parse.urljoin(url, act.group(1) if act else url),
                      "method":(meth.group(1).upper() if meth else "GET")})

# ---- crawl (BFS, bounded) ----
seen=set([TARGET]); queue=[(TARGET,0)]; n=0
# seed the crawl from robots.txt Disallow + sitemap.xml <loc> (more surface)
for seed in ("/robots.txt","/sitemap.xml"):
    sc,_,sb,_=fetch(origin+seed)
    if sc==200:
        for m in re.findall(r"Disallow:\s*(\S+)|<loc>\s*([^<\s]+)", sb or "", re.I):
            path=(m[0] or m[1]).strip()
            u=urllib.parse.urljoin(origin, path)
            if path and same_origin(u) and u not in seen and not DANGER_RE.search(u): seen.add(u); queue.append((u,1))
while queue and n<MAXPAGES:
    url,d=queue.pop(0)
    if DANGER_RE.search(url): continue    # never fetch a logout / state-changing URL (session may be attached)
    st,hd,body,final=fetch(url)
    if st==0: continue
    n+=1; pages.append({"url":url,"status":st})
    scan_secrets(body, url)
    scan_dirlist(body, url); scan_debug(body, url)
    if "html" in hd.get("Content-Type",""):
        scan_comments(body, url); scan_dom(body, url); scan_sourcemap(body, url); detect_js_lib(body, url)
    if d<DEPTH and "text/html" in hd.get("Content-Type",""):
        for link in extract(url, body):
            if same_origin(link) and link not in seen and len(seen)<MAXPAGES*3 and not DANGER_RE.search(link):
                seen.add(link); queue.append((link, d+1))
# fetch JS to mine more endpoints + scan for secrets / libs / DOM sinks / maps
for j in list(js_files)[:20]:
    _,_,jb,_=fetch(j)
    scan_secrets(jb, j)
    detect_js_lib(j, j); detect_js_lib(jb, j); scan_dom(jb, j); scan_sourcemap(jb, j)
    for m in re.findall(r"""["'](/[A-Za-z0-9_\-/]+(?:\?[^"']*)?)["']""", jb):
        if "/" in m and len(m)>3: endpoints.add(urllib.parse.urljoin(origin,m))

# ---- seed-page security posture ----
st,hd,body,_=fetch(TARGET)
H={k.lower():v for k,v in hd.items()}
if base.scheme=="https" and "strict-transport-security" not in H: problems.append("missing HSTS")
if "content-security-policy" not in H: problems.append("missing Content-Security-Policy")
if "x-content-type-options" not in H: problems.append("missing X-Content-Type-Options")
if "x-frame-options" not in H and "frame-ancestors" not in H.get("content-security-policy",""): problems.append("clickjacking: no X-Frame-Options/frame-ancestors")
if H.get("server","") and re.search(r"\d+\.\d+", H.get("server","")): problems.append("version disclosure in Server: "+H["server"])
# CSP deep grading (when a policy is present)
_csp=H.get("content-security-policy","").lower()
if _csp:
    if re.search(r"script-src[^;]*'unsafe-inline'",_csp): problems.append("CSP: script-src allows 'unsafe-inline'")
    if re.search(r"script-src[^;]*'unsafe-eval'",_csp): problems.append("CSP: script-src allows 'unsafe-eval'")
    if re.search(r"(script-src|default-src)[^;]*[^a-z-]\*",_csp): problems.append("CSP: wildcard * source in script-src/default-src")
    if "base-uri" not in _csp: problems.append("CSP: no base-uri (base-tag injection)")
    if "object-src" not in _csp and "default-src" not in _csp: problems.append("CSP: no object-src (plugin/embed vector)")
# product / CMS fingerprint -> products[]
_mv=re.match(r"([A-Za-z][\w.+-]*?)/([0-9][\w.]*)", H.get("server",""))
if _mv: addprod(_mv.group(1),_mv.group(2),"server")
_mp=re.search(r"([A-Za-z][\w.+-]*?)[/ ]([0-9][\w.]*)", H.get("x-powered-by",""))
if _mp: addprod(_mp.group(1),_mp.group(2),"x-powered-by")
for _rx,_nm in CMS_RE:
    if re.search(_rx, body or "", re.I): addprod(_nm,"","body")
_gm=re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", body or "", re.I)
if _gm: addprod(_gm.group(1).strip().split("/")[0].split()[0] if _gm.group(1).strip() else _gm.group(1),"","generator")
detect_js_lib(body or "", TARGET)

# ---- GATED: noisy CMS plugin/theme/version enumeration (--enum-plugins; read-only GETs) ----
plugins=[]; themes=[]                       # always defined so out{} never NameErrors
WP_PLUGINS=["akismet","jetpack","woocommerce","contact-form-7","wordpress-seo","elementor",
            "wpforms-lite","wordfence","all-in-one-seo-pack","wp-super-cache","really-simple-ssl",
            "classic-editor","wp-mail-smtp","updraftplus","wp-file-manager","duplicator",
            "ninja-forms","redirection","wp-optimize","litespeed-cache"]
WP_THEMES=["twentytwentyone","twentytwentytwo","twentytwentythree","twentytwentyfour",
           "astra","oceanwp","generatepress","divi","avada","hello-elementor"]
DRUPAL_MODULES=["views","token","ctools","pathauto","webform","admin_toolbar","devel",
                "metatag","paragraphs","entity"]
JOOMLA_COMPONENTS=["com_content","com_users","com_contact","com_banners","com_fields",
                   "com_finder","com_media","com_menus","com_modules","com_templates"]
if DO_ENUM_PLUGINS:
    _names={p["product"].lower() for p in products}
    _cms=("wordpress" if (any("wordpress" in n for n in _names) or re.search(r"wp-content|/wp-json|wp-includes", body or "", re.I))
          else "drupal" if (any("drupal" in n for n in _names) or re.search(r"Drupal\.settings|/sites/default/files/", body or "", re.I))
          else "joomla" if (any("joomla" in n for n in _names) or re.search(r"/media/jui/|Joomla!|option=com_", body or "", re.I))
          else "")
    _b404,_,_,_=fetch(origin+"/wp-content/plugins/arsenal_nope_9f3a2b/readme.txt")   # soft-404 guard
    if not _cms:
        problems.append("note: --enum-plugins requested but no WordPress/Drupal/Joomla fingerprint on %s; skipped"%TARGET)
    elif _b404 in (200,206):
        problems.append("note: --enum-plugins skipped: soft-404 (CMS returns 200 for missing component paths)")
    else:
        if _cms=="wordpress":
            for vp,vrx in (("/readme.html", r"[Vv]ersion\s*([0-9]+\.[0-9.]+)"),
                           ("/wp-links-opml.php", r'generator="WordPress/([0-9.]+)')):
                _sc,_,_vb,_=fetch(origin+vp)
                if _sc==200:
                    _m=re.search(vrx,_vb or "")
                    if _m: addprod("WordPress",_m.group(1),"enum-plugins")
            for slug in WP_PLUGINS[:60]:
                _sc,_,_rb,_=fetch(origin+"/wp-content/plugins/%s/readme.txt"%slug)
                if _sc in (200,206) and _rb and re.search(r"===|Stable tag:", _rb, re.I):
                    _m=re.search(r"Stable tag:\s*([0-9][0-9.]*)", _rb, re.I); ver=_m.group(1) if _m else ""
                    plugins.append({"slug":slug,"version":ver}); addprod("wp-plugin:"+slug,ver,"enum-plugins")
            for slug in WP_THEMES[:20]:
                _sc,_,_cb,_=fetch(origin+"/wp-content/themes/%s/style.css"%slug)
                if _sc in (200,206) and _cb and re.search(r"Theme Name:",_cb,re.I):
                    _m=re.search(r"Version:\s*([0-9][0-9.]*)",_cb,re.I); ver=_m.group(1) if _m else ""
                    themes.append({"slug":slug,"version":ver}); addprod("wp-theme:"+slug,ver,"enum-plugins")
        elif _cms=="drupal":
            for cp in ("/CHANGELOG.txt","/core/CHANGELOG.txt"):
                _sc,_,_cb,_=fetch(origin+cp)
                if _sc==200 and _cb:
                    _m=re.search(r"Drupal\s+([0-9]+\.[0-9.]+),",_cb)
                    if _m: addprod("Drupal",_m.group(1),"enum-plugins")
            for slug in DRUPAL_MODULES[:40]:
                for mp in ("/modules/%s/%s.info.yml"%(slug,slug),"/modules/contrib/%s/%s.info.yml"%(slug,slug)):
                    _sc,_,_ib,_=fetch(origin+mp)
                    if _sc==200 and _ib and re.search(r"type:\s*module",_ib,re.I):
                        _m=re.search(r"version:\s*'?([^\s'\"]+)",_ib); ver=_m.group(1) if _m else ""
                        plugins.append({"slug":slug,"version":ver}); addprod("drupal-module:"+slug,ver,"enum-plugins"); break
        elif _cms=="joomla":
            # core version only; bare /components/com_*/ status is the default on every Joomla and is NOT evidence
            _sc,_,_xb,_=fetch(origin+"/administrator/manifests/files/joomla.xml")
            if _sc==200 and _xb:
                _m=re.search(r"<version>\s*([0-9][0-9.]*)",_xb,re.I)
                if _m: addprod("Joomla",_m.group(1),"enum-plugins")
            for slug in JOOMLA_COMPONENTS[:30]:
                _sc,_,_jb,_=fetch(origin+"/administrator/components/%s/%s.xml"%(slug,slug.replace("com_","")))
                if _sc==200 and _jb and re.search(r"<extension|<install",_jb,re.I):
                    _m=re.search(r"<version>\s*([0-9][0-9.]*)",_jb,re.I); ver=_m.group(1) if _m else ""
                    plugins.append({"slug":slug,"version":ver}); addprod("joomla:"+slug,ver,"enum-plugins")
        if plugins or themes:
            problems.append("CMS component enumeration (%s): %d plugin/module(s) + %d theme(s) exposed via readme/manifest -> products[] (resolve versions downstream)"%(_cms,len(plugins),len(themes)))
# CORS
_,ch,_,_=fetch(TARGET)
cs,chd,_,_=0,{},"",""
try:
    req=urllib.request.Request(TARGET, headers={"User-Agent":UA,"Origin":"https://evil.arsenal-audit.example"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r: chd={k.lower():v for k,v in r.headers.items()}
except Exception: chd={}
if "evil.arsenal-audit.example" in chd.get("access-control-allow-origin",""):
    problems.append("CORS reflects arbitrary Origin"+(" + credentials" if chd.get("access-control-allow-credentials","").lower()=="true" else ""))

# ---- content discovery ----
if DO_BRUTE:
    words=WORDS
    if WORDLIST and os.path.exists(WORDLIST):
        words=[w.strip() for w in open(WORDLIST,encoding="utf-8",errors="replace") if w.strip() and not w.startswith("#")]
    bogus,_,_,_=fetch(origin+"/arsenal_nonexistent_9f3a2b")
    soft404 = bogus in (200,206)
    if soft404:
        problems.append("content discovery skipped: soft-404 (site returns 200 for missing paths)")
    else:
        for w in words:
            if DANGER_RE.search("/"+w): continue    # never probe a logout/state-changing path with the session
            code,_,_,_=fetch(origin+"/"+w)
            if code in (200,206,401,403):
                discovered.append({"path":"/"+w,"code":code})
        hot=[d["path"] for d in discovered if d["code"]==200 and re.search(r"\.git|\.env|\.svn|backup|dump\.sql|web\.config|\.DS_Store", d["path"])]
        if hot: problems.append("exposed sensitive paths: "+", ".join(hot))

# ---- API surface: GraphQL introspection + Swagger/OpenAPI discovery ----
graphql=[]; swagger=[]
for gp in ("/graphql","/api/graphql","/graphql/console","/v1/graphql"):
    code,_,_,_=fetch(origin+gp)
    if code in (200,400,405):
        q=json.dumps({"query":"{__schema{queryType{name}}}"}).encode()
        sc,_,sb,_=fetch(origin+gp, method="POST", data=q, ctype="application/json")
        if sc==200 and ("__schema" in sb or "queryType" in sb):
            graphql.append(gp); problems.append("GraphQL introspection enabled at %s (schema disclosure)"%gp)
        elif code==200:
            endpoints.add(origin+gp)
for sp in ("/swagger.json","/openapi.json","/v2/api-docs","/v3/api-docs","/api-docs","/swagger/v1/swagger.json","/swagger-ui.html"):
    code,_,sbody,_=fetch(origin+sp)
    if code==200 and re.search(r'"swagger"|"openapi"|swagger-ui', sbody, re.I):
        swagger.append(sp)
if swagger: problems.append("API spec exposed: "+", ".join(swagger)+" (enumerate endpoints/params)")

scan_id_params()   # default-ON; NOT under any DO_* gate (parse-only over collected endpoints, issues NO new requests)

# ---- GATED: curated named-CVE http-vuln SIGNATURES (--vuln-probes) ----
# SAFE DETECTION ONLY: inert GET/HEAD + benign presence/version signature. NEVER an
# exploit payload, NEVER a write body, NEVER an auth-bypass traversal.
# (CVE, product, method, path, body-signature-regex OR "" for status-only, KEV?)
VULN_PROBES=[
  ("CVE-2017-9841","PHPUnit eval-stdin","GET","/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php","",True),
  ("CVE-2020-5902","F5 BIG-IP TMUI","GET","/tmui/login.jsp",r"BIG-IP|tmui|F5 Networks",True),
  ("CVE-2021-26855","MS Exchange ProxyLogon","GET","/owa/auth/x.js","",True),
  ("CVE-2022-41040","MS Exchange ProxyNotShell","GET","/autodiscover/autodiscover.json","",True),
  ("CVE-2018-13379","Fortinet FortiOS SSL-VPN","GET","/remote/login",r"fgt_lang|forticlient|FortiGate",True),
  ("CVE-2019-19781","Citrix ADC/Gateway","GET","/vpn/index.html",r"Citrix|NetScaler",True),
  ("CVE-2023-3519","Citrix ADC RCE","GET","/oauth/idp/.well-known/openid-configuration",r"Citrix|NetScaler",True),
  ("CVE-2023-34362","Progress MOVEit Transfer","GET","/human.aspx",r"MOVEit|Ipswitch",True),
  ("CVE-2024-3400","PAN-OS GlobalProtect","GET","/global-protect/login.esp",r"GlobalProtect|PAN-OS",True),
  ("CVE-2023-42793","JetBrains TeamCity","GET","/login.html",r"TeamCity",True),
]
# EXCLUDED (need exploitation / OOB callback / write — out of scope, resolved version-only via products[]):
#   Log4Shell, Shellshock, Tomcat PUT, PHP-FPM, Spring4Shell, Confluence OGNL, F5 iControl auth-bypass POST.
vuln_probes=[]
if DO_VULN_PROBES:
    _vp404,_,_,_=fetch(origin+"/arsenal_vp_nope_9f3a2b")   # soft-404 guard: a catch-all-200 app would false-positive every status-only probe
    _vp_soft=_vp404 in (200,206)
    for cve,prod,meth,path,sigrx,kev in VULN_PROBES:
        if meth not in ("GET","HEAD"): continue            # READ-ONLY GUARD (-O-robust; greppable) — no payload method
        if DANGER_RE.search(path): continue                # never a state-changing path
        sc,_,sb,_=fetch(origin+path, method=meth)           # no data= -> no request body
        if sigrx:
            hit=re.search(sigrx, sb or "", re.I) is not None        # a product signature IS the evidence
        else:
            hit=(sc==200) and not _vp_soft                          # status-only: require real 200 (bare 401/403 is inconclusive)
        if hit:
            vuln_probes.append({"cve":cve,"product":prod,"path":path,"status":sc,"evidence":("signature" if sigrx else "status")})
            if sigrx:
                # a product/version body signature matched -> real evidence; a KEV tag is warranted
                addprod(prod,"","vuln-probe")
                problems.append("exposed endpoint associated with %s (%s)%s - INDICATOR only, no exploitation performed; verify manually"%(cve,prod," KEV" if kev else ""))
            else:
                # status-only presence: a bare 200 on a path that patched hosts also serve. Do NOT tag
                # KEV/critical off a status code (severity.py escalates " KEV" to 9.5) — emit a presence note.
                problems.append("endpoint present at %s (possibly %s / %s) - PRESENCE only, status %d, no version evidence; verify the product version manually"%(path,prod,cve,sc))

# ---- safe, opt-in injection INDICATORS (benign markers only) ----
xss=[]; sqli=[]; ssti=[]; redir=[]; lfi=[]
if DO_ACTIVE:
    # single-target contract (inv 2): only probe endpoints on the ORIGINAL origin — extract() harvests
    # third-party href/src/action URLs too, and active injection must never reach an off-target host.
    # Also never inject into a logout / state-changing endpoint (inv 1).
    targets=[u for u in endpoints if same_origin(u) and not DANGER_RE.search(u)][:40]
    marker="arsxss"+str(len(endpoints)%9973)+"zz"
    for u in targets:
        p=urllib.parse.urlparse(u); qs=urllib.parse.parse_qsl(p.query)
        if not qs: continue
        # reflected-marker XSS indicator: inject a harmless token, check it comes back unencoded
        for i in range(len(qs)):
            q2=list(qs); q2[i]=(qs[i][0], marker+"<arstest>")
            tu=p._replace(query=urllib.parse.urlencode(q2)).geturl()
            _,_,rb,_=fetch(tu)
            if marker+"<arstest>" in rb: xss.append({"url":u,"param":qs[i][0]}); break
        # SQL-error indicator: a single quote, look for a DB error signature
        for i in range(len(qs)):
            q2=list(qs); q2[i]=(qs[i][0], qs[i][1]+"'")
            tu=p._replace(query=urllib.parse.urlencode(q2)).geturl()
            _,_,rb,_=fetch(tu)
            if SQL_ERR.search(rb): sqli.append({"url":u,"param":qs[i][0]}); break
        # SSTI indicator: {{7*7}} -> does 49 come back next to our marker?
        for i in range(len(qs)):
            q2=list(qs); q2[i]=(qs[i][0], "ars"+"{{7*7}}")
            tu=p._replace(query=urllib.parse.urlencode(q2)).geturl()
            _,_,rb,_=fetch(tu)
            if "ars49" in rb: ssti.append({"url":u,"param":qs[i][0]}); break
        # LFI indicator: a traversal to /etc/passwd -> the root: line signature (benign read attempt)
        for i in range(len(qs)):
            q2=list(qs); q2[i]=(qs[i][0], "../../../../../../etc/passwd")
            tu=p._replace(query=urllib.parse.urlencode(q2)).geturl()
            _,_,rb,_=fetch(tu)
            if re.search(r"root:.*:0:0:", rb): lfi.append({"url":u,"param":qs[i][0]}); break
        # open-redirect indicator: only redirect-ish params; does Location echo our host?
        for i in range(len(qs)):
            if not re.search(r"url|redirect|next|return|dest|goto|continue", qs[i][0], re.I): continue
            q2=list(qs); q2[i]=(qs[i][0], "https://evil.arsenal-audit.example/")
            tu=p._replace(query=urllib.parse.urlencode(q2)).geturl()
            if "evil.arsenal-audit.example" in location_of(tu):   # unfollowed 3xx Location
                redir.append({"url":u,"param":qs[i][0]}); break
    if xss: problems.append("reflected-XSS indicator: %d endpoint(s) reflect an unencoded marker (verify manually)"%len(xss))
    if sqli: problems.append("SQL-error indicator: %d endpoint(s) return a DB error on a quote (possible SQLi; verify)"%len(sqli))
    if ssti: problems.append("SSTI indicator: %d endpoint(s) evaluated {{7*7}} to 49 (template injection; verify)"%len(ssti))
    if lfi: problems.append("LFI indicator: %d endpoint(s) returned the /etc/passwd signature on traversal (verify)"%len(lfi))
    if redir: problems.append("open-redirect indicator: %d param(s) reflect an external Location (verify)"%len(redir))

# ---- GATED: active IDOR id-mutation (--idor-probe; GET-only, same-origin, never mutate) ----
idor_indicators=[]
if DO_IDOR:
    if not HAS_SESSION:
        # without a session we cannot tell broken access control from public id enumeration
        problems.append("note: --idor-probe needs a --cookie/--header session to distinguish broken access control from public id enumeration; id params listed only, no mutation performed")
    else:
        cand=[d for d in id_params if d["kind"] in ("numeric","numeric-path")][:30]   # uuid listed only, never mutated
        for d in cand:
            u=d["url"]
            if not same_origin(u) or DANGER_RE.search(u) or IDOR_SKIP_RE.search(u): continue  # same-origin + never a mutation/logout/verb URL
            p=urllib.parse.urlparse(u)
            if d["param"]=="<path-id>":
                _m=re.search(r"/(\d{1,12})/?$", p.path)
                if not _m: continue
                cur=_m.group(1); mk=lambda nv,_p=p: _p._replace(path=re.sub(r"/\d{1,12}/?$","/"+nv,_p.path)).geturl()
            else:
                qs=urllib.parse.parse_qsl(p.query); cur=dict(qs).get(d["param"],"")
                if not cur.isdigit(): continue
                def mk(nv,_qs=qs,_k=d["param"],_p=p):
                    return _p._replace(query=urllib.parse.urlencode([(k,(nv if k==_k else v)) for k,v in _qs])).geturl()
            o_st,_,o_b,_=fetch(u)                              # the operator's OWN object must load authed
            if o_st!=200 or not o_b: continue
            for nv in (str(int(cur)+1), (str(int(cur)-1) if int(cur)>0 else None)):
                if nv is None: continue
                nu=mk(nv)
                a_st,_,a_b,_=fetch(nu)                         # neighbour WITH the session
                if a_st!=200 or not a_b: continue
                n_st,_,n_b,_=fetch(nu, anon=True)              # SAME neighbour WITHOUT the session
                # boundary crossed only if the SESSION is what grants access: authed=200 content,
                # anon denied (401/403), redirected to login (3xx), or served a different (login) body.
                anon_denied=(n_st in (401,403)) or (300<=n_st<400) or (n_st==0) or (n_st==200 and n_b and not similar(a_b,n_b))
                if anon_denied and a_b!=n_b:
                    idor_indicators.append({"url":u,"param":d["param"],"neighbour":nv}); break
        if idor_indicators:
            problems.append("IDOR indicator: %d id-bearing endpoint(s) serve a neighbouring object WITH the session that is denied WITHOUT it - possible broken access control (CWE-639; GET-only, no mutation, verify manually)"%len(idor_indicators))

# ---- nuclei integration (opt-in, when the binary is present) ----
nuclei_hits=[]
if DO_NUCLEI and shutil.which("nuclei"):
    try:
        # scrub the operator session from the child's environment — nuclei runs unauthenticated and
        # must not inherit COOKIE/HEADER in its /proc/<pid>/environ (inv 3: minimise secret exposure).
        _nenv={k:v for k,v in os.environ.items() if k not in ("COOKIE","HEADER")}
        pr=subprocess.run(["nuclei","-u",TARGET,"-silent","-jsonl","-duc","-timeout","10","-rl","50"],
                          capture_output=True, text=True, timeout=300, env=_nenv)
        for ln in (pr.stdout or "").splitlines():
            try: t=json.loads(ln)
            except Exception: continue
            tid=t.get("template-id") or t.get("templateID",""); sev=(t.get("info",{}) or {}).get("severity","")
            if tid: nuclei_hits.append({"template":tid,"severity":sev})
        for h in nuclei_hits:
            if h["severity"] in ("high","critical"):
                problems.append("nuclei %s: %s"%(h["severity"], h["template"]))
    except Exception:
        pass
elif DO_NUCLEI:
    problems.append("note: --nuclei requested but the nuclei binary is not installed")

if secrets: problems.append("exposed secrets/keys: "+"; ".join(sorted(secrets))[:240])

# ---- fold the passive-depth findings into problems[] ----
for j in js_libs:
    if j["cves"]: problems.append("vulnerable JS library %s %s: %s"%(j["lib"],j["version"],"; ".join(j["cves"])))
if dom_xss: problems.append("DOM-XSS indicator: tainted source + HTML/exec sink co-occur in %d file(s) (passive; verify manually)"%len(dom_xss))
if dirlist: problems.append("directory listing enabled: "+", ".join(dirlist[:6]))
for d in debug_pages: problems.append("verbose error / debug disclosure: %s @ %s"%(d["type"],d["where"]))
if comments: problems.append("%d HTML comment(s) with sensitive keywords (review)"%len(comments))
if sourcemaps: problems.append("source map(s) referenced via sourceMappingURL in %d file(s)"%len(sourcemaps))

best=products[0] if products else {"product":"","version":""}
out={"tool":"webscan-heavy","host":base.netloc,"url":TARGET,"reachable":n>0,
     "pages_crawled":n,"forms":len(forms),"endpoints":len(endpoints),"params":sorted(params)[:50],
     "discovered":discovered,"js_files":len(js_files),"graphql":graphql,"swagger":swagger,"secrets":sorted(secrets),
     "product":best["product"],"version":best["version"],"products":products,"js_libraries":js_libs,
     "dom_xss":dom_xss,"directory_listing":dirlist,"debug_disclosure":debug_pages,
     "html_comments":comments,"source_maps":sourcemaps,
     "xss_indicators":xss,"sqli_indicators":sqli,"ssti_indicators":ssti,
     "lfi_indicators":lfi,"redirect_indicators":redir,"nuclei":nuclei_hits,
     "creds_source":creds_source,"plugins":plugins,"themes":themes,"vuln_probes":vuln_probes,
     "id_params":id_params,"idor_indicators":idor_indicators,"problems":problems}
print(json.dumps(out))
PYEOF

render() { python3 -c '
import sys,json
o=json.loads(sys.stdin.read())
def f(k,v): print("    %-18s %s"%(k,v))
print("\n== %s =="%o["url"])
f("Reachable",o["reachable"]); f("Pages crawled",o["pages_crawled"]); f("Forms",o["forms"])
f("Endpoints",o["endpoints"]); f("JS files",o["js_files"])
if o.get("products"): f("Products",", ".join(p["product"]+(" "+p["version"] if p["version"] else "") for p in o["products"]))
if o.get("js_libraries"): f("JS libs",", ".join("%s %s"%(j["lib"],j["version"]) for j in o["js_libraries"][:10]))
if o.get("discovered"): f("Discovered",", ".join("%s(%s)"%(d["path"],d["code"]) for d in o["discovered"][:12]))
if o.get("params"): f("Params",", ".join(o["params"][:15]))
if o.get("plugins"): f("CMS components",", ".join("%s %s"%(x["slug"],x.get("version","")) for x in o["plugins"][:12]))
if o.get("vuln_probes"): f("CVE indicators",", ".join(x["cve"] for x in o["vuln_probes"][:10]))
if o.get("id_params"): f("Id params",len(o["id_params"]))
if o.get("idor_indicators"): f("IDOR indicators",len(o["idor_indicators"]))
probs=o.get("problems",[])
if not probs: print("[+] no issues detected")
else:
    for p in probs: print("[!] "+p)
'; }

for t in "${TARGETS[@]}"; do
    if ! scope_ok "$t"; then err "out of scope (per $SCOPE): $t — skipping"; EXIT_CODE=2; continue; fi
    # feed the engine via stdin (not -c): the source exceeds the Windows command-line
    # length limit, and stdin is uncapped + more portable
    out="$(TARGET="$t" DEPTH="$DEPTH" MAXPAGES="$MAXPAGES" TIMEOUT="$TIMEOUT" DO_BRUTE="$DO_BRUTE" \
           DO_ACTIVE="$DO_ACTIVE" DO_DOM="$DO_DOM" DO_NUCLEI="$DO_NUCLEI" COOKIE="$COOKIE" HEADER="$HEADER" \
           DO_ENUM_PLUGINS="$DO_ENUM_PLUGINS" DO_VULN_PROBES="$DO_VULN_PROBES" DO_IDOR="$DO_IDOR" \
           WORDLIST="$WORDLIST" python3 - <<<"$ENGINE" 2>/dev/null)"
    [[ -z "$out" ]] && { err "scan failed for $t"; continue; }
    if [[ ${JSON} -eq 1 ]]; then printf '%s\n' "$out"; else printf '%s' "$out" | render; fi
    printf '%s' "$out" | grep -q '"problems": *\[\]' || EXIT_CODE=1
done
exit "${EXIT_CODE}"
