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
set -uo pipefail

DEPTH=2
MAXPAGES=60
WORDLIST=""
DO_BRUTE=1
DO_ACTIVE=0
DO_DOM=1
DO_NUCLEI=0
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
# authenticated scanning: a session Cookie and/or extra headers sent on every request
EXTRA_HEADERS={}
if os.environ.get("COOKIE"): EXTRA_HEADERS["Cookie"]=os.environ["COOKIE"]
for _h in os.environ.get("HEADER","").split("\n"):
    if ":" in _h: _k,_v=_h.split(":",1); EXTRA_HEADERS[_k.strip()]=_v.strip()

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

def fetch(url, method="GET", data=None, ctype=None):
    try:
        h=dict(EXTRA_HEADERS); h["User-Agent"]=UA
        if ctype: h["Content-Type"]=ctype
        req=urllib.request.Request(url, method=method, headers=h, data=data)
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            body=r.read(1500000).decode("utf-8","replace")
            return r.status, dict(r.headers), body, r.geturl()
    except urllib.error.HTTPError as e:
        try: body=e.read(200000).decode("utf-8","replace")
        except Exception: body=""
        return e.code, dict(e.headers or {}), body, url
    except Exception:
        return 0, {}, "", url

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None   # don't follow — we want the 3xx Location
_NOFOLLOW=urllib.request.build_opener(_NoRedirect)
def location_of(url):   # returns the Location header of a single (unfollowed) request
    try:
        h=dict(EXTRA_HEADERS); h["User-Agent"]=UA
        r=_NOFOLLOW.open(urllib.request.Request(url, headers=h), timeout=TIMEOUT)
        return r.headers.get("Location","") or ""
    except urllib.error.HTTPError as e:
        return (e.headers.get("Location","") if e.headers else "") or ""
    except Exception:
        return ""

def same_origin(u):
    p=urllib.parse.urlparse(u); return (p.scheme in ("http","https")) and p.netloc==base.netloc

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
            if path and same_origin(u) and u not in seen: seen.add(u); queue.append((u,1))
while queue and n<MAXPAGES:
    url,d=queue.pop(0)
    st,hd,body,final=fetch(url)
    if st==0: continue
    n+=1; pages.append({"url":url,"status":st})
    scan_secrets(body, url)
    scan_dirlist(body, url); scan_debug(body, url)
    if "html" in hd.get("Content-Type",""):
        scan_comments(body, url); scan_dom(body, url); scan_sourcemap(body, url); detect_js_lib(body, url)
    if d<DEPTH and "text/html" in hd.get("Content-Type",""):
        for link in extract(url, body):
            if same_origin(link) and link not in seen and len(seen)<MAXPAGES*3:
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

# ---- safe, opt-in injection INDICATORS (benign markers only) ----
xss=[]; sqli=[]; ssti=[]; redir=[]; lfi=[]
if DO_ACTIVE:
    targets=list(endpoints)[:40]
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

# ---- nuclei integration (opt-in, when the binary is present) ----
nuclei_hits=[]
if DO_NUCLEI and shutil.which("nuclei"):
    try:
        pr=subprocess.run(["nuclei","-u",TARGET,"-silent","-jsonl","-duc","-timeout","10","-rl","50"],
                          capture_output=True, text=True, timeout=300)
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
     "lfi_indicators":lfi,"redirect_indicators":redir,"nuclei":nuclei_hits,"problems":problems}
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
probs=o.get("problems",[])
if not probs: print("[+] no issues detected")
else:
    for p in probs: print("[!] "+p)
'; }

for t in "${TARGETS[@]}"; do
    if ! scope_ok "$t"; then err "out of scope (per $SCOPE): $t — skipping"; EXIT_CODE=2; continue; fi
    out="$(TARGET="$t" DEPTH="$DEPTH" MAXPAGES="$MAXPAGES" TIMEOUT="$TIMEOUT" DO_BRUTE="$DO_BRUTE" \
           DO_ACTIVE="$DO_ACTIVE" DO_DOM="$DO_DOM" DO_NUCLEI="$DO_NUCLEI" COOKIE="$COOKIE" HEADER="$HEADER" \
           WORDLIST="$WORDLIST" python3 -c "$ENGINE" 2>/dev/null)"
    [[ -z "$out" ]] && { err "scan failed for $t"; continue; }
    if [[ ${JSON} -eq 1 ]]; then printf '%s\n' "$out"; else printf '%s' "$out" | render; fi
    printf '%s' "$out" | grep -q '"problems": *\[\]' || EXIT_CODE=1
done
exit "${EXIT_CODE}"
