#!/usr/bin/env bash
#
# webscan-auth.sh — authenticated-session web-app scanner (read-only by default)
# =============================================================================
#   The companion to webscan-heavy: assesses the surface that only appears AFTER
#   authentication, given an operator-supplied session. It verifies the session
#   is live, enumerates the authed-vs-anonymous delta, and runs auth-only
#   posture checks (session-cookie hardening, JWT, CSRF-token presence,
#   security-header regression, authed API/GraphQL) — all detection-only.
#
#   The session is attached SAME-ORIGIN ONLY and is never written to stdout/JSON.
#   Read-only by default; --login-url/--lifecycle/--authz-diff/--active add
#   gated behaviour. Only scan apps you own or are explicitly authorized to test.
# =============================================================================
#
#   Requires: python3 (stdlib only).
#
#   Quick start:
#     ./webscan-auth.sh --cookie "session=abc" https://app.example.com/account
#     ./webscan-auth.sh --bearer "$TOK" --auth-check-url https://app/api/me https://app/
#     ./webscan-auth.sh --cookie-jar cookies.txt https://app.example.com/
#     ./webscan-auth.sh --cookie "s=abc" --authz-diff --session-b "s=lowpriv" https://app/
#     ./webscan-auth.sh --cookie "s=abc" --lifecycle --logout-url https://app/logout https://app/
#     ./webscan-auth.sh --cookie "s=abc" --json https://app.example.com/account
#
set -uo pipefail

DEPTH=2
MAXPAGES=40
WORDLIST=""
DO_BRUTE=1
DO_LIFECYCLE=0        # --lifecycle : logout-invalidation + fixation (state-changing)  -> default OFF
DO_AUTHZ=0            # --authz-diff: access-control differential (varied credentials)  -> default OFF
DO_ACTIVE=0           # --active    : print the webscan-heavy injection handoff          -> default OFF
FORCE=0
COOKIE=""
HEADER=""
BEARER=""
COOKIE_JAR=""
LOGIN_URL=""
LOGIN_DATA=""
LOGOUT_URL=""
AUTH_CHECK=""
COOKIE_B=""
TIMEOUT=10
JSON=0
SCOPE=""
TARGETS=()
EXIT_CODE=0

if [[ -t 1 && "${NO_COLOR:-}" == "" ]]; then
    C_RST=$'\e[0m'; C_R=$'\e[31m'; C_Y=$'\e[33m'; C_B=$'\e[34m'
else
    C_RST=""; C_R=""; C_Y=""; C_B=""
fi
info()  { printf '%s[*]%s %s\n' "${C_B}" "${C_RST}" "$*" >&2; }
err()   { printf '%s[x]%s %s\n' "${C_R}" "${C_RST}" "$*" >&2; }
have()  { command -v "$1" >/dev/null 2>&1; }
usage() { awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --depth)        DEPTH="${2:?}"; shift 2 ;;
        --max-pages)    MAXPAGES="${2:?}"; shift 2 ;;
        -w|--wordlist)  WORDLIST="${2:?}"; shift 2 ;;
        --no-brute)     DO_BRUTE=0; shift ;;
        --cookie)       COOKIE="${2:?}"; shift 2 ;;
        --header)       HEADER="${HEADER}${2:?}"$'\n'; shift 2 ;;
        --bearer)       BEARER="${2:?}"; shift 2 ;;
        --cookie-jar)   COOKIE_JAR="${2:?}"; shift 2 ;;
        --login-url)    LOGIN_URL="${2:?}"; shift 2 ;;
        --login-data)   LOGIN_DATA="${2:?}"; shift 2 ;;
        --logout-url)   LOGOUT_URL="${2:?}"; shift 2 ;;
        --auth-check-url) AUTH_CHECK="${2:?}"; shift 2 ;;
        --session-b|--cookie-b) COOKIE_B="${2:?}"; shift 2 ;;
        --lifecycle)    DO_LIFECYCLE=1; shift ;;
        --authz-diff)   DO_AUTHZ=1; shift ;;
        --active)       DO_ACTIVE=1; shift ;;
        --force)        FORCE=1; shift ;;
        --scope)        SCOPE="${2:?}"; shift 2 ;;
        -t|--timeout)   TIMEOUT="${2:?}"; shift 2 ;;
        --json)         JSON=1; shift ;;
        -h|--help)      usage; exit 0 ;;
        -*)             err "unknown option: $1"; usage; exit 2 ;;
        *)              TARGETS+=("$1"); shift ;;
    esac
done
[[ ${#TARGETS[@]} -eq 0 ]] && { err "no target URL given"; usage; exit 2; }
[[ ${#TARGETS[@]} -gt 1 ]] && { err "one target only — single-target point tool; a host list reuses the session across origins (that, and lists, are Mimir's job)"; exit 2; }
have python3 || { err "python3 is required"; exit 2; }
if [[ -z "$COOKIE" && -z "$HEADER" && -z "$BEARER" && -z "$COOKIE_JAR" && -z "$LOGIN_URL" ]]; then
    err "no session supplied — use --cookie / --header / --bearer / --cookie-jar (or --login-url)"
    exit 2
fi

# authorized-use banner (stderr; never contains the session)
printf '%s[webscan-auth]%s authorized / lab use only — read-only unless --login-url/--lifecycle/--authz-diff/--active\n' \
    "${C_Y}" "${C_RST}" >&2

# optional scope-guard gate
scope_ok() {
    local t="$1"
    [[ -z "$SCOPE" ]] && return 0
    local sg; sg="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/engage/scope-guard.sh"
    [[ -x "$sg" ]] || { info "scope-guard not found; proceeding"; return 0; }
    bash "$sg" --scope "$SCOPE" --quiet check "$t" >/dev/null 2>&1
}

read -r -d '' ENGINE <<'PYEOF' || true
import os, re, json, base64
import urllib.request, urllib.parse, urllib.error, http.cookiejar

TARGET=os.environ["TARGET"]
DEPTH=int(os.environ.get("DEPTH","2")); MAXPAGES=int(os.environ.get("MAXPAGES","40"))
TIMEOUT=float(os.environ.get("TIMEOUT","10")); DO_BRUTE=os.environ.get("DO_BRUTE","1")=="1"
DO_LIFECYCLE=os.environ.get("DO_LIFECYCLE","0")=="1"
DO_AUTHZ=os.environ.get("DO_AUTHZ","0")=="1"
DO_ACTIVE=os.environ.get("DO_ACTIVE","0")=="1"
FORCE=os.environ.get("FORCE","0")=="1"
WORDLIST=os.environ.get("WORDLIST","")
LOGIN_URL=os.environ.get("LOGIN_URL",""); LOGIN_DATA=os.environ.get("LOGIN_DATA","")
LOGOUT_URL=os.environ.get("LOGOUT_URL",""); AUTH_CHECK=os.environ.get("AUTH_CHECK","")
COOKIE_B=os.environ.get("COOKIE_B","")
UA="arsenal-webscan-auth/1.0"

if not re.match(r"^https?://", TARGET): TARGET="https://"+TARGET
base=urllib.parse.urlparse(TARGET); origin=base.scheme+"://"+base.netloc

# ---- session provisioning (NEVER printed; label only) ----
SESS={}; src=[]
if os.environ.get("COOKIE"): SESS["Cookie"]=os.environ["COOKIE"]; src.append("cookie")
if os.environ.get("BEARER"): SESS["Authorization"]="Bearer "+os.environ["BEARER"]; src.append("bearer")
for _h in os.environ.get("HEADER","").split("\n"):
    if ":" in _h:
        _k,_v=_h.split(":",1); SESS[_k.strip()]=_v.strip(); src.append("header")
if os.environ.get("COOKIE_JAR"):
    try:
        cj=http.cookiejar.MozillaCookieJar()
        cj.load(os.environ["COOKIE_JAR"], ignore_discard=True, ignore_expires=True)
        rq=urllib.request.Request(origin+"/"); cj.add_cookie_header(rq)   # origin-scoped only
        ch=rq.get_header("Cookie")
        if ch: SESS["Cookie"]=(SESS.get("Cookie","")+"; "+ch).strip("; ") if SESS.get("Cookie") else ch
        src.append("cookie-jar")
    except Exception: pass
SESS_B={"Cookie":COOKIE_B} if COOKIE_B else None
session_source="+".join(sorted(set(src))) or "none"

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
_NOFOLLOW=urllib.request.build_opener(_NoRedirect)

def same_origin(u):
    p=urllib.parse.urlparse(u)
    # full web origin = scheme + host:port. An http hop on an https target is a
    # DIFFERENT origin, and attaching the session there would also put it on the
    # wire in cleartext — so the scheme MUST match, not merely be http(s).
    return p.scheme==base.scheme and p.netloc.lower()==base.netloc.lower()

# paths the authenticated crawl/discovery must NEVER fetch with the session: a
# logout (self-invalidation) or a GET-triggered mutation would change state.
DANGER_RE=re.compile(r"log[-_]?o(?:ut|ff)|sign[-_]?o(?:ut|ff)|end[-_]?session|/(?:delete|destroy|remove|disable|deactivate|revoke|reset|drop|purge|close|cancel|archive)(?:\b|/|$)|[?&]action=(?:delete|disable|remove|revoke|logout)", re.I)

def fetch(url, sess=None, method="GET", data=None, ctype=None, redirect=True):
    # Redirects are followed MANUALLY so the same-origin session decision is
    # re-made at every hop: urllib's built-in follower re-sends the original
    # headers (Cookie/Authorization) even across origins, which would leak the
    # session. Here a hop that leaves the origin simply gets no session.
    hops=0
    while True:
        try:
            h={"User-Agent":UA}
            if sess and same_origin(url): h.update(sess)   # SAME-ORIGIN-ONLY session attachment
            if ctype: h["Content-Type"]=ctype
            req=urllib.request.Request(url, method=method, headers=h, data=data)
            with _NOFOLLOW.open(req, timeout=TIMEOUT) as r:
                sc=r.headers.get_all("Set-Cookie") or []
                if redirect and r.status in (301,302,303,307,308) and hops<5:
                    loc=r.headers.get("Location")
                    if loc:
                        url=urllib.parse.urljoin(url, loc); hops+=1
                        if r.status in (301,302,303) and method!="GET": method="GET"; data=None; ctype=None
                        continue
                body=r.read(1000000).decode("utf-8","replace")
                return r.status, {k.lower():v for k,v in r.headers.items()}, body, url, sc
        except urllib.error.HTTPError as e:
            try: body=e.read(100000).decode("utf-8","replace")
            except Exception: body=""
            hh=e.headers
            return e.code, {k.lower():v for k,v in (hh or {}).items()}, body, url, ((hh.get_all("Set-Cookie") if hh else []) or [])
        except Exception:
            return 0, {}, "", url, []

# a login page is identified by an actual password field — a bare "sign in"
# link in a nav bar is NOT a login page (matching that text produced authed_only
# false positives on ordinary public pages).
PWD_FORM=re.compile(r"""type=["']?password|name=["']?(?:password|passwd|pwd)\b""", re.I)
def is_authed(st, body): return st==200 and not PWD_FORM.search(body or "")
def looks_login(st, H, body):
    loc=H.get("location","")
    if st in (301,302,303,307,308) and re.search(r"login|signin|sign-in|auth|sso", loc, re.I): return True
    if st in (401,403): return True
    if st==200 and PWD_FORM.search(body or ""): return True
    return False
def similar(a, b):
    la, lb = len(a or ""), len(b or "")
    return abs(la-lb) <= max(64, int(0.1*max(la, lb, 1)))

problems=[]
# ---- optional automated form-login (only if --login-url given) ----
logged_in=False; login_setcookies=[]; fixation=None
if LOGIN_URL and LOGIN_DATA and not same_origin(LOGIN_URL):
    problems.append("note: --login-url is cross-origin to the target; auto-login skipped so the login origin's cookie is not forwarded to the target (supply the target session directly; cross-origin SSO is out of scope)")
elif LOGIN_URL and LOGIN_DATA:
    pre=SESS.get("Cookie","")
    lst,lH,lb,_,lsc=fetch(LOGIN_URL, sess=(SESS or None), method="POST",
                          data=LOGIN_DATA.encode(), ctype="application/x-www-form-urlencoded", redirect=False)
    login_setcookies=lsc
    newc=[c.split("=",1)[0].strip()+"="+c.split("=",1)[1].split(";",1)[0].strip() for c in lsc if "=" in c]
    if newc:
        SESS["Cookie"]=(SESS.get("Cookie","")+"; " if SESS.get("Cookie") else "")+"; ".join(newc)
        logged_in=True; "login" in src or src.append("login")
        if pre and pre.split(";")[0].strip()==SESS["Cookie"].split(";")[0].strip():
            fixation="session id not rotated after login (fixation indicator, CWE-384)"
            if DO_LIFECYCLE: problems.append(fixation)   # lifecycle-category finding
    session_source="+".join(sorted(set(src))) or "none"

# ---- live-session verification gate ----
probe = AUTH_CHECK or TARGET
a_st,a_H,a_body,_,_ = fetch(probe, sess=SESS, redirect=False)
n_st,n_H,n_body,_,_ = fetch(probe, sess=None, redirect=False)
session_valid = is_authed(a_st,a_body) and looks_login(n_st,n_H,n_body)

if not session_valid and not FORCE:
    out={"tool":"webscan-auth","host":base.netloc,"url":TARGET,"session_source":session_source,
         "session_valid":False,"forced":False,"authenticated":False,
         "problems":["supplied session is not live against %s (authed=%s anon=%s) — re-check the session or pass --force"%(probe,a_st,n_st)]}
    print(json.dumps(out)); raise SystemExit(0)

# ---- authed same-origin crawl (bounded) ----
AUTHWORDS=["account","profile","settings","dashboard","admin","api","api/v1","api/me","billing",
           "user","users","me","notifications","orders","messages","config","upload"]
forms=[]
def collect_forms(url, body):
    for attrs, inner in re.findall(r"<form\b([^>]*)>(.*?)</form>", body, re.I|re.S):
        act=re.search(r"""action=["']([^"']*)""", attrs, re.I); meth=re.search(r"""method=["']?(\w+)""", attrs, re.I)
        has_token=bool(re.search(r"""name=["']?[^"'>]*(?:csrf|xsrf|_token|authenticity_token|__requestverificationtoken)""", inner, re.I))
        forms.append({"action":urllib.parse.urljoin(url, act.group(1) if act else url),
                      "method":(meth.group(1).upper() if meth else "GET"), "has_token":has_token})

seen=set([TARGET]); queue=[(TARGET,0)]; pages=[]; n=0
while queue and n<MAXPAGES:
    url,d=queue.pop(0)
    st,hd,body,_,_=fetch(url, sess=SESS)
    if st==0: continue
    n+=1; pages.append({"url":url,"status":st})
    if d<DEPTH and "text/html" in hd.get("content-type",""):
        collect_forms(url, body)
        for link in re.findall(r"""(?:href|src|action)=["']([^"'#]+)""", body, re.I):
            ab=urllib.parse.urljoin(url, link)
            if DANGER_RE.search(ab): continue   # never self-logout or trigger a GET-mutation
            if same_origin(ab) and ab not in seen and len(seen)<MAXPAGES*3:
                seen.add(ab); queue.append((ab, d+1))
# content discovery (authed), bounded
discovered=[]
if DO_BRUTE:
    words=AUTHWORDS
    if WORDLIST and os.path.exists(WORDLIST):
        words=[w.strip() for w in open(WORDLIST,encoding="utf-8",errors="replace") if w.strip() and not w.startswith("#")]
    words=words[:500]   # hard cap: a point tool, not an unbounded authenticated brute (that is Mimir's lane)
    bogus_st,_,_,_,_=fetch(origin+"/arsenal_nonexistent_9f3a2b", sess=SESS)
    if bogus_st not in (200,206):
        for w in words:
            if DANGER_RE.search("/"+w): continue   # never brute a logout/mutation path with the session
            code,_,_,_,_=fetch(origin+"/"+w, sess=SESS)
            if code in (200,401,403): discovered.append({"path":"/"+w,"code":code})

# ---- authed-vs-anon delta: which URLs are gated by auth ----
SENSITIVE=re.compile(r"account|admin|settings|billing|dashboard|profile|user|order|invoice|internal|secret|private|manage|api", re.I)
cands=[p["url"] for p in pages if p["status"]==200]
for dd in discovered:
    if dd["code"]==200: cands.append(origin+dd["path"])
cands=[u for u in dict.fromkeys(cands) if not DANGER_RE.search(u)][:40]
authed_only=[]
missing_auth=[]
for u in cands:
    ast,aH,ab,_,_=fetch(u, sess=SESS, redirect=False)
    nst,nH,nb,_,_=fetch(u, sess=None, redirect=False)
    if is_authed(ast,ab) and looks_login(nst,nH,nb):
        authed_only.append(u)
    elif is_authed(ast,ab) and is_authed(nst,nb) and similar(ab,nb) and SENSITIVE.search(u):
        missing_auth.append(u)   # sensitive-looking endpoint also served to anon (candidate only)
if authed_only: problems.append("authenticated-only surface: %d url(s) require the session (e.g. %s)"%(len(authed_only), ", ".join(authed_only[:3])))

# ---- authed seed posture (headers + cache) vs anonymous ----
s_st,s_H,s_body,_,s_sc = fetch(TARGET, sess=SESS)
u_st,u_H,_,_,_        = fetch(TARGET, sess=None)
SECH=["strict-transport-security","content-security-policy","x-content-type-options",
      "x-frame-options","referrer-policy","permissions-policy"]
def missing(H):
    out=[]
    for h in SECH:
        if h in H: continue
        if h=="x-frame-options" and "frame-ancestors" in H.get("content-security-policy",""): continue
        if h=="strict-transport-security" and base.scheme!="https": continue
        out.append(h)
    return out
missing_authed=missing(s_H)
regress=[h for h in SECH if h in u_H and h not in s_H]
if missing_authed: problems.append("authenticated responses missing security headers: "+", ".join(missing_authed))
if regress: problems.append("security-header regression (present anonymously, gone when authenticated): "+", ".join(regress))
cc=s_H.get("cache-control","").lower()
cacheable_sensitive = s_st==200 and "no-store" not in cc and "private" not in cc
if cacheable_sensitive: problems.append("authenticated response is cacheable (no Cache-Control: no-store/private; CWE-525)")

# ---- session-cookie hardening (Set-Cookie on authed / login responses) ----
cookie_findings=[]
for sc in (s_sc + login_setcookies):
    if "=" not in sc: continue
    name=sc.split("=",1)[0].strip(); low=sc.lower(); iss=[]
    if "httponly" not in low: iss.append("no HttpOnly")
    if base.scheme=="https" and "secure" not in low: iss.append("no Secure")
    if "samesite" not in low: iss.append("no SameSite")
    elif "samesite=none" in low and "secure" not in low: iss.append("SameSite=None without Secure")
    if re.search(r"sess|auth|token|sid|jwt", name, re.I) and not name.startswith(("__Host-","__Secure-")):
        iss.append("no __Host-/__Secure- prefix")
    if iss: cookie_findings.append({"cookie":name,"issues":iss})
if cookie_findings:
    problems.append("session-cookie hardening: "+"; ".join("%s(%s)"%(c["cookie"],", ".join(c["issues"])) for c in cookie_findings))

# ---- JWT inspection of the SUPPLIED token/cookie (decode only, never verify/crack/print) ----
jwt_findings=[]
def jwt_parts(tok):
    p=tok.split(".")
    if len(p)<2 or not p[0].startswith("eyJ"): return None
    try:
        dec=lambda s: json.loads(base64.urlsafe_b64decode(s+"="*(-len(s)%4)))
        return dec(p[0]), dec(p[1])
    except Exception: return None
cand_tokens=[]
if os.environ.get("BEARER"): cand_tokens.append(os.environ["BEARER"])
for kv in os.environ.get("COOKIE","").split(";"):
    if "=" in kv:
        v=kv.split("=",1)[1].strip()
        if v.startswith("eyJ"): cand_tokens.append(v)
for tok in cand_tokens:
    pr=jwt_parts(tok)
    if not pr: continue
    hdr,pl=pr; iss=[]; alg=str(hdr.get("alg","")).lower()
    if alg=="none": iss.append("alg:none (signature bypass, CWE-347)")
    if "exp" not in pl: iss.append("no exp claim")
    # NOTE: HS* algorithms and role/scope claims are NORMAL and are deliberately
    # NOT reported — flagging them produced false positives on valid tokens.
    if iss: jwt_findings.append({"issues":iss})
if jwt_findings: problems.append("session-token (JWT) weaknesses: "+"; ".join("; ".join(j["issues"]) for j in jwt_findings))

# ---- CSRF-token presence on state-changing authed forms (observe, never submit) ----
csrf_findings=[]
for fm in forms:
    if fm["method"] in ("POST","PUT","PATCH","DELETE") and not fm["has_token"]:
        csrf_findings.append(fm["action"])
csrf_findings=list(dict.fromkeys(csrf_findings))
if csrf_findings:
    problems.append("state-changing form(s) without an anti-CSRF token: "+", ".join(csrf_findings[:5]))

# ---- authenticated API / GraphQL enumeration ----
graphql=[]; swagger=[]
for gp in ("/graphql","/api/graphql","/v1/graphql","/graphql/console"):
    code,_,_,_,_=fetch(origin+gp, sess=SESS)
    if code in (200,400,405):
        q=json.dumps({"query":"{__schema{queryType{name}}}"}).encode()
        sc2,_,sb,_,_=fetch(origin+gp, sess=SESS, method="POST", data=q, ctype="application/json")
        if sc2==200 and ("__schema" in sb or "queryType" in sb):
            graphql.append(gp); break   # one introspection READ is enough to confirm
for sp in ("/swagger.json","/openapi.json","/v3/api-docs","/api-docs"):
    code,_,sb,_,_=fetch(origin+sp, sess=SESS)
    if code==200 and re.search(r'"swagger"|"openapi"', sb, re.I): swagger.append(sp)
if graphql: problems.append("authenticated GraphQL introspection enabled at: "+", ".join(graphql))
if swagger: problems.append("authenticated API spec exposed at: "+", ".join(swagger))

# ---- GATED: session lifecycle (logout invalidation + fixation already above) ----
lifecycle={}
if DO_LIFECYCLE:
    if fixation: lifecycle["fixation"]=fixation
    if LOGOUT_URL:
        fetch(LOGOUT_URL, sess=SESS)                 # state-changing (gated)
        rst,rH,rb,_,_=fetch(probe, sess=SESS, redirect=False)
        if is_authed(rst,rb):
            lifecycle["logout"]="session still valid after logout (not invalidated server-side, CWE-613)"
            problems.append("session not invalidated server-side after logout (CWE-613)")
        else:
            lifecycle["logout"]="ok (invalidated after logout)"

# ---- GATED: access-control differential (varied / absent credentials) ----
authz_indicators=[]
if DO_AUTHZ:
    for u in missing_auth[:30]:
        authz_indicators.append({"url":u,"type":"CANDIDATE: sensitive-looking endpoint served WITHOUT a session (possible missing authn / broken access control, CWE-306/285 — verify manually)"})
    if SESS_B:
        for u in authed_only[:30]:
            bst,bH,bb,_,_=fetch(u, sess=SESS_B, redirect=False)
            ast,aH,ab,_,_=fetch(u, sess=SESS, redirect=False)
            if is_authed(bst,bb) and is_authed(ast,ab) and similar(ab,bb):
                authz_indicators.append({"url":u,"type":"second session reaches an authed-only url (horizontal/vertical access-control indicator, CWE-639)"})
    for a in authz_indicators: problems.append("access-control indicator: "+a["type"]+" @ "+a["url"])

# ---- GATED: injection handoff (printed template only; never auto-run, never leaks the session) ----
handoff=""
if DO_ACTIVE:
    handoff="arsenal webscan-heavy --active --cookie '<your session>' "+TARGET
    problems.append("injection indicators available via webscan-heavy: "+handoff)

out={"tool":"webscan-auth","host":base.netloc,"url":TARGET,"session_source":session_source,
     "session_valid":bool(session_valid or FORCE),"forced":bool(FORCE),"authenticated":bool(session_valid),
     "logged_in":logged_in,"pages_crawled":n,"forms":len(forms),
     "authed_only_urls":authed_only,"discovered":discovered,
     "cookie_findings":cookie_findings,"jwt_findings":jwt_findings,"csrf_findings":csrf_findings,
     "missing_security_headers":missing_authed,"header_regressions":regress,"cacheable_sensitive":cacheable_sensitive,
     "graphql":graphql,"swagger":swagger,
     "lifecycle":lifecycle,"authz_indicators":authz_indicators,"handoff":handoff,
     "problems":problems}
print(json.dumps(out))
PYEOF

render() { python3 -c '
import sys,json
o=json.loads(sys.stdin.read())
def f(k,v): print("    %-22s %s"%(k,v))
print("\n== %s =="%o["url"])
f("Session source",o.get("session_source"))
f("Session live",o.get("session_valid"))
if o.get("logged_in"): f("Auto-login",True)
f("Pages crawled",o.get("pages_crawled")); f("Forms",o.get("forms"))
if o.get("authed_only_urls"): f("Authed-only urls",len(o["authed_only_urls"]))
if o.get("graphql"): f("GraphQL",", ".join(o["graphql"]))
probs=o.get("problems",[])
if not probs: print("[+] no authenticated-surface issues detected")
else:
    for p in probs: print("[!] "+p)
'; }

for t in "${TARGETS[@]}"; do
    if ! scope_ok "$t"; then err "out of scope (per $SCOPE): $t — skipping"; EXIT_CODE=2; continue; fi
    [[ ${JSON} -eq 0 ]] && info "webscan-auth — ${t} (depth ${DEPTH}, max ${MAXPAGES}, authz-diff=${DO_AUTHZ}, lifecycle=${DO_LIFECYCLE})"
    out="$(TARGET="$t" DEPTH="$DEPTH" MAXPAGES="$MAXPAGES" TIMEOUT="$TIMEOUT" DO_BRUTE="$DO_BRUTE" \
           DO_LIFECYCLE="$DO_LIFECYCLE" DO_AUTHZ="$DO_AUTHZ" DO_ACTIVE="$DO_ACTIVE" FORCE="$FORCE" \
           COOKIE="$COOKIE" HEADER="$HEADER" BEARER="$BEARER" COOKIE_JAR="$COOKIE_JAR" \
           LOGIN_URL="$LOGIN_URL" LOGIN_DATA="$LOGIN_DATA" LOGOUT_URL="$LOGOUT_URL" \
           AUTH_CHECK="$AUTH_CHECK" COOKIE_B="$COOKIE_B" WORDLIST="$WORDLIST" \
           python3 -c "$ENGINE" 2>/dev/null)"
    [[ -z "$out" ]] && { err "scan failed for $t"; EXIT_CODE=1; continue; }
    if [[ ${JSON} -eq 1 ]]; then printf '%s\n' "$out"; else printf '%s' "$out" | render; fi
    if printf '%s' "$out" | grep -qE '"session_valid": *false' && printf '%s' "$out" | grep -qE '"forced": *false'; then
        EXIT_CODE=2
    elif ! printf '%s' "$out" | grep -qE '"problems": *\[\]'; then
        EXIT_CODE=1
    fi
done
exit "${EXIT_CODE}"
