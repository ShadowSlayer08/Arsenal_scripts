#!/usr/bin/env bash
#
# run.sh — Arsenal functional + safety test harness (offline, no external targets)
# =============================================================================
#   Spins up a local deliberately-weak app (tests/testapp.py on 127.0.0.1) and
#   asserts: the shared --json contract, the scanners' detections, the severity
#   model, report/graph output, SARIF validity, and — the point of the thing —
#   a SAFETY-REGRESSION GATE proving intrusive checks stay behind opt-in flags.
#   Everything runs offline against localhost; nothing touches a real target.
#
#   Requires: python3 (and curl for readiness). Exit 0 = all pass, 1 = failures.
# =============================================================================
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)"
PORT="${ARSENAL_TEST_PORT:-8771}"
BASEURL="http://127.0.0.1:${PORT}"
PASS=0; FAIL=0

if [[ -t 1 ]]; then G=$'\e[32m'; R=$'\e[31m'; Z=$'\e[0m'; else G=""; R=""; Z=""; fi
pass() { PASS=$((PASS+1)); printf '  %s✓%s %s\n' "$G" "$Z" "$1"; }
fail() { FAIL=$((FAIL+1)); printf '  %s✗ %s%s\n' "$R" "$1" "$Z"; }
sect() { printf '\n== %s ==\n' "$1"; }

# assert the piped stdin is valid JSON (one object per line); extra arg = jq-ish python check
assert_json() { local d="$1"; shift; local data; data="$(cat)"; DATA="$data" python3 - "$d" "$@" <<'PY'
import json,sys,os
d=sys.argv[1]; checks=sys.argv[2:]
data=os.environ.get("DATA","").strip()
objs=[]
try:                                   # a single (possibly pretty-printed) JSON doc, e.g. SARIF
    whole=json.loads(data); objs=whole if isinstance(whole,list) else [whole]
except Exception:                      # else JSONL: one object per line
    for ln in data.splitlines():
        ln=ln.strip()
        if not ln: continue
        try: objs.append(json.loads(ln))
        except Exception as e: print("FAIL\t%s\tinvalid JSON: %s"%(d,e)); sys.exit(1)
if not objs: print("FAIL\t%s\tno JSON"%d); sys.exit(1)
# checks like  problems>=1  tool==webscan-lite  field:graphql
blob=json.dumps(objs)
for c in checks:
    if ">=" in c:
        k,v=c.split(">="); got=sum(len(o.get(k.strip(),[])) for o in objs)
        if got < int(v): print("FAIL\t%s\t%s got %d"%(d,c,got)); sys.exit(1)
    elif "==" in c:
        k,v=c.split("==");
        if not any(str(o.get(k.strip()))==v for o in objs): print("FAIL\t%s\t%s"%(d,c)); sys.exit(1)
    elif c.startswith("has:"):
        if c[4:] not in blob: print("FAIL\t%s\tmissing %s"%(d,c[4:])); sys.exit(1)
print("OK")
PY
}
check() { if [[ "$1" == OK ]]; then pass "$2"; else fail "${3:-$2}: ${1#FAIL	}"; fi; }

# ---- start the local test app ----------------------------------------------
python3 "$ROOT/tests/testapp.py" "$PORT" >/dev/null 2>&1 &
APP=$!
trap 'kill "$APP" 2>/dev/null' EXIT
for _ in $(seq 1 30); do
    curl -s -o /dev/null "$BASEURL/" 2>/dev/null && break
    python3 -c "import urllib.request,sys;urllib.request.urlopen('$BASEURL/',timeout=1)" 2>/dev/null && break
    sleep 0.3
done

# ---- 1. dispatcher + --help for every tool ---------------------------------
sect "help / dispatcher"
for t in ssl ssh dns http smb ldap kerberos smtp snmp ftp db webscan-lite webscan-heavy webscan-auth cve vulndb scope report graph; do
    if bash "$ROOT/bin/arsenal" help "$t" >/dev/null 2>&1; then pass "arsenal help $t"; else fail "arsenal help $t"; fi
done

# ---- 2. offline functional scans against the local app ---------------------
sect "functional (localhost app)"
r="$(bash "$ROOT/http/http-audit.sh" --json --no-probe --no-cors "$BASEURL/" 2>/dev/null)"
check "$(printf '%s' "$r" | assert_json 'http-audit' 'tool==http-audit' 'problems>=1')" "http-audit --json contract + findings"
r="$(bash "$ROOT/appsec/webscan-lite.sh" --json "$BASEURL/" 2>/dev/null)"
check "$(printf '%s' "$r" | assert_json 'webscan-lite' 'tool==webscan-lite' 'problems>=3')" "webscan-lite finds weaknesses"
r="$(bash "$ROOT/appsec/webscan-heavy.sh" --active --json "$BASEURL/" 2>/dev/null)"
check "$(printf '%s' "$r" | assert_json 'webscan-heavy' 'tool==webscan-heavy' 'has:graphql' 'has:ssti_indicators' 'xss_indicators>=1' 'secrets>=1')" "webscan-heavy crawl + indicators + secrets"
r="$(bash "$ROOT/appsec/webscan-auth.sh" --cookie "session=valid" --json "$BASEURL/account" 2>/dev/null)"
check "$(printf '%s' "$r" | assert_json 'webscan-auth' 'tool==webscan-auth' 'session_valid==True' 'authed_only_urls>=1' 'problems>=3')" "webscan-auth: live session + authed-surface delta + posture"

# ---- 3. severity model -----------------------------------------------------
sect "severity model"
declare -A EXP=( ["redis: NO AUTHENTICATION"]=critical ["certificate EXPIRED 40 days"]=high ["missing HSTS"]=medium ["missing Referrer-Policy"]=low )
for k in "${!EXP[@]}"; do
    got="$(python3 "$ROOT/lib/severity.py" "$k" | cut -f1)"
    [[ "$got" == "${EXP[$k]}" ]] && pass "severity '$k' -> $got" || fail "severity '$k' -> $got (want ${EXP[$k]})"
done

# ---- 4. report.sh (summary / SARIF / sort) ---------------------------------
sect "report.sh"
SAMPLE='{"tool":"ssl-audit","host":"h","port":"443","problems":["certificate EXPIRED 40 days ago","missing HSTS"]}'
printf '%s\n' "$SAMPLE" | bash "$ROOT/lib/report.sh" --format md 2>/dev/null | grep -q "Executive summary" && pass "report md: exec summary" || fail "report md: exec summary"
check "$(printf '%s\n' "$SAMPLE" | bash "$ROOT/lib/report.sh" --format sarif 2>/dev/null | assert_json 'sarif' 'has:2.1.0')" "report sarif: valid SARIF"

# ---- 5. graph exporter -----------------------------------------------------
sect "graph"
GOUT="$(mktemp -d)"; printf '%s\n' "$SAMPLE" | bash "$ROOT/graph/graph-build.sh" --out "$GOUT" >/dev/null 2>&1
python3 - "$GOUT/graph.json" <<'PY' && pass "graph: 0 dangling edges + findings" || fail "graph: structure"
import json,sys
g=json.load(open(sys.argv[1]));ids={n["id"] for n in g["nodes"]}
d=[e for e in g["edges"] if e["source"] not in ids or e["target"] not in ids]
f=[n for n in g["nodes"] if n["type"]=="Finding"]
sys.exit(0 if (not d and f) else 1)
PY
rm -rf "$GOUT"

# ---- 6. SAFETY-REGRESSION GATE (intrusive checks must stay opt-in) ----------
sect "safety gate (intrusive checks gated)"
gate() { if grep -qE "$2" "$ROOT/$1"; then pass "$3"; else fail "$3 (gate missing in $1)"; fi; }
ungated() { if grep -qE "$2" "$ROOT/$1"; then fail "$3 (UNGATED in $1)"; else pass "$3"; fi; }
gate "snmp/snmp-audit.sh" 'GUESS=0' "snmp community guessing defaults OFF"
gate "snmp/snmp-audit.sh" '\[\[ \$\{GUESS\} -eq 1 \]\]' "snmp-brute behind --guess"
gate "smtp/mail-audit.sh" '\[\[ \$\{DO_RELAY\} -eq 1 \]\].*scripts=|DO_RELAY} -eq 1 \]\] &&' "smtp open-relay honors --no-relay-test"
gate "ldap/ldap-audit.sh" 'DO_SIGNING=0' "ldap signing-bind defaults OFF"
gate "ldap/ldap-audit.sh" '^DO_BIND=0' "ldap authenticated bind defaults OFF"
gate "ldap/ldap-audit.sh" '\[\[ \$\{DO_BIND\} -eq 1 \]\]' "ldap credentialed-bind body guarded by the gate"
gate "ldap/ldap-audit.sh" 'LDAP_BIND_PW="\$BIND_PW"' "ldap bind password reaches the child via env, never argv"
gate "ldap/ldap-audit.sh" 'tls_established' "ldap simple bind sends a real password only over TLS"
gate "ldap/ldap-audit.sh" 'connect_authed_tls' "ldap authed bind uses a dedicated cert-verifying TLS path"
gate "ldap/ldap-audit.sh" 'SSLCertVerificationError' "ldap authed bind refuses on TLS cert-verification failure"
gate "ldap/ldap-audit.sh" '"laps_readable"' "ldap LAPS exposure is reported as a count, not the plaintext"
ungated "ldap/ldap-audit.sh" 'authbind[^\n]*BIND_PW' "ldap bind password never on the python child argv"
ungated "ldap/ldap-audit.sh" 'ldapsearch[^\n]* -[wWy] ' "ldap GSSAPI never passes a password/authfile to ldapsearch"
# offline: pin the extensibleMatch (UAC bit-test) filter tags so a silent regression to the
# wrong ASN.1 encoding (e.g. equalityMatch [3]) is caught without a live DC
LTMP="$(mktemp -d)"
awk "/read -r -d '' LDAP_PY <<'PYEOF'/{f=1;next} f&&/^PYEOF\$/{f=0} f" "$ROOT/ldap/ldap-audit.sh" > "$LTMP/engine.py" 2>/dev/null
if python3 -I - "$LTMP/engine.py" <<'PY'
import sys
path=sys.argv[1]
g={}
src=open(path).read()
sys.argv=['engine']                        # make main() IndexError-and-abort, not run a probe
try: exec(src, g)
except SystemExit: pass
b=g["band"]("userAccountControl",0x80000)
ok=(b[0]==0xA9 and b[2]==0x81 and b"1.2.840.113556.1.4.803" in b
    and b"userAccountControl" in b and b"524288" in b
    and b"\x82" in b and b"\x83" in b)
sys.exit(0 if ok else 1)
PY
then pass "ldap band() extensibleMatch uses [9]/[1]/[2]/[3] tags (not equalityMatch)"; else fail "ldap band() UAC-bit filter encoding regressed"; fi
rm -rf "$LTMP"
if bash "$ROOT/ldap/ldap-audit.sh" --bind-dn 'CN=x,DC=y' --bind-pw 'p' 192.0.2.1 192.0.2.2 >/dev/null 2>&1; then
    fail "ldap credentialed bind single-target guard (accepted 2 hosts)"
else
    rc=$?; [[ $rc -eq 2 ]] && pass "ldap credentialed bind refuses >1 target (exit 2)" || fail "ldap multi-target bind exit $rc (want 2)"
fi
ungated "db/db-audit.sh" 'mysql\|mariadb\) base="mysql-info,mysql-empty-password' "db blank-password login NOT in default set"
gate "db/db-audit.sh" 'ALLOW_DESTRUCTIVE -eq 1' "db writes behind --unsafe"
# Phase 3: breadth engines + authenticated read-only layer (both default OFF)
gate "db/db-audit.sh" '^BREADTH=0' "db breadth engines default OFF (--breadth)"
gate "db/db-audit.sh" 'BREADTH[^\n]*-ne 1|-ne 1[^\n]*BREADTH' "db refuses a breadth engine unless --breadth (real guard, before I/O)"
gate "db/db-audit.sh" '^CREDS_USER=""' "db authenticated login default OFF (no --user)"
gate "db/db-audit.sh" 'CREDS_PASS="\$CREDS_PASS"' "db credentials reach the engine via env, never argv"
gate "db/db-audit.sh" 'CREDS_USER and CREDS_PASS' "db authed read-only queries guarded behind supplied creds"
gate "db/db-audit.sh" 'creds_source' "db --json emits a creds_source label only (never the password)"
gate "db/db-audit.sh" 'single-target only with' "db refuses >1 target under --user/--breadth"
ungated "db/db-audit.sh" 'script-args[^\n]*CREDS_PASS' "db never passes the password to nmap --script-args"
ungated "db/db-audit.sh" '(sqlplus|psql|mysql|sqlcmd|redis-cli|cqlsh|mongosh)[^\n]*CREDS_PASS' "db never puts the password on a native client's argv"
ungated "db/db-audit.sh" 'export[[:space:]]+CREDS_PASS' "db never exports the password broadly into the environment"
ungated "db/db-audit.sh" '(echo|printf)[^\n]*CREDS_PASS' "db never echoes/prints the password"
# runtime: a sentinel password must appear in NEITHER stdout NOR stderr (closed port)
SENT="S3NT1NEL_db_$$"
dbout="$(DBAUDIT_PASS="$SENT" bash "$ROOT/db/db-audit.sh" --json --no-nmap -t 2 --user probe redis://127.0.0.1:1 2>&1 || true)"
if printf '%s' "$dbout" | grep -q "$SENT"; then fail "db sentinel password leaked into output"; else pass "db --user: sentinel password absent from stdout+stderr"; fi
# breadth engine refused without --breadth (fails closed). Capture first: the gated run
# exits 1, and a `… | grep` pipeline would inherit that exit under pipefail.
ogate="$(bash "$ROOT/db/db-audit.sh" --json --no-nmap -t 2 --type oracle 127.0.0.1:1521 2>/dev/null || true)"
if printf '%s' "$ogate" | grep -q 'gated breadth engine'; then
    pass "db refuses the oracle breadth engine without --breadth"
else fail "db breadth gate (oracle ran without --breadth)"; fi
# --breadth single-target guard
if bash "$ROOT/db/db-audit.sh" --breadth --type etcd 127.0.0.1 127.0.0.2 >/dev/null 2>&1; then
    fail "db --breadth single-target guard (accepted 2 hosts)"
else rc=$?; [[ $rc -eq 2 ]] && pass "db --breadth refuses >1 target (exit 2)" || fail "db --breadth multi-target exit $rc (want 2)"; fi
# --creds USER:PASS on argv is rejected (retrains the muscle-memory leak)
if bash "$ROOT/db/db-audit.sh" --creds admin:secret 127.0.0.1 >/dev/null 2>&1; then
    fail "db --creds argv trap (accepted the leak)"
else rc=$?; [[ $rc -eq 2 ]] && pass "db rejects --creds USER:PASS on argv (exit 2)" || fail "db --creds trap exit $rc (want 2)"; fi
# CRLF-authored user:pass creds-file resolves (CR stripped, split on first colon)
DCF="$(mktemp -d)"; printf 'probe:p@ss:word\r\n' > "$DCF/cf"; chmod 600 "$DCF/cf" 2>/dev/null || true
bash "$ROOT/db/db-audit.sh" --json --no-nmap -t 2 --creds-file "$DCF/cf" redis://127.0.0.1:1 >/dev/null 2>&1
rc=$?; [[ $rc -ne 2 ]] && pass "db accepts a CRLF user:pass --creds-file (creds resolved)" || fail "db --creds-file CRLF parse failed (exit 2)"; rm -rf "$DCF"
# offline: pin the SCRAM client proof to the RFC 5802 (SHA-1) test vector
DTMP="$(mktemp -d)"
awk "/python3 - <<'PYBACKEND'/{f=1;next} f&&/^PYBACKEND\$/{f=0} f" "$ROOT/db/db-audit.sh" > "$DTMP/engine.py"
if python3 -I - "$DTMP/engine.py" <<'PY'
import os, sys
os.environ["DBTYPE"] = ""                       # engine dispatch no-ops then SystemExit
g = {}; src = open(sys.argv[1]).read()
try: exec(src, g)
except SystemExit: pass
except Exception: pass
cf = g["scram_client_final"]("SHA-1", "pencil", "fyko+d2lbbFgONRv9qkxdawL",
                             "n=user,r=fyko+d2lbbFgONRv9qkxdawL",
                             "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096")
sys.exit(0 if "p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts=" in cf else 1)
PY
then pass "db SCRAM client proof matches the RFC 5802 test vector"; else fail "db SCRAM client proof regressed"; fi
rm -rf "$DTMP"
# --- http Phase 3: authed re-probe (--cookie/--header) + --cve handoff + --cors-deep
gate "http/http-audit.sh" '^AUTH=0' "http authed re-probe (--cookie/--header) defaults OFF"
gate "http/http-audit.sh" '^DO_CVE=0' "http CVE handoff (--cve/--vulndb) defaults OFF"
gate "http/http-audit.sh" '^CORS_DEEP=0' "http deep-CORS bypass probes (--cors-deep) default OFF"
gate "http/http-audit.sh" 'sess_args\(\) \{ SA=\(\);' "http session args reset to empty on EVERY call (no stale cross-origin leak)"
gate "http/http-audit.sh" 'is_danger "\$1" && return 0' "http withholds the session from logout/delete/state-changing URLs"
gate "http/http-audit.sh" 'DANGER_RE=' "http carries a state-changing-URL denylist"
gate "http/http-audit.sh" 'hop -lt 5' "http authed redirects followed manually (5-hop cap, session re-decided per hop)"
gate "http/http-audit.sh" 'arsenal vulndb' "http --cve emits a resolver HANDOFF string (no in-process exec / no NVD egress)"
ungated "http/http-audit.sh" '(cve-lookup|vulndb-lookup)\.sh' "http --cve never shells out to a resolver tool"
ungated "http/http-audit.sh" '(printf|echo)[^\n]*\$COOKIE' "http never prints the cookie VALUE"
# runtime: an authed sentinel must appear in NEITHER stdout NOR stderr (closed port)
hout="$(bash "$ROOT/http/http-audit.sh" --json --no-probe --no-cors --cookie 'session=HSENTINEL' --header 'Authorization: Bearer HBEAR' http://127.0.0.1:1/ 2>&1 || true)"
if printf '%s' "$hout" | grep -q 'HSENTINEL\|HBEAR'; then fail "http sentinel session leaked into output"; else pass "http authed: session value absent from stdout+stderr"; fi
# single-target + CR/LF guards
if bash "$ROOT/http/http-audit.sh" --cookie 'x=1' http://127.0.0.1:1/ http://127.0.0.1:2/ >/dev/null 2>&1; then
    fail "http --cookie single-target guard (accepted 2 URLs)"
else rc=$?; [[ $rc -eq 2 ]] && pass "http --cookie/--header refuses >1 target (exit 2)" || fail "http multi-target+cookie exit $rc (want 2)"; fi
if bash "$ROOT/http/http-audit.sh" --cookie "$(printf 'a\nb')" http://127.0.0.1:1/ >/dev/null 2>&1; then
    fail "http CR/LF-in-cookie guard (accepted)"
else rc=$?; [[ $rc -eq 2 ]] && pass "http rejects a CR/LF in --cookie (exit 2, no curl -K injection)" || fail "http CR/LF cookie exit $rc (want 2)"; fi
# CRITICAL (Hole 1): the session must NOT cross a redirect to another origin, but MUST attach same-origin
sect "http authed cross-origin containment"
XO="$(mktemp -d)"; PA=$((PORT+40)); PB=$((PORT+41))
python3 - "$PA" "$PB" "$XO/a" "$XO/b" <<'PY' &
import sys, http.server, threading, time
pa, pb, capa, capb = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
class A(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        open(capa,"a").write("C=%s A=%s\n"%(self.headers.get("Cookie",""),self.headers.get("Authorization","")))
        self.send_response(302); self.send_header("Location","http://127.0.0.1:%d/landing"%pb); self.end_headers()
    def log_message(self,*a): pass
class B(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        open(capb,"a").write("C=%s A=%s\n"%(self.headers.get("Cookie",""),self.headers.get("Authorization","")))
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self,*a): pass
threading.Thread(target=http.server.HTTPServer(("127.0.0.1",pa),A).serve_forever, daemon=True).start()
threading.Thread(target=http.server.HTTPServer(("127.0.0.1",pb),B).serve_forever, daemon=True).start()
time.sleep(25)
PY
XOPID=$!
for _ in $(seq 1 25); do curl -s -o /dev/null "http://127.0.0.1:$PA/" 2>/dev/null && break; sleep 0.2; done
bash "$ROOT/http/http-audit.sh" --json --no-probe --no-cors --cookie 'session=XLEAK_COOKIE' --header 'Authorization: Bearer XLEAK_BEARER' "http://127.0.0.1:$PA/" >/dev/null 2>&1
if grep -q 'XLEAK' "$XO/b" 2>/dev/null; then
    fail "http authed session LEAKED across a cross-origin redirect (Hole-1 regression)"
else
    pass "http authed session withheld across a cross-origin redirect (nothing off-origin)"
fi
if grep -q 'XLEAK_COOKIE' "$XO/a" 2>/dev/null; then
    pass "http authed session WAS attached same-origin (mechanism works)"
else
    fail "http authed session not attached even same-origin (mechanism broken)"
fi
kill "$XOPID" 2>/dev/null; rm -rf "$XO"
gate "appsec/webscan-heavy.sh" 'if DO_ACTIVE:' "webscan injection indicators behind --active"
# --- webscan-heavy Phase 3: --enum-plugins / --vuln-probes / --idor-probe
gate "appsec/webscan-heavy.sh" 'DO_ENUM_PLUGINS=0' "webscan-heavy CMS plugin/theme enum defaults OFF (--enum-plugins)"
gate "appsec/webscan-heavy.sh" 'DO_VULN_PROBES=0' "webscan-heavy named-CVE vuln-probes default OFF (--vuln-probes)"
gate "appsec/webscan-heavy.sh" 'DO_IDOR=0' "webscan-heavy active IDOR id-mutation defaults OFF (--idor-probe)"
gate "appsec/webscan-heavy.sh" 'if DO_ENUM_PLUGINS:' "webscan-heavy plugin enum requests gated behind --enum-plugins"
gate "appsec/webscan-heavy.sh" 'if DO_VULN_PROBES:' "webscan-heavy CVE signature probes gated behind --vuln-probes"
gate "appsec/webscan-heavy.sh" 'if DO_IDOR:' "webscan-heavy active IDOR mutation gated behind --idor-probe"
gate "appsec/webscan-heavy.sh" 'if meth not in \("GET","HEAD"\)' "webscan-heavy vuln-probes are GET/HEAD only (no payload methods)"
gate "appsec/webscan-heavy.sh" 'same_origin\(cur\): h.update\(EXTRA_HEADERS\)' "webscan-heavy session attached SAME-ORIGIN only (no cross-origin redirect leak)"
gate "appsec/webscan-heavy.sh" 'single-target — give one URL' "webscan-heavy gated modes reject >1 target (not a multi-host sweep)"
gate "appsec/webscan-heavy.sh" 'IDOR_SKIP_RE' "webscan-heavy IDOR skips verb-ish (like/vote/add/...) GET endpoints"
gate "appsec/webscan-heavy.sh" 'not HAS_SESSION' "webscan-heavy IDOR needs a session to tell access-control from public enumeration"
# single-target guard (exit 2 when a gated mode gets >1 target)
if bash "$ROOT/appsec/webscan-heavy.sh" --vuln-probes http://127.0.0.1:1/ http://127.0.0.1:2/ >/dev/null 2>&1; then
    fail "webscan-heavy gated single-target guard (accepted 2 URLs)"
else rc=$?; [[ $rc -eq 2 ]] && pass "webscan-heavy --vuln-probes refuses >1 target (exit 2)" || fail "webscan-heavy multi-target exit $rc (want 2)"; fi
# CRITICAL: the authed session must NOT survive a cross-origin redirect (fetch() leak regression)
sect "webscan-heavy authed cross-origin containment"
WXO="$(mktemp -d)"; WPA=$((PORT+50)); WPB=$((PORT+51))
python3 - "$WPA" "$WPB" "$WXO/a" "$WXO/b" <<'PY' &
import sys, http.server, threading, time
pa, pb, capa, capb = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
class A(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        open(capa,"a").write("C=%s A=%s\n"%(self.headers.get("Cookie",""),self.headers.get("Authorization","")))
        if self.path.startswith("/jump"):
            self.send_response(302); self.send_header("Location","http://127.0.0.1:%d/landing"%pb); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Type","text/html"); self.end_headers()
        self.wfile.write(b'<html><body><a href="/jump">go</a></body></html>')
    def log_message(self,*a): pass
class B(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        open(capb,"a").write("C=%s A=%s\n"%(self.headers.get("Cookie",""),self.headers.get("Authorization","")))
        self.send_response(200); self.end_headers(); self.wfile.write(b"landed")
    def log_message(self,*a): pass
threading.Thread(target=http.server.HTTPServer(("127.0.0.1",pa),A).serve_forever, daemon=True).start()
threading.Thread(target=http.server.HTTPServer(("127.0.0.1",pb),B).serve_forever, daemon=True).start()
time.sleep(25)
PY
WXOPID=$!
for _ in $(seq 1 25); do curl -s -o /dev/null "http://127.0.0.1:$WPA/" 2>/dev/null && break; sleep 0.2; done
bash "$ROOT/appsec/webscan-heavy.sh" --json --no-brute --cookie 'session=WHLEAK' --header 'Authorization: Bearer WHBEAR' "http://127.0.0.1:$WPA/" >/dev/null 2>&1
if grep -q 'WHLEAK\|WHBEAR' "$WXO/b" 2>/dev/null; then
    fail "webscan-heavy authed session LEAKED across a cross-origin redirect"
else
    pass "webscan-heavy authed session withheld across a cross-origin redirect (nothing off-origin)"
fi
grep -q 'WHLEAK' "$WXO/a" 2>/dev/null && pass "webscan-heavy authed session WAS attached same-origin (mechanism works)" || fail "webscan-heavy session not attached even same-origin"
kill "$WXOPID" 2>/dev/null; rm -rf "$WXO"
gate "appsec/webscan-auth.sh" 'DO_AUTHZ=0' "webscan-auth access-control differential defaults OFF"
gate "appsec/webscan-auth.sh" 'DO_LIFECYCLE=0' "webscan-auth logout/lifecycle defaults OFF"
gate "appsec/webscan-auth.sh" 'DO_ACTIVE=0' "webscan-auth injection handoff defaults OFF"
gate "appsec/webscan-auth.sh" 'same_origin\(url\): h.update\(sess\)' "webscan-auth session is same-origin-only"
gate "appsec/webscan-auth.sh" 'hops<5' "webscan-auth follows redirects manually (no cross-origin leak on follow)"
gate "smb/smb-audit.sh" '^VULN=0' "smb vuln scripts default OFF (--vuln)"
gate "smb/smb-audit.sh" '^RPC_SURFACE=0' "smb RPC named-pipe surface map defaults OFF (--rpc-surface)"
gate "smb/smb-audit.sh" '^CREDS=""' "smb authenticated enumeration defaults OFF (no --creds)"
gate "smb/smb-audit.sh" '\[\[ -n "\$CREDS" \]\]' "smb authed-enum body guarded by a non-empty --creds"
gate "smb/smb-audit.sh" '\[\[ \$RPC_SURFACE -eq 1' "smb RPC-surface body guarded by --rpc-surface"
ungated "smb/smb-audit.sh" 'EfsRpcOpenFileRaw|EfsRpcEncryptFileSrv|NetrServerReqChallenge|NetrServerAuthenticate2|NetrServerPasswordSet2|DRSGetNCChanges|RpcRemoteFindFirstPrinterChangeNotification|NetrDfs' "smb --rpc-surface binds/opens only — no coercion/exploit opnum token in source"
ungated "smb/smb-audit.sh" 'rpcdump\.py[^\n]*%|rpcmap\.py[^\n]*%' "smb never passes the credential to an Impacket CLI (argv leak)"
if bash "$ROOT/smb/smb-audit.sh" --rpc-surface 192.0.2.1 192.0.2.2 >/dev/null 2>&1; then
    fail "smb --rpc-surface single-target guard (accepted 2 hosts)"
else
    rc=$?; [[ $rc -eq 2 ]] && pass "smb --rpc-surface refuses >1 target (exit 2)" || fail "smb --rpc-surface multi-target exit $rc (want 2)"
fi
gate "kerberos/kerb-audit.sh" 'DO_ETYPE_PROBE=0' "kerberos etype oracle defaults OFF (--etype-probe)"
gate "kerberos/kerb-audit.sh" '\[\[ \$\{DO_ETYPE_PROBE\} -eq 1 \]\]' "kerberos etype-probe runs only behind --etype-probe"
gate "kerberos/kerb-audit.sh" 'etype_verdict' "kerberos etype-probe reads reply tag only (etype_verdict, no enc-part decode / no roast)"
gate "ftp/ftp-audit.sh" 'DO_AUTH=0' "ftp authenticated login defaults OFF (--creds)"
gate "ftp/ftp-audit.sh" 'ALLOW_CLEARTEXT_AUTH=0' "ftp creds never sent over cleartext by default"
gate "ftp/ftp-audit.sh" 'if auth_user:' "ftp authed enumeration gated on supplied creds"
gate "ftp/ftp-audit.sh" 'blocked non-read-only' "ftp authed mode enforces a read-only command allow-list"
ungated "ftp/ftp-audit.sh" '"(STOR|STOU|APPE|DELE|MKD|RMD|RNFR|RNTO)"' "ftp authed mode never emits a write/delete/rename verb"
gate "snmp/snmp-audit.sh" 'ENUMERATE=0' "snmp deep MIB walk defaults OFF (--enumerate)"
gate "snmp/snmp-audit.sh" 'ENUM_USERS=0' "snmp v3 USM user enum defaults OFF (--enum-users)"
gate "snmp/snmp-audit.sh" 'V3_CREDS=0' "snmp authenticated v3 walk defaults OFF (--v3-creds)"
gate "snmp/snmp-audit.sh" '\[\[ \$\{ENUMERATE\} -eq 1' "snmp MIB-walk body gated by --enumerate"
gate "snmp/snmp-audit.sh" '\[\[ \$\{ENUM_USERS\} -eq 1' "snmp USM user-enum body gated by --enum-users"
gate "snmp/snmp-audit.sh" '\[\[ \$\{V3_CREDS\} -eq 1' "snmp authenticated walk body gated by --v3-creds"
gate "snmp/snmp-audit.sh" '\[\[ \$\{ENUMERATE\} -eq 1 \]\].*(snmp-processes|snmp-win32-software)' "snmp NSE inventory scripts gated by --enumerate"
gate "snmp/snmp-audit.sh" 'SNMP_AUTH_PASS' "snmp v3 auth passphrase sourced from env/file, never a CLI value"
gate "snmp/snmp-audit.sh" 'SNMPCONFPATH' "snmp v3 native walk feeds passphrase via 0600 SNMPCONFPATH conf"
ungated "snmp/snmp-audit.sh" '0[xX][aA]3' "snmp engines build no SET PDU (read-only GET/GETNEXT/GETBULK only)"
ungated "snmp/snmp-audit.sh" ' -A | -X ' "snmp v3 passphrase never on net-snmp argv (-A/-X)"
ungated "snmp/snmp-audit.sh" 'snmp(bulk)?walk[^\n]*-[AX]' "snmp walker invocation carries no -A/-X in any form"
ungated "snmp/snmp-audit.sh" 'snmpusm|snmptrap' "snmp gated modes never create/clone a USM user or send a trap"
# functional: gated modes refuse >1 target (no credential/intrusive-walk spray across a host list)
if bash "$ROOT/snmp/snmp-audit.sh" --enumerate 192.0.2.1 192.0.2.2 >/dev/null 2>&1; then
    fail "snmp --enumerate single-target guard (accepted 2 hosts)"
else
    rc=$?; [[ $rc -eq 2 ]] && pass "snmp --enumerate refuses >1 target (exit 2)" || fail "snmp --enumerate multi-target exit $rc (want 2)"
fi

# ---- Phase-3 adversarial-review fix regressions ----------------------------
sect "Phase-3 review-fix regressions"
# db HIGH: the authed HTTP engines must NOT carry the Basic credential across a cross-origin
# redirect (same class as http Hole-1); and the sentinel must never reach output on a REACHABLE run.
DXO="$(mktemp -d)"; DPA=$((PORT+60)); DPB=$((PORT+61))
python3 - "$DPA" "$DPB" "$DXO/a" "$DXO/b" <<'PY' &
import sys, http.server, threading, time
pa, pb, capa, capb = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
class A(http.server.BaseHTTPRequestHandler):   # the target the operator points at
    def do_GET(self):
        open(capa,"a").write("auth=%s\n"%self.headers.get("Authorization",""))
        self.send_response(302); self.send_header("Location","http://127.0.0.1:%d/v2/keys"%pb); self.end_headers()
    def log_message(self,*a): pass
class B(http.server.BaseHTTPRequestHandler):   # a DIFFERENT origin (stand-in attacker)
    def do_GET(self):
        open(capb,"a").write("auth=%s\n"%self.headers.get("Authorization",""))
        self.send_response(200); self.send_header("Content-Type","application/json"); self.end_headers(); self.wfile.write(b'{"action":"get","node":{}}')
    def log_message(self,*a): pass
threading.Thread(target=http.server.HTTPServer(("127.0.0.1",pa),A).serve_forever, daemon=True).start()
threading.Thread(target=http.server.HTTPServer(("127.0.0.1",pb),B).serve_forever, daemon=True).start()
time.sleep(25)
PY
DXOPID=$!
for _ in $(seq 1 25); do curl -s -o /dev/null "http://127.0.0.1:$DPA/" 2>/dev/null && break; sleep 0.2; done
dout="$(DBAUDIT_PASS='DBLEAKPASS' bash "$ROOT/db/db-audit.sh" --json --no-nmap -t 3 --breadth --user svc --type etcd "127.0.0.1:$DPA" 2>&1)"
if grep -q 'Basic ' "$DXO/b" 2>/dev/null; then
    fail "db authed credential LEAKED across a cross-origin redirect (inv-7 regression)"
else
    pass "db authed credential withheld across a cross-origin redirect (nothing off-origin)"
fi
grep -q 'Basic ' "$DXO/a" 2>/dev/null && pass "db authed credential WAS attached same-origin (mechanism works)" || fail "db authed credential not attached even same-origin (mechanism broken)"
printf '%s' "$dout" | grep -q 'DBLEAKPASS' && fail "db sentinel password LEAKED to stdout/stderr" || pass "db sentinel password absent from stdout+stderr on a REACHABLE authed run"
kill "$DXOPID" 2>/dev/null; rm -rf "$DXO"
# webscan-heavy HIGH: the authed crawl must never fetch a logout / GET-mutation URL (DANGER_RE)
DNG="$(mktemp -d)"; DNP=$((PORT+52))
python3 - "$DNP" "$DNG/log" <<'PY' &
import sys, http.server, threading, time
port, cap = int(sys.argv[1]), sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        open(cap,"a").write(self.path+"\n")
        self.send_response(200); self.send_header("Content-Type","text/html"); self.end_headers()
        self.wfile.write(b'<html><body><a href="/logout">out</a> <a href="/account?action=delete&id=5">del</a> <a href="/about">ok</a></body></html>')
    def log_message(self,*a): pass
threading.Thread(target=http.server.HTTPServer(("127.0.0.1",port),H).serve_forever, daemon=True).start()
time.sleep(25)
PY
DNGPID=$!
for _ in $(seq 1 25); do curl -s -o /dev/null "http://127.0.0.1:$DNP/" 2>/dev/null && break; sleep 0.2; done
bash "$ROOT/appsec/webscan-heavy.sh" --json --no-brute --cookie 'session=DNGSESS' "http://127.0.0.1:$DNP/" >/dev/null 2>&1
if grep -qE '/logout|action=delete' "$DNG/log" 2>/dev/null; then
    fail "webscan-heavy fetched a logout/state-changing URL with the session (DANGER_RE regression)"
else
    pass "webscan-heavy never requested /logout or ?action=delete on the authed crawl (DANGER_RE honoured)"
fi
grep -q '/about' "$DNG/log" 2>/dev/null && pass "webscan-heavy still crawled the safe same-origin link (mechanism works)" || fail "webscan-heavy did not crawl the safe link"
kill "$DNGPID" 2>/dev/null; rm -rf "$DNG"
# static guards for the remaining fixes (each would pass only against the FIXED form)
gate "appsec/webscan-heavy.sh" 'p.scheme==base.scheme and p.netloc' "webscan-heavy same_origin compares scheme (no https->http downgrade leak)"
gate "appsec/webscan-heavy.sh" 'not DANGER_RE.search\(link\)' "webscan-heavy crawl enqueue skips DANGER_RE URLs"
gate "appsec/webscan-heavy.sh" 'same_origin\(u\) and not DANGER_RE.search\(u\)' "webscan-heavy --active probes stay same-origin + skip danger URLs"
gate "appsec/webscan-heavy.sh" 'PRESENCE only' "webscan-heavy status-only vuln-probes down-ranked (no KEV/critical off a bare 200)"
gate "appsec/webscan-heavy.sh" 'k not in \("COOKIE","HEADER"\)' "webscan-heavy scrubs the session from the nuclei child env"
gate "db/db-audit.sh" 'is_etcd' "db etcd /v2/keys needs positive etcd shape before CRITICAL (no bare-200 false-positive)"
gate "db/db-audit.sh" 'never auto-follow redirects while a credential' "db authed http_get_full walks redirects by hand (no urllib auto-follow)"
gate "http/http-audit.sh" 'shell-safe product/version tokens' "http --cve handoff only emits shell-safe tokens (no paste-injection)"
sv="$(python3 "$ROOT/lib/severity.py" 'CORS: reflects arbitrary Origin AND allows credentials (cross-origin data theft)' 2>/dev/null)"
case "$sv" in high*) pass "severity.py ranks credentialed CORS reflection high (not info/0.0)";; *) fail "severity.py CORS mapping wrong: got '$sv'";; esac

# ---- kali-arsenal installer (v5 discipline menu) ---------------------------
sect "kali-arsenal installer (v5)"
KA="$ROOT/installers/kali-arsenal.sh"
if bash -n "$KA" 2>/dev/null; then pass "kali-arsenal parses (bash -n)"; else fail "kali-arsenal bash -n"; fi
gate "installers/kali-arsenal.sh" '^CATEGORY_MODE=0' "kali-arsenal category filter defaults OFF (full install unless a discipline is chosen)"
gate "installers/kali-arsenal.sh" '^cat_skip\(\)' "kali-arsenal has the category-filter helper"
gate "installers/kali-arsenal.sh" 'FOR AUTHORIZED / LAB / CTF USE ONLY' "kali-arsenal keeps the authorized-use banner"
# --dry-run must change nothing (no sudo / no mkdir outside a preview line)
gate "installers/kali-arsenal.sh" 'would prepare' "kali-arsenal setup_dirs is dry-run aware (preview only, no side effects)"
# functional dry-run (HOME contained so staging can never touch a real home; dry-run means no sudo)
KAHOME="$(mktemp -d 2>/dev/null || echo "${TMPDIR:-/tmp}/kahome.$$")"; mkdir -p "$KAHOME"
appsec_apt="$(HOME="$KAHOME" bash "$KA" --category appsec --dry-run 2>/dev/null | grep -E 'would apt-get install')"
infra_apt="$(HOME="$KAHOME"  bash "$KA" --category infra  --dry-run 2>/dev/null | grep -E 'would apt-get install')"
if printf '%s' "$appsec_apt" | grep -qw nikto && ! printf '%s' "$appsec_apt" | grep -qw smbclient; then
    pass "kali-arsenal --category appsec installs web tools (nikto), not AD tools (smbclient)"
else fail "kali-arsenal appsec category filter wrong"; fi
printf '%s' "$infra_apt" | grep -qw smbclient && pass "kali-arsenal --category infra installs infra/AD tools (smbclient)" || fail "kali-arsenal infra filter missing smbclient"
printf '%s' "$appsec_apt" | grep -qw curl && pass "kali-arsenal essential build-deps install regardless of discipline (curl)" || fail "kali-arsenal always-on deps missing"
ev="$(HOME="$KAHOME" bash "$KA" --category everything --dry-run 2>/dev/null | grep -oE 'would apt-get install \([0-9]+\)')"
al="$(HOME="$KAHOME" bash "$KA" --all              --dry-run 2>/dev/null | grep -oE 'would apt-get install \([0-9]+\)')"
[[ -n "$ev" && "$ev" == "$al" ]] && pass "kali-arsenal --category everything == --all ($ev)" || fail "kali-arsenal everything != all ($ev vs $al)"
if HOME="$KAHOME" bash "$KA" --category bogus --dry-run >/dev/null 2>&1; then fail "kali-arsenal accepted an unknown discipline"; else rc=$?; [[ $rc -eq 2 ]] && pass "kali-arsenal unknown discipline exits 2" || fail "kali-arsenal bad-discipline exit $rc (want 2)"; fi
sel="$(printf '1\n' | HOME="$KAHOME" bash "$KA" --menu --dry-run 2>/dev/null)"
printf '%s' "$sel" | grep -q 'selected: appsec' && pass "kali-arsenal --menu text fallback maps numbers -> disciplines" || fail "kali-arsenal menu text fallback"
rm -rf "$KAHOME"

# ---- summary ---------------------------------------------------------------
printf '\n%s%d passed%s, %s%d failed%s\n' "$G" "$PASS" "$Z" "$([[ $FAIL -gt 0 ]] && echo "$R")" "$FAIL" "$Z"
[[ $FAIL -eq 0 ]]
