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
ungated "db/db-audit.sh" 'mysql\|mariadb\) base="mysql-info,mysql-empty-password' "db blank-password login NOT in default set"
gate "db/db-audit.sh" 'ALLOW_DESTRUCTIVE -eq 1' "db writes behind --unsafe"
gate "appsec/webscan-heavy.sh" 'if DO_ACTIVE:' "webscan injection indicators behind --active"
gate "appsec/webscan-auth.sh" 'DO_AUTHZ=0' "webscan-auth access-control differential defaults OFF"
gate "appsec/webscan-auth.sh" 'DO_LIFECYCLE=0' "webscan-auth logout/lifecycle defaults OFF"
gate "appsec/webscan-auth.sh" 'DO_ACTIVE=0' "webscan-auth injection handoff defaults OFF"
gate "appsec/webscan-auth.sh" 'same_origin\(url\): h.update\(sess\)' "webscan-auth session is same-origin-only"
gate "appsec/webscan-auth.sh" 'hops<5' "webscan-auth follows redirects manually (no cross-origin leak on follow)"
gate "smb/smb-audit.sh" '^VULN=0' "smb vuln scripts default OFF (--vuln)"

# ---- 7. defensive-arsenal installer (v1) -----------------------------------
# Blue-team counterpart to kali-arsenal: assert the discipline filter, that
# dry-run is side-effect-free, and that vendor-repo tools are never silently
# wired in as third-party apt sources. Offline: NSM is apt-only, rules git-only.
sect "defensive-arsenal installer (v1)"
DA="installers/defensive-arsenal.sh"
if bash -n "$ROOT/$DA" 2>/dev/null; then pass "defensive-arsenal bash -n"; else fail "defensive-arsenal bash -n"; fi
gate "$DA" 'AUTHORIZED / LAB / SOC / DFIR USE ONLY' "defensive: authorized-use banner"
gate "$DA" '^CATEGORY_MODE=0' "defensive: discipline filter defaults OFF (full install)"
gate "$DA" '^cat_skip\(\)' "defensive: cat_skip discipline filter present"
gate "$DA" 'would prepare' "defensive: setup_dirs is dry-run side-effect-free"
gate "$DA" 'vendor_notes\(\)' "defensive: vendor-repo tools kept as manual notes"
ungated "$DA" 'add-apt-repository|tee +/etc/apt/sources\.list' "defensive: adds no third-party apt repos"
NSM_APT="$(bash "$ROOT/$DA" --category nsm --dry-run 2>/dev/null | grep 'would apt-get install')"
if grep -q 'suricata' <<<"$NSM_APT" && ! grep -qE 'sleuthkit|auditd|yara' <<<"$NSM_APT"; then
    pass "defensive: --category nsm installs NSM, excludes DFIR/DETECT/ENDPOINT"
else fail "defensive: --category nsm filter"; fi
RULES_OUT="$(bash "$ROOT/$DA" --category rules --dry-run 2>/dev/null | grep 'would git clone')"
if grep -q 'SigmaHQ/sigma' <<<"$RULES_OUT" && ! grep -q 'Neo23x0/Loki' <<<"$RULES_OUT"; then
    pass "defensive: --category rules clones rule-sets only (no scanners)"
else fail "defensive: --category rules filter"; fi
bash "$ROOT/$DA" --category bogus  >/dev/null 2>&1; [[ $? -eq 2 ]] && pass "defensive: unknown discipline -> exit 2"      || fail "defensive: unknown discipline exit code"
bash "$ROOT/$DA" </dev/null        >/dev/null 2>&1; [[ $? -eq 0 ]] && pass "defensive: bare/no-TTY -> usage (exit 0)"      || fail "defensive: bare/no-TTY exit code"
bash "$ROOT/$DA" --dry-run         >/dev/null 2>&1; [[ $? -eq 2 ]] && pass "defensive: nothing-selected -> exit 2"        || fail "defensive: nothing-selected exit code"

# ---- summary ---------------------------------------------------------------
printf '\n%s%d passed%s, %s%d failed%s\n' "$G" "$PASS" "$Z" "$([[ $FAIL -gt 0 ]] && echo "$R")" "$FAIL" "$Z"
[[ $FAIL -eq 0 ]]
