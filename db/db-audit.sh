#!/usr/bin/env bash
#
# db-audit.sh — exposed-database posture analyser
# =============================================================================
#   Detects a database service + version on a port and SAFELY, read-only, tests
#   for the misconfigurations that make an exposed DB a breach:
#     * unauthenticated / no-auth access   (Redis, MongoDB, Elasticsearch, ...)
#     * blank / default credentials        (MySQL root, MSSQL sa, Postgres trust)
#     * TLS availability                   (is traffic forced in the clear?)
#     * dangerous defaults                 (Redis CONFIG enabled, SQL Browser, ...)
#
#   Supported engines: mysql | mariadb | mssql | postgres | mongodb | redis |
#                      elasticsearch | memcached | couchdb
#
#   Every service emits product + cpe + engine (feeds graph_build / cve-lookup /
#   vulndb) and a composite A–F db_grade. Deepened read-only enum: Redis
#   ACL/DBSIZE/replication, MongoDB pre-auth hello topology, Elasticsearch
#   cluster/snapshot exposure, MySQL auth-plugin decode.
#
#   NOTHING here is destructive. No data is written, dropped or modified. The
#   RCE/write-proof probes (e.g. a Redis canary SET/DEL) are gated behind the
#   explicit --allow-destructive flag, which also enables nmap *-brute scripts.
#
#   Backend: nmap NSE when present (default/discovery/safe scripts) enriches the
#   result; a self-contained python3 raw-protocol engine is the universal
#   fallback and always runs. Native clients (redis-cli, mongosh, psql) are not
#   required. On a stock box only nmap, curl and python3 are assumed present.
# =============================================================================
#
#   Requires: python3 (universal engine). Optional: nmap (enrichment), curl.
#
#   Quick start:
#     ./db-audit.sh redis://10.0.0.5                 # scheme picks the engine
#     ./db-audit.sh --type redis 10.0.0.5            # same, explicit
#     ./db-audit.sh 10.0.0.5:6379                    # port 6379 -> redis
#     ./db-audit.sh --type postgres db.lab:5432
#     ./db-audit.sh --json --type mongodb 10.0.0.5 | ../lib/report.sh -
#     ./db-audit.sh --allow-destructive --type redis 10.0.0.5   # +canary write
#
#   Gate targets through ../engage/scope-guard.sh before running at scale.
#   Authorized / lab / CTF use only.
#
set -uo pipefail

SCRIPT_NAME="$(basename "$0")"

PORT_OVERRIDE=""
FORCE_TYPE=""
TIMEOUT=6
JSON=0
NO_NMAP=0
ALLOW_DESTRUCTIVE=0
BREADTH=0           # opt-in only (--breadth): the 6 gated breadth engines
CREDS_USER=""       # opt-in only (--user): authenticated read-only posture layer
CREDS_FILE=""       # 0600 file: password (or user:pass) — never on argv
CREDS_PASS_ENV=""   # env var name holding the password (indirect expansion)
CREDS_PASS=""       # resolved secret (never reaches a child argv or output)
CREDS_SRC=""        # redacted label only (e.g. "env:DBAUDIT_PASS admin%***")
TARGETS=()
EXIT_CODE=0

if [[ -t 1 && "${NO_COLOR:-}" == "" ]]; then
    C_RST=$'\e[0m'; C_R=$'\e[31m'; C_G=$'\e[32m'; C_Y=$'\e[33m'
    C_B=$'\e[34m'; C_C=$'\e[36m'; C_BOLD=$'\e[1m'; C_DIM=$'\e[2m'
else
    C_RST=""; C_R=""; C_G=""; C_Y=""; C_B=""; C_C=""; C_BOLD=""; C_DIM=""
fi
info()    { printf '%s[*]%s %s\n'  "${C_B}"   "${C_RST}" "$*"; }
ok()      { printf '%s[+]%s %s\n'  "${C_G}"   "${C_RST}" "$*"; }
warn()    { printf '%s[!]%s %s\n'  "${C_Y}"   "${C_RST}" "$*"; }
err()     { printf '%s[x]%s %s\n'  "${C_R}"   "${C_RST}" "$*" >&2; }
field()   { printf '    %s%-12s%s %s\n' "${C_DIM}" "$1" "${C_RST}" "$2"; }
section() { printf '\n%s%s== %s ==%s\n' "${C_BOLD}" "${C_C}" "$*" "${C_RST}"; }

have() { command -v "$1" >/dev/null 2>&1; }

usage() {
    cat <<EOF
${C_BOLD}${SCRIPT_NAME}${C_RST} — exposed-database posture analyser (safe / read-only)

USAGE:
    ${SCRIPT_NAME} [options] <target> [target ...]

    target forms:  host              host:port
                   scheme://host     scheme://host:port
    schemes:       mysql mariadb mssql postgres postgresql mongodb redis
                   elasticsearch (alias es) memcached couchdb
                   [--breadth] oracle cassandra etcd clickhouse influxdb neo4j

OPTIONS:
    -T, --type TYPE          Force engine for targets without a scheme
    -p, --port PORT          Default port for targets without one
    -t, --timeout SEC        Per-probe timeout (default: ${TIMEOUT})
        --no-nmap            Skip nmap enrichment; use python3 engine only
        --allow-destructive  Opt in to destructive-ish probes: Redis canary
                             SET/DEL write-proof + nmap *-brute scripts.
                             (alias: --unsafe)
        --breadth            Enable the 6 gated breadth engines (oracle, cassandra,
                             etcd, clickhouse, influxdb, neo4j) — read-only
                             version/topology + no-auth detection. Single-target.
    -u, --user USER          Authenticated READ-ONLY posture as USER (single-target).
                             Password NEVER on argv — resolved from --creds-file,
                             --creds-env NAME, or \$DBAUDIT_PASS.
        --creds-file FILE    0600 file with the password (or user:pass on line 1).
        --creds-env NAME     Env var holding the password (default \$DBAUDIT_PASS).
        --json               Emit JSON (one object per target) instead of text
    -h, --help               Show this help

EXIT STATUS:
    0  reachable services, no weakness found (or host simply down)
    1  at least one finding (unauth access / default creds / no TLS / risky)
    2  usage error

CHECKS (safe, read-only unless noted):
    redis          PING/INFO no-auth, requirepass/protected-mode/bind via
                   CONFIG GET, CONFIG-enabled warning, TLS. (--allow-destructive
                   adds a canary SET/DEL to prove write access, then deletes it.)
    mongodb        listDatabases unauthenticated (the real no-auth test;
                   buildInfo is NOT, it answers pre-auth), version, TLS.
    elasticsearch  GET / and /_cat/indices without creds, index/doc exposure,
                   /_cluster/health + /_snapshot repos, cleartext-HTTP, version.
    memcached      no-auth version/stats (item/byte/conn counts) + UDP
                   amplification exposure (memcrashed CVE-2018-1000115), TLS.
    couchdb        no-auth /_all_dbs (Admin Party), /_config exposure (secrets +
                   OS-daemon RCE surface), /_membership, cleartext-HTTP, version.
    postgres       SSLRequest TLS probe, StartupMessage trust-auth detection
                   (AuthenticationOk with no password), auth method.
    mysql/mariadb  handshake version, CLIENT_SSL (TLS) capability, old-password
                   hashing; blank/default-cred login only with --allow-destructive.
    mssql          UDP 1434 Browser exposure + version, TDS PRELOGIN encryption
                   (TLS) token; sa blank-password login only with --allow-destructive.

NOTES:
    Nothing is written or modified without --allow-destructive. Only probe
    services you own or are explicitly authorized to test.
EOF
}

# -------------------------------------------------------------- arg parsing --
while [[ $# -gt 0 ]]; do
    case "$1" in
        -T|--type)            FORCE_TYPE="${2:?}"; shift 2 ;;
        -p|--port)            PORT_OVERRIDE="${2:?}"; shift 2 ;;
        -t|--timeout)         TIMEOUT="${2:?}"; shift 2 ;;
        --no-nmap)            NO_NMAP=1; shift ;;
        --allow-destructive|--unsafe) ALLOW_DESTRUCTIVE=1; shift ;;
        --breadth)            BREADTH=1; shift ;;
        -u|--user)            CREDS_USER="${2:?}"; shift 2 ;;
        --creds-file)         CREDS_FILE="${2:?}"; shift 2 ;;
        --creds-env)          CREDS_PASS_ENV="${2:?}"; shift 2 ;;
        --creds|-c)           err "the password must not go on argv — use --creds-file, --creds-env NAME, or \$DBAUDIT_PASS (not --creds USER:PASS)"; exit 2 ;;
        --json)               JSON=1; shift ;;
        -h|--help)            usage; exit 0 ;;
        --)                   shift; while [[ $# -gt 0 ]]; do TARGETS+=("$1"); shift; done ;;
        -*)                   err "unknown option: $1"; usage; exit 2 ;;
        *)                    TARGETS+=("$1"); shift ;;
    esac
done

[[ ${#TARGETS[@]} -eq 0 ]] && { err "no targets given"; usage; exit 2; }
have python3 || { err "python3 is required (universal engine)"; exit 2; }

# --- credentialed read-only layer: resolve the password WITHOUT any argv -----
AUTHED_REQUESTED=0
[[ -n "$CREDS_USER" || -n "$CREDS_FILE" || -n "$CREDS_PASS_ENV" ]] && AUTHED_REQUESTED=1
# Credential replay / lockout guard: --user/--creds*/--breadth are SINGLE-TARGET. Reusing one
# credential across a host list (or fanning breadth probes over many hosts) is Mimir's lane.
if { [[ ${BREADTH} -eq 1 ]] || [[ ${AUTHED_REQUESTED} -eq 1 ]]; } && [[ ${#TARGETS[@]} -gt 1 ]]; then
    err "single-target only with --user/--creds-file/--creds-env/--breadth (host lists are Mimir's job)"; exit 2
fi
if [[ ${AUTHED_REQUESTED} -eq 1 ]]; then
    if [[ -n "$CREDS_FILE" ]]; then
        [[ -r "$CREDS_FILE" ]] || { err "--creds-file not readable: $CREDS_FILE"; exit 2; }
        if have stat; then
            _perm="$(stat -c '%a' "$CREDS_FILE" 2>/dev/null || stat -f '%Lp' "$CREDS_FILE" 2>/dev/null || echo '')"
            [[ -n "$_perm" && "$_perm" != "600" && "$_perm" != "400" ]] && warn "--creds-file $CREDS_FILE is mode ${_perm} (prefer 0600)"
        fi
        IFS= read -r _l1 < "$CREDS_FILE" || true
        _l1="${_l1%$'\r'}"                       # strip a trailing CR (CRLF-authored file)
        if [[ "$_l1" == *:* ]]; then             # user:pass — split on the FIRST colon only
            [[ -z "$CREDS_USER" ]] && CREDS_USER="${_l1%%:*}"
            CREDS_PASS="${_l1#*:}"
        else
            CREDS_PASS="$_l1"
        fi
        CREDS_SRC="authfile"
    else
        _envname="${CREDS_PASS_ENV:-DBAUDIT_PASS}"
        CREDS_PASS="${!_envname-}"
        CREDS_PASS="${CREDS_PASS%$'\r'}"
        unset "$_envname" 2>/dev/null || true    # so unrelated children (e.g. nmap) don't inherit it
        CREDS_SRC="env:${_envname}"
    fi
    [[ -n "$CREDS_USER" ]] || { err "--creds-file/--creds-env given without a username (--user USER, or user:pass in the file)"; exit 2; }
    [[ -n "$CREDS_PASS" ]] || { err "no password resolved for --user ${CREDS_USER} (set \$DBAUDIT_PASS, --creds-env NAME, or --creds-file)"; exit 2; }
    CREDS_SRC="${CREDS_SRC} ${CREDS_USER}%***"    # label only — never the password
fi

# normalise an engine name to the canonical token the engine understands
norm_type() {
    case "${1,,}" in
        mysql)                 echo mysql ;;
        mariadb)               echo mariadb ;;
        mssql|sqlserver|ms-sql)echo mssql ;;
        postgres|postgresql|pgsql|pg) echo postgres ;;
        mongodb|mongo)         echo mongodb ;;
        redis)                 echo redis ;;
        elasticsearch|elastic|es) echo elasticsearch ;;
        memcached|memcache|memcachedb) echo memcached ;;
        couchdb|couch)         echo couchdb ;;
        oracle|ora|oracledb)   echo oracle ;;
        cassandra|cql|scylla)  echo cassandra ;;
        etcd)                  echo etcd ;;
        clickhouse|ch)         echo clickhouse ;;
        influxdb|influx)       echo influxdb ;;
        neo4j|bolt)            echo neo4j ;;
        *)                     echo "" ;;
    esac
}

# default port per engine
default_port() {
    case "$1" in
        mysql|mariadb) echo 3306 ;;
        mssql)         echo 1433 ;;
        postgres)      echo 5432 ;;
        mongodb)       echo 27017 ;;
        redis)         echo 6379 ;;
        elasticsearch) echo 9200 ;;
        memcached)     echo 11211 ;;
        couchdb)       echo 5984 ;;
        oracle)        echo 1521 ;;
        cassandra)     echo 9042 ;;
        etcd)          echo 2379 ;;
        clickhouse)    echo 8123 ;;
        influxdb)      echo 8086 ;;
        neo4j)         echo 7474 ;;
        *)             echo "" ;;
    esac
}

# infer engine from a well-known port
type_from_port() {
    case "$1" in
        3306|3307) echo mysql ;;
        1433)      echo mssql ;;
        5432)      echo postgres ;;
        27017|27018|27019) echo mongodb ;;
        6379|6380) echo redis ;;
        9200|9201) echo elasticsearch ;;
        11211)     echo memcached ;;
        5984)      echo couchdb ;;
        1521|1522) echo oracle ;;
        9042)      echo cassandra ;;
        2379|2380) echo etcd ;;
        8123)      echo clickhouse ;;
        8086)      echo influxdb ;;
        7474|7473|7687) echo neo4j ;;
        *)         echo "" ;;
    esac
}

# nmap NSE scripts to enrich a given engine (safe set; brute added when allowed)
nmap_scripts_for() {
    local t="$1" base=""
    # Default set is INFO-ONLY (read-only). Scripts that attempt a blank-password
    # login or authenticate+enumerate (empty-password, users, databases, brute)
    # are active credential guessing and only run with --allow-destructive.
    case "$t" in
        mysql|mariadb) base="mysql-info" ;;
        mssql)         base="ms-sql-info,ms-sql-ntlm-info" ;;
        mongodb)       base="mongodb-info,mongodb-databases" ;;
        redis)         base="redis-info" ;;
        memcached)     base="memcached-info" ;;
        postgres)      base="" ;;
        elasticsearch) base="" ;;
        couchdb)       base="" ;;
        oracle)        base="oracle-tns-version" ;;
        cassandra)     base="cassandra-info" ;;
        etcd|clickhouse|influxdb|neo4j) base="" ;;  # no safe default NSE — python engine only
    esac
    if [[ $ALLOW_DESTRUCTIVE -eq 1 ]]; then
        case "$t" in
            mysql|mariadb) base="${base},mysql-empty-password,mysql-users,mysql-databases,mysql-brute" ;;
            mssql)         base="${base},ms-sql-empty-password,ms-sql-brute" ;;
            mongodb)       base="${base},mongodb-brute" ;;
            redis)         base="${base},redis-brute" ;;
            postgres)      base="pgsql-brute" ;;
            oracle)        base="${base},oracle-sid-brute" ;;  # needs --breadth AND --allow-destructive
        esac
    fi
    echo "${base#,}"
}

# ------------------------------------------------- nmap enrichment (optional) --
# Runs the mapped NSE scripts, returns a short note and whether a login/empty
# password was confirmed. Output: two lines -> NOTE then FINDING (may be empty).
run_nmap() {
    local host="$1" port="$2" dbtype="$3" scr args raw note="" finding=""
    scr="$(nmap_scripts_for "$dbtype")"
    args=(-Pn -n -p "$port" -sV)
    [[ -n "$scr" ]] && args+=(--script "$scr")
    [[ "$dbtype" == mssql ]] && args+=(--script-args "mssql.instance-port=${port}")
    if have timeout; then
        raw="$(timeout "$((TIMEOUT * 5))" nmap "${args[@]}" "$host" 2>/dev/null)"
    else
        raw="$(nmap "${args[@]}" "$host" 2>/dev/null)"
    fi
    note="$(printf '%s\n' "$raw" \
        | grep -iE 'empty password|login success|valid credentials|not authorized|requires authentication|no authentication|Databases \(|protocol|version' \
        | sed 's/^[[:space:]]*|*[_[:space:]]*//' | head -4 | tr '\n' ';')"
    printf '%s\n' "$raw" | grep -iqE 'empty password|Login Success|Valid credentials|Accounts:.*:.*:' \
        && finding="nmap NSE confirmed a blank/guessable login"
    printf '%s\n%s\n' "$note" "$finding"
}

# ------------------------------------------------------- python raw engine --
# Emits exactly one JSON object (the final tool schema) on stdout.
run_engine() {
    local host="$1" port="$2" dbtype="$3" nnote="$4" nfind="$5"
    HOST="$host" PORT="$port" DBTYPE="$dbtype" TMO="$TIMEOUT" \
    ALLOW_WRITE="$ALLOW_DESTRUCTIVE" NMAP_NOTE="$nnote" NMAP_FINDING="$nfind" \
    BREADTH="$BREADTH" CREDS_USER="$CREDS_USER" CREDS_PASS="$CREDS_PASS" CREDS_SRC="$CREDS_SRC" \
    python3 - <<'PYBACKEND'
import os, sys, json, socket, struct, ssl, time, re
try: sys.stdout.reconfigure(newline="\n", errors="backslashreplace")
except Exception: pass

HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0") or "0")
DB   = os.environ.get("DBTYPE", "")
TMO  = float(os.environ.get("TMO", "6") or "6")
ALLOW_WRITE  = os.environ.get("ALLOW_WRITE", "0") == "1"
NMAP_NOTE    = os.environ.get("NMAP_NOTE", "").strip().strip(";")
NMAP_FINDING = os.environ.get("NMAP_FINDING", "").strip()
BREADTH      = os.environ.get("BREADTH", "0") == "1"
CREDS_USER   = os.environ.get("CREDS_USER", "")
CREDS_PASS   = os.environ.get("CREDS_PASS", "")       # never assigned into facts/problems/out
CREDS_SRC    = os.environ.get("CREDS_SRC", "")        # redacted label only
AUTHED       = bool(CREDS_USER and CREDS_PASS)
BREADTH_ENGINES = {"oracle", "cassandra", "etcd", "clickhouse", "influxdb", "neo4j"}
import hashlib, hmac, base64 as _b64

SEV = ["none", "info", "low", "medium", "high", "critical"]
state = {"version": None, "tls": "unknown", "reachable": False}
problems = []
facts = {}
sevmax = "none"


def add(sev, msg):
    global sevmax
    problems.append("[%s] %s" % (sev.upper(), msg))
    if SEV.index(sev) > SEV.index(sevmax):
        sevmax = sev


def connect(timeout=None):
    s = socket.create_connection((HOST, PORT), timeout or TMO)
    s.settimeout(timeout or TMO)
    state["reachable"] = True
    return s


def recvall(sock, n):
    buf = b""
    while len(buf) < n:
        try:
            c = sock.recv(n - len(buf))
        except Exception:
            break
        if not c:
            break
        buf += c
    return buf


def tls_wrap(sock):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(sock, server_hostname=HOST)


def best_effort_tls():
    """Best-effort direct TLS handshake (meaningful for separate TLS listeners)."""
    try:
        w = tls_wrap(connect())
        w.close()
        state["tls"] = "available"
    except Exception:
        if state["tls"] == "unknown":
            state["tls"] = "unavailable (plaintext)"


def eol_hint(service, version):
    if not version:
        return
    m = re.match(r"(\d+)(?:\.(\d+))?", str(version))
    if not m:
        return
    major = int(m.group(1))
    minor = int(m.group(2) or 0)
    thr = {"mysql": (5, 7), "mariadb": (10, 3), "redis": (6, 0),
           "postgres": (12, 0), "mongodb": (4, 4), "elasticsearch": (7, 0),
           "memcached": (1, 6), "couchdb": (3, 0)}
    if service in thr:
        tmaj, tmin = thr[service]
        if major < tmaj or (major == tmaj and minor < tmin):
            add("medium", "%s: version %s looks end-of-life/old - confirm CVEs via cve-lookup" % (service, version))


# --------------------------------------------------------------- Redis (RESP)
def resp_read(f):
    line = f.readline()
    if not line:
        return None
    t = line[:1]
    body = line[1:].rstrip(b"\r\n")
    if t in (b"+", b"-", b":"):
        return (t.decode(), body.decode("utf-8", "replace"))
    if t == b"$":
        n = int(body or b"-1")
        if n < 0:
            return ("$", None)
        if n > 64 * 1024 * 1024:                 # cap a hostile bulk length (64 MiB)
            raise ValueError("resp bulk too large")
        data = f.read(n)
        f.read(2)
        return ("$", data.decode("utf-8", "replace"))
    if t == b"*":
        n = int(body or b"-1")
        if n < 0:
            return ("*", None)
        if n > 100000:                           # cap a hostile array count (else OOM/CPU DoS)
            raise ValueError("resp array too large")
        return ("*", [resp_read(f) for _ in range(n)])
    return ("?", body.decode("utf-8", "replace"))


def redis_cmd(f, s, cmd):
    s.sendall((cmd + "\r\n").encode())
    return resp_read(f)


def redis_enum(f, s):
    # read-only enumeration shared by the no-auth and authenticated paths:
    # INFO server / CONFIG GET / DBSIZE / ACL LIST / INFO replication. No writes.
    inf = redis_cmd(f, s, "INFO server")
    if inf and inf[0] == "$" and inf[1]:
        for ln in inf[1].splitlines():
            if ln.startswith("redis_version:"):
                state["version"] = ln.split(":", 1)[1].strip()
            elif ln.startswith("os:"):
                facts["os"] = ln.split(":", 1)[1].strip()
            elif ln.startswith("config_file:"):
                facts["config_file"] = ln.split(":", 1)[1].strip()
            elif ln.startswith("executable:"):
                facts["executable"] = ln.split(":", 1)[1].strip()
    config_readable = False
    for key in ("requirepass", "protected-mode", "bind", "dir"):
        cg = redis_cmd(f, s, "CONFIG GET %s" % key)
        if cg and cg[0] == "*" and isinstance(cg[1], list) and len(cg[1]) >= 2:
            config_readable = True
            facts["config_" + key] = cg[1][1][1] if cg[1][1] else ""
    if config_readable:
        if facts.get("config_requirepass", "") == "":
            add("critical", "redis: requirepass is empty")
        if facts.get("config_protected-mode", "") == "no":
            add("high", "redis: protected-mode disabled")
        b = facts.get("config_bind", "")
        if b == "" or "0.0.0.0" in b or "*" in b or "::" == b:
            add("high", "redis: listening on all interfaces (bind=%r)" % b)
        add("high", "redis: CONFIG command enabled -> CONFIG SET dir/dbfilename + SAVE "
                    "RCE chain possible; rename-command/ACL it")
    else:
        add("info", "redis: CONFIG appears renamed/disabled (good hardening) - "
                    "bind/requirepass not readable")
    dbs = redis_cmd(f, s, "DBSIZE")
    if dbs and dbs[0] == ":":
        facts["keys"] = dbs[1]
        if dbs[1] not in ("0", None):
            add("high", "redis: %s keys readable (data exposure)" % dbs[1])
    acl = redis_cmd(f, s, "ACL LIST")
    if acl and acl[0] == "*" and isinstance(acl[1], list):
        rules = [x[1] for x in acl[1] if x and len(x) > 1 and x[1]]
        users = [re.sub(r"^user (\S+).*", r"\1", r) for r in rules]
        facts["acl_users"] = ",".join(users)[:120]
        if any("nopass" in (r or "") for r in rules):
            add("high", "redis: an ACL user is passwordless (nopass) - users: %s" % facts["acl_users"])
    rep = redis_cmd(f, s, "INFO replication")
    if rep and rep[0] == "$" and rep[1]:
        for ln in rep[1].splitlines():
            if ln.startswith("role:"):
                facts["role"] = ln.split(":", 1)[1].strip()
            elif ln.startswith("connected_slaves:"):
                facts["connected_slaves"] = ln.split(":", 1)[1].strip()


def audit_redis():
    s = connect()
    f = s.makefile("rb")
    r = redis_cmd(f, s, "PING")
    noauth = False
    if r and r[0] == "+" and r[1] == "PONG":
        noauth = True
    elif r and r[0] == "-":
        e = r[1]
        if "NOAUTH" in e:
            facts["auth"] = "required"
            add("info", "redis: authentication required (requirepass/ACL set)")
        elif "protected mode" in e.lower() or "DENIED" in e:
            add("medium", "redis: reachable; protected-mode is refusing remote commands")
            facts["auth"] = "protected-mode"
        else:
            facts["ping_error"] = e[:80]
    if noauth:
        facts["auth"] = "NONE"
        add("critical", "redis: NO AUTHENTICATION - any client can run commands")
        redis_enum(f, s)
        if ALLOW_WRITE:
            canary = "__dbaudit_%d__" % int(time.time())
            w = redis_cmd(f, s, "SET %s 1" % canary)
            if w and w[0] == "+" and w[1] == "OK":
                add("critical", "redis: WRITE access confirmed (canary key set) - data tamper / RCE risk")
                redis_cmd(f, s, "DEL %s" % canary)
                facts["canary"] = "set+deleted (cleaned up)"
    elif AUTHED and facts.get("auth") in ("required", "protected-mode"):
        # ONE authentication attempt via a RESP array (binary-safe), then read-only enum.
        arr = "*3\r\n$4\r\nAUTH\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n" % (
            len(CREDS_USER.encode()), CREDS_USER, len(CREDS_PASS.encode()), CREDS_PASS)
        try:
            s.sendall(arr.encode()); ar = resp_read(f)
        except Exception:
            ar = None
        if ar and ar[0] == "+" and (ar[1] or "").upper() == "OK":
            add("info", "redis: authenticated as %s - read-only enumeration (creds_source label only)" % CREDS_USER)
            redis_enum(f, s)
        else:
            add("info", "redis: authentication failed for %s (neutral)" % CREDS_USER)
    best_effort_tls()
    eol_hint("redis", state["version"])
    try:
        s.close()
    except Exception:
        pass


# ------------------------------------------------------- Elasticsearch (HTTP)
def http_get(scheme, path):
    import urllib.request
    import urllib.error
    url = "%s://%s:%d%s" % (scheme, HOST, PORT, path)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": "db-audit"})
    try:
        r = urllib.request.urlopen(req, timeout=TMO, context=ctx)
        return r.getcode(), r.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            body = e.read(2048).decode("utf-8", "replace")
        except Exception:
            body = ""
        return e.code, body
    except Exception as e:
        return None, str(e)


def http_get_full(scheme, path, auth=None):
    # additive variant returning (code, headers_dict, body); adds HTTP Basic when auth=(u,p).
    # SECURITY (inv 7): never auto-follow redirects while a credential may be attached.
    # urllib's default opener re-sends the Authorization header across a cross-origin 3xx
    # with NO same-origin check. Install a non-following opener and walk redirects by hand,
    # re-attaching the secret ONLY on a hop whose scheme/host/port is the original target.
    import urllib.request
    import urllib.error
    import urllib.parse

    class _NoFollow(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None  # surface the 3xx to us; we decide whether (and where) to follow

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # internal DB endpoints are routinely self-signed; the
                                      # same-origin guard below is what contains the credential
    opener = urllib.request.build_opener(_NoFollow, urllib.request.HTTPSHandler(context=ctx))

    def _is_target(u):
        q = urllib.parse.urlparse(u)
        dflt = 443 if q.scheme == "https" else 80
        return q.scheme == scheme and (q.hostname or "") == HOST and (q.port or dflt) == PORT

    cur = "%s://%s:%d%s" % (scheme, HOST, PORT, path)
    for _hop in range(6):
        hdrs = {"User-Agent": "db-audit"}
        if auth and _is_target(cur):      # attach the secret ONLY to the original target origin
            hdrs["Authorization"] = "Basic " + _b64.b64encode(("%s:%s" % auth).encode()).decode()
        req = urllib.request.Request(cur, headers=hdrs)
        try:
            r = opener.open(req, timeout=TMO)
        except urllib.error.HTTPError as e:
            try:
                hd = {k.lower(): v for k, v in e.getheaders()}
            except Exception:
                hd = {}
            try:
                body = e.read(2048).decode("utf-8", "replace")
            except Exception:
                body = ""
            return e.code, hd, body
        except Exception as e:
            return None, {}, str(e)
        code = r.getcode()
        hd = {k.lower(): v for k, v in r.getheaders()}
        if code in (301, 302, 303, 307, 308):
            loc = hd.get("location", "")
            nxt = urllib.parse.urljoin(cur, loc) if loc else ""
            if nxt and _is_target(nxt):
                cur = nxt
                continue                  # same-origin hop: follow, re-attach the secret next loop
            return code, hd, ""           # cross-origin / downgrade / no Location: STOP, secret stays on-target
        return code, hd, r.read(65536).decode("utf-8", "replace")
    return None, {}, "too many redirects"


# --- SCRAM (RFC 5802) client — shared by the authenticated postgres & mongo paths.
# One mechanism, one exchange, no fallback. The password builds the client proof only;
# it is never stored in facts/problems/out and never printed.
def _scram_hashfn(mech):
    return {"SHA-1": hashlib.sha1, "SHA-256": hashlib.sha256}[mech]

def scram_client_first(user):
    nonce = os.urandom(16).hex()
    u = user.replace("=", "=3D").replace(",", "=2C")
    bare = "n=%s,r=%s" % (u, nonce)
    return "n,," + bare, bare, nonce

def scram_client_final(mech, password, nonce, client_first_bare, server_first):
    hf = _scram_hashfn(mech)
    d = dict(x.split("=", 1) for x in server_first.split(",") if "=" in x)
    rnonce = d["r"]; salt = _b64.b64decode(d["s"]); iters = int(d["i"])
    if not rnonce.startswith(nonce):
        raise ValueError("SCRAM server-nonce mismatch")
    salted = hashlib.pbkdf2_hmac(hf().name, password.encode(), salt, iters)
    client_key = hmac.new(salted, b"Client Key", hf).digest()
    stored_key = hf(client_key).digest()
    cfinal_noproof = "c=biws,r=%s" % rnonce          # biws = base64("n,,")
    auth_msg = (client_first_bare + "," + server_first + "," + cfinal_noproof).encode()
    client_sig = hmac.new(stored_key, auth_msg, hf).digest()
    proof = bytes(a ^ b for a, b in zip(client_key, client_sig))
    return cfinal_noproof + ",p=" + _b64.b64encode(proof).decode()


def audit_es():
    scheme = "http"
    code, body = http_get("http", "/")
    if code is None:
        code, body = http_get("https", "/")
        scheme = "https"
        if code is not None:
            state["tls"] = "available (https)"
            state["reachable"] = True
    else:
        state["tls"] = "unavailable (plaintext http)"
        state["reachable"] = True
    if code is None:
        facts["error"] = body[:100]
        return
    facts["scheme"] = scheme
    if code == 200:
        add("critical", "elasticsearch: OPEN - HTTP 200 without authentication")
        try:
            j = json.loads(body)
            state["version"] = (j.get("version") or {}).get("number")
            facts["cluster_name"] = j.get("cluster_name")
        except Exception:
            pass
        c2, b2 = http_get(scheme, "/_cat/indices?format=json")
        if c2 == 200:
            try:
                idx = json.loads(b2)
                docs = 0
                for i in idx:
                    dc = str(i.get("docs.count", "") or "")
                    if dc.isdigit():
                        docs += int(dc)
                facts["index_count"] = len(idx)
                facts["doc_count"] = docs
                add("critical", "elasticsearch: %d indices / %d docs readable unauthenticated" % (len(idx), docs))
            except Exception:
                pass
        ch, hb = http_get(scheme, "/_cluster/health")
        if ch == 200:
            try:
                hh = json.loads(hb)
                facts["es_status"] = hh.get("status")
                facts["es_nodes"] = hh.get("number_of_nodes")
            except Exception:
                pass
        cs, sb = http_get(scheme, "/_snapshot/_all")
        if cs == 200 and sb and sb.strip() not in ("{}", ""):
            try:
                reps = json.loads(sb)
                if reps:
                    facts["snapshot_repos"] = ",".join(list(reps.keys()))[:120]
                    add("high", "elasticsearch: %d snapshot repositor(ies) readable unauthenticated - data exfil / restore vector" % len(reps))
            except Exception:
                pass
    elif code in (401, 403):
        facts["auth"] = "required"
        add("info", "elasticsearch: authentication required (HTTP %d)" % code)
        if AUTHED:
            ac, ah, ab = http_get_full(scheme, "/", (CREDS_USER, CREDS_PASS))
            if ac == 200:
                add("info", "elasticsearch: authenticated as %s - cluster metadata readable (creds_source label only)" % CREDS_USER)
                try:
                    state["version"] = (json.loads(ab).get("version") or {}).get("number")
                except Exception:
                    pass
            else:
                add("info", "elasticsearch: authentication failed for %s (HTTP %s, neutral)" % (CREDS_USER, ac))
    else:
        facts["http_code"] = code
    if scheme == "http":
        add("medium", "elasticsearch: served over cleartext HTTP (no TLS)")
    eol_hint("elasticsearch", state["version"])


# --------------------------------------------------------------- PostgreSQL
def audit_pg():
    # 1) SSLRequest  (len=8, code=80877103)  -> 'S' TLS, 'N' no TLS
    try:
        s = connect()
        s.sendall(struct.pack("!II", 8, 80877103))
        b = s.recv(1)
        if b == b"S":
            state["tls"] = "available"
        elif b == b"N":
            state["tls"] = "unavailable"
            add("medium", "postgresql: server does not offer TLS (SSLRequest -> N)")
        s.close()
    except Exception as e:
        facts["ssl_probe_error"] = str(e)[:80]

    # 2) StartupMessage trust test (fresh plaintext socket)
    for user in ("postgres",):
        try:
            s = connect()
            params = ("user\x00%s\x00database\x00%s\x00\x00" % (user, user)).encode()
            msg = struct.pack("!I", 8 + len(params)) + struct.pack("!I", 196608) + params
            s.sendall(msg)
            hdr = s.recv(1)
            if hdr == b"R":
                struct.unpack("!I", recvall(s, 4))[0]
                code = struct.unpack("!I", recvall(s, 4))[0]
                if code == 0:
                    add("critical", "postgresql: TRUST auth - user %r accepted with NO password" % user)
                    facts["auth"] = "trust"
                elif code == 3:
                    add("medium", "postgresql: cleartext-password auth for %r" % user)
                    facts["auth"] = "password(cleartext)"
                elif code == 5:
                    add("low", "postgresql: MD5 password auth (deprecated) for %r" % user)
                    facts["auth"] = "md5"
                elif code == 10:
                    facts["auth"] = "scram-sha-256"
                else:
                    facts["auth"] = "R:%d" % code
            elif hdr == b"E":
                ln = struct.unpack("!I", recvall(s, 4))[0]
                e = recvall(s, max(0, min(ln - 4, 2048))).decode("utf-8", "replace")
                e = e.replace("\x00", " ").strip()
                facts["startup_error"] = e[:120]
                if "no encryption" in e.lower() or "SSL" in e:
                    add("info", "postgresql: server requires TLS for this host (good)")
            try:
                s.sendall(b"X\x00\x00\x00\x04")
                s.close()
            except Exception:
                pass
        except Exception as e:
            facts.setdefault("startup_error", str(e)[:80])
    if state["tls"] == "unavailable" and str(facts.get("auth", "")).startswith("password"):
        add("high", "postgresql: cleartext password auth AND no TLS offered")
    if AUTHED:
        pg_authed()
    eol_hint("postgres", state["version"])


def _pg_msg(s):
    t = recvall(s, 1)
    if not t:
        return None, b""
    ln = struct.unpack("!I", recvall(s, 4))[0]
    return t, recvall(s, max(0, min(ln - 4, 65536)))

def pg_authed():
    # ONE authentication exchange with the server-advertised method (md5 or SASL/
    # SCRAM-SHA-256 — no fallback), then a read-only role check. Never writes.
    try:
        s = connect()
    except Exception as e:
        facts["authed_error"] = str(e)[:80]; return
    try:
        user = CREDS_USER
        params = ("user\x00%s\x00database\x00%s\x00\x00" % (user, user)).encode()
        s.sendall(struct.pack("!I", 8 + len(params)) + struct.pack("!I", 196608) + params)
        authed_ok = False
        for _ in range(8):
            t, data = _pg_msg(s)
            if t is None:
                break
            if t == b"R":
                code = struct.unpack("!I", data[:4])[0]
                if code == 0:
                    authed_ok = True; break
                elif code == 3:                                   # cleartext
                    pw = CREDS_PASS.encode() + b"\x00"
                    s.sendall(b"p" + struct.pack("!I", 4 + len(pw)) + pw)
                elif code == 5:                                   # md5
                    salt = data[4:8]
                    inner = hashlib.md5(CREDS_PASS.encode() + user.encode()).hexdigest()
                    tok = b"md5" + hashlib.md5(inner.encode() + salt).hexdigest().encode() + b"\x00"
                    s.sendall(b"p" + struct.pack("!I", 4 + len(tok)) + tok)
                elif code == 10:                                  # SASL
                    mechs = [m for m in data[4:].split(b"\x00") if m]
                    if b"SCRAM-SHA-256" not in mechs:
                        facts["authed_error"] = "SCRAM-SHA-256 not offered"; break
                    cfirst, cbare, nonce = scram_client_first(user)
                    ir = b"SCRAM-SHA-256\x00" + struct.pack("!I", len(cfirst)) + cfirst.encode()
                    s.sendall(b"p" + struct.pack("!I", 4 + len(ir)) + ir)
                    t2, d2 = _pg_msg(s)
                    if not (t2 == b"R" and struct.unpack("!I", d2[:4])[0] == 11):
                        facts["authed_error"] = "SCRAM: expected server-first"; break
                    cfinal = scram_client_final("SHA-256", CREDS_PASS, nonce, cbare, d2[4:].decode("utf-8", "replace"))
                    s.sendall(b"p" + struct.pack("!I", 4 + len(cfinal)) + cfinal.encode())
                    t3, d3 = _pg_msg(s)
                    if t3 == b"R" and struct.unpack("!I", d3[:4])[0] == 12:
                        continue                                  # next message is AuthenticationOk
                    facts["authed_error"] = "SCRAM: no final"; break
                else:
                    facts["authed_error"] = "auth method R:%d unsupported in stdlib" % code; break
            elif t == b"E":
                facts["authed_error"] = data.replace(b"\x00", b" ").decode("utf-8", "replace").strip()[:120]
                break
        if authed_ok:
            add("info", "postgresql: authenticated as %s - read-only role check (creds_source label only)" % user)
            q = (b"SELECT current_user, version(), "
                 b"coalesce((SELECT rolsuper::text FROM pg_roles WHERE rolname=current_user),'?')\x00")
            s.sendall(b"Q" + struct.pack("!I", 4 + len(q)) + q)
            cols = []
            for _ in range(24):
                t, data = _pg_msg(s)
                if t is None or t == b"Z":
                    break
                if t == b"D":
                    nc = struct.unpack("!H", data[:2])[0]; off = 2; row = []
                    for _c in range(nc):
                        cl = struct.unpack("!i", data[off:off + 4])[0]; off += 4
                        if cl < 0:
                            row.append(None)
                        else:
                            row.append(data[off:off + cl].decode("utf-8", "replace")); off += cl
                    cols = row
                elif t == b"E":
                    facts["authed_query_error"] = data.replace(b"\x00", b" ").decode("utf-8", "replace").strip()[:120]
                    break
            if cols:
                facts["authed_user"] = cols[0] if cols else None
                if len(cols) > 1 and cols[1]:
                    m = re.search(r"PostgreSQL (\d+\.\d+)", cols[1])
                    if m and not state["version"]:
                        state["version"] = m.group(1)
                if len(cols) > 2 and (cols[2] or "").lower() in ("t", "true"):
                    add("high", "postgresql: authenticated role %s is SUPERUSER" % user)
        else:
            add("info", "postgresql: authentication failed for %s (neutral)" % user)
        try:
            s.sendall(b"X\x00\x00\x00\x04"); s.close()
        except Exception:
            pass
    except Exception as e:
        facts.setdefault("authed_error", str(e)[:80])


# ----------------------------------------------------------------- MongoDB
def bson_cstr(s):
    return s.encode() + b"\x00"


def bson_str(v):
    b = v.encode() + b"\x00"
    return struct.pack("<i", len(b)) + b


def bson_doc(pairs):
    body = b""
    for t, n, v in pairs:
        body += bytes([t]) + bson_cstr(n) + v
    body += b"\x00"
    return struct.pack("<i", len(body) + 4) + body


def parse_bson(data, off=0):
    size = struct.unpack_from("<i", data, off)[0]
    end = off + size
    if size < 5 or end > len(data):             # reject a hostile/oversized doc length
        raise ValueError("bad bson doc size")
    off += 4
    d = {}
    while off < end - 1:
        prev = off
        t = data[off]
        off += 1
        ns = data.index(b"\x00", off)
        name = data[off:ns].decode("utf-8", "replace")
        off = ns + 1
        if t == 0x01:
            val = struct.unpack_from("<d", data, off)[0]; off += 8
        elif t == 0x02:
            ln = struct.unpack_from("<i", data, off)[0]; off += 4
            if ln < 1 or off + ln > end:        # reject negative/oversized string length
                raise ValueError("bad bson str len")
            val = data[off:off + ln - 1].decode("utf-8", "replace"); off += ln
        elif t == 0x03:
            val, off = parse_bson(data, off)
        elif t == 0x04:
            arr, off = parse_bson(data, off)
            val = [arr[k] for k in arr]
        elif t == 0x05:
            ln = struct.unpack_from("<i", data, off)[0]
            if ln < 0 or off + 5 + ln > end:    # reject negative/oversized binary length
                raise ValueError("bad bson bin len")
            off += 4 + 1 + ln
            val = "<binary>"
        elif t == 0x07:
            val = data[off:off + 12].hex(); off += 12
        elif t == 0x08:
            val = bool(data[off]); off += 1
        elif t == 0x09:
            val = struct.unpack_from("<q", data, off)[0]; off += 8
        elif t == 0x0A:
            val = None
        elif t == 0x10:
            val = struct.unpack_from("<i", data, off)[0]; off += 4
        elif t == 0x11 or t == 0x12:
            val = struct.unpack_from("<q", data, off)[0]; off += 8
        else:
            raise ValueError("unhandled bson type 0x%02x" % t)
        if off <= prev:                          # guarantee forward progress (hostile lengths can't loop)
            raise ValueError("bson no progress")
        d[name] = val
    return d, off


def mongo_cmd(sock, doc_bytes):
    flags = struct.pack("<I", 0)
    payload = flags + b"\x00" + doc_bytes          # OP_MSG, section kind 0
    header = struct.pack("<iiii", 16 + len(payload), 1, 0, 2013)
    sock.sendall(header + payload)
    hdr = recvall(sock, 16)
    if len(hdr) < 16:
        return None
    mlen = struct.unpack("<i", hdr[:4])[0]
    rest = recvall(sock, mlen - 16)
    if len(rest) < 6:
        return None
    try:
        doc, _ = parse_bson(rest[5:])             # skip flags(4)+kind(1)
        return doc
    except Exception:
        return None


def audit_mongo():
    try:
        s = connect()
    except Exception as e:
        facts["error"] = str(e)[:80]
        return
    # buildInfo first (note: can answer even WITH auth -> only used for version)
    try:
        r = mongo_cmd(s, bson_doc([(0x10, "buildInfo", struct.pack("<i", 1)),
                                   (0x02, "$db", bson_str("admin"))]))
        if r and r.get("version"):
            state["version"] = r.get("version")
            facts["buildinfo"] = "answered"
    except Exception as e:
        facts["buildinfo_error"] = str(e)[:80]
    # listDatabases = authoritative no-auth test
    try:
        r = mongo_cmd(s, bson_doc([(0x10, "listDatabases", struct.pack("<i", 1)),
                                   (0x02, "$db", bson_str("admin"))]))
        if r is None:
            facts["listdb"] = "no/å unparseable response"
        elif r.get("ok") == 1.0 and "databases" in r:
            dbs = r["databases"]
            facts["auth"] = "NONE"
            facts["db_count"] = len(dbs) if isinstance(dbs, list) else "?"
            add("critical", "mongodb: NO AUTHENTICATION - listDatabases returned the database list unauthenticated")
        else:
            msg = str(r.get("errmsg") or "")
            if r.get("code") == 13 or "auth" in msg.lower() or "not authorized" in msg.lower():
                facts["auth"] = "required"
                add("info", "mongodb: authentication required (%s)" % (msg[:60] or "Unauthorized"))
            else:
                facts["listdb_resp"] = (msg or str(r))[:100]
    except Exception as e:
        facts["listdb_error"] = str(e)[:80]
    # pre-auth topology via hello/isMaster (answers even when auth is enabled)
    try:
        r = mongo_cmd(s, bson_doc([(0x10, "hello", struct.pack("<i", 1)),
                                   (0x02, "$db", bson_str("admin"))]))
        if not r or r.get("ok") != 1.0:
            r = mongo_cmd(s, bson_doc([(0x10, "isMaster", struct.pack("<i", 1)),
                                       (0x02, "$db", bson_str("admin"))]))
        if r:
            if r.get("setName"):
                facts["replset"] = r.get("setName")
                facts["mongo_primary"] = r.get("primary") or ""
                hosts = r.get("hosts")
                if isinstance(hosts, list):
                    facts["replset_hosts"] = ",".join(str(h) for h in hosts)[:200]
                add("info", "mongodb: replica set '%s' topology disclosed pre-auth (hosts/primary readable)" % r.get("setName"))
            if r.get("msg") == "isdbgrid":
                facts["mongo_role"] = "mongos (sharded-cluster router)"
            if r.get("maxWireVersion") is not None:
                facts["max_wire"] = r.get("maxWireVersion")
    except Exception as e:
        facts.setdefault("hello_error", str(e)[:60])
    if AUTHED:
        add("info", "mongodb: authenticated SCRAM enumeration is not performed by the stdlib engine "
                    "(binary SASL payloads); authenticate with a native client (mongosh) manually — pre-auth posture reported (creds_source label only)")
    try:
        s.close()
    except Exception:
        pass
    best_effort_tls()
    eol_hint("mongodb", state["version"])


# ------------------------------------------------------------- MySQL/MariaDB
def read_packet(sock):
    h = recvall(sock, 4)
    if len(h) < 4:
        return None
    plen = h[0] | (h[1] << 8) | (h[2] << 16)
    return recvall(sock, plen)


def audit_mysql(service):
    try:
        s = connect()
    except Exception as e:
        facts["error"] = str(e)[:80]
        return
    payload = read_packet(s)
    try:
        s.close()
    except Exception:
        pass
    if not payload or len(payload) < 5:
        facts["error"] = "no/short handshake"
        return
    off = 0
    proto = payload[off]; off += 1
    if proto == 0xFF:
        txt = payload[3:].decode("latin1", "replace")
        facts["handshake"] = "error packet: %s" % txt[:80]
        m = re.search(r"\d+\.\d+\.\d+", txt)
        if m:
            state["version"] = m.group(0)
        eol_hint(service, state["version"])
        return
    end = payload.index(b"\x00", off)
    state["version"] = payload[off:end].decode("latin1", "replace")
    off = end + 1
    off += 4          # thread id
    off += 8          # auth-plugin-data-part-1
    off += 1          # filler
    caps = 0
    if off + 2 <= len(payload):
        caps = payload[off] | (payload[off + 1] << 8)
        off += 2
    if off + 5 <= len(payload):
        off += 1      # charset
        off += 2      # status
        caps |= (payload[off] | (payload[off + 1] << 8)) << 16
        off += 2
    facts["capabilities"] = "0x%08x" % caps
    if caps & 0x00000800:                       # CLIENT_SSL
        state["tls"] = "available"
    else:
        state["tls"] = "unavailable"
        add("medium", "%s: server does not advertise TLS (no CLIENT_SSL capability)" % service)
    low = payload.decode("latin1", "replace").lower()
    if "mysql_old_password" in low:
        add("medium", "%s: legacy pre-4.1 password hashing offered (mysql_old_password)" % service)
    for plug in ("caching_sha2_password", "mysql_native_password", "sha256_password", "auth_socket"):
        if plug in low:
            facts["auth_plugin"] = plug
            if plug == "mysql_native_password":
                add("low", "%s: default auth plugin mysql_native_password (weaker hash; prefer caching_sha2_password)" % service)
            break
    if not (caps & 0x00008000):                 # CLIENT_SECURE_CONNECTION
        add("medium", "%s: pre-4.1 secure-connection capability absent (very old/weak server)" % service)
    facts["server_version"] = state["version"]
    if AUTHED:
        # caching_sha2_password (MySQL 8 default) cannot complete over non-TLS in stdlib;
        # report the capability gap rather than shipping a fragile handshake.
        add("info", "%s: authenticated check needs TLS/a native client for %s; pre-auth posture reported (creds_source label only)"
            % (service, facts.get("auth_plugin", "the server auth plugin")))
    eol_hint(service, state["version"])


# ------------------------------------------------------------------- MSSQL
def audit_mssql():
    # UDP 1434 SQL Server Browser (information disclosure)
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(min(TMO, 3))
        u.sendto(b"\x02", (HOST, 1434))
        d, _ = u.recvfrom(4096)
        u.close()
        if d and d[0] == 0x05:
            text = d[3:].decode("latin1", "replace")
            facts["browser"] = text[:200]
            add("low", "mssql: SQL Server Browser (UDP 1434) exposed - leaks instance/version")
            m = re.search(r"Version;([0-9.]+)", text)
            if m:
                state["version"] = m.group(1)
    except Exception:
        pass
    # TCP PRELOGIN -> ENCRYPTION + VERSION tokens
    try:
        s = connect()
        tokens = [(0, 6), (1, 1), (2, 1), (3, 4)]
        hdrlen = len(tokens) * 5 + 1
        tbl = b""
        dat = b""
        offset = hdrlen
        vals = {0: b"\x00" * 6, 1: b"\x00", 2: b"\x00", 3: b"\x00" * 4}
        for tk, ln in tokens:
            tbl += bytes([tk]) + struct.pack("!H", offset) + struct.pack("!H", ln)
            offset += ln
            dat += vals[tk]
        tbl += b"\xff"
        prelogin = tbl + dat
        pkt = struct.pack("!BBHHBB", 0x12, 0x01, 8 + len(prelogin), 0, 1, 0) + prelogin
        s.sendall(pkt)
        head = recvall(s, 4)
        if head and len(head) >= 4:
            rlen = struct.unpack("!H", head[2:4])[0]
            rest = recvall(s, max(0, rlen - 4))
            i = 0
            enc = None
            ver = None
            while i < len(rest) and rest[i] != 0xFF and i + 5 <= len(rest):
                tk = rest[i]
                po = struct.unpack("!H", rest[i + 1:i + 3])[0]
                pl = struct.unpack("!H", rest[i + 3:i + 5])[0]
                i += 5
                seg = rest[po:po + pl]
                if tk == 1 and pl >= 1:
                    enc = seg[0]
                if tk == 0 and pl >= 4:
                    ver = "%d.%d.%d" % (seg[0], seg[1], (seg[2] << 8) | seg[3])
            if ver:
                state["version"] = ver
            if enc is not None:
                facts["encryption_token"] = enc
                if enc == 0x02:
                    state["tls"] = "unavailable"
                    add("medium", "mssql: TLS not supported (PRELOGIN ENCRYPT_NOT_SUP)")
                elif enc == 0x00:
                    state["tls"] = "available (off by default)"
                elif enc == 0x01:
                    state["tls"] = "available"
                elif enc == 0x03:
                    state["tls"] = "required"
        s.close()
    except Exception as e:
        facts["prelogin_error"] = str(e)[:80]
    facts["sa_empty_test"] = "run nmap ms-sql-empty-password / sqlcmd for sa blank-password"
    if AUTHED:
        add("info", "mssql: authenticated SQL-login check needs a native client (sqlcmd) — not shelled out to; pre-auth PRELOGIN posture reported (creds_source label only)")
    eol_hint("mssql", state["version"])


# ----------------------------------------------------------------- Memcached
def audit_memcached():
    try:
        s = connect()
    except Exception as e:
        facts["error"] = str(e)[:80]
        return
    try:
        f = s.makefile("rb")
        s.sendall(b"version\r\n")
        v = f.readline().decode("latin1", "replace").strip()
        if v.startswith("VERSION"):
            facts["auth"] = "NONE"
            state["version"] = v.split(" ", 1)[1].strip() if " " in v else ""
            add("critical", "memcached: NO AUTHENTICATION - answers commands unauthenticated (cached data exposure)")
            s.sendall(b"stats\r\n")
            stats = {}
            for _ in range(300):
                ln = f.readline().decode("latin1", "replace").strip()
                if not ln or ln.startswith("END"):
                    break
                m = re.match(r"STAT (\S+) (.*)", ln)
                if m:
                    stats[m.group(1)] = m.group(2).strip()
            if stats:
                facts["mc_items"] = stats.get("curr_items", "?")
                facts["mc_bytes"] = stats.get("bytes", "?")
                facts["mc_conns"] = stats.get("curr_connections", "?")
                if not state["version"]:
                    state["version"] = stats.get("version", "")
        else:
            facts["response"] = v[:80]
        s.close()
    except Exception as e:
        facts.setdefault("error", str(e)[:80])
    # UDP amplification / reflection (memcrashed, CVE-2018-1000115)
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(min(TMO, 3))
        u.sendto(struct.pack(">HHHH", 0, 0, 1, 0) + b"stats\r\n", (HOST, PORT))
        d, _ = u.recvfrom(65535); u.close()
        if d and len(d) > 8:
            facts["udp"] = "enabled"
            add("high", "memcached: UDP port answers - amplification/reflection DDoS vector (memcrashed, CVE-2018-1000115); disable UDP / restrict source IPs")
    except Exception:
        pass
    best_effort_tls()
    eol_hint("memcached", state["version"])


# ------------------------------------------------------------------- CouchDB
def audit_couchdb():
    scheme = "http"
    code, body = http_get("http", "/")
    if code is None:
        scheme = "https"; code, body = http_get("https", "/")
        if code is not None:
            state["tls"] = "available (https)"; state["reachable"] = True
    else:
        state["tls"] = "unavailable (plaintext http)"; state["reachable"] = True
    if code is None:
        facts["error"] = str(body)[:100]
        return
    facts["scheme"] = scheme
    try:
        j = json.loads(body)
        state["version"] = j.get("version")
        if j.get("couchdb") == "Welcome":
            facts["couchdb"] = "Welcome"
    except Exception:
        pass
    # anonymous database listing: a 200 proves anonymous READ is allowed
    # (require_valid_user off, or no admin / Admin Party) -- it does NOT prove the
    # absence of a server admin, so report what was observed, not "no admin".
    ca, ba = http_get(scheme, "/_all_dbs")
    if ca == 200:
        try:
            dbs = json.loads(ba)
            facts["db_count"] = len(dbs) if isinstance(dbs, list) else "?"
            facts["auth"] = "anonymous-read"
            add("critical", "couchdb: /_all_dbs readable without authentication - %s database(s) listable by anonymous clients (require_valid_user off, or no admin / Admin Party)" % facts["db_count"])
        except Exception:
            pass
    elif ca in (401, 403):
        facts["auth"] = "required"
        add("info", "couchdb: authentication required (HTTP %d)" % ca)
        if AUTHED:
            ac, ah, ab = http_get_full(scheme, "/_all_dbs", (CREDS_USER, CREDS_PASS))
            if ac == 200:
                try:
                    facts["db_count"] = len(json.loads(ab))
                except Exception:
                    pass
                add("info", "couchdb: authenticated as %s - %s database(s) listable (creds_source label only)" % (CREDS_USER, facts.get("db_count", "?")))
            else:
                add("info", "couchdb: authentication failed for %s (HTTP %s, neutral)" % (CREDS_USER, ac))
    # _config exposure: admin password hashes, secrets, OS-daemon RCE surface
    cc, _cb = http_get(scheme, "/_config")
    if cc == 200:
        facts["config"] = "readable"
        add("critical", "couchdb: /_config readable unauthenticated - admin hashes/secrets + OS-daemon (query_server/os_daemons) RCE surface")
    cn, bn = http_get(scheme, "/_membership")
    if cn == 200:
        try:
            mem = json.loads(bn)
            cl = mem.get("cluster_nodes") or mem.get("all_nodes")
            if isinstance(cl, list):
                facts["cluster_nodes"] = ",".join(str(x) for x in cl)[:160]
        except Exception:
            pass
    if scheme == "http":
        add("medium", "couchdb: served over cleartext HTTP (no TLS)")
    eol_hint("couchdb", state["version"])


# ===================== gated breadth engines (--breadth) =====================
def audit_oracle():
    # Benign TNS CONNECT only. We NEVER emit a listener COMMAND verb
    # (service_register/_update, reload, stop, status) — those change listener state.
    # Any version in the reply is parsed read-only; CVE-2012-1675 is an advisory, not a claim.
    try:
        s = connect()
    except Exception as e:
        facts["error"] = str(e)[:100]; return
    try:
        cd = (b"(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=arsenal-probe))"
              b"(ADDRESS=(PROTOCOL=TCP)(HOST=" + HOST.encode() + b")(PORT=" + str(PORT).encode() + b")))")
        params = struct.pack(">HHHHHHHHHHI", 0x0139, 0x012C, 0, 0x0800, 0x7FFF, 0x7F08, 0, 1, len(cd), 0x3A, 0)
        pad = b"\x00" * (58 - 8 - len(params))
        total = 58 + len(cd)
        pkt = struct.pack(">HHBBH", total, 0, 1, 0, 0) + params + pad + cd
        s.sendall(pkt)
        resp = recvall(s, 8)
        if len(resp) >= 5:
            state["reachable"] = True
            ptype = resp[4]
            try:
                ln = struct.unpack(">H", resp[0:2])[0]
                blob = resp + recvall(s, max(0, min(ln, 8192) - 8))
            except Exception:
                blob = resp
            facts["tns_packet"] = {2: "ACCEPT", 4: "REFUSE", 5: "REDIRECT", 11: "RESEND", 12: "MARKER"}.get(ptype, str(ptype))
            add("info", "oracle: TNS listener present (packet type %s)" % facts["tns_packet"])
            m = re.search(rb"(\d+\.\d+\.\d+\.\d+\.\d+)", blob) or re.search(rb"Version (\d+\.\d+\.\d+\.\d+)", blob)
            if m:
                state["version"] = m.group(1).decode("latin1")
                add("low", "oracle: TNS listener discloses version %s (information disclosure)" % state["version"])
            add("info", "oracle: unpatched listeners may permit TNS poisoning (CVE-2012-1675) — verify VALID_NODE_CHECKING_REGISTRATION / dynamic_registration config")
            if AUTHED:
                add("info", "oracle: authenticated login uses proprietary O5LOGON (not possible in stdlib) — authenticate manually with a native client; pre-auth posture reported")
        s.close()
    except Exception as e:
        facts["error"] = str(e)[:100]
    eol_hint("oracle", state["version"])


def _cql_frame(opcode, body=b"", stream=1, version=0x04):
    return struct.pack(">BBhBI", version, 0, stream, opcode, len(body)) + body

def _cql_read(s):
    hdr = recvall(s, 9)
    if len(hdr) < 9:
        return None, b""
    opcode = hdr[4]
    ln = struct.unpack(">I", hdr[5:9])[0]
    return opcode, recvall(s, min(ln, 65536))

def _cql_str(sv):
    b = sv.encode(); return struct.pack(">H", len(b)) + b

def audit_cassandra():
    try:
        s = connect()
    except Exception as e:
        facts["error"] = str(e)[:100]; return
    try:
        s.sendall(_cql_frame(0x05))                               # OPTIONS
        op, body = _cql_read(s)
        if op is None:
            facts["error"] = "no CQL response"; s.close(); return
        state["reachable"] = True
        cqlver = "3.0.0"
        if op == 0x06:                                            # SUPPORTED (string multimap)
            try:
                off = 2; n = struct.unpack(">H", body[0:2])[0]
                for _ in range(n):
                    kl = struct.unpack(">H", body[off:off + 2])[0]; off += 2
                    k = body[off:off + kl].decode("latin1"); off += kl
                    vl = struct.unpack(">H", body[off:off + 2])[0]; off += 2
                    vals = []
                    for _ in range(vl):
                        sl = struct.unpack(">H", body[off:off + 2])[0]; off += 2
                        vals.append(body[off:off + sl].decode("latin1")); off += sl
                    if k == "CQL_VERSION" and vals:
                        cqlver = vals[0]; facts["cql_version"] = vals[0]
            except Exception:
                pass
        body = struct.pack(">H", 1) + _cql_str("CQL_VERSION") + _cql_str(cqlver)
        s.sendall(_cql_frame(0x01, body))                         # STARTUP
        op, body = _cql_read(s)
        if op == 0x02:                                            # READY -> no auth
            add("critical", "cassandra: AllowAllAuthenticator — CQL STARTUP accepted with NO authentication")
        elif op == 0x03:                                          # AUTHENTICATE
            authr = ""
            try:
                al = struct.unpack(">H", body[0:2])[0]; authr = body[2:2 + al].decode("latin1")
            except Exception:
                pass
            facts["authenticator"] = authr or "required"
            add("info", "cassandra: authentication required (%s)" % (authr or "?"))
            if AUTHED:
                sasl = b"\x00" + CREDS_USER.encode() + b"\x00" + CREDS_PASS.encode()  # SASL PLAIN
                s.sendall(_cql_frame(0x0F, struct.pack(">i", len(sasl)) + sasl))      # AUTH_RESPONSE [bytes]
                op2, _b = _cql_read(s)
                add("info", "cassandra: authenticated as %s — read-only (creds_source label only)" % CREDS_USER
                    if op2 == 0x10 else "cassandra: authentication failed for %s (neutral)" % CREDS_USER)
        elif op == 0x00:
            add("info", "cassandra: server returned ERROR to STARTUP")
        if facts.get("cql_version"):
            add("info", "cassandra: if user-defined functions are enabled, authenticated UDF RCE surface (CVE-2021-44521) — verify enable_user_defined_functions")
        s.close()
    except Exception as e:
        facts["error"] = str(e)[:100]
    eol_hint("cassandra", state["version"])


def audit_etcd():
    auth = (CREDS_USER, CREDS_PASS) if AUTHED else None
    scheme = "http"
    code, hd, body = http_get_full("http", "/version", auth)
    if code is None:
        code, hd, body = http_get_full("https", "/version", auth); scheme = "https"
    if code is None:
        facts["error"] = str(body)[:100]; return
    state["reachable"] = True; facts["scheme"] = scheme
    if code == 200:
        try:
            j = json.loads(body); state["version"] = j.get("etcdserver"); facts["etcdcluster"] = j.get("etcdcluster")
        except Exception:
            pass
    c2, h2, b2 = http_get_full(scheme, "/v2/keys?recursive=false", auth)
    if c2 == 200:
        try:
            j2 = json.loads(b2)
            # Require positive etcd v2 shape (an "action" verb + a dict "node", or a confirmed
            # /version) before escalating — a bare 200 + arbitrary JSON from some OTHER HTTP API
            # must not inflate to CRITICAL / grade-F. Mirrors the /v2/members & clickhouse guards.
            is_etcd = isinstance(j2, dict) and isinstance(j2.get("node"), dict) \
                and ("action" in j2 or state.get("version"))
            if is_etcd:
                node = j2.get("node", {})
                nkeys = len(node.get("nodes", [])) if isinstance(node.get("nodes"), list) else 0
                if AUTHED:
                    add("info", "etcd: /v2/keys readable as %s (%d top-level key(s))" % (CREDS_USER, nkeys))
                else:
                    add("critical", "etcd: /v2/keys readable WITHOUT authentication (%d top-level key(s)) — cluster/secret/k8s-state exposure" % nkeys)
        except Exception:
            pass
    c3, h3, b3 = http_get_full(scheme, "/v2/members", auth)
    if c3 == 200 and '"clientURLs"' in (b3 or "") and not AUTHED:
        add("high", "etcd: /v2/members discloses cluster topology unauthenticated; version %s — review CVE-2020-15106 / CVE-2020-15112 / CVE-2020-15113" % (state["version"] or "?"))
    if scheme == "http":
        add("medium", "etcd: served over cleartext HTTP (no TLS)")
    eol_hint("etcd", state["version"])


def audit_clickhouse():
    import urllib.parse
    auth = (CREDS_USER, CREDS_PASS) if AUTHED else None
    scheme = "http"; q = urllib.parse.quote("SELECT version()")
    code, hd, body = http_get_full("http", "/?query=" + q, auth)
    if code is None:
        code, hd, body = http_get_full("https", "/?query=" + q, auth); scheme = "https"
    if code is None:
        facts["error"] = str(body)[:100]; return
    state["reachable"] = True; facts["scheme"] = scheme
    ver = (body or "").strip()
    if code == 200 and re.match(r"^\d+\.\d+", ver):
        state["version"] = ver
        c2, h2, b2 = http_get_full(scheme, "/?query=" + urllib.parse.quote("SELECT currentUser()"), auth)
        cu = (b2 or "").strip() if c2 == 200 else "?"
        if AUTHED:
            add("info", "clickhouse: authenticated as %s — version %s (currentUser=%s)" % (CREDS_USER, ver, cu))
        else:
            add("critical", "clickhouse: default user answers SELECT version() over HTTP without a password (version %s, currentUser=%s)" % (ver, cu))
    elif code in (401, 403, 516):
        facts["auth"] = "required"; add("info", "clickhouse: authentication required (HTTP %d)" % code)
    if scheme == "http":
        add("medium", "clickhouse: served over cleartext HTTP (no TLS)")
    eol_hint("clickhouse", state["version"])


def audit_influxdb():
    import urllib.parse
    auth = (CREDS_USER, CREDS_PASS) if AUTHED else None
    scheme = "http"
    code, hd, body = http_get_full("http", "/ping", auth)
    if code is None:
        code, hd, body = http_get_full("https", "/ping", auth); scheme = "https"
    if code is None:
        facts["error"] = str(body)[:100]; return
    state["reachable"] = True; facts["scheme"] = scheme
    state["version"] = hd.get("x-influxdb-version")
    c2, h2, b2 = http_get_full(scheme, "/query?q=" + urllib.parse.quote("SHOW DATABASES"), auth)
    parsed = False
    if c2 == 200:
        try:
            parsed = "results" in json.loads(b2)
        except Exception:
            parsed = False
    if parsed:
        if AUTHED:
            add("info", "influxdb: authenticated as %s — SHOW DATABASES ok; version %s" % (CREDS_USER, state["version"] or "?"))
        else:
            add("critical", "influxdb: /query SHOW DATABASES answered WITHOUT authentication (auth not enabled); version %s — 1.x JWT empty-secret bypass surface (CVE-2019-20933)" % (state["version"] or "?"))
    elif c2 in (401, 403):
        facts["auth"] = "required"; add("info", "influxdb: authentication required (HTTP %d)" % c2)
    if scheme == "http":
        add("medium", "influxdb: served over cleartext HTTP (no TLS)")
    eol_hint("influxdb", state["version"])


def audit_neo4j():
    # Bolt port -> handshake only (proves the port speaks Bolt; auth is in HELLO -> INFO).
    # HTTP port -> version discovery (served pre-auth by design -> INFO) + a GATED endpoint
    # check: HIGH only when a protected path answers 200 WITHOUT credentials.
    if PORT == 7687:
        try:
            s = connect()
            s.sendall(b"\x60\x60\xb0\x17" + struct.pack(">IIII", 0x00000104, 0x00000004, 0x00000003, 0))
            r = recvall(s, 4); s.close()
            if len(r) == 4:
                state["reachable"] = True
                ver = struct.unpack(">I", r)[0]
                add("info", "neo4j: Bolt handshake confirmed (agreed version dword 0x%08x); auth occurs in HELLO" % ver
                    if ver else "neo4j: Bolt present but no common protocol version")
        except Exception as e:
            facts["error"] = str(e)[:100]
        return
    auth = (CREDS_USER, CREDS_PASS) if AUTHED else None
    scheme = "http"
    code, hd, body = http_get_full("http", "/", auth)
    if code is None:
        code, hd, body = http_get_full("https", "/", auth); scheme = "https"
    if code is None:
        facts["error"] = str(body)[:100]; return
    state["reachable"] = True; facts["scheme"] = scheme
    if code == 200:
        try:
            state["version"] = json.loads(body).get("neo4j_version")
        except Exception:
            pass
        add("info", "neo4j: HTTP endpoint present, version %s (discovery doc is served pre-auth by design)" % (state["version"] or "?"))
    gc, gh, gb = http_get_full(scheme, "/db/data/", None)
    if gc == 200 and not AUTHED:
        add("high", "neo4j: data/management endpoint /db/data/ answered 200 WITHOUT credentials — review unauth RCE CVE-2021-34371")
    elif AUTHED:
        ac, ah, ab = http_get_full(scheme, "/db/data/", auth)
        if ac == 200:
            add("info", "neo4j: authenticated as %s — /db/data/ reachable" % CREDS_USER)
    if scheme == "http":
        add("medium", "neo4j: served over cleartext HTTP (no TLS)")
    eol_hint("neo4j", state["version"])


# ------------------------------------------------------------------- dispatch
try:
    if DB in BREADTH_ENGINES and not BREADTH:
        # defence-in-depth: the bash main loop already refuses this before any I/O
        print(json.dumps({"tool": "db-audit", "host": HOST, "port": PORT, "service": DB,
                          "reachable": False, "problems": ["[INFO] %s is a gated breadth engine (needs --breadth)" % DB]}))
        sys.exit(0)
    if DB in ("mysql", "mariadb"):
        audit_mysql(DB)
    elif DB == "mssql":
        audit_mssql()
    elif DB == "postgres":
        audit_pg()
    elif DB == "mongodb":
        audit_mongo()
    elif DB == "redis":
        audit_redis()
    elif DB == "elasticsearch":
        audit_es()
    elif DB == "memcached":
        audit_memcached()
    elif DB == "couchdb":
        audit_couchdb()
    elif DB == "oracle":
        audit_oracle()
    elif DB == "cassandra":
        audit_cassandra()
    elif DB == "etcd":
        audit_etcd()
    elif DB == "clickhouse":
        audit_clickhouse()
    elif DB == "influxdb":
        audit_influxdb()
    elif DB == "neo4j":
        audit_neo4j()
    else:
        print(json.dumps({"tool": "db-audit", "host": HOST, "port": PORT,
                          "problems": ["[CRITICAL] unknown engine %r" % DB]}))
        sys.exit(0)
except Exception as e:
    facts["fatal"] = str(e)[:120]

if NMAP_NOTE:
    facts["nmap"] = NMAP_NOTE[:300]
if NMAP_FINDING:
    add("critical", "%s: %s" % (DB, NMAP_FINDING))

if not state["reachable"]:
    problems = ["[INFO] %s: no response (host down, filtered, or not this service)" % DB]
    sevmax = "info"

finding = SEV.index(sevmax) >= SEV.index("low")

# product / cpe / engine -> graph_build + cve-lookup/vulndb anchor (default-on)
PRODUCT_MAP = {"mysql": "mysql", "mariadb": "mariadb", "mssql": "microsoft sql server",
               "postgres": "postgresql", "mongodb": "mongodb", "redis": "redis",
               "elasticsearch": "elasticsearch", "memcached": "memcached", "couchdb": "couchdb",
               "oracle": "oracle database", "cassandra": "cassandra", "etcd": "etcd",
               "clickhouse": "clickhouse", "influxdb": "influxdb", "neo4j": "neo4j"}
CPE_VENDOR = {"mysql": ("oracle", "mysql"), "mariadb": ("mariadb", "mariadb"),
              "mssql": ("microsoft", "sql_server"), "postgres": ("postgresql", "postgresql"),
              "mongodb": ("mongodb", "mongodb"), "redis": ("redis", "redis"),
              "elasticsearch": ("elastic", "elasticsearch"), "memcached": ("memcached", "memcached"),
              "couchdb": ("apache", "couchdb"),
              "oracle": ("oracle", "database_server"), "cassandra": ("apache", "cassandra"),
              "etcd": ("etcd", "etcd"), "clickhouse": ("clickhouse", "clickhouse"),
              "influxdb": ("influxdata", "influxdb"), "neo4j": ("neo4j", "neo4j")}
product = PRODUCT_MAP.get(DB, DB)
cpe = ""
if DB in CPE_VENDOR:
    ven, prod = CPE_VENDOR[DB]
    mver = re.match(r"[0-9][0-9A-Za-z.\-]*", str(state["version"] or ""))
    cpe = "cpe:2.3:a:%s:%s:%s:*:*:*:*:*:*:*" % (ven, prod, mver.group(0) if mver else "*")
db_grade = {"none": "A", "info": "A", "low": "B", "medium": "C",
            "high": "D", "critical": "F"}.get(sevmax, "C")

out = {
    "tool": "db-audit",
    "host": HOST,
    "port": PORT,
    "service": DB,
    "engine": DB,
    "product": product,
    "cpe": cpe,
    "reachable": state["reachable"],
    "version": state["version"],
    "tls": state["tls"],
    "severity_max": sevmax,
    "db_grade": db_grade,
    "finding": finding,
    "facts": facts,
    "problems": problems,
}
# authed fields are LABEL-ONLY; CREDS_PASS is never placed into out.
if AUTHED or CREDS_SRC:
    out["authenticated"] = AUTHED
    out["creds_source"] = CREDS_SRC or None
print(json.dumps(out))
PYBACKEND
}

# render one engine JSON blob as human text; also prints a FINDING\t<0|1> line
render_text() {
    RJSON="$1" python3 - <<'PYR'
import os, json, sys
try: sys.stdout.reconfigure(errors="backslashreplace")   # tolerate un-encodable fact bytes (cp1252/C locale)
except Exception: pass
d = json.loads(os.environ["RJSON"])
print("FINDING\t%s" % ("1" if d.get("finding") else "0"))
print("VER\t%s" % (d.get("version") or "?"))
print("GRADE\t%s" % (d.get("db_grade") or "?"))
print("TLS\t%s" % (d.get("tls") or "?"))
f = d.get("facts") or {}
if d.get("product"):
    print("FACT\tproduct = %s" % d.get("product"))
if d.get("cpe"):
    print("FACT\tcpe = %s" % d.get("cpe"))
if d.get("authenticated") is not None:
    print("FACT\tauthenticated = %s" % ("yes" if d.get("authenticated") else "no"))
if d.get("creds_source"):
    print("FACT\tcreds_source = %s" % d.get("creds_source"))
order = ["auth", "keys", "acl_users", "role", "connected_slaves",
         "cluster_name", "index_count", "doc_count", "es_status", "es_nodes", "snapshot_repos",
         "db_count", "config", "cluster_nodes",
         "replset", "mongo_primary", "replset_hosts", "mongo_role", "max_wire",
         "mc_items", "mc_bytes", "mc_conns", "udp",
         "server_version", "capabilities", "auth_plugin", "encryption_token", "browser",
         "config_requirepass", "config_protected-mode", "config_bind",
         "config_dir", "os", "startup_error", "nmap",
         "scheme", "etcdcluster", "authenticator", "cql_version", "tns_packet",
         "authed_user", "authed_error", "authed_query_error"]
for k in order:
    v = f.get(k)
    if v not in (None, ""):
        print("FACT\t%s = %s" % (k, v))
for p in d.get("problems") or []:
    print("PROB\t%s" % p)
if not (d.get("problems")):
    print("OK\tno issues detected")
PYR
}

# ----------------------------------------------------------- resolve a target --
# sets REPLY_HOST REPLY_PORT REPLY_TYPE ; returns 1 on resolve error
resolve_target() {
    local raw="$1" scheme="" hostport host port dbtype
    if [[ "$raw" == *"://"* ]]; then
        scheme="${raw%%://*}"
        hostport="${raw#*://}"
    else
        hostport="$raw"
    fi
    hostport="${hostport%/}"
    # IPv6-aware: [addr]:port, bracketed [addr], bare IPv6 (>=2 colons), or host:port
    if [[ "$hostport" == \[*\]* ]]; then
        host="${hostport#\[}"; host="${host%%\]*}"
        local rest="${hostport##*\]}"; port="${rest#:}"; [[ "$port" == "$rest" ]] && port=""
    elif [[ "$hostport" == *:*:* ]]; then
        host="$hostport"; port=""
    elif [[ "$hostport" == *:* ]]; then
        host="${hostport%:*}"; port="${hostport##*:}"
    else
        host="$hostport"; port=""
    fi

    # engine: scheme > --type > port map > nmap -sV guess
    if [[ -n "$scheme" ]]; then
        dbtype="$(norm_type "$scheme")"
    elif [[ -n "$FORCE_TYPE" ]]; then
        dbtype="$(norm_type "$FORCE_TYPE")"
    else
        dbtype=""
    fi
    [[ -z "$port" && -n "$PORT_OVERRIDE" ]] && port="$PORT_OVERRIDE"
    if [[ -z "$dbtype" && -n "$port" ]]; then
        dbtype="$(type_from_port "$port")"
    fi
    if [[ -z "$dbtype" && -n "$port" ]] && have nmap && [[ $NO_NMAP -eq 0 ]]; then
        local svc
        svc="$(nmap -Pn -n -p "$port" -sV "$host" 2>/dev/null | grep -iE "^${port}/tcp" | head -1)"
        case "$svc" in
            *mysql*)   dbtype=mysql ;;
            *ms-sql*|*mssql*) dbtype=mssql ;;
            *postgres*) dbtype=postgres ;;
            *mongod*)  dbtype=mongodb ;;
            *redis*)   dbtype=redis ;;
            *elasticsearch*|*http*) dbtype=elasticsearch ;;
        esac
    fi
    [[ -z "$dbtype" ]] && { err "cannot determine engine for '$raw' (use --type or a scheme)"; return 1; }
    [[ -z "$port" ]] && port="$(default_port "$dbtype")"
    [[ -z "$port" ]] && { err "no port for '$raw'"; return 1; }

    REPLY_HOST="$host"; REPLY_PORT="$port"; REPLY_TYPE="$dbtype"
    return 0
}

# ---------------------------------------------------------------------- main --
# Authorized-use banner to stderr (never pollutes stdout / --json).
printf '%s[db-audit]%s authorized / lab use only — read-only unless --allow-destructive (--breadth and --creds* stay read-only)\n' \
    "${C_DIM}" "${C_RST}" >&2
[[ ${AUTHED_REQUESTED} -eq 1 ]] && printf '%s[db-audit]%s authenticated read-only posture as %s — ONE login attempt per engine, no spray, no mutation; the target logs this\n' \
    "${C_DIM}" "${C_RST}" "${CREDS_SRC:-$CREDS_USER}" >&2

[[ ${JSON} -eq 0 ]] && info "db-audit — ${#TARGETS[@]} target(s), timeout ${TIMEOUT}s$( [[ $ALLOW_DESTRUCTIVE -eq 1 ]] && echo ' [DESTRUCTIVE PROBES ON]' )"

REPLY_HOST=""; REPLY_PORT=""; REPLY_TYPE=""
for raw in "${TARGETS[@]}"; do
    if ! resolve_target "$raw"; then
        [[ ${JSON} -eq 1 ]] && printf '{"tool":"db-audit","host":"%s","reachable":false,"problems":["could not identify DB engine/port (use --type or a scheme)"]}\n' "${raw//\"/}"
        EXIT_CODE=1; continue
    fi
    host="$REPLY_HOST"; port="$REPLY_PORT"; dbtype="$REPLY_TYPE"

    # breadth engines fail CLOSED: refused here, BEFORE any nmap/engine network contact
    case "$dbtype" in
        oracle|cassandra|etcd|clickhouse|influxdb|neo4j)
            if [[ ${BREADTH} -ne 1 ]]; then
                err "'${dbtype}' is a gated breadth engine; pass --breadth to enable (read-only version/topology only)"
                [[ ${JSON} -eq 1 ]] && printf '{"tool":"db-audit","host":"%s","port":"%s","service":"%s","reachable":false,"problems":["[INFO] %s is a gated breadth engine (needs --breadth)"]}\n' "${host//\"/}" "${port//\"/}" "$dbtype" "$dbtype"
                EXIT_CODE=1; continue
            fi ;;
    esac

    nnote=""; nfind=""
    if have nmap && [[ $NO_NMAP -eq 0 ]]; then
        { IFS= read -r nnote; IFS= read -r nfind; } < <(run_nmap "$host" "$port" "$dbtype")
    fi

    json="$(run_engine "$host" "$port" "$dbtype" "$nnote" "$nfind")"
    if [[ -z "$json" ]]; then
        err "engine produced no output for ${host}:${port}"
        [[ ${JSON} -eq 1 ]] && printf '{"tool":"db-audit","host":"%s","port":"%s","reachable":false,"problems":["engine produced no output"]}\n' "${host//\"/}" "${port//\"/}"
        EXIT_CODE=1; continue
    fi

    if [[ ${JSON} -eq 1 ]]; then
        printf '%s\n' "$json"
        printf '%s' "$json" | grep -q '"finding": *true' && EXIT_CODE=1
        continue
    fi

    rtext="$(render_text "$json")"
    section "${host}:${port}  ${C_DIM}(${dbtype})${C_RST}"
    printf '%s\n' "$rtext" | grep -q '^FINDING'$'\t''1' && EXIT_CODE=1
    while IFS=$'\t' read -r kind rest; do
        case "$kind" in
            VER)  field "Version" "$rest" ;;
            GRADE) field "Grade" "$rest" ;;
            TLS)  field "TLS" "$rest" ;;
            FACT) field "·" "$rest" ;;
            PROB)
                case "$rest" in
                    "[CRITICAL]"*|"[HIGH]"*) err  "$rest" ;;
                    "[MEDIUM]"*|"[LOW]"*)    warn "$rest" ;;
                    *)                       info "$rest" ;;
                esac ;;
            OK)   ok "$rest" ;;
        esac
    done < <(printf '%s\n' "$rtext" | grep -v '^FINDING'$'\t')
done

exit "${EXIT_CODE}"
