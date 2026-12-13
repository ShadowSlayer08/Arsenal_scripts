#!/usr/bin/env bash
#
# snmp-audit.sh — SNMP exposure & community-string analyser (UDP/161)
# =============================================================================
#   Read-only posture check for one or more SNMP agents. Reports:
#     * reachability            — does the agent answer at all?
#     * community guessing      — small default list (public/private/...) over
#                                 v2c then v1; any reply == readable SNMP
#     * version in use          — SNMPv1 / v2c (no auth, cleartext) vs v3 (USM)
#     * v3 availability          — engine-ID discovery probe (Report PDU)
#     * vendor/product          — sysObjectID + v3 engineID enterprise number ->
#                                 vendor (Cisco/Microsoft/Net-SNMP/...) -> product
#     * amplification           — readable v1/v2c flagged as a UDP reflection/
#                                 amplification DDoS vector (GETBULK)
#     * sysDescr highlights     — OS / device / software banner (→ cve-lookup)
#     * info exposure           — system group readable (contact/location/name);
#                                 sysContact/sysLocation PII + sysUpTime staleness
#     * writable-community risk — heuristic by default; opt-in no-op SET test
#                                 (--write-test, needs snmpset). Net-SNMP <=5.8
#                                 + RW == CVE-2020-15862 EXTEND-MIB root RCE.
#   Default engine is nmap NSE; a self-contained python3 engine is the fallback.
#   onesixtyone / snmpwalk / snmp-check are used when present. AUTHORIZED USE ONLY.
# =============================================================================
#
#   Guaranteed backend: nmap OR python3 (one is enough).
#   Optional (preferred when present): onesixtyone, snmpwalk, snmpget, snmpset,
#   snmp-check.
#
#   Quick start:
#     ./snmp-audit.sh 203.0.113.10
#     ./snmp-audit.sh --communities public,private,community 203.0.113.10
#     ./snmp-audit.sh --json 203.0.113.10
#     ./snmp-audit.sh --write-test 203.0.113.10        # opt-in, needs snmpset
#     ./snmp-audit.sh --no-nse 203.0.113.10            # force python engine
#
set -uo pipefail

SCRIPT_NAME="$(basename "$0")"

PORT_DEFAULT=161
TIMEOUT=5
JSON=0
USE_NSE=1
WRITE_TEST=0
GUESS=0              # --guess/--brute: active multi-community guessing (sweep + snmp-brute)
# ---- Phase-3 gated opt-in modes (all default OFF; read-only enumeration) ----
ENUMERATE=0          # --enumerate: deep read-only MIB walk (software/proc/topology/VACM)
ENUM_USERS=0         # --enum-users: SNMPv3 USM username oracle (noAuthNoPriv Report probe)
V3_CREDS=0           # --v3-creds: authenticated v3 authNoPriv/authPriv read-only walk
V3_CREDS_FILE=""     # --v3-creds-file: 0600 file supplying auth_pass=/priv_pass= out-of-band
V3_USER=""           # v3 security name (non-secret; net-snmp needs it on argv anyway)
V3_AUTHPROTO="SHA"   # non-secret protocol selector
V3_PRIVPROTO=""      # non-secret protocol selector (empty => authNoPriv)
V3_LEVEL=""          # derived: authPriv if a priv passphrase is present, else authNoPriv
V3_AUTH_PASS=""      # SECRET — from env/file/prompt only, NEVER argv, NEVER emitted
V3_PRIV_PASS=""      # SECRET — from env/file/prompt only, NEVER argv, NEVER emitted
ALLOW_WORLD_CREDS_FILE=0  # opt-in override to accept a looser-than-0600 --v3-creds-file
CREDS_SOURCE=""      # redacted label for --json (never the passphrase)
ENUM_MAX_ROWS=512    # bound each MIB-walk family so --enumerate can't be an amplifier
DEFAULT_COMMUNITIES="public,private,community,manager,cisco,snmp,admin,default,read,write,test,guest,security,monitor,netman"
COMMUNITIES=""       # resolved after arg parse: 'public' by default, full list under --guess
COMM_FILE=""
TARGETS=()
EXIT_CODE=0
# community names commonly configured read-write (heuristic risk flag)
RW_LIKELY="private|write|manager|admin|secret|rw|netman|security"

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
field()   { printf '    %s%-16s%s %s\n' "${C_DIM}" "$1" "${C_RST}" "$2"; }
section() { printf '\n%s%s== %s ==%s\n' "${C_BOLD}" "${C_C}" "$*" "${C_RST}"; }
have()    { command -v "$1" >/dev/null 2>&1; }
jesc()    { local s="${1//$'\r'/}"; s="${s//$'\t'/ }"; s="${s//$'\n'/ }"; s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; s="$(printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037\177')"; printf '%s' "$s"; }

usage() {
    cat <<EOF
${C_BOLD}${SCRIPT_NAME}${C_RST} — SNMP exposure & community-string analyser

USAGE:
    ${SCRIPT_NAME} [options] <host[:port]> [host[:port] ...]

OPTIONS:
        --guess, --brute    Opt-in: actively guess the built-in community list AND run
                            nmap snmp-brute. Default (no flag) tries ONLY 'public'.
    -c, --communities LIST  Comma-separated community list to try (implies --guess)
    -C, --community-file F  File of community strings, one per line (implies --guess)
    -p, --port PORT         Default UDP port (default: ${PORT_DEFAULT})
        --write-test        Opt-in writable-community probe via snmpset (no-op SET of
                            sysLocation back to its own value). Requires net-snmp snmpset.
        --enumerate         Opt-in deep READ-ONLY MIB walk (software/process inventory,
                            VACM, disclosed communities, ARP/route/interface/LLDP topology).
                            GET/GETNEXT/GETBULK only, bounded (${ENUM_MAX_ROWS} rows/family). Single-target.
        --enum-users        Opt-in SNMPv3 USM username enumeration via the noAuthNoPriv
                            Report-PDU oracle (sends NO auth material / NO passwords).
        --v3-creds USER[:AUTHPROTO[:PRIVPROTO]]
                            Opt-in authenticated SNMPv3 read-only walk. The argument carries
                            only the username + protocol names (never a passphrase). Single-target.
        --v3-creds-file F   0600 file with auth_pass=/priv_pass= lines (argv-free passphrase).
                            Otherwise read from \$SNMP_AUTH_PASS / \$SNMP_PRIV_PASS, or prompted.
        --no-nse            Force the python3 engine even if nmap is installed
    -t, --timeout SEC       Per-request timeout seconds (default: ${TIMEOUT})
        --json              Emit JSON (one object per host) instead of text
    -h, --help              Show this help

EXIT STATUS:
    0  no readable community / no issues
    1  at least one weakness / finding
    2  usage error

SAFETY:
    Read-only by default — community guessing and GETs only. The writable test is
    OFF unless --write-test is given, and even then it writes a value back to
    itself (no state change). The gated modes (--enumerate / --enum-users /
    --v3-creds) are also strictly read-only: GET/GETNEXT/GETBULK only, never a SET,
    never a USM user create/clone, no password spray. v3 passphrases enter via
    env / a 0600 file / an interactive prompt and NEVER touch any process argv.
    All three gated modes are single-target. AUTHORIZED USE ONLY.
EOF
}

# ------------------------------------------------------------- arg parsing --
while [[ $# -gt 0 ]]; do
    case "$1" in
        -c|--communities)   COMMUNITIES="${2:?}"; GUESS=1; shift 2 ;;
        -C|--community-file) COMM_FILE="${2:?}"; GUESS=1; shift 2 ;;
        --guess|--brute)    GUESS=1; shift ;;
        -p|--port)          PORT_DEFAULT="${2:?}"; shift 2 ;;
        --write-test)       WRITE_TEST=1; shift ;;
        --enumerate)        ENUMERATE=1; shift ;;
        --enum-users)       ENUM_USERS=1; shift ;;
        --v3-creds)         IFS=':' read -r V3_USER V3_AUTHPROTO V3_PRIVPROTO <<<"${2:?}"
                            [[ -n "$V3_AUTHPROTO" ]] || V3_AUTHPROTO="SHA"
                            V3_CREDS=1; shift 2 ;;
        --v3-creds-file)    V3_CREDS_FILE="${2:?}"; V3_CREDS=1; shift 2 ;;
        --allow-world-readable-creds-file) ALLOW_WORLD_CREDS_FILE=1; shift ;;
        --no-nse)           USE_NSE=0; shift ;;
        -t|--timeout)       TIMEOUT="${2:?}"; shift 2 ;;
        --json)             JSON=1; shift ;;
        -h|--help)          usage; exit 0 ;;
        --)                 shift; while [[ $# -gt 0 ]]; do TARGETS+=("$1"); shift; done ;;
        -*)                 err "unknown option: $1"; usage; exit 2 ;;
        *)                  TARGETS+=("$1"); shift ;;
    esac
done
[[ ${#TARGETS[@]} -eq 0 ]] && { err "no hosts given"; usage; exit 2; }

# build community list (file overrides/extends the default)
if [[ -n "$COMM_FILE" ]]; then
    [[ -r "$COMM_FILE" ]] || { err "cannot read --community-file: $COMM_FILE"; exit 2; }
    COMMUNITIES=""
    while IFS= read -r l; do l="${l%%#*}"; l="${l//[[:space:]]/}"; [[ -n "$l" ]] && COMMUNITIES+="${COMMUNITIES:+,}$l"; done < "$COMM_FILE"
fi
# Default is a SINGLE read-only 'public' GET. Active guessing (the full default
# list + nmap snmp-brute) only runs with --guess / --brute / -c / -C (opt-in).
if [[ -z "$COMMUNITIES" ]]; then
    if [[ ${GUESS} -eq 1 ]]; then COMMUNITIES="$DEFAULT_COMMUNITIES"; else COMMUNITIES="public"; fi
fi

ENGINE=""
if [[ ${USE_NSE} -eq 1 ]] && have nmap; then ENGINE="nmap"
elif have python3; then ENGINE="python3"
elif have nmap; then ENGINE="nmap"
else err "need nmap or python3"; exit 2; fi

# ---- embedded python3 SNMP engine (BER GetRequest; v1/v2c + v3 discovery) ---
read -r -d '' SNMP_PY <<'PYEOF' || true
import sys, socket, struct, random
try: sys.stdout.reconfigure(newline="\n", errors="backslashreplace")   # LF-only TSV + tolerate un-encodable server bytes (cp1252/C locale)
except Exception: pass
host=sys.argv[1]; port=int(sys.argv[2]); timeout=float(sys.argv[3])
communities=[c for c in sys.argv[4].split(",") if c]
OIDS=[("sysDescr","1.3.6.1.2.1.1.1.0"),("sysObjectID","1.3.6.1.2.1.1.2.0"),
      ("sysUpTime","1.3.6.1.2.1.1.3.0"),("sysContact","1.3.6.1.2.1.1.4.0"),
      ("sysName","1.3.6.1.2.1.1.5.0"),("sysLocation","1.3.6.1.2.1.1.6.0")]

def out(*a): sys.stdout.write("\t".join(str(x).replace("\t"," ").replace("\n"," ").replace("\r"," ") for x in a)+"\n")
def enc_len(n):
    if n<0x80: return bytes([n])
    b=[]
    while n: b.insert(0,n&0xff); n>>=8
    return bytes([0x80|len(b)])+bytes(b)
def tlv(tag,val): return bytes([tag])+enc_len(len(val))+val
def enc_int(n):
    if n==0: return tlv(0x02,b"\x00")
    o=[]; v=n
    while v: o.insert(0,v&0xff); v>>=8
    if o[0]&0x80: o.insert(0,0)
    return tlv(0x02,bytes(o))
def enc_str(s):
    if isinstance(s,str): s=s.encode("latin1","replace")
    return tlv(0x04,s)
def enc_oid(oid):
    p=[int(x) for x in oid.split(".")]
    body=[40*p[0]+p[1]]
    for a in p[2:]:
        if a<0x80: body.append(a)
        else:
            st=[a&0x7f]; a>>=7
            while a: st.insert(0,(a&0x7f)|0x80); a>>=7
            body.extend(st)
    return tlv(0x06,bytes(body))

def get_request(version,community,oids):
    rid=random.randint(1,0x7fffffff)
    vbl=b""
    for o in oids: vbl+=tlv(0x30, enc_oid(o)+tlv(0x05,b""))
    pdu=tlv(0xA0, enc_int(rid)+enc_int(0)+enc_int(0)+tlv(0x30,vbl))
    msg=tlv(0x30, enc_int(version)+enc_str(community)+pdu)
    return rid,msg

def parse_len(d,o):
    n=d[o]; o+=1
    if n<0x80: return n,o
    k=n&0x7f; v=0
    for _ in range(k): v=(v<<8)|d[o]; o+=1
    return v,o
def parse_tlv(d,o):
    tag=d[o]; o+=1
    ln,o=parse_len(d,o)
    return tag,d[o:o+ln],o+ln
def oid_str(b):
    if not b: return ""
    first=b[0]; res=[str(first//40),str(first%40)]; v=0
    for x in b[1:]:
        v=(v<<7)|(x&0x7f)
        if not x&0x80: res.append(str(v)); v=0
    return ".".join(res)
def val_str(tag,b):
    if tag==0x04: return b.decode("latin1","replace")
    if tag==0x06: return oid_str(b)
    if tag in (0x02,0x41,0x42,0x43,0x46):
        v=0
        for x in b: v=(v<<8)|x
        return str(v)
    if tag==0x40 and len(b)==4: return ".".join(str(x) for x in b)
    if tag==0x05: return ""
    return b.decode("latin1","replace")

def try_community(version,community):
    rid,msg=get_request(version,community,[o for _,o in OIDS])
    try:
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(timeout)
        s.sendto(msg,(host,port)); data,_=s.recvfrom(65535); s.close()
    except Exception:
        return None
    try:
        _,body,_=parse_tlv(data,0)          # outer SEQUENCE
        o=0
        _,_,o=parse_tlv(body,o)             # version
        _,_,o=parse_tlv(body,o)             # community
        ptag,pdu,_=parse_tlv(body,o)        # response PDU (0xA2)
        po=0
        _,_,po=parse_tlv(pdu,po)            # request-id
        _,errb,po=parse_tlv(pdu,po)         # error-status
        _,_,po=parse_tlv(pdu,po)            # error-index
        _,vbl,_=parse_tlv(pdu,po)           # varbind list
        vo=0; res={}
        while vo<len(vbl):
            _,vb,vo=parse_tlv(vbl,vo)
            io=0
            _,oidb,io=parse_tlv(vb,io)
            vtag,valb,io=parse_tlv(vb,io)
            res[oid_str(oidb)]=val_str(vtag,valb)
        return res
    except Exception:
        return None

def v3_discovery():
    # SNMPv3 engine-ID discovery: empty USM, reportable flag set. Any reply
    # (a Report PDU) means v3/USM is available.
    mid=random.randint(1,0x7fffffff)
    ghdr=tlv(0x30, enc_int(mid)+enc_int(65507)+enc_str(bytes([0x04]))+enc_int(3))
    usm=tlv(0x30, enc_str(b"")+enc_int(0)+enc_int(0)+enc_str(b"")+enc_str(b"")+enc_str(b""))
    sp=enc_str(usm)
    spdu=tlv(0x30, enc_str(b"")+enc_str(b"")+tlv(0xA0, enc_int(mid)+enc_int(0)+enc_int(0)+tlv(0x30,b"")))
    msg=tlv(0x30, enc_int(3)+ghdr+sp+spdu)
    try:
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(timeout)
        s.sendto(msg,(host,port)); data,_=s.recvfrom(65535); s.close()
    except Exception:
        return None
    # if we got any SNMPv3 datagram back, report supported + engineID if parseable
    try:
        _,body,_=parse_tlv(data,0)
        o=0
        _,verb,o=parse_tlv(body,o)
        if val_str(0x02,verb)!="3": return "supported"
        _,_,o=parse_tlv(body,o)             # msgGlobalData
        _,spb,o=parse_tlv(body,o)           # msgSecurityParameters (OCTET STRING)
        _,usmb,_=parse_tlv(spb,0)           # USM SEQUENCE
        _,eid,_=parse_tlv(usmb,0)           # engineID OCTET STRING
        return "supported engineID="+eid.hex()
    except Exception:
        return "supported"

found=False
for comm in communities:
    for ver,label in ((1,"v2c"),(0,"v1")):
        res=try_community(ver,comm)
        if res is not None:
            found=True
            out("COMMUNITY_OK",comm,label)
            for nm,oid in OIDS:
                if oid in res and res[oid]!="":
                    out("SYS",nm,res[oid])
            break
    if found: break

v3=v3_discovery()
if v3: out("V3",v3)
if not found and not v3: out("DEAD","no SNMP response")
PYEOF

# ---- embedded python3 SNMP *enumeration* engine (GATED modes only) ----------
# Second engine for --enumerate / --enum-users / --v3-creds. Strictly read-only:
# it only ever builds GET (0xA0) / GETBULK (0xA5) PDUs — never a SET. v3
# passphrases arrive via env (SNMP_AUTH_PASS / SNMP_PRIV_PASS), never argv, and
# are never emitted. authPriv is out of scope for stdlib (no block cipher) and
# degrades to a precondition note rather than a silent cleartext downgrade.
read -r -d '' SNMP_ENUM_PY <<'PYEOF' || true
import sys, socket, random, os, hashlib, hmac
try: sys.stdout.reconfigure(newline="\n", errors="backslashreplace")
except Exception: pass
host=sys.argv[1]; port=int(sys.argv[2]); timeout=float(sys.argv[3])
MODE=os.environ.get("MODE","enumerate")
COMMUNITY=os.environ.get("ENUM_COMMUNITY","public")
V3_USER=os.environ.get("V3_USER","")
V3_AUTHPROTO=os.environ.get("V3_AUTHPROTO","SHA").upper()
V3_LEVEL=os.environ.get("V3_LEVEL","authNoPriv")
AUTH_PASS=os.environ.get("SNMP_AUTH_PASS","")     # NEVER emitted to stdout/TSV
PRIV_PASS=os.environ.get("SNMP_PRIV_PASS","")     # NEVER emitted to stdout/TSV
try: MAXROWS=int(os.environ.get("ENUM_MAX_ROWS","512"))
except Exception: MAXROWS=512

def out(*a): sys.stdout.write("\t".join(str(x).replace("\t"," ").replace("\n"," ").replace("\r"," ") for x in a)+"\n")
def enc_len(n):
    if n<0x80: return bytes([n])
    b=[]
    while n: b.insert(0,n&0xff); n>>=8
    return bytes([0x80|len(b)])+bytes(b)
def tlv(tag,val): return bytes([tag])+enc_len(len(val))+val
def enc_int(n):
    if n==0: return tlv(0x02,b"\x00")
    o=[]; v=n
    while v: o.insert(0,v&0xff); v>>=8
    if o[0]&0x80: o.insert(0,0)
    return tlv(0x02,bytes(o))
def enc_str(s):
    if isinstance(s,str): s=s.encode("latin1","replace")
    return tlv(0x04,s)
def enc_oid(oid):
    p=[int(x) for x in oid.split(".")]
    body=[40*p[0]+p[1]]
    for a in p[2:]:
        if a<0x80: body.append(a)
        else:
            st=[a&0x7f]; a>>=7
            while a: st.insert(0,(a&0x7f)|0x80); a>>=7
            body.extend(st)
    return tlv(0x06,bytes(body))
def parse_len(d,o):
    n=d[o]; o+=1
    if n<0x80: return n,o
    k=n&0x7f; v=0
    for _ in range(k): v=(v<<8)|d[o]; o+=1
    return v,o
def parse_tlv(d,o):
    tag=d[o]; o+=1
    ln,o=parse_len(d,o)
    return tag,d[o:o+ln],o+ln
def oid_str(b):
    if not b: return ""
    first=b[0]; res=[str(first//40),str(first%40)]; v=0
    for x in b[1:]:
        v=(v<<7)|(x&0x7f)
        if not x&0x80: res.append(str(v)); v=0
    return ".".join(res)
def val_str(tag,b):
    if tag==0x04: return b.decode("latin1","replace")
    if tag==0x06: return oid_str(b)
    if tag in (0x02,0x41,0x42,0x43,0x46):
        v=0
        for x in b: v=(v<<8)|x
        return str(v)
    if tag==0x40 and len(b)==4: return ".".join(str(x) for x in b)
    return ""
def rid(): return random.randint(1,0x7fffffff)
def udp_xchg(msg):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(timeout)
    try:
        s.sendto(msg,(host,port)); data,_=s.recvfrom(65535)
    finally:
        try: s.close()
        except Exception: pass
    return data
EXC_TAGS=(0x80,0x81,0x82)   # noSuchObject / noSuchInstance / endOfMibView
def _resp_varbinds(data):   # v1/v2c response: SEQ{ ver, community, PDU{ rid, err, idx, VBL } }
    _,body,_=parse_tlv(data,0); o=0
    _,_,o=parse_tlv(body,o); _,_,o=parse_tlv(body,o)
    _,pdu,_=parse_tlv(body,o); po=0
    _,_,po=parse_tlv(pdu,po); _,_,po=parse_tlv(pdu,po); _,_,po=parse_tlv(pdu,po)
    _,vbl,_=parse_tlv(pdu,po)
    return vbl
def get_v2c(oids):
    r=rid()
    vbl=b"".join(tlv(0x30, enc_oid(o)+tlv(0x05,b"")) for o in oids)
    pdu=tlv(0xA0, enc_int(r)+enc_int(0)+enc_int(0)+tlv(0x30,vbl))     # GET (0xA0)
    msg=tlv(0x30, enc_int(1)+enc_str(COMMUNITY)+pdu)
    try: data=udp_xchg(msg)
    except Exception: return {}
    try:
        vbl2=_resp_varbinds(data); res={}; vo=0
        while vo<len(vbl2):
            _,vb,vo=parse_tlv(vbl2,vo); io=0
            _,oidb,io=parse_tlv(vb,io); vt,vv,io=parse_tlv(vb,io)
            if vt not in EXC_TAGS: res[oid_str(oidb)]=val_str(vt,vv)
        return res
    except Exception: return {}
def walk_v2c(root):
    rows=[]; cur=root; it=0
    while len(rows)<MAXROWS and it<=MAXROWS:
        it+=1; r=rid()
        vbl=tlv(0x30, enc_oid(cur)+tlv(0x05,b""))
        pdu=tlv(0xA5, enc_int(r)+enc_int(0)+enc_int(10)+tlv(0x30,vbl))  # GETBULK non-rep=0 max-rep=10
        msg=tlv(0x30, enc_int(1)+enc_str(COMMUNITY)+pdu)
        try: data=udp_xchg(msg)
        except Exception: break
        try: vbl2=_resp_varbinds(data)
        except Exception: break
        vo=0; last=None; got=0; done=False
        while vo<len(vbl2):
            try:
                _,vb,vo=parse_tlv(vbl2,vo); io=0
                _,oidb,io=parse_tlv(vb,io); vt,vv,io=parse_tlv(vb,io)
            except Exception: done=True; break
            os_=oid_str(oidb); last=os_
            if vt in EXC_TAGS: done=True; break
            if not (os_==root or os_.startswith(root+".")): done=True; break   # left the subtree
            rows.append((os_,vt,val_str(vt,vv))); got+=1
            if len(rows)>=MAXROWS: done=True; break
        if done or got==0 or last is None: break
        cur=last
    return rows
def main_enumerate():
    sw=walk_v2c("1.3.6.1.2.1.25.6.3.1.2")                  # hrSWInstalledName
    out("SW_COUNT", len(sw), 1 if len(sw)>=MAXROWS else 0)
    for _,_,v in sw[:25]:
        if v: out("SW", v)
    pr=walk_v2c("1.3.6.1.2.1.25.4.2.1.2")                  # hrSWRunName (NAMES only; never hrSWRunParameters)
    out("PROC", len(pr), 1 if len(pr)>=MAXROWS else 0)
    for _,_,v in pr[:25]:
        if v: out("PROCNAME", v)
    u=get_v2c(["1.3.6.1.2.1.25.1.5.0"])                    # hrSystemNumUsers.0
    for _,v in (u.items() if u else []): out("USERS", v); break
    for _,_,v in walk_v2c("1.3.6.1.6.3.18.1.1.1.2"):       # snmpCommunityName (credential disclosure)
        if v: out("COMM", v)
    va=walk_v2c("1.3.6.1.6.3.16.1.4")                      # vacmAccessTable
    out("VACM", "readable" if va else "restricted", len(va))
    out("TOPO","arp",len(walk_v2c("1.3.6.1.2.1.4.22.1.2")))        # ipNetToMediaPhysAddress
    out("TOPO","routes",len(walk_v2c("1.3.6.1.2.1.4.24.4.1.1")))   # ipCidrRouteDest
    out("TOPO","interfaces",len(walk_v2c("1.3.6.1.2.1.2.2.1.2")))  # ifDescr
    for _,_,v in walk_v2c("1.0.8802.1.1.2.1.4.1.1.9")[:15]:        # LLDP remote sysname
        if v: out("LLDP", v)
    for _,_,v in walk_v2c("1.3.6.1.4.1.9.9.23.1.2.1.1.6")[:15]:    # CDP neighbor device-id
        if v: out("LLDP", v)
def v3_discover():
    mid=rid()
    ghdr=tlv(0x30, enc_int(mid)+enc_int(65507)+enc_str(bytes([0x04]))+enc_int(3))
    usm=tlv(0x30, enc_str(b"")+enc_int(0)+enc_int(0)+enc_str(b"")+enc_str(b"")+enc_str(b""))
    spdu=tlv(0x30, enc_str(b"")+enc_str(b"")+tlv(0xA0, enc_int(mid)+enc_int(0)+enc_int(0)+tlv(0x30,b"")))
    msg=tlv(0x30, enc_int(3)+ghdr+enc_str(usm)+spdu)
    try: data=udp_xchg(msg)
    except Exception: return None
    try:
        _,body,_=parse_tlv(data,0); o=0
        _,_,o=parse_tlv(body,o)        # version
        _,_,o=parse_tlv(body,o)        # msgGlobalData
        _,spb,o=parse_tlv(body,o)      # msgSecurityParameters
        _,usmb,_=parse_tlv(spb,0); uo=0
        _,eid,uo=parse_tlv(usmb,uo)    # engineID
        _,bb,uo=parse_tlv(usmb,uo)     # engineBoots
        _,tb,uo=parse_tlv(usmb,uo)     # engineTime
        return (eid, int(val_str(0x02,bb) or "0"), int(val_str(0x02,tb) or "0"))
    except Exception:
        return None
USM_USERS=["admin","administrator","manager","operator","monitor","root","snmp",
           "snmpuser","snmpv3","user","cisco","netman","security","guest",
           "readonly","readwrite","initial","test","public","private"]
# usmStats base 1.3.6.1.6.3.15.1.1 — RFC 3414 processing-error oracle. ONLY
# UnsupportedSecLevels / WrongDigests prove a name exists; UnknownEngineIDs and
# NotInTimeWindows are discovery/time errors and are NOT counted as a hit.
USMSTATS={"1.3.6.1.6.3.15.1.1.1.0":"exists",   # usmStatsUnsupportedSecLevels
          "1.3.6.1.6.3.15.1.1.2.0":"timewin",  # usmStatsNotInTimeWindows
          "1.3.6.1.6.3.15.1.1.3.0":"unknown",  # usmStatsUnknownUserNames
          "1.3.6.1.6.3.15.1.1.4.0":"engineid", # usmStatsUnknownEngineIDs
          "1.3.6.1.6.3.15.1.1.5.0":"exists"}   # usmStatsWrongDigests
def _report_oid(data):
    _,body,_=parse_tlv(data,0); o=0
    _,_,o=parse_tlv(body,o); _,_,o=parse_tlv(body,o); _,_,o=parse_tlv(body,o)
    _,spdu2,_=parse_tlv(body,o); so=0                 # scopedPDU (plaintext under noAuthNoPriv)
    _,_,so=parse_tlv(spdu2,so); _,_,so=parse_tlv(spdu2,so)
    ptag,pdu,_=parse_tlv(spdu2,so); po=0
    _,_,po=parse_tlv(pdu,po); _,_,po=parse_tlv(pdu,po); _,_,po=parse_tlv(pdu,po)
    _,vbl,_=parse_tlv(pdu,po); vo=0
    while vo<len(vbl):
        _,vb,vo=parse_tlv(vbl,vo); io=0
        _,oidb,io=parse_tlv(vb,io)
        return ptag, oid_str(oidb)
    return ptag, None
def probe_user(eid, boots, tm, user):
    mid=rid()
    ghdr=tlv(0x30, enc_int(mid)+enc_int(65507)+enc_str(bytes([0x04]))+enc_int(3))
    usm=tlv(0x30, enc_str(eid)+enc_int(boots)+enc_int(tm)+enc_str(user.encode("latin1","replace"))+enc_str(b"")+enc_str(b""))
    spdu=tlv(0x30, enc_str(eid)+enc_str(b"")+tlv(0xA0, enc_int(mid)+enc_int(0)+enc_int(0)+tlv(0x30,b"")))
    msg=tlv(0x30, enc_int(3)+ghdr+enc_str(usm)+spdu)
    try: data=udp_xchg(msg)
    except Exception: return None
    try:
        _,roid=_report_oid(data); return roid
    except Exception: return None
def main_enumusers():
    disc=v3_discover()
    if not disc: out("USMNOTE","no SNMPv3/USM engine (discovery failed)"); return
    eid,boots,tm=disc
    out("ENGINEID", eid.hex())
    seen=set()
    for u in USM_USERS:
        roid=probe_user(eid,boots,tm,u)
        if roid and USMSTATS.get(roid)=="exists" and u not in seen:
            seen.add(u); out("USMUSER", u)
def _hashfn():
    return hashlib.md5 if V3_AUTHPROTO in ("MD5","HMAC-MD5","USMHMACMD5") else hashlib.sha1
def _ku(password):                                     # RFC 3414 A.2 password-to-key
    pw=password.encode("latin1","replace") or b"\x00"
    h=_hashfn()(); cnt=0; idx=0; pl=len(pw)
    while cnt<1048576:
        c=bytearray(64)
        for i in range(64): c[i]=pw[idx%pl]; idx+=1
        h.update(bytes(c)); cnt+=64
    return h.digest()
def _kul(ku, eid):                                     # key localization
    return _hashfn()(ku+eid+ku).digest()
def v3_authwalk():
    if V3_AUTHPROTO not in ("MD5","SHA","SHA1","HMAC-MD5","HMAC-SHA","USMHMACMD5","USMHMACSHA"):
        out("V3NOTE","SHA-2 auth needs net-snmp; stdlib fallback does MD5/SHA-1 only"); out("V3AUTH","skipped"); return
    if V3_LEVEL=="authPriv":
        out("V3NOTE","authPriv needs net-snmp (no stdlib block cipher); encrypted walk skipped (no cleartext downgrade)"); out("V3AUTH","skipped"); return
    if not AUTH_PASS:
        out("V3NOTE","no auth passphrase"); out("V3AUTH","skipped"); return
    disc=v3_discover()
    if not disc: out("V3NOTE","v3 discovery failed"); out("V3AUTH","failed"); return
    eid,boots,tm=disc
    kul=_kul(_ku(AUTH_PASS), eid); hf=_hashfn()
    sysoids=["1.3.6.1.2.1.1.1.0","1.3.6.1.2.1.1.2.0","1.3.6.1.2.1.1.3.0",
             "1.3.6.1.2.1.1.4.0","1.3.6.1.2.1.1.5.0","1.3.6.1.2.1.1.6.0"]
    names={"1.3.6.1.2.1.1.1.0":"sysDescr","1.3.6.1.2.1.1.2.0":"sysObjectID",
           "1.3.6.1.2.1.1.3.0":"sysUpTime","1.3.6.1.2.1.1.4.0":"sysContact",
           "1.3.6.1.2.1.1.5.0":"sysName","1.3.6.1.2.1.1.6.0":"sysLocation"}
    for attempt in (1,2):
        mid=rid()
        ghdr=tlv(0x30, enc_int(mid)+enc_int(65507)+enc_str(bytes([0x05]))+enc_int(3))  # authFlag|reportable
        nonce=bytes(random.randint(0,255) for _ in range(12))
        usm=tlv(0x30, enc_str(eid)+enc_int(boots)+enc_int(tm)+enc_str(V3_USER.encode("latin1","replace"))+enc_str(nonce)+enc_str(b""))
        vbl=b"".join(tlv(0x30, enc_oid(o)+tlv(0x05,b"")) for o in sysoids)
        spdu=tlv(0x30, enc_str(eid)+enc_str(b"")+tlv(0xA0, enc_int(mid)+enc_int(0)+enc_int(0)+tlv(0x30,vbl)))
        msg=tlv(0x30, enc_int(3)+ghdr+enc_str(usm)+spdu)
        i=msg.find(nonce)
        if i<0 or msg.find(nonce,i+1)!=-1:                 # placeholder must be unique to splice the MAC
            out("V3NOTE","auth param splice failed"); out("V3AUTH","failed"); return
        mac=hmac.new(kul,msg,hf).digest()[:12]
        msg=msg[:i]+mac+msg[i+12:]
        try: data=udp_xchg(msg)
        except Exception: out("V3AUTH","failed"); out("V3NOTE","no response"); return
        try:
            ptag,roid=_report_oid(data)
        except Exception:
            out("V3AUTH","failed"); out("V3NOTE","unparseable reply"); return
        if ptag==0xA8:                                     # Report PDU => error
            if roid=="1.3.6.1.6.3.15.1.1.2.0" and attempt==1:   # NotInTimeWindows: resync + retry once
                d2=v3_discover()
                if d2: eid,boots,tm=d2; continue
            out("V3AUTH","failed")
            out("V3NOTE","wrong auth passphrase (usmStatsWrongDigests)" if roid=="1.3.6.1.6.3.15.1.1.5.0" else "v3 report "+(roid or "unknown"))
            return
        out("V3AUTH","success"); out("V3LEVEL", V3_LEVEL)
        try:
            _,body,_=parse_tlv(data,0); o=0
            _,_,o=parse_tlv(body,o); _,_,o=parse_tlv(body,o); _,_,o=parse_tlv(body,o)
            _,spdu2,_=parse_tlv(body,o); so=0
            _,_,so=parse_tlv(spdu2,so); _,_,so=parse_tlv(spdu2,so)
            _,pdu,_=parse_tlv(spdu2,so); po=0
            _,_,po=parse_tlv(pdu,po); _,_,po=parse_tlv(pdu,po); _,_,po=parse_tlv(pdu,po)
            _,vbl2,_=parse_tlv(pdu,po); vo=0
            while vo<len(vbl2):
                _,vb,vo=parse_tlv(vbl2,vo); io=0
                _,oidb,io=parse_tlv(vb,io); vt,vv,io=parse_tlv(vb,io)
                nm=names.get(oid_str(oidb))
                if nm and vt not in EXC_TAGS: out("SYS", nm, val_str(vt,vv))
        except Exception: pass
        return
try:
    if MODE=="enumerate": main_enumerate()
    elif MODE=="enumusers": main_enumusers()
    elif MODE=="v3walk": v3_authwalk()
except Exception:
    out("ERR","engine error")       # never interpolate env/secret into an error line
PYEOF

# ---- nmap NSE engine --------------------------------------------------------
nse_probe() {  # <host> <port>
    local host="$1" port="$2" out commdb="" scripts="snmp-info,snmp-sysdescr"
    # snmp-brute (active community guessing) only under --guess, fed OUR list via a
    # temp db; if mktemp fails we skip brute rather than fall back to nmap's big dict.
    local args=()
    # GATED accelerator: the deep inventory NSE scripts run ONLY under --enumerate.
    [[ ${ENUMERATE} -eq 1 ]] && scripts="${scripts},snmp-processes,snmp-win32-software,snmp-netstat,snmp-interfaces,snmp-win32-users"
    if [[ ${GUESS} -eq 1 ]]; then
        commdb="$(mktemp 2>/dev/null || echo "")"
        if [[ -n "$commdb" ]]; then
            printf '%s\n' "${COMMUNITIES//,/$'\n'}" > "$commdb"
            scripts="${scripts},snmp-brute"; args=(--script-args "snmp-brute.communitiesdb=$commdb")
        else
            warn "mktemp unavailable; skipping snmp-brute (not falling back to nmap's default list)"
        fi
    fi
    out="$(nmap -Pn -sU -p "$port" --script "$scripts" "${args[@]}" \
            --host-timeout "$((TIMEOUT*10))"s "$host" 2>/dev/null)"
    [[ -n "$commdb" ]] && rm -f "$commdb"
    NSE_ENUM=""; [[ ${ENUMERATE} -eq 1 ]] && NSE_ENUM="$out"   # raw enum-script output (accelerator; python is primary)
    # communities discovered by snmp-brute ("public - Valid credentials")
    NSE_COMMS="$(echo "$out" | grep -iE 'Valid credentials' | sed -E 's/\|_? *//; s/ - Valid credentials.*//' | awk '{print $1}' | sort -u | paste -sd, -)"
    NSE_SYSDESCR="$(echo "$out" | grep -iE 'snmp-sysdescr|Software:|System description' | sed -E 's/^\|_? *//' | head -3 | paste -sd' ' -)"
    [[ -z "$NSE_SYSDESCR" ]] && NSE_SYSDESCR="$(echo "$out" | sed -n '/snmp-info/,/^[^|]/p' | grep -iE 'engineIDData|enterprise' | head -1 | sed -E 's/^\|_? *//')"
}

# ---- python3 engine ---------------------------------------------------------
py_probe() {  # <host> <port>
    local host="$1" port="$2" k a b
    PY_COMMS=""; PY_VER=""; PY_SYSDESCR=""; PY_SYSNAME=""; PY_SYSLOC=""; PY_V3=""; PY_DEAD=1
    PY_SYSOID=""; PY_UPTIME=""; PY_CONTACT=""
    while IFS=$'\t' read -r k a b; do
        case "$k" in
            COMMUNITY_OK) PY_COMMS="${PY_COMMS:+$PY_COMMS,}$a"; PY_VER="$b"; PY_DEAD=0 ;;
            SYS)
                case "$a" in
                    sysDescr)    PY_SYSDESCR="$b" ;;
                    sysObjectID) PY_SYSOID="$b" ;;
                    sysUpTime)   PY_UPTIME="$b" ;;
                    sysContact)  PY_CONTACT="$b" ;;
                    sysName)     PY_SYSNAME="$b" ;;
                    sysLocation) PY_SYSLOC="$b" ;;
                esac ;;
            V3)   PY_V3="$a"; PY_DEAD=0 ;;
            DEAD) PY_DEAD=1 ;;
        esac
    done < <(python3 -I -c "$SNMP_PY" "$host" "$port" "$TIMEOUT" "$COMMUNITIES" 2>/dev/null)
}

# ---- GATED: deep MIB walk engine (--enumerate), python3 stdlib --------------
py_enum() {  # <host> <port> <community>
    local host="$1" port="$2" comm="$3" k a b
    EN_SW_COUNT=""; EN_SW_CAP=0; EN_PROC=""; EN_PROC_CAP=0; EN_USERS=""; EN_VACM=""; EN_VACM_N=""
    EN_ARP=""; EN_ROUTES=""; EN_IFACES=""; EN_SW=(); EN_PROCNAMES=(); EN_COMM=(); EN_LLDP=()
    while IFS=$'\t' read -r k a b; do
        case "$k" in
            SW_COUNT)  EN_SW_COUNT="$a"; EN_SW_CAP="${b:-0}" ;;
            SW)        EN_SW+=("$a") ;;
            PROC)      EN_PROC="$a"; EN_PROC_CAP="${b:-0}" ;;
            PROCNAME)  EN_PROCNAMES+=("$a") ;;
            USERS)     EN_USERS="$a" ;;
            COMM)      EN_COMM+=("$a") ;;
            VACM)      EN_VACM="$a"; EN_VACM_N="$b" ;;
            TOPO)      case "$a" in arp) EN_ARP="$b" ;; routes) EN_ROUTES="$b" ;; interfaces) EN_IFACES="$b" ;; esac ;;
            LLDP)      EN_LLDP+=("$a") ;;
        esac
    done < <(MODE=enumerate ENUM_COMMUNITY="$comm" ENUM_MAX_ROWS="$ENUM_MAX_ROWS" \
             python3 -I -c "$SNMP_ENUM_PY" "$host" "$port" "$TIMEOUT" 2>/dev/null)
}

# ---- GATED: SNMPv3 USM username oracle (--enum-users), python3 stdlib -------
py_enumusers() {  # <host> <port>
    local host="$1" port="$2" k a b
    EU_USERS=(); EU_ENGINEID=""; EU_NOTE=""
    while IFS=$'\t' read -r k a b; do
        case "$k" in
            ENGINEID) EU_ENGINEID="$a" ;;
            USMUSER)  EU_USERS+=("$a") ;;
            USMNOTE)  EU_NOTE="$a" ;;
        esac
    done < <(MODE=enumusers python3 -I -c "$SNMP_ENUM_PY" "$host" "$port" "$TIMEOUT" 2>/dev/null)
}

# ---- GATED: authenticated v3 walk (--v3-creds) ------------------------------
# passphrase reaches the child ONLY via env (SNMP_AUTH_PASS/SNMP_PRIV_PASS), never argv
py_v3walk() {  # <host> <port>   (python fallback; authNoPriv only — authPriv degrades)
    local host="$1" port="$2" k a b
    VW_AUTH=""; VW_LEVEL=""; VW_NOTE=""; VW_DESCR=""; VW_NAME=""; VW_LOC=""; VW_CONTACT=""; VW_OID=""
    while IFS=$'\t' read -r k a b; do
        case "$k" in
            V3AUTH)  VW_AUTH="$a" ;;
            V3LEVEL) VW_LEVEL="$a" ;;
            V3NOTE)  VW_NOTE="$a" ;;
            SYS) case "$a" in
                   sysDescr) VW_DESCR="$b" ;; sysName) VW_NAME="$b" ;;
                   sysLocation) VW_LOC="$b" ;; sysContact) VW_CONTACT="$b" ;;
                   sysObjectID) VW_OID="$b" ;;
                 esac ;;
        esac
    done < <(MODE=v3walk V3_USER="$V3_USER" V3_AUTHPROTO="$V3_AUTHPROTO" V3_LEVEL="$V3_LEVEL" \
             SNMP_AUTH_PASS="$V3_AUTH_PASS" SNMP_PRIV_PASS="$V3_PRIV_PASS" \
             python3 -I -c "$SNMP_ENUM_PY" "$host" "$port" "$TIMEOUT" 2>/dev/null)
}

# native net-snmp v3 walk — the ONLY authPriv-capable backend. The passphrases
# go into a 0600 snmp.conf under SNMPCONFPATH, NEVER onto the walker's argv (no
# -A/-X). Returns 1 if no native walker is present so the caller can fall back.
nsnmp_v3walk() {  # <host> <port>
    local host="$1" port="$2" walker dir conf out
    if have snmpbulkwalk; then walker="snmpbulkwalk"
    elif have snmpwalk; then walker="snmpwalk"
    else return 1; fi
    VW_AUTH=""; VW_LEVEL=""; VW_NOTE=""; VW_DESCR=""; VW_NAME=""; VW_LOC=""; VW_CONTACT=""; VW_OID=""
    dir="$(mktemp -d 2>/dev/null)"
    [[ -n "$dir" ]] || { VW_AUTH="failed"; VW_NOTE="mktemp -d unavailable; native v3 walk skipped"; return 0; }
    trap 'rm -rf "$dir" 2>/dev/null' EXIT INT TERM HUP
    chmod 700 "$dir" 2>/dev/null
    conf="$dir/snmp.conf"
    : > "$conf"; chmod 600 "$conf" 2>/dev/null
    {   # secret lives only in this 0600 file for the walk's duration (echo is a builtin: no argv)
        echo "defVersion 3"
        echo "defSecurityName $V3_USER"
        echo "defSecurityLevel $V3_LEVEL"
        echo "defAuthType $V3_AUTHPROTO"
        echo "defAuthPassphrase $V3_AUTH_PASS"
        if [[ "$V3_LEVEL" == "authPriv" ]]; then
            echo "defPrivType ${V3_PRIVPROTO:-AES}"
            echo "defPrivPassphrase $V3_PRIV_PASS"
        fi
    } >> "$conf"
    local -a wargs=(-v3 -t "$TIMEOUT" -r0)
    [[ "$walker" == "snmpbulkwalk" ]] && wargs+=(-Cr10)   # -Cr is snmpbulkwalk-only
    out="$(SNMPCONFPATH="$dir" SNMP_PERSISTENT_FILE="$dir/persist" MIBS="" \
           "$walker" "${wargs[@]}" "$host":"$port" 1.3.6.1.2.1.1 2>/dev/null)"
    rm -rf "$dir" 2>/dev/null; trap - EXIT INT TERM HUP
    if [[ -z "$out" ]]; then VW_AUTH="failed"; VW_NOTE="native v3 walk returned nothing (bad creds, wrong level, or filtered)"; return 0; fi
    VW_AUTH="success"; VW_LEVEL="$V3_LEVEL"
    local _ex='s/^[^=]*= ?//; s/^[A-Za-z0-9-]+: ?//'
    VW_DESCR="$(printf '%s\n'   "$out" | grep -E '1\.3\.6\.1\.2\.1\.1\.1\.0 '  | head -1 | sed -E "$_ex")"
    VW_OID="$(printf '%s\n'     "$out" | grep -E '1\.3\.6\.1\.2\.1\.1\.2\.0 '  | head -1 | sed -E "$_ex")"
    VW_CONTACT="$(printf '%s\n' "$out" | grep -E '1\.3\.6\.1\.2\.1\.1\.4\.0 '  | head -1 | sed -E "$_ex")"
    VW_NAME="$(printf '%s\n'    "$out" | grep -E '1\.3\.6\.1\.2\.1\.1\.5\.0 '  | head -1 | sed -E "$_ex")"
    VW_LOC="$(printf '%s\n'     "$out" | grep -E '1\.3\.6\.1\.2\.1\.1\.6\.0 '  | head -1 | sed -E "$_ex")"
    return 0
}

# ---- sysObjectID / engineID enterprise-number -> vendor --------------------
snmp_vendor() {  # <sysObjectID or bare enterprise number>
    local oid="$1" ent=""
    [[ "$oid" =~ ^1\.3\.6\.1\.4\.1\.([0-9]+) ]] && ent="${BASH_REMATCH[1]}"
    [[ -z "$ent" && "$oid" =~ ^[0-9]+$ ]] && ent="$oid"
    case "$ent" in
        9)     echo "Cisco" ;;
        311)   echo "Microsoft" ;;
        8072)  echo "Net-SNMP" ;;
        2021)  echo "Net-SNMP (UCD)" ;;
        318)   echo "APC" ;;
        11)    echo "HP/HPE" ;;
        674)   echo "Dell" ;;
        2636)  echo "Juniper" ;;
        789)   echo "NetApp" ;;
        6876)  echo "VMware" ;;
        14988) echo "MikroTik" ;;
        2011)  echo "Huawei" ;;
        4526)  echo "Netgear" ;;
        25506) echo "H3C" ;;
        12356) echo "Fortinet" ;;
        *)     echo "" ;;
    esac
}

# ---- sysDescr -> known-vuln hints ------------------------------------------
flag_sysdescr_cves() {  # <sysdescr> <rw_present:0/1>
    local d="$1" rw="$2" v
    if echo "$d" | grep -qiE 'net-snmp|net snmp'; then
        v="$(echo "$d" | grep -oiE 'net-snmp[^0-9]*[0-9][0-9.]*' | grep -oE '[0-9][0-9.]*' | head -1)"
        if [[ "$rw" == "1" ]]; then
            PROBLEMS+=("Net-SNMP ${v:-} with RW community — CVE-2020-15862 EXTEND-MIB arbitrary command exec as root (if <=5.8)")
        elif [[ -n "$v" ]]; then
            PROBLEMS+=("Net-SNMP ${v} detected — if a RW community exists, CVE-2020-15862 (EXTEND-MIB) applies; verify with cve-lookup")
        fi
    fi
    echo "$d" | grep -qiE 'Cisco IOS' && PROBLEMS+=("Cisco IOS via SNMP — config exfil/modification risk if RW; cross-ref cve-lookup on IOS version")
}

# ---- opt-in writable-community probe (no-op SET, needs native snmpset) ------
write_test() {  # <host> <port> <comma-communities> -> echoes RW community or ""
    local host="$1" port="$2" comms="$3" c cur ver
    have snmpset || { PROBLEMS+=("--write-test requested but snmpset (net-snmp) not installed; skipped"); return; }
    have snmpget || { PROBLEMS+=("--write-test requested but snmpget (net-snmp) not installed; skipped"); return; }
    IFS=',' read -ra carr <<<"$comms"
    for c in "${carr[@]}"; do
        [[ -z "$c" ]] && continue
        # read sysLocation on v2c then v1, remembering which version answered
        cur="$(snmpget -v2c -c "$c" -Ovq -t "$TIMEOUT" -r0 "$host":"$port" 1.3.6.1.2.1.1.6.0 2>/dev/null)"; ver="2c"
        if [[ -z "$cur" ]]; then cur="$(snmpget -v1 -c "$c" -Ovq -t "$TIMEOUT" -r0 "$host":"$port" 1.3.6.1.2.1.1.6.0 2>/dev/null)"; ver="1"; fi
        # NEVER substitute a value: if the GET returned nothing, writing would
        # mutate device state (reviewer finding), so skip this community.
        [[ -z "$cur" ]] && continue
        # write sysLocation back to its own value on the version that answered (no state change)
        if snmpset "-v${ver}" -c "$c" -t "$TIMEOUT" -r0 "$host":"$port" 1.3.6.1.2.1.1.6.0 s "$cur" >/dev/null 2>&1; then
            echo "$c"; return
        fi
    done
}

# ------------------------------------------------------------------- audit --
audit_target() {
    local target="$1" host port
    # IPv6-aware host[:port] parse: [addr]:port, bare IPv6 (>=2 colons), or host:port
    local rest
    if [[ "$target" == \[*\]* ]]; then
        host="${target#\[}"; host="${host%%\]*}"; rest="${target##*\]}"
        port="${rest#:}"; [[ "$port" == "$rest" ]] && port="${PORT_DEFAULT}"
    elif [[ "$target" == *:*:* ]]; then host="$target"; port="${PORT_DEFAULT}"
    elif [[ "$target" == *:* ]]; then host="${target%:*}"; port="${target##*:}"
    else host="$target"; port="${PORT_DEFAULT}"; fi

    PROBLEMS=()
    local comms="" ver="" sysdescr="" sysname="" sysloc="" v3="" reachable="true" rw=""
    local syscontact="" sysoid="" uptime="" vendor="" product="" version=""
    NSE_COMMS=""; NSE_SYSDESCR=""; NSE_ENUM=""
    PY_COMMS=""; PY_VER=""; PY_SYSDESCR=""; PY_SYSNAME=""; PY_SYSLOC=""; PY_V3=""; PY_DEAD=1
    PY_SYSOID=""; PY_UPTIME=""; PY_CONTACT=""
    # gated-mode result holders (default-safe for the JSON/text blocks under set -u)
    EN_SW_COUNT=""; EN_SW_CAP=0; EN_PROC=""; EN_PROC_CAP=0; EN_USERS=""; EN_VACM=""; EN_VACM_N=""
    EN_ARP=""; EN_ROUTES=""; EN_IFACES=""; EN_SW=(); EN_PROCNAMES=(); EN_COMM=(); EN_LLDP=()
    EU_USERS=(); EU_ENGINEID=""; EU_NOTE=""
    VW_AUTH=""; VW_LEVEL=""; VW_NOTE=""; VW_DESCR=""; VW_NAME=""; VW_LOC=""; VW_CONTACT=""; VW_OID=""
    HANDOFF=""

    # onesixtyone (preferred) can accelerate/augment community guessing
    if have onesixtyone; then
        local o161
        o161="$(printf '%s\n' "${COMMUNITIES//,/$'\n'}" | onesixtyone -c /dev/stdin "$host" 2>/dev/null | grep -oE '\[[^]]+\]' | head -1 | tr -d '[]')"
        [[ -n "$o161" ]] && comms="$o161"
    fi

    if [[ "$ENGINE" == "nmap" ]]; then
        nse_probe "$host" "$port"
        [[ -n "$NSE_COMMS" ]] && comms="${comms:+$comms,}$NSE_COMMS"
        sysdescr="$NSE_SYSDESCR"
        # the python engine also runs (when present) to add the structured system
        # group (sysObjectID/UpTime/Contact) + v3 discovery that NSE text omits
        if have python3; then
            py_probe "$host" "$port"
            [[ -n "$PY_COMMS" ]] && comms="${comms:+$comms,}$PY_COMMS"
            [[ -z "$ver" ]] && ver="$PY_VER"
            [[ -z "$sysdescr" ]] && sysdescr="$PY_SYSDESCR"
            sysname="$PY_SYSNAME"; sysloc="$PY_SYSLOC"; syscontact="$PY_CONTACT"
            sysoid="$PY_SYSOID"; uptime="$PY_UPTIME"; v3="$PY_V3"
            [[ ${PY_DEAD} -eq 0 ]] && reachable="true"
        fi
        [[ -z "$comms" && -z "$sysdescr" && -z "$v3" ]] && reachable="false"
    else
        py_probe "$host" "$port"
        [[ -n "$PY_COMMS" ]] && comms="${comms:+$comms,}$PY_COMMS"
        ver="$PY_VER"; sysdescr="$PY_SYSDESCR"; sysname="$PY_SYSNAME"; sysloc="$PY_SYSLOC"; v3="$PY_V3"
        syscontact="$PY_CONTACT"; sysoid="$PY_SYSOID"; uptime="$PY_UPTIME"
        [[ ${PY_DEAD} -eq 1 ]] && reachable="false"
    fi
    # vendor / product from sysObjectID (zero extra traffic) or the v3 engineID
    [[ -n "$sysoid" ]] && vendor="$(snmp_vendor "$sysoid")"
    if [[ -z "$vendor" && "$v3" =~ engineID=([0-9a-fA-F]{8,}) ]]; then
        local _f4="${BASH_REMATCH[1]:0:8}" _ent
        _ent=$(( 0x${_f4} & 0x7fffffff ))
        vendor="$(snmp_vendor "$_ent")"
    fi
    product="$vendor"
    [[ "$sysdescr" =~ [Vv]ersion[[:space:]]+([0-9][0-9A-Za-z.()-]*) ]] && version="${BASH_REMATCH[1]}"
    # de-dup communities
    [[ -n "$comms" ]] && comms="$(printf '%s\n' "${comms//,/$'\n'}" | awk 'NF && !seen[$0]++' | paste -sd, -)"

    # richer sysDescr via snmpwalk when present and a community was found
    if [[ -z "$sysdescr" && -n "$comms" ]] && have snmpwalk; then
        local c1="${comms%%,*}"
        sysdescr="$(snmpwalk -v2c -c "$c1" -Ovq -t "$TIMEOUT" -r0 "$host":"$port" 1.3.6.1.2.1.1.1.0 2>/dev/null | head -1)"
    fi

    if [[ "$reachable" == "false" ]]; then
        [[ ${JSON} -eq 0 ]] && { section "${host}:${port}  (engine: ${ENGINE})"; ok "no SNMP response (agent down, filtered, or v3-only with auth)"; }
        [[ ${JSON} -eq 1 ]] && printf '{"tool":"snmp-audit","host":"%s","port":"%s","reachable":false,"problems":[]}\n' "$(jesc "$host")" "$(jesc "$port")"
        return
    fi

    # findings
    if [[ -n "$comms" ]]; then
        PROBLEMS+=("readable community string(s): ${comms} (${ver:-v1/v2c} — no auth, cleartext)")
        echo ",$comms," | grep -qiE ",(${RW_LIKELY})," && \
            PROBLEMS+=("community in ${comms} matches a commonly read-write name — test write access (--write-test)")
        # readable v1/v2c is a well-known UDP reflection/amplification DDoS source
        PROBLEMS+=("readable v1/v2c SNMP is a UDP reflection/amplification DDoS vector (GETBULK) — restrict source IPs / disable public access")
    fi
    # system-group disclosure (readable once SNMP is open)
    [[ -n "$syscontact" ]] && PROBLEMS+=("sysContact discloses contact info (possible PII): ${syscontact}")
    [[ -n "$sysloc" ]] && PROBLEMS+=("sysLocation discloses site/infrastructure detail: ${sysloc}")
    # sysUpTime: advisory only. It is the time since the SNMP AGENT re-initialized
    # (resets on an snmpd restart, not an OS reboot) and is a 32-bit TimeTicks counter
    # that wraps at ~497 days, so a single poll cannot prove reboot or patch state.
    if [[ "$uptime" =~ ^[0-9]+$ ]]; then
        local _days=$(( uptime / 100 / 86400 ))
        [[ $_days -gt 180 ]] && PROBLEMS+=("sysUpTime ~${_days} days (SNMP agent re-init time; 32-bit counter wraps ~497d) — verify reboot/patch cadence; corroborate OS/kernel via cve-lookup")
    fi

    # opt-in writable test
    if [[ ${WRITE_TEST} -eq 1 && -n "$comms" ]]; then
        rw="$(write_test "$host" "$port" "$comms")"
        [[ -n "$rw" ]] && PROBLEMS+=("WRITABLE community confirmed: '${rw}' accepts SNMP SET (full device read/write)")
    fi

    # ---- GATED: deep read-only MIB walk (--enumerate) -----------------------
    if [[ ${ENUMERATE} -eq 1 ]]; then
        local ecomm="${comms%%,*}"; [[ -z "$ecomm" ]] && ecomm="public"
        if have python3; then
            py_enum "$host" "$port" "$ecomm"
        elif [[ -n "$NSE_ENUM" ]]; then      # python absent: rough counts from the NSE accelerator
            EN_SW_COUNT="$(printf '%s\n' "$NSE_ENUM" | grep -ciE 'install|software' || true)"
            EN_PROC="$(printf '%s\n' "$NSE_ENUM" | grep -ciE 'pid|process' || true)"
        else
            PROBLEMS+=("--enumerate needs python3 (or nmap NSE) for the MIB walk; neither produced data"); EXIT_CODE=2
        fi
        local _cap=""
        [[ -n "$EN_SW_COUNT" && "$EN_SW_COUNT" != "0" ]] && { [[ "${EN_SW_CAP:-0}" == "1" ]] && _cap="+ (capped at ${ENUM_MAX_ROWS})"; PROBLEMS+=("HOST-RESOURCES-MIB software inventory readable: ${EN_SW_COUNT}${_cap} package(s) via hrSWInstalledName — patch-level recon; feed products to cve-lookup (never auto-run)"); HANDOFF="arsenal cve-lookup ${vendor:-<product>}${version:+ $version}"; }
        _cap=""
        [[ -n "$EN_PROC" && "$EN_PROC" != "0" ]] && { [[ "${EN_PROC_CAP:-0}" == "1" ]] && _cap="+ (capped at ${ENUM_MAX_ROWS})"; PROBLEMS+=("running-process inventory disclosed: ${EN_PROC}${_cap} process(es) via hrSWRunName (names only; hrSWRunParameters withheld) — lateral-movement recon"); }
        [[ -n "$EN_USERS" && "$EN_USERS" != "0" ]] && PROBLEMS+=("logged-in user count disclosed via hrSystemNumUsers: ${EN_USERS}")
        if [[ ${#EN_COMM[@]} -gt 0 ]]; then
            local _cj; _cj="$(printf '%s,' "${EN_COMM[@]}")"; _cj="${_cj%,}"
            PROBLEMS+=("SNMP-COMMUNITY-MIB discloses configured community string(s) in cleartext: ${_cj}")
            echo ",${_cj}," | grep -qiE ",(${RW_LIKELY})," && \
                PROBLEMS+=("a disclosed community in ${_cj} matches a commonly read-write name — confirm with --write-test (writability is NOT asserted from the name alone)")
        fi
        [[ "$EN_VACM" == "readable" ]] && PROBLEMS+=("SNMP-VIEW-BASED-ACM-MIB (VACM) access policy readable (${EN_VACM_N:-0} entries) — reveals which security names map to which views")
        local _topo=""
        [[ -n "$EN_ARP" && "$EN_ARP" != "0" ]] && _topo+="ARP=${EN_ARP} "
        [[ -n "$EN_ROUTES" && "$EN_ROUTES" != "0" ]] && _topo+="routes=${EN_ROUTES} "
        [[ -n "$EN_IFACES" && "$EN_IFACES" != "0" ]] && _topo+="interfaces=${EN_IFACES} "
        [[ ${#EN_LLDP[@]} -gt 0 ]] && _topo+="neighbors=${#EN_LLDP[@]} "
        [[ -n "$_topo" ]] && PROBLEMS+=("internal network topology disclosed via SNMP: ${_topo}(ARP/route/interface/LLDP-CDP) — network-mapping recon")
    fi

    # ---- GATED: SNMPv3 USM username oracle (--enum-users) -------------------
    if [[ ${ENUM_USERS} -eq 1 ]]; then
        if have python3; then
            py_enumusers "$host" "$port"
            if [[ ${#EU_USERS[@]} -gt 0 ]]; then
                local _uj; _uj="$(printf '%s,' "${EU_USERS[@]}")"; _uj="${_uj%,}"
                PROBLEMS+=("SNMPv3 USM username(s) enumerated via the noAuthNoPriv Report oracle: ${_uj} — valid security names disclosed (no auth material / no password sent)")
            fi
        else
            PROBLEMS+=("--enum-users needs python3 for the USM oracle; skipped"); EXIT_CODE=2
        fi
    fi

    # ---- GATED: authenticated SNMPv3 read-only walk (--v3-creds) ------------
    if [[ ${V3_CREDS} -eq 1 ]]; then
        if have snmpbulkwalk || have snmpwalk; then nsnmp_v3walk "$host" "$port"
        elif have python3; then py_v3walk "$host" "$port"
        else VW_AUTH="skipped"; VW_NOTE="no net-snmp or python3 for a v3 walk"; fi
        case "$VW_AUTH" in
            success)
                PROBLEMS+=("authenticated SNMPv3 walk succeeded as '${V3_USER}' at ${VW_LEVEL:-$V3_LEVEL} — device readable over v3 (read-only; credential confirmed)")
                [[ "${VW_LEVEL:-$V3_LEVEL}" == "authNoPriv" ]] && PROBLEMS+=("v3 user '${V3_USER}' accepts authNoPriv (no encryption) — SNMP payloads traverse the network in cleartext")
                echo "$V3_AUTHPROTO" | grep -qiE '^(MD5|HMAC-MD5|USMHMACMD5)$' && PROBLEMS+=("v3 user '${V3_USER}' uses MD5 authentication — deprecated weak digest; prefer SHA-256")
                echo "${V3_PRIVPROTO}" | grep -qiE '^DES$' && PROBLEMS+=("v3 user '${V3_USER}' uses DES privacy — deprecated weak cipher; prefer AES-256")
                # surface the authenticated-v3 system group through the standard fields
                [[ -z "$sysdescr" && -n "$VW_DESCR" ]] && sysdescr="$VW_DESCR"
                [[ -z "$sysname" && -n "$VW_NAME" ]] && sysname="$VW_NAME"
                [[ -z "$sysoid" && -n "$VW_OID" ]] && sysoid="$VW_OID"
                [[ -z "$syscontact" && -n "$VW_CONTACT" ]] && { syscontact="$VW_CONTACT"; PROBLEMS+=("sysContact discloses contact info (possible PII) [authenticated v3]: ${VW_CONTACT}"); }
                [[ -z "$sysloc" && -n "$VW_LOC" ]] && { sysloc="$VW_LOC"; PROBLEMS+=("sysLocation discloses site/infrastructure detail [authenticated v3]: ${VW_LOC}"); }
                ;;
            skipped)
                [[ -n "$VW_NOTE" ]] && PROBLEMS+=("v3 authenticated walk not performed: ${VW_NOTE}"); EXIT_CODE=2 ;;
            failed)
                PROBLEMS+=("v3 authentication as '${V3_USER}' did not succeed${VW_NOTE:+ (${VW_NOTE})} — not retried (no online brute)") ;;
        esac
    fi

    [[ -n "$sysdescr" ]] && flag_sysdescr_cves "$sysdescr" "$([[ -n "$rw" ]] && echo 1 || echo 0)"
    # only the python3 engine actually probes for v3 — the nmap path never sets
    # it, so don't claim "v3 not detected" when we never looked (reviewer finding)
    [[ "$ENGINE" == "python3" && -z "$v3" ]] && PROBLEMS+=("SNMPv3 not detected — only unauthenticated v1/v2c available")

    [[ ${#PROBLEMS[@]} -gt 0 ]] && EXIT_CODE=1

    if [[ ${JSON} -eq 1 ]]; then
        local pj="" first=1 p
        for p in "${PROBLEMS[@]:-}"; do [[ -z "$p" ]] && continue
            [[ $first -eq 0 ]] && pj+=","; pj+="\"$(jesc "$p")\""; first=0; done
        printf '{"tool":"snmp-audit","host":"%s","port":"%s","reachable":true,"engine":"%s",' \
            "$(jesc "$host")" "$(jesc "$port")" "$ENGINE"
        printf '"communities":"%s","version":"%s","vendor":"%s","product":"%s","sys_object_id":"%s",' \
            "$(jesc "$comms")" "$(jesc "$ver")" "$(jesc "$vendor")" "$(jesc "$product")" "$(jesc "$sysoid")"
        printf '"sysdescr":"%s","sysname":"%s","syscontact":"%s","syslocation":"%s","sysuptime":"%s","v3":"%s",' \
            "$(jesc "$sysdescr")" "$(jesc "$sysname")" "$(jesc "$syscontact")" "$(jesc "$sysloc")" "$(jesc "$uptime")" "$(jesc "$v3")"
        if [[ ${ENUMERATE} -eq 1 ]]; then
            local swj="" pnj="" coj="" llj="" x
            for x in "${EN_SW[@]:-}"; do [[ -z "$x" ]] && continue; swj+="${swj:+,}\"$(jesc "$x")\""; done
            for x in "${EN_PROCNAMES[@]:-}"; do [[ -z "$x" ]] && continue; pnj+="${pnj:+,}\"$(jesc "$x")\""; done
            for x in "${EN_COMM[@]:-}"; do [[ -z "$x" ]] && continue; coj+="${coj:+,}\"$(jesc "$x")\""; done
            for x in "${EN_LLDP[@]:-}"; do [[ -z "$x" ]] && continue; llj+="${llj:+,}\"$(jesc "$x")\""; done
            printf '"software":[%s],"sw_count":"%s","sw_capped":%s,"processes":"%s","proc_names":[%s],"proc_capped":%s,"num_users":"%s","communities_disclosed":[%s],"vacm":"%s","topology":{"arp":"%s","routes":"%s","interfaces":"%s","lldp":[%s]},' \
                "$swj" "$(jesc "${EN_SW_COUNT:-0}")" "${EN_SW_CAP:-0}" "$(jesc "${EN_PROC:-0}")" "$pnj" "${EN_PROC_CAP:-0}" "$(jesc "${EN_USERS:-}")" "$coj" "$(jesc "${EN_VACM:-}")" "$(jesc "${EN_ARP:-0}")" "$(jesc "${EN_ROUTES:-0}")" "$(jesc "${EN_IFACES:-0}")" "$llj"
        fi
        if [[ ${ENUM_USERS} -eq 1 ]]; then
            local uj="" x
            for x in "${EU_USERS[@]:-}"; do [[ -z "$x" ]] && continue; uj+="${uj:+,}\"$(jesc "$x")\""; done
            printf '"usm_users":[%s],"usm_engineid":"%s",' "$uj" "$(jesc "${EU_ENGINEID:-}")"
        fi
        if [[ ${V3_CREDS} -eq 1 ]]; then
            printf '"creds_source":"%s","v3_user":"%s","v3_authenticated":%s,"v3_level":"%s","v3_auth":"%s","v3_priv":"%s",' \
                "$(jesc "$CREDS_SOURCE")" "$(jesc "$V3_USER")" "$([[ "$VW_AUTH" == "success" ]] && echo true || echo false)" "$(jesc "${VW_LEVEL:-$V3_LEVEL}")" "$(jesc "$V3_AUTHPROTO")" "$(jesc "$V3_PRIVPROTO")"
        fi
        [[ -n "$HANDOFF" ]] && printf '"handoff":"%s",' "$(jesc "$HANDOFF")"
        printf '"problems":[%s]}\n' "$pj"
        return
    fi

    section "${host}:${port}  (engine: ${ENGINE})"
    field "Communities" "${comms:-none}"
    [[ -n "$ver" ]]      && field "Version"  "$ver"
    [[ -n "$vendor" ]]   && field "Vendor"   "${vendor}${version:+ (v$version)}"
    [[ -n "$sysoid" ]]   && field "sysObjectID" "$sysoid"
    [[ -n "$sysdescr" ]] && field "sysDescr" "$sysdescr"
    [[ -n "$sysname" ]]  && field "sysName"  "$sysname"
    [[ -n "$syscontact" ]] && field "sysContact" "$syscontact"
    [[ -n "$sysloc" ]]   && field "sysLocation" "$sysloc"
    field "SNMPv3"       "${v3:-not detected}"
    if [[ ${ENUMERATE} -eq 1 ]]; then
        [[ -n "$EN_SW_COUNT" ]] && field "Software"  "${EN_SW_COUNT}$([[ "${EN_SW_CAP:-0}" == "1" ]] && echo '+') pkg(s)"
        [[ -n "$EN_PROC" ]]     && field "Processes" "${EN_PROC}$([[ "${EN_PROC_CAP:-0}" == "1" ]] && echo '+')"
        [[ -n "$EN_USERS" ]]    && field "Logged-in" "$EN_USERS"
        [[ ${#EN_COMM[@]} -gt 0 ]] && field "Disclosed comms" "$(printf '%s,' "${EN_COMM[@]}" | sed 's/,$//')"
        [[ -n "$EN_VACM" ]]     && field "VACM"      "${EN_VACM} (${EN_VACM_N:-0})"
        field "Topology"  "ARP=${EN_ARP:-0} routes=${EN_ROUTES:-0} ifaces=${EN_IFACES:-0} neighbors=${#EN_LLDP[@]}"
        [[ -n "$HANDOFF" ]]     && field "cve handoff" "$HANDOFF"
    fi
    if [[ ${ENUM_USERS} -eq 1 ]]; then
        [[ -n "$EU_ENGINEID" ]] && field "v3 engineID" "$EU_ENGINEID"
        [[ ${#EU_USERS[@]} -gt 0 ]] && field "USM users" "$(printf '%s,' "${EU_USERS[@]}" | sed 's/,$//')"
        [[ -n "$EU_NOTE" ]]     && field "USM note"   "$EU_NOTE"
    fi
    if [[ ${V3_CREDS} -eq 1 ]]; then
        field "v3 auth"   "${V3_USER} -> ${VW_AUTH:-?} (${VW_LEVEL:-$V3_LEVEL}, ${V3_AUTHPROTO}${V3_PRIVPROTO:+/$V3_PRIVPROTO}; passphrase hidden)"
        [[ -n "$VW_DESCR" ]]    && field "v3 sysDescr" "$VW_DESCR"
        [[ -n "$VW_NOTE" ]]     && field "v3 note"    "$VW_NOTE"
    fi
    if [[ ${#PROBLEMS[@]} -eq 0 ]]; then ok "no issues detected"
    else local p; for p in "${PROBLEMS[@]}"; do warn "$p"; done; fi
}

# ---- gated opt-in modes: single-target guard + out-of-band v3 passphrase ----
if [[ ${ENUMERATE} -eq 1 || ${ENUM_USERS} -eq 1 || ${V3_CREDS} -eq 1 ]]; then
    [[ ${#TARGETS[@]} -gt 1 ]] && { err "gated modes (--enumerate/--enum-users/--v3-creds) are single-target; a host list / credential reuse is Mimir's lane"; exit 2; }
    if ! have python3 && ! have snmpbulkwalk && ! have snmpwalk; then
        err "gated modes need python3 or net-snmp (snmpbulkwalk/snmpwalk)"; exit 2
    fi
fi
if [[ ${V3_CREDS} -eq 1 ]]; then
    # Passphrases are ingested OUT-OF-BAND only; they never appear on any argv.
    if [[ -n "$V3_CREDS_FILE" ]]; then
        [[ -f "$V3_CREDS_FILE" && -r "$V3_CREDS_FILE" ]] || { err "--v3-creds-file not a readable regular file: $V3_CREDS_FILE"; exit 2; }
        cf_mode="$(stat -c '%a' "$V3_CREDS_FILE" 2>/dev/null || stat -f '%Lp' "$V3_CREDS_FILE" 2>/dev/null || echo "")"
        if [[ -n "$cf_mode" && "${cf_mode: -2}" != "00" && ${ALLOW_WORLD_CREDS_FILE} -eq 0 ]]; then
            err "--v3-creds-file ${V3_CREDS_FILE} is mode ${cf_mode} (group/world readable); chmod 600 it, or pass --allow-world-readable-creds-file to override"; exit 2
        fi
        while IFS= read -r cf_ln || [[ -n "$cf_ln" ]]; do          # contents never echoed
            cf_ln="${cf_ln%$'\r'}"
            case "$cf_ln" in
                auth_pass=*) V3_AUTH_PASS="${cf_ln#auth_pass=}" ;;
                priv_pass=*) V3_PRIV_PASS="${cf_ln#priv_pass=}" ;;
            esac
        done < "$V3_CREDS_FILE"
        unset cf_ln
    fi
    [[ -z "$V3_AUTH_PASS" && -n "${SNMP_AUTH_PASS:-}" ]] && V3_AUTH_PASS="$SNMP_AUTH_PASS"
    [[ -z "$V3_PRIV_PASS" && -n "${SNMP_PRIV_PASS:-}" ]] && V3_PRIV_PASS="$SNMP_PRIV_PASS"
    if [[ -z "$V3_AUTH_PASS" && -t 0 ]]; then                     # interactive, no echo
        printf 'SNMPv3 auth passphrase for %s (input hidden): ' "${V3_USER:-?}" >&2
        IFS= read -rs V3_AUTH_PASS; printf '\n' >&2
    fi
    [[ -n "$V3_USER" ]] || { err "--v3-creds requires a username"; exit 2; }
    [[ -n "$V3_AUTH_PASS" ]] || { err "--v3-creds needs an auth passphrase (SNMP_AUTH_PASS env, --v3-creds-file, or interactive prompt); none supplied"; exit 2; }
    unset SNMP_AUTH_PASS SNMP_PRIV_PASS       # drop env copies; children get them only via our explicit env-prefix
    V3_LEVEL="authNoPriv"; [[ -n "$V3_PRIV_PASS" ]] && V3_LEVEL="authPriv"
    [[ "$V3_LEVEL" == "authPriv" && -z "$V3_PRIVPROTO" ]] && V3_PRIVPROTO="AES"
    CREDS_SOURCE="${V3_USER}%***"
fi
if [[ ${ENUMERATE} -eq 1 || ${ENUM_USERS} -eq 1 || ${V3_CREDS} -eq 1 ]]; then
    printf '%s[!]%s gated read-only enumeration enabled — authorized/lab use only; single target, no SET, no password spray\n' "${C_Y}" "${C_RST}" >&2
fi

[[ ${JSON} -eq 0 ]] && info "snmp-audit — ${#TARGETS[@]} host(s), engine=${ENGINE}, timeout ${TIMEOUT}s  (AUTHORIZED USE ONLY)"
for t in "${TARGETS[@]}"; do audit_target "$t"; done
exit "${EXIT_CODE}"
