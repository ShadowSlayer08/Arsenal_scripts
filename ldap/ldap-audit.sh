#!/usr/bin/env bash
#
# ldap-audit.sh — LDAP / Active Directory exposure analyser
# =============================================================================
#   Read-only probe of an LDAP / Active Directory service. For each target it
#   reports and flags:
#     * anon bind    — does an anonymous (unauthenticated) bind succeed
#     * rootDSE      — naming contexts, server/DNS name, SASL mechs (no creds)
#     * domain level — Active Directory domain + FOREST functional level grading
#     * CLDAP ping   — one unauth UDP datagram -> forest/domain/DC DNS name/site +
#                      DC role flags (PDC/GC/KDC) and RODC detection (--no-cldap)
#     * anon enum    — can an anonymous bind read user/group objects (leak)
#     * LDAPS        — is 636/tcp (LDAP-over-TLS) offered
#     * StartTLS     — is the StartTLS extended operation offered on 389
#     * signing      — is LDAP signing enforced (opt-in --signing; sends one
#                      bogus credentialed bind, so it is off by default)
#   Default backend is nmap NSE (ldap-rootdse / ldap-search); a built-in
#   python3 LDAP client is the universal fallback and also drives the
#   TLS / signing probes nmap cannot do.
#   Only probe directories you own or are explicitly authorized to test.
# =============================================================================
#
#   Requires: python3 (universal). Optional: nmap (preferred default backend).
#
#   Credentialed READ-ONLY posture (opt-in; default OFF; single-target only):
#     --bind-dn DN           simple-bind identity (TLS-only; a real password is never
#                            sent over cleartext, and the DC cert is VERIFIED by default)
#     --bind-pw-env VAR      read the bind password from env VAR (argv-free; recommended)
#     --bind-pw PW           bind password on argv (least safe; prompts if DN given w/o pw)
#     --ccache FILE          GSSAPI/Kerberos bind via a ticket cache (needs ldapsearch)
#     --cacert FILE          CA bundle to verify the DC's LDAPS/StartTLS certificate
#     --insecure-bind        skip TLS cert verification for the bind (sends the password
#                            to an UNAUTHENTICATED endpoint — avoid; for lab/self-signed)
#     --no-deep-enum         opt out of the default-on anonymous rootDSE control enum
#
#   Quick start:
#     ./ldap-audit.sh dc01.corp.local                 # LDAP on 389 (+636 probe)
#     ./ldap-audit.sh 10.0.0.5:389
#     ./ldap-audit.sh -f dcs.txt
#     ./ldap-audit.sh --json dc01.corp.local
#     ./ldap-audit.sh --signing dc01.corp.local       # opt-in: bogus-cred bind to test signing
#     BP=... ./ldap-audit.sh --bind-dn 'CN=svc,DC=corp,DC=local' --bind-pw-env BP dc01.corp.local
#     ./ldap-audit.sh --ccache /tmp/krb5cc_1000 dc01.corp.local   # GSSAPI (no password)
#
set -uo pipefail

PORT_DEFAULT=389
LDAPS_PORT=636
TIMEOUT=10
JSON=0
DO_SIGNING=0        # opt-in only (--signing): the probe sends an active bogus bind
DO_ENUM=1
DO_CLDAP=1          # CLDAP NetLogon ping (one unauth UDP datagram); --no-cldap to skip
PREFER_NMAP=1
DO_BIND=0           # opt-in only (--bind-dn/--bind-pw(-env)/--ccache): credentialed READ-ONLY bind
BIND_DN=""          # simple-bind identity DN (not a secret)
BIND_PW=""          # simple-bind password (env/prompt/argv) — never reaches a child argv
BIND_PW_ENV=""      # name of an env var holding the password (argv-free, recommended)
CCACHE=""           # GSSAPI/Kerberos ticket cache file (no password)
INSECURE_BIND=0     # --insecure-bind: skip TLS cert verification for the credentialed bind
CACERT=""           # --cacert FILE: CA bundle to verify the DC's LDAPS/StartTLS cert
DO_DEEP_ENUM=1      # default-ON anonymous rootDSE attr extension; --no-deep-enum opts out
AUTH_MODE="anonymous"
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
field()   { printf '    %s%-18s%s %s\n' "${C_DIM}" "$1" "${C_RST}" "$2"; }
section() { printf '\n%s%s== %s ==%s\n' "${C_BOLD}" "${C_C}" "$*" "${C_RST}"; }
have()    { command -v "$1" >/dev/null 2>&1; }
jesc()    { local s="${1//$'\r'/}"; s="${s//$'\t'/ }"; s="${s//$'\n'/ }"; s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; s="$(printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037\177')"; printf '%s' "$s"; }

usage() { sed -n '2,42p' "$0" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        -f|--file)
            [[ -z "${2:-}" ]] && { err "missing FILE"; exit 2; }
            while IFS= read -r l; do l="${l%%#*}"; l="${l//[[:space:]]/}"; [[ -n "$l" ]] && TARGETS+=("$l"); done < "$2"
            shift 2 ;;
        -p|--port)      PORT_DEFAULT="${2:?}"; shift 2 ;;
        -t|--timeout)   TIMEOUT="${2:?}"; shift 2 ;;
        --signing)      DO_SIGNING=1; shift ;;
        --bind-dn)      BIND_DN="${2:?}"; DO_BIND=1; shift 2 ;;
        --bind-pw)      BIND_PW="${2:?}"; DO_BIND=1; shift 2 ;;
        --bind-pw-env)  BIND_PW_ENV="${2:?}"; DO_BIND=1; shift 2 ;;
        --ccache)       CCACHE="${2:?}"; DO_BIND=1; shift 2 ;;
        --insecure-bind) INSECURE_BIND=1; shift ;;
        --cacert)       CACERT="${2:?}"; shift 2 ;;
        --no-deep-enum) DO_DEEP_ENUM=0; shift ;;
        --no-enum)      DO_ENUM=0; shift ;;
        --no-cldap)     DO_CLDAP=0; shift ;;
        --no-nmap)      PREFER_NMAP=0; shift ;;
        --json)         JSON=1; shift ;;
        -h|--help)      usage; exit 0 ;;
        --)             shift; while [[ $# -gt 0 ]]; do TARGETS+=("$1"); shift; done ;;
        -*)             err "unknown option: $1"; usage; exit 2 ;;
        *)              TARGETS+=("$1"); shift ;;
    esac
done
[[ ${#TARGETS[@]} -eq 0 ]] && { err "no targets given"; usage; exit 2; }

have python3 || { err "python3 is required (universal LDAP backend)"; exit 2; }

# --- credentialed-bind validation (opt-in; default OFF; exit 2 on any precondition) ---
# A credentialed bind that the operator ASKED for but that cannot run must exit 2 (not 0),
# so a clean exit is never mistaken for "authed posture assessed, nothing found".
if [[ ${DO_BIND} -eq 1 ]]; then
    if [[ -n "$CCACHE" && ( -n "$BIND_DN" || -n "$BIND_PW" || -n "$BIND_PW_ENV" ) ]]; then
        err "--ccache (GSSAPI) and --bind-dn/--bind-pw* are mutually exclusive"; exit 2
    fi
    # Credential replay guard: a credentialed bind is SINGLE-TARGET. Binding one password to
    # a host list replays it to every host (lockout via PDC badPwdCount aggregation; a hostile
    # or mistyped host harvests it). Host-list orchestration is Mimir's job, not Arsenal's.
    if [[ ${#TARGETS[@]} -ne 1 ]]; then
        err "credentialed bind is single-target; drop -f and extra hosts (host lists are Mimir's job)"; exit 2
    fi
    if [[ -n "$CCACHE" ]]; then
        AUTH_MODE="gssapi"
        [[ -r "$CCACHE" ]] || { err "--ccache file not readable: $CCACHE"; exit 2; }
        have ldapsearch || { err "--ccache GSSAPI bind needs ldapsearch (openldap-clients); not found — install it or use --bind-dn/--bind-pw"; exit 2; }
    else
        AUTH_MODE="simple"
        [[ -n "$BIND_DN" ]] || { err "--bind-pw/--bind-pw-env given without --bind-dn"; exit 2; }
        if [[ -n "$BIND_PW_ENV" ]]; then
            BIND_PW="${!BIND_PW_ENV-}"
        elif [[ -n "$BIND_PW" ]]; then
            warn "password is now in this process's argv/history; prefer --bind-pw-env or the interactive prompt"
        elif [[ -r /dev/tty ]]; then
            read -rs -p "LDAP bind password: " BIND_PW </dev/tty || { echo >&2; err "could not read password from TTY"; exit 2; }
            echo >&2
        fi
        # Refuse an empty-password simple bind: DN + empty pw is an UNAUTHENTICATED bind
        # (RFC 4513 5.1.2) that many DCs accept as anonymous — it must never read as authed.
        [[ -n "$BIND_PW" ]] || { err "bind DN given but no password available (refused; will not send an empty-password bind)"; exit 2; }
    fi
fi

# =============================================================================
# Embedded minimal LDAPv3 client (stdlib only). Used for the TLS/signing probes
# that nmap cannot perform, and as the full fallback when nmap is absent.
# Sub-commands, each prints one JSON object to stdout:
#   interrogate HOST PORT TIMEOUT DO_ENUM     plaintext: anon bind + rootDSE +
#                                             (optional) anon object enum +
#                                             StartTLS probe (separate conn)
#   signing     HOST PORT TIMEOUT             cleartext bogus-cred simple bind
#   ldaps       HOST PORT TIMEOUT             TLS wrap + anon bind + rootDSE
# =============================================================================
read -r -d '' LDAP_PY <<'PYEOF' || true
import sys, os, time, socket, ssl, json, random, struct
try: sys.stdout.reconfigure(newline="\n", errors="backslashreplace")
except Exception: pass

def enc_len(n):
    if n < 0x80: return bytes([n])
    b = b""
    while n: b = bytes([n & 0xFF]) + b; n >>= 8
    return bytes([0x80 | len(b)]) + b

def tlv(tag, c): return bytes([tag]) + enc_len(len(c)) + c

def enc_int(n):
    if n == 0: return b"\x00"
    b = b""; v = n
    while v: b = bytes([v & 0xFF]) + b; v >>= 8
    if b[0] & 0x80: b = b"\x00" + b
    return b

def INTEGER(n): return tlv(0x02, enc_int(n))
def ENUM(n):    return tlv(0x0A, enc_int(n))
def BOOL(v):    return tlv(0x01, b"\xff" if v else b"\x00")
def OCTET(s):
    if isinstance(s, str): s = s.encode()
    return tlv(0x04, s)
def SEQ(*it):   return tlv(0x30, b"".join(it))

def bind_req(mid, dn="", pw=""):
    auth = tlv(0x80, pw.encode() if isinstance(pw, str) else pw)   # simple [0]
    return SEQ(INTEGER(mid), tlv(0x60, INTEGER(3) + OCTET(dn) + auth))

def present(attr):      return tlv(0x87, attr.encode())           # filter present [7]
def equal(attr, val):                                             # equalityMatch [3]
    v = val if isinstance(val, (bytes, bytearray)) else val.encode()
    a = attr if isinstance(attr, (bytes, bytearray)) else attr.encode()
    return tlv(0xA3, OCTET(a) + OCTET(v))
def and_(*f): return tlv(0xA0, b"".join(f))                       # and [0]
def or_(*f):  return tlv(0xA1, b"".join(f))                       # or  [1]
def not_(f):  return tlv(0xA2, f)                                 # not [2]
def band(attr, bitval):
    # extensibleMatch [9] per RFC 4511 4.5.1.7:
    #   [1] matchingRule (LDAPString OID)  [2] type  [3] matchValue  ([4] dnAttributes omitted=FALSE)
    # matchingRule 1.2.840.113556.1.4.803 = LDAP_MATCHING_RULE_BIT_AND (UAC bit test)
    return tlv(0xA9, tlv(0x81, b"1.2.840.113556.1.4.803")
                     + tlv(0x82, attr.encode())
                     + tlv(0x83, str(bitval).encode()))
def search_req(mid, base, scope, flt, attrs, size=0):
    aseq = SEQ(*[OCTET(a) for a in attrs]) if attrs else tlv(0x30, b"")
    body = (OCTET(base) + ENUM(scope) + ENUM(0) + INTEGER(size) +
            INTEGER(0) + BOOL(False) + flt + aseq)
    return SEQ(INTEGER(mid), tlv(0x63, body))                     # searchRequest [3]

def starttls_req(mid):
    return SEQ(INTEGER(mid), tlv(0x77, tlv(0x80, b"1.3.6.1.4.1.1466.20037")))

def rd_len(buf, i):
    l = buf[i]; i += 1
    if l & 0x80:
        n = l & 0x7F; l = 0
        for _ in range(n): l = (l << 8) | buf[i]; i += 1
    return l, i

def rd_tlv(buf, i):
    tag = buf[i]; i += 1
    length, i = rd_len(buf, i)
    return tag, buf[i:i + length], i + length

def recvn(sock, n):
    d = b""
    while len(d) < n:
        c = sock.recv(n - len(d))
        if not c: break
        d += c
    return d

def recv_ldap(sock):
    b0 = recvn(sock, 1)
    if not b0: return None
    l0 = recvn(sock, 1)
    if not l0: return None
    l0 = l0[0]
    if l0 & 0x80:
        lb = recvn(sock, l0 & 0x7F); length = 0
        for c in lb: length = (length << 8) | c
    else:
        length = l0
    return b0 + bytes([l0]) + recvn(sock, length)

def op_of(msg):
    _, content, _ = rd_tlv(msg, 0)
    _, _, j = rd_tlv(content, 0)          # messageID
    tag, opc, _ = rd_tlv(content, j)      # protocolOp
    return tag, opc

def result_code(opc):
    _, c, _ = rd_tlv(opc, 0)
    return int.from_bytes(c, "big") if c else -1

def parse_entry(opc):
    _, dn, j = rd_tlv(opc, 0)
    attrs = {}
    try:
        _, aseq, _ = rd_tlv(opc, j)
        k = 0
        while k < len(aseq):
            _, part, k = rd_tlv(aseq, k)
            _, atype, m = rd_tlv(part, 0)
            _, vset, _ = rd_tlv(part, m)
            vals, p = [], 0
            while p < len(vset):
                _, v, p = rd_tlv(vset, p)
                vals.append(v.decode("latin1"))
            attrs[atype.decode("latin1")] = vals
    except Exception:
        pass
    return dn.decode("latin1"), attrs

ROOTDSE_ATTRS = ["namingContexts", "defaultNamingContext", "rootDomainNamingContext",
                 "configurationNamingContext",
                 "domainFunctionality", "forestFunctionality",
                 "domainControllerFunctionality", "dnsHostName", "serverName",
                 "ldapServiceName", "supportedSASLMechanisms",
                 "supportedCapabilities", "supportedLDAPVersion"]
# --no-deep-enum opt-out: extra attribute names appended to the SINGLE anonymous rootDSE
# query (no new searches are issued) to surface the exposed control/extension surface.
DEEP_ROOTDSE_ATTRS = ["supportedControl", "supportedExtension",
                      "supportedLDAPPolicies", "schemaNamingContext"]

def connect(host, port, timeout, tls=False):
    s = socket.create_connection((host, port), timeout)
    s.settimeout(timeout)
    if tls:
        # ANONYMOUS probes only: no real credential is sent, so CERT_NONE is acceptable
        # (we are assessing whether TLS is OFFERED, not protecting a secret).
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s, server_hostname=host)
    return s

def connect_authed_tls(host, port, timeout, kind, insecure=False, cacert=""):
    # TLS channel for the CREDENTIALED simple bind. Unlike connect(), this VERIFIES
    # the peer by default (chain + hostname) so a real password is never handed to an
    # unauthenticated/spoofed endpoint. Verification is skipped ONLY with insecure=True.
    s = socket.create_connection((host, port), timeout); s.settimeout(timeout)
    if kind == "starttls":
        s.sendall(starttls_req(1)); m = recv_ldap(s)
        if not m: raise RuntimeError("StartTLS: no response")
        tag, opc = op_of(m)
        if not (tag == 0x78 and result_code(opc) == 0):
            raise RuntimeError("StartTLS refused by server")
    if insecure:
        ctx = ssl._create_unverified_context()
        ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    elif cacert:
        ctx = ssl.create_default_context(cafile=cacert)
    else:
        ctx = ssl.create_default_context()      # check_hostname=True, CERT_REQUIRED
    return ctx.wrap_socket(s, server_hostname=host)

# Attributes whose VALUE is a secret (LAPS/gMSA plaintext, password hashes, security
# descriptors). The authed path never REQUESTS these; this set is defence-in-depth so
# that even if one is returned, parse_entry_safe drops the value and keeps only presence.
SECRET_ATTRS = {
    "ms-mcs-admpwd", "mslaps-password", "mslaps-encryptedpassword",
    "msds-managedpassword", "msds-allowedtoactonbehalfofotheridentity",
    "ntsecuritydescriptor", "unicodepwd", "dbcspwd", "supplementalcredentials",
    "ntpwdhistory", "lmpwdhistory", "msds-key", "msds-keycredentiallink",
}

def parse_entry_safe(opc):
    dn, attrs = parse_entry(opc)
    for k in list(attrs.keys()):
        if k.lower() in SECRET_ATTRS:
            attrs[k] = ["<redacted:%d>" % len(attrs[k])]   # presence/count only, never the value
    return dn, attrs

def do_bind(sock, mid, dn="", pw=""):
    sock.sendall(bind_req(mid, dn, pw))
    msg = recv_ldap(sock)
    if not msg: return -1
    tag, opc = op_of(msg)
    return result_code(opc) if tag == 0x61 else -1

def do_rootdse(sock, mid, extra_attrs=None):
    attrs = ROOTDSE_ATTRS + (extra_attrs or [])
    sock.sendall(search_req(mid, "", 0, present("objectClass"), attrs, 0))
    attrs = {}
    while True:
        msg = recv_ldap(sock)
        if not msg: break
        tag, opc = op_of(msg)
        if tag == 0x64:
            _, a = parse_entry(opc); attrs.update(a)
        elif tag == 0x65:
            break
    return attrs

def do_enum(sock, mid, base):
    sock.sendall(search_req(mid, base, 2, present("objectClass"),
                            ["sAMAccountName", "cn", "objectClass"], 5))
    count, sample = 0, []
    while True:
        msg = recv_ldap(sock)
        if not msg: break
        tag, opc = op_of(msg)
        if tag == 0x64:
            dn, a = parse_entry(opc); count += 1
            nm = (a.get("sAMAccountName") or a.get("cn") or [dn])[0]
            if len(sample) < 5: sample.append(nm)
        elif tag == 0x73:
            continue
        elif tag == 0x65:
            break
    return count, sample

# --- CLDAP NetLogon ping (single unauthenticated UDP datagram) ---------------
DS_FLAGS = [(0x1, "PDC"), (0x4, "GC"), (0x8, "LDAP"), (0x10, "DS"), (0x20, "KDC"),
            (0x40, "TIMESERV"), (0x80, "CLOSEST"), (0x100, "WRITABLE"),
            (0x200, "GOOD_TIMESERV"), (0x400, "NDNC"), (0x2000, "WS"),
            (0x4000, "DS_8"), (0x10000, "DS_10"), (0x20000000, "DNS_DC")]

def read_dns_name(b, off):
    # RFC1035 name with pointer compression, as used in NETLOGON responses
    labels = []; jumped = False; start = off; hops = 0
    while off < len(b):
        ln = b[off]
        if ln == 0:
            off += 1; break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(b): break
            ptr = ((ln & 0x3F) << 8) | b[off + 1]
            if not jumped: start = off + 2
            off = ptr; jumped = True; hops += 1
            if hops > 20: break
            continue
        labels.append(b[off + 1:off + 1 + ln].decode("latin1", "replace")); off += 1 + ln
    return ".".join(labels), (start if jumped else off)

def parse_netlogon(b):
    if len(b) < 24: return None
    op = struct.unpack_from("<H", b, 0)[0]
    flags = struct.unpack_from("<I", b, 4)[0]
    off = 24                                        # opcode(2)+sbz(2)+flags(4)+domainGUID(16)
    names = []
    for _ in range(8):                              # forest,dnsdom,dnshost,nbdom,nbcomp,user,dcsite,clientsite
        nm, off = read_dns_name(b, off); names.append(nm)
        if off >= len(b): break
    g = lambda i: names[i] if len(names) > i else ""
    return {"opcode": op, "flags": flags,
            "roles": [n for m, n in DS_FLAGS if flags & m],
            "forest": g(0), "dns_domain": g(1), "dc_dns": g(2),
            "nb_domain": g(3), "dc_site": g(6), "writable": bool(flags & 0x100)}

def cldap_ping(host, port, timeout, domain):
    def eq(a, v):
        va = v if isinstance(v, (bytes, bytearray)) else v.encode()
        return tlv(0xA3, OCTET(a) + OCTET(va))      # equalityMatch [3]
    flt = tlv(0xA0, eq("DnsDomain", domain) + eq("NtVer", b"\x16\x00\x00\x00"))  # AND [0]
    body = (OCTET("") + ENUM(0) + ENUM(0) + INTEGER(0) + INTEGER(0) + BOOL(False)
            + flt + SEQ(OCTET("Netlogon")))
    msg = SEQ(INTEGER(1), tlv(0x63, body))          # searchRequest over UDP (no TCP framing)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
    try:
        s.sendto(msg, (host, port)); data, _ = s.recvfrom(8192)
    finally:
        s.close()
    tag, opc = op_of(data)
    if tag != 0x64: return None                      # expect a searchResEntry
    _, attrs = parse_entry(opc)
    for k, v in attrs.items():
        if k.lower() == "netlogon" and v:
            return parse_netlogon(v[0].encode("latin1"))
    return None

def j(obj): print(json.dumps(obj)); sys.exit(0)

def main():
    cmd, host, port, timeout = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
    if cmd == "interrogate":
        do_enum_flag = len(sys.argv) > 5 and sys.argv[5] == "1"
        do_deep_enum = len(sys.argv) > 6 and sys.argv[6] == "1"
        out = {"reachable": False, "anon_bind": False, "attrs": {},
               "starttls": False, "enum_count": -1, "enum_sample": [],
               "deep_enum": do_deep_enum}
        # StartTLS on its own connection (must precede any bind)
        try:
            s = connect(host, port, timeout)
            s.sendall(starttls_req(1)); m = recv_ldap(s)
            if m:
                tag, opc = op_of(m)
                out["starttls"] = (tag == 0x78 and result_code(opc) == 0)
            s.close()
        except Exception:
            pass
        # anon bind + rootDSE + enum
        try:
            s = connect(host, port, timeout)
            out["reachable"] = True
            out["anon_bind"] = (do_bind(s, 1) == 0)
            out["attrs"] = do_rootdse(s, 2, DEEP_ROOTDSE_ATTRS if do_deep_enum else None)
            base = (out["attrs"].get("defaultNamingContext")
                    or out["attrs"].get("namingContexts") or [""])
            base = base[0] if base else ""
            if do_enum_flag and base:
                c, smp = do_enum(s, 3, base)
                out["enum_count"], out["enum_sample"] = c, smp
            s.close()
        except Exception as e:
            out["error"] = str(e)
        j(out)
    elif cmd == "signing":
        # A credentialed simple bind over cleartext with a bogus principal.
        # strongerAuthRequired(8) => signing/TLS enforced; invalidCredentials(49)
        # or success(0) => cleartext bind processed => signing NOT enforced.
        out = {"reachable": False, "bind_result": -1, "signing_required": None}
        try:
            s = connect(host, port, timeout); out["reachable"] = True
            rc = do_bind(s, 1, "CN=arsenal-signing-probe", "arsenal-signing-probe-" + str(random.randint(1000, 9999)))
            out["bind_result"] = rc
            if rc == 8:   out["signing_required"] = True
            elif rc in (0, 49, 48): out["signing_required"] = False
            s.close()
        except Exception as e:
            out["error"] = str(e)
        j(out)
    elif cmd == "cldap":
        domain = sys.argv[5] if len(sys.argv) > 5 else ""
        out = {"cldap": False, "forest": "", "dns_domain": "", "dc_dns": "",
               "dc_site": "", "nb_domain": "", "roles": [], "writable": None}
        if domain:
            try:
                r = cldap_ping(host, port, timeout, domain)
                if r: out.update(r); out["cldap"] = True
            except Exception as e:
                out["error"] = str(e)
        j(out)
    elif cmd == "ldaps":
        out = {"ldaps": False, "tls_version": "", "cipher": "", "attrs": {}}
        try:
            s = connect(host, port, timeout, tls=True)
            out["ldaps"] = True
            try:
                out["tls_version"] = s.version() or ""
                ci = s.cipher()
                out["cipher"] = ci[0] if ci else ""
            except Exception:
                pass
            if do_bind(s, 1) in (0, 49, 48, 8):
                out["attrs"] = do_rootdse(s, 2)
            s.close()
        except Exception as e:
            out["error"] = str(e)
        j(out)
    elif cmd == "authbind":
        # CREDENTIALED read-only posture. One simple bind over VERIFIED TLS, then a
        # handful of bounded searches. Never sends a write PDU; never requests a secret
        # attribute value; never prints the password.
        base     = sys.argv[5] if len(sys.argv) > 5 else ""
        tlskind  = sys.argv[6] if len(sys.argv) > 6 else "ldaps"   # "ldaps" | "starttls"
        insecure = len(sys.argv) > 7 and sys.argv[7] == "1"
        cacert   = sys.argv[8] if len(sys.argv) > 8 else ""
        confignc = sys.argv[9] if len(sys.argv) > 9 else ""
        dn = os.environ.get("LDAP_BIND_DN", "")
        pw = os.environ.get("LDAP_BIND_PW", "")
        out = {"auth_mode": "simple", "tls_established": False, "tls_verified": False,
               "authenticated_bind": False, "bind_result": -1,
               "machine_account_quota": None, "dsheuristics": "",
               "unconstrained_deleg": 0, "unconstrained_sample": [],
               "constrained_deleg": 0, "constrained_sample": [],
               "rbcd": 0, "admincount": 0, "admincount_sample": [],
               "laps_readable": 0, "adcs_cas": 0, "adcs_sample": [],
               "krbtgt_age_days": None}
        if not pw:
            out["error"] = "empty bind password (refused)"; j(out)
        try:
            sock = connect_authed_tls(host, port, timeout, tlskind, insecure, cacert)
            out["tls_established"] = True
            out["tls_verified"] = (not insecure)
            rc = do_bind(sock, 1, dn, pw)
            out["bind_result"] = rc
            if rc != 0:
                sock.close(); j(out)                       # single bind, no retry, no spray
            out["authenticated_bind"] = True
            mid = [10]
            def run_search(b, scope, flt, attrs, size):
                mid[0] += 1
                sock.sendall(search_req(mid[0], b, scope, flt, attrs, size))
                es = []
                while True:
                    msg = recv_ldap(sock)
                    if not msg: break
                    tag, opc = op_of(msg)
                    if tag == 0x64:   es.append(parse_entry_safe(opc))
                    elif tag == 0x73: continue
                    elif tag == 0x65: break
                return es
            def getv(a, name):
                nl = name.lower()
                for k, v in a.items():
                    if k.lower() == nl: return v[0] if v else ""
                return ""
            def scalar(b, scope, flt, attr):
                for _dn, a in run_search(b, scope, flt, [attr], 1):
                    val = getv(a, attr)
                    if val: return val
                return ""
            def count_sample(b, scope, flt, sattr, size):
                es = run_search(b, scope, flt, [sattr], size)
                smp = []
                for _dn, a in es:
                    nm = getv(a, sattr) or _dn
                    if len(smp) < 5: smp.append(nm)
                return len(es), smp
            if base:
                v = scalar(base, 0, present("objectClass"), "ms-DS-MachineAccountQuota")
                if v.isdigit(): out["machine_account_quota"] = int(v)
            if confignc:
                out["dsheuristics"] = scalar(
                    "CN=Directory Service,CN=Windows NT,CN=Services," + confignc,
                    0, present("objectClass"), "dSHeuristics")
            if base:
                c, smp = count_sample(base, 2, and_(band("userAccountControl", 0x80000),
                                                    not_(band("userAccountControl", 0x2000))),
                                      "sAMAccountName", 50)
                out["unconstrained_deleg"], out["unconstrained_sample"] = c, smp
                c, smp = count_sample(base, 2, band("userAccountControl", 0x1000000),
                                      "sAMAccountName", 50)
                out["constrained_deleg"], out["constrained_sample"] = c, smp
                # RBCD / LAPS: SECRET-valued attrs -> presence filter, request only cn so the
                # descriptor / plaintext is NEVER pulled over the wire (AD applies the read ACL
                # during filter evaluation, so a match proves readability by itself).
                c, _s = count_sample(base, 2, present("msDS-AllowedToActOnBehalfOfOtherIdentity"),
                                     "cn", 200)
                out["rbcd"] = c
                c, smp = count_sample(base, 2, equal("adminCount", "1"), "sAMAccountName", 100)
                out["admincount"], out["admincount_sample"] = c, smp
                c, _s = count_sample(base, 2, or_(present("ms-Mcs-AdmPwd"),
                                                  present("msLAPS-Password"),
                                                  present("msLAPS-EncryptedPassword")), "cn", 500)
                out["laps_readable"] = c
                v = scalar(base, 2, equal("sAMAccountName", "krbtgt"), "pwdLastSet")
                if v.isdigit() and v != "0":
                    unix = int(v) / 1e7 - 11644473600.0
                    out["krbtgt_age_days"] = int((time.time() - unix) / 86400.0)
            if confignc:
                c, smp = count_sample(
                    "CN=Enrollment Services,CN=Public Key Services,CN=Services," + confignc,
                    1, equal("objectClass", "pKIEnrollmentService"), "cn", 50)
                out["adcs_cas"], out["adcs_sample"] = c, smp
            sock.close()
        except ssl.SSLCertVerificationError as e:
            out["error"] = "TLS certificate verification failed: " + str(e) + " (use --insecure-bind to override)"
        except Exception as e:
            out["error"] = str(e)
        j(out)
    else:
        print("{}"); sys.exit(0)

try:
    main()
except Exception as e:
    print(json.dumps({"error": str(e)})); sys.exit(0)
PYEOF

pyprobe() { python3 -c "$LDAP_PY" "$@" 2>/dev/null; }

# Credentialed simple bind. The password reaches the child via ENV ONLY (LDAP_BIND_PW),
# NEVER as a positional argv token (which would be world-readable via ps / /proc).
# args: HOST TLS_PORT BASE TLS_KIND INSECURE CACERT CONFIGNC
pyauth() {
    LDAP_BIND_DN="$BIND_DN" LDAP_BIND_PW="$BIND_PW" \
        python3 -c "$LDAP_PY" authbind "$1" "$2" "$TIMEOUT" "$3" "$4" "$5" "$6" "$7" 2>/dev/null
}

# Safe LDIF value extractor (for the GSSAPI/ldapsearch path). Reads LDIF on stdin and
# prints the UNFOLDED, base64-decoded values of attribute $1 — one per line — EXCEPT
# secret-valued attributes, which are never decoded or emitted (only "<present>").
# Handles CRLF and RFC 2849 line folding. Uses python3 -I (already mandatory).
ldif_vals() { LV_WANT="$1" python3 -I -c '
import sys, os, base64
want = os.environ["LV_WANT"].lower()
SECRET = {"ms-mcs-admpwd","mslaps-password","mslaps-encryptedpassword","msds-managedpassword",
          "msds-allowedtoactonbehalfofotheridentity","ntsecuritydescriptor","unicodepwd",
          "dbcspwd","supplementalcredentials","ntpwdhistory","lmpwdhistory"}
raw = sys.stdin.buffer.read().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
lines = []
for ln in raw.split(b"\n"):
    if ln[:1] in (b" ", b"\t") and lines:
        lines[-1] += ln[1:]
    else:
        lines.append(ln)
for ln in lines:
    if b":" not in ln:
        continue
    attr, _, rest = ln.partition(b":")
    a = attr.strip().lower().decode("ascii", "replace")
    if a != want:
        continue
    if a in SECRET:
        print("<present>"); continue
    b64 = rest[:1] == b":"
    val = rest[1:].strip() if b64 else rest.strip()
    try:
        out = base64.b64decode(val).decode("utf-8", "replace") if b64 else val.decode("utf-8", "replace")
    except Exception:
        out = "<binary>"
    print(out)
' 2>/dev/null; }

# GSSAPI/Kerberos credentialed read-only posture via native ldapsearch (python stdlib has
# no SASL/GSSAPI). Emits the SAME JSON shape as pyauth so audit_target reads it uniformly.
# Kerberos provides signing/sealing, so the plain 389 channel is integrity/confidentiality
# protected without TLS. The password is NEVER involved (ticket cache only).
ldapsearch_gssapi() {
    local host="$1" port="$2" base="$3" confignc="$4"
    local uri="ldap://${host}:${port}"
    local maq dsh krb unc=0 con=0 rbcd=0 adm=0 laps=0 adcs=0
    local uncs="" cons="" adms="" adcss="" kage="null"
    _ls() { KRB5CCNAME="FILE:$CCACHE" ldapsearch -Y GSSAPI -LLL -o nettimeout="$TIMEOUT" -o ldif-wrap=no -H "$uri" "$@" 2>/dev/null; }
    _n()  { local c; c="$(grep -c . 2>/dev/null <<<"$1")"; [[ "$1" == "" ]] && echo 0 || echo "$c"; }
    _s5() { printf '%s\n' "$1" | head -5 | paste -sd';' - 2>/dev/null; }

    maq="$(_ls -b "$base" -s base '(objectClass=*)' ms-DS-MachineAccountQuota | ldif_vals ms-DS-MachineAccountQuota | head -1)"
    [[ -n "$confignc" ]] && dsh="$(_ls -b "CN=Directory Service,CN=Windows NT,CN=Services,$confignc" -s base '(objectClass=*)' dSHeuristics | ldif_vals dSHeuristics | head -1)"

    local o
    o="$(_ls -b "$base" '(&(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))' sAMAccountName | ldif_vals sAMAccountName)"
    unc="$(_n "$o")"; uncs="$(_s5 "$o")"
    o="$(_ls -b "$base" '(userAccountControl:1.2.840.113556.1.4.803:=16777216)' sAMAccountName | ldif_vals sAMAccountName)"
    con="$(_n "$o")"; cons="$(_s5 "$o")"
    # RBCD / LAPS: request only cn (presence filter), never the secret attribute value
    o="$(_ls -b "$base" '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' cn | ldif_vals cn)"
    rbcd="$(_n "$o")"
    o="$(_ls -b "$base" '(adminCount=1)' sAMAccountName | ldif_vals sAMAccountName)"
    adm="$(_n "$o")"; adms="$(_s5 "$o")"
    o="$(_ls -b "$base" '(|(ms-Mcs-AdmPwd=*)(msLAPS-Password=*)(msLAPS-EncryptedPassword=*))' cn | ldif_vals cn)"
    laps="$(_n "$o")"
    if [[ -n "$confignc" ]]; then
        o="$(_ls -b "CN=Enrollment Services,CN=Public Key Services,CN=Services,$confignc" -s one '(objectClass=pKIEnrollmentService)' cn | ldif_vals cn)"
        adcs="$(_n "$o")"; adcss="$(_s5 "$o")"
    fi
    krb="$(_ls -b "$base" '(sAMAccountName=krbtgt)' pwdLastSet | ldif_vals pwdLastSet | head -1)"
    if [[ "$krb" =~ ^[0-9]+$ && "$krb" != "0" ]]; then
        kage="$(KRB_FT="$krb" python3 -I -c 'import os,time;print(int((time.time()-(int(os.environ["KRB_FT"])/1e7-11644473600.0))/86400.0))' 2>/dev/null)"
        [[ -z "$kage" ]] && kage="null"
    fi

    local maq_j="null"; [[ "$maq" =~ ^[0-9]+$ ]] && maq_j="$maq"
    printf '{"auth_mode":"gssapi","tls_established":true,"tls_verified":true,"authenticated_bind":true,"bind_result":0,'
    printf '"machine_account_quota":%s,"dsheuristics":"%s",' "$maq_j" "$(jesc "$dsh")"
    printf '"unconstrained_deleg":%s,"unconstrained_sample":"%s","constrained_deleg":%s,"constrained_sample":"%s",' "$unc" "$(jesc "$uncs")" "$con" "$(jesc "$cons")"
    printf '"rbcd":%s,"admincount":%s,"admincount_sample":"%s","laps_readable":%s,' "$rbcd" "$adm" "$(jesc "$adms")" "$laps"
    printf '"adcs_cas":%s,"adcs_sample":"%s","krbtgt_age_days":%s}\n' "$adcs" "$(jesc "$adcss")" "$kage"
}

# jget <json> <key> — scalar string/number/bool value for a top-level-ish key
jget() { JS="$1" KEY="$2" python3 -c '
import sys, os, json
try: d = json.loads(os.environ["JS"])
except Exception: d = {}
def walk(o, k):
    if isinstance(o, dict):
        if k in o: return o[k]
        for v in o.values():
            r = walk(v, k)
            if r is not None: return r
    return None
v = walk(d, os.environ["KEY"])
if isinstance(v, bool): print("true" if v else "false")
elif v is None: print("")
elif isinstance(v, (list,)): print(";".join(str(x) for x in v))
else: print(v)
' 2>/dev/null; }

# jget_attr <interrogate-json> <ldap-attr>  — first value of a rootDSE attr
jget_attr() { JS="$1" KEY="$2" python3 -c '
import sys, os, json
try: a = json.loads(os.environ["JS"]).get("attrs", {})
except Exception: a = {}
v = a.get(os.environ["KEY"]) or []
print(v[0] if v else "")
' 2>/dev/null; }

# functional-level number -> Windows Server generation
dfl_name() {
    case "$1" in
        0) echo "Windows 2000" ;;
        1) echo "Server 2003 interim" ;;
        2) echo "Server 2003" ;;
        3) echo "Server 2008" ;;
        4) echo "Server 2008 R2" ;;
        5) echo "Server 2012" ;;
        6) echo "Server 2012 R2" ;;
        7) echo "Server 2016+ (2016/2019/2022/2025)" ;;
        *) echo "unknown" ;;
    esac
}

# -------------------------------------------------------------- nmap backend --
# Parse `nmap --script ldap-rootdse` text into "attr: value" we can grep.
nmap_rootdse() {
    local host="$1" port="$2"
    nmap -Pn -n -p "$port" --script ldap-rootdse \
         --host-timeout "$((TIMEOUT * 3))s" "$host" 2>/dev/null \
      | sed -n 's/^|[_ ]*//p'
}
# nmap ldap-search with an anonymous bind; count returned objects.
nmap_enum_count() {
    local host="$1" port="$2" out
    out="$(nmap -Pn -n -p "$port" --script ldap-search \
           --script-args 'ldap.qfilter=all,ldap.maxobjects=5' \
           --host-timeout "$((TIMEOUT * 3))s" "$host" 2>/dev/null)"
    # count DN lines only (one per returned object) — counting sAMAccountName/
    # objectClass lines too would inflate the object count several-fold
    echo "$out" | grep -ciE '^[| ]*dn:'
}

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

    local problems=()
    local reachable="false" anon_bind="false" starttls="false" ldaps="false"
    local naming_contexts="" default_nc="" dfl_num="" dfl="" dnshost="" sasl=""
    local ffl_num="" ffl=""
    local enum_count=-1 enum_sample="" signing_required="null"
    local cldap_ok="false" cldap_forest="" cldap_dcdns="" cldap_site="" cldap_roles="" cldap_writable=""
    local config_nc="" deep_enum_on="false" deep_controls=""
    local authed_bind="false" tls_established="false" tls_verified="false" bind_result=""
    local maq="" dsheur="" unc_deleg=0 unc_sample="" con_deleg=0 con_sample=""
    local rbcd=0 admincount=0 adm_sample="" laps_readable=0 adcs_cas=0 adcs_sample="" krbtgt_age=""
    local authed_requested_not_done=0

    # --- core interrogation (rootDSE / anon bind / enum / StartTLS) ----------
    local interro use_nmap_ro=0
    if [[ ${PREFER_NMAP} -eq 1 ]] && have nmap; then use_nmap_ro=1; fi

    # python interrogation always runs: it yields anon-bind, StartTLS, and acts
    # as the rootDSE/enum source when nmap is absent or returns nothing.
    interro="$(pyprobe interrogate "$host" "$port" "$TIMEOUT" "$DO_ENUM" "$DO_DEEP_ENUM")"
    [[ "$(jget "$interro" reachable)" == "true" ]] && reachable="true"
    [[ "$(jget "$interro" anon_bind)" == "true" ]] && anon_bind="true"
    [[ "$(jget "$interro" starttls)" == "true" ]] && starttls="true"
    [[ "$(jget "$interro" deep_enum)" == "true" ]] && deep_enum_on="true"

    naming_contexts="$(jget_attr "$interro" namingContexts)"
    default_nc="$(jget_attr "$interro" defaultNamingContext)"
    # configurationNamingContext is parsed UNCONDITIONALLY (the authed posture reads need
    # configNC — dSHeuristics, AD CS — even with --no-deep-enum).
    config_nc="$(jget_attr "$interro" configurationNamingContext)"
    dfl_num="$(jget_attr "$interro" domainFunctionality)"
    ffl_num="$(jget_attr "$interro" forestFunctionality)"
    dnshost="$(jget_attr "$interro" dnsHostName)"
    sasl="$(jget_attr "$interro" supportedSASLMechanisms)"
    deep_controls="$(jget_attr "$interro" supportedControl)"
    enum_count="$(jget "$interro" enum_count)"; [[ -z "$enum_count" ]] && enum_count=-1
    enum_sample="$(jget "$interro" enum_sample)"

    # Prefer nmap's authoritative rootDSE parse when available.
    if [[ $use_nmap_ro -eq 1 ]]; then
        local nro; nro="$(nmap_rootdse "$host" "$port")"
        if [[ -n "$nro" ]]; then
            reachable="true"
            local v
            v="$(echo "$nro" | sed -n 's/.*defaultNamingContext: *//p' | head -1)"; [[ -n "$v" ]] && default_nc="$v"
            v="$(echo "$nro" | sed -n 's/.*[^a-zA-Z]namingContexts: *//p;s/^namingContexts: *//p' | head -1)"; [[ -n "$v" ]] && naming_contexts="$v"
            v="$(echo "$nro" | sed -n 's/.*domainFunctionality: *//p' | head -1)"; [[ -n "$v" ]] && dfl_num="$v"
            v="$(echo "$nro" | sed -n 's/.*dnsHostName: *//p' | head -1)"; [[ -n "$v" ]] && dnshost="$v"
        fi
        if [[ "$enum_count" == "-1" && ${DO_ENUM} -eq 1 ]]; then
            enum_count="$(nmap_enum_count "$host" "$port")"
        fi
    fi

    if [[ "$reachable" != "true" ]]; then
        if [[ ${JSON} -eq 1 ]]; then
            printf '{"tool":"ldap-audit","host":"%s","port":"%s","reachable":false,"problems":["no LDAP response (host down, filtered, or not LDAP)"]}\n' "$(jesc "$host")" "$(jesc "$port")"
        else
            section "${host}:${port}"; err "no LDAP response (host down, filtered, or not LDAP)"
        fi
        EXIT_CODE=1; return
    fi

    # --- LDAPS (636) ---------------------------------------------------------
    local ldaps_j tlsver=""
    ldaps_j="$(pyprobe ldaps "$host" "$LDAPS_PORT" "$TIMEOUT")"
    if [[ "$(jget "$ldaps_j" ldaps)" == "true" ]]; then
        ldaps="true"; tlsver="$(jget "$ldaps_j" tls_version)"
    fi

    # --- signing hint (optional bogus-cred cleartext bind) -------------------
    if [[ ${DO_SIGNING} -eq 1 ]]; then
        local sj; sj="$(pyprobe signing "$host" "$port" "$TIMEOUT")"
        signing_required="$(jget "$sj" signing_required)"; [[ -z "$signing_required" ]] && signing_required="null"
    fi

    # --- credentialed READ-ONLY posture (opt-in --bind-dn/--bind-pw* or --ccache) ---
    if [[ ${DO_BIND} -eq 1 ]]; then
        local aj="" tls_kind="" tls_port=""
        if [[ "$AUTH_MODE" == "gssapi" ]]; then
            aj="$(ldapsearch_gssapi "$host" "$port" "$default_nc" "$config_nc")"
        else
            # simple bind: a real password is sent only over a TLS channel (LDAPS preferred,
            # else StartTLS). With no TLS offered the bind is REFUSED (never cleartext).
            if [[ "$ldaps" == "true" ]]; then tls_kind="ldaps"; tls_port="$LDAPS_PORT"
            elif [[ "$starttls" == "true" ]]; then tls_kind="starttls"; tls_port="$port"; fi
            if [[ -z "$tls_kind" ]]; then
                problems+=("PRECONDITION: credentialed bind requested but neither LDAPS nor StartTLS is available — refusing to send the password over cleartext")
                authed_requested_not_done=1
            else
                aj="$(pyauth "$host" "$tls_port" "$default_nc" "$tls_kind" "$INSECURE_BIND" "$CACERT" "$config_nc")"
            fi
        fi
        if [[ -n "$aj" ]]; then
            tls_established="$(jget "$aj" tls_established)"; [[ -z "$tls_established" ]] && tls_established="false"
            tls_verified="$(jget "$aj" tls_verified)"; [[ -z "$tls_verified" ]] && tls_verified="false"
            authed_bind="$(jget "$aj" authenticated_bind)"; [[ -z "$authed_bind" ]] && authed_bind="false"
            bind_result="$(jget "$aj" bind_result)"
            if [[ "$authed_bind" == "true" ]]; then
                maq="$(jget "$aj" machine_account_quota)"
                dsheur="$(jget "$aj" dsheuristics)"
                unc_deleg="$(jget "$aj" unconstrained_deleg)"; unc_sample="$(jget "$aj" unconstrained_sample)"
                con_deleg="$(jget "$aj" constrained_deleg)"; con_sample="$(jget "$aj" constrained_sample)"
                rbcd="$(jget "$aj" rbcd)"
                admincount="$(jget "$aj" admincount)"; adm_sample="$(jget "$aj" admincount_sample)"
                laps_readable="$(jget "$aj" laps_readable)"
                adcs_cas="$(jget "$aj" adcs_cas)"; adcs_sample="$(jget "$aj" adcs_sample)"
                krbtgt_age="$(jget "$aj" krbtgt_age_days)"
                for _z in maq unc_deleg con_deleg rbcd admincount laps_readable adcs_cas; do
                    [[ "${!_z}" =~ ^[0-9]+$ ]] || printf -v "$_z" 0
                done
            else
                authed_requested_not_done=1
                local aerr; aerr="$(jget "$aj" error)"
                problems+=("PRECONDITION: credentialed bind did not complete${aerr:+ — $aerr}${bind_result:+ (bind_result=$bind_result)}")
            fi
        elif [[ "$AUTH_MODE" == "gssapi" ]]; then
            authed_requested_not_done=1
            problems+=("PRECONDITION: GSSAPI bind via ldapsearch produced no result")
        fi
    fi

    # --- CLDAP NetLogon ping (single unauth UDP datagram; rich AD topology) ---
    if [[ ${DO_CLDAP} -eq 1 ]]; then
        # derive the DNS domain from the default naming context (DC=corp,DC=local)
        local cldap_domain
        cldap_domain="$(printf '%s' "$default_nc" | tr 'A-Z' 'a-z' | sed -E 's/dc=//g; s/,/./g')"
        if [[ -n "$cldap_domain" ]]; then
            local cj; cj="$(pyprobe cldap "$host" "$port" "$TIMEOUT" "$cldap_domain")"
            if [[ "$(jget "$cj" cldap)" == "true" ]]; then
                cldap_ok="true"
                cldap_forest="$(jget "$cj" forest)"; cldap_dcdns="$(jget "$cj" dc_dns)"
                cldap_site="$(jget "$cj" dc_site)"; cldap_roles="$(jget "$cj" roles)"
                cldap_writable="$(jget "$cj" writable)"
            fi
        fi
    fi

    # --- findings ------------------------------------------------------------
    if [[ "$anon_bind" == "true" ]]; then
        problems+=("LOW: anonymous bind accepted (rootDSE / server metadata readable without credentials)")
    fi
    if [[ -n "$dfl_num" ]]; then
        dfl="$(dfl_name "$dfl_num")"
        if [[ "$dfl_num" =~ ^[0-9]+$ ]]; then
            if (( dfl_num <= 2 )); then
                problems+=("HIGH: legacy domain functional level ${dfl_num} (${dfl}) — end-of-life OS, weak Kerberos crypto defaults")
            elif (( dfl_num <= 4 )); then
                problems+=("MEDIUM: old domain functional level ${dfl_num} (${dfl}) — likely EOL DC OS")
            fi
        fi
    fi
    if [[ "$ffl_num" =~ ^[0-9]+$ ]]; then
        ffl="$(dfl_name "$ffl_num")"
        (( ffl_num <= 2 )) && problems+=("HIGH: legacy forest functional level ${ffl_num} (${ffl}) — forest-wide EOL/legacy crypto posture")
    fi
    if [[ "$cldap_ok" == "true" ]]; then
        problems+=("INFO: CLDAP NetLogon ping (one unauth UDP datagram) discloses AD topology — forest=${cldap_forest:-?} dc=${cldap_dcdns:-?} site=${cldap_site:-?} roles=${cldap_roles:-?}")
        [[ "$cldap_writable" == "false" ]] && problems+=("INFO: responding DC is READ-ONLY (RODC) — the WRITABLE flag is clear; credentials/secrets here are typically cached-only")
    fi
    if [[ ${DO_ENUM} -eq 1 && "$enum_count" =~ ^[0-9]+$ && "$enum_count" -gt 0 ]]; then
        problems+=("HIGH: anonymous directory enumeration allowed — ${enum_count}+ object(s) readable without auth (user/group harvesting for spraying & AS-REP roasting)")
    fi
    if [[ "$ldaps" != "true" ]]; then
        problems+=("MEDIUM: LDAPS (636/tcp) not available — directory traffic has no TLS channel")
    fi
    if [[ "$ldaps" != "true" && "$starttls" != "true" ]]; then
        problems+=("MEDIUM: neither LDAPS nor StartTLS offered — binds/queries travel in cleartext")
    fi
    if [[ "$signing_required" == "false" ]]; then
        problems+=("HIGH: LDAP signing not enforced (hint) — cleartext simple bind accepted; DC likely relay-vulnerable (NTLM relay to LDAP, cf. CVE-2017-8563 / ADV190023)")
    fi
    if [[ "$ldaps" == "true" ]]; then
        problems+=("INFO: LDAPS present — channel-binding (CBT/ADV190023) enforcement needs an authenticated NTLM bind to confirm (verify with NetExec 'nxc ldap' or LdapRelayScan)")
    fi

    # --- deep-enum (anonymous, default-on) notable controls ------------------
    if [[ "$deep_enum_on" == "true" && -n "$deep_controls" ]]; then
        local dc_note=""
        printf '%s' "$deep_controls" | grep -q '1.2.840.113556.1.4.319' && dc_note+=" paged-results"
        printf '%s' "$deep_controls" | grep -q '1.2.840.113556.1.4.841' && dc_note+=" dirsync"
        printf '%s' "$deep_controls" | grep -q '1.2.840.113556.1.4.801' && dc_note+=" SD-flags"
        [[ -n "$dc_note" ]] && problems+=("INFO: RootDSE exposes LDAP controls anonymously —${dc_note} (replication / SD metadata reachable pre-auth)")
    fi

    # --- authenticated-bind posture findings (only when a real logon succeeded) ---
    if [[ "$authed_bind" == "true" ]]; then
        if [[ "$maq" =~ ^[0-9]+$ && "$maq" -gt 0 ]]; then
            if [[ "$adcs_cas" =~ ^[0-9]+$ && "$adcs_cas" -gt 0 ]]; then
                problems+=("HIGH: ms-DS-MachineAccountQuota=${maq} with AD CS present — Certifried (CVE-2022-26923) precondition; any authenticated user can create a machine account and request a cert")
            elif [[ "$maq" -eq 10 ]]; then
                problems+=("INFO: ms-DS-MachineAccountQuota=10 (AD default) — noPac (CVE-2021-42278/42287) precondition; set to 0 if machine-account creation is not needed")
            else
                problems+=("MEDIUM: ms-DS-MachineAccountQuota=${maq} — authenticated users can create machine account(s); noPac/Certifried precondition")
            fi
        fi
        if [[ "$unc_deleg" =~ ^[0-9]+$ && "$unc_deleg" -gt 0 ]]; then
            problems+=("HIGH: ${unc_deleg} non-DC principal(s) trusted for UNCONSTRAINED delegation — Kerberos TGT theft / DC compromise if coerced${unc_sample:+ [${unc_sample}]}")
        fi
        if [[ "$con_deleg" =~ ^[0-9]+$ && "$con_deleg" -gt 0 ]]; then
            problems+=("HIGH: ${con_deleg} account(s) with constrained delegation + protocol transition (TRUSTED_TO_AUTH) — S4U2Self/S4U2Proxy abuse${con_sample:+ [${con_sample}]}")
        fi
        if [[ "$rbcd" =~ ^[0-9]+$ && "$rbcd" -gt 0 ]]; then
            problems+=("MEDIUM: resource-based constrained delegation configured on ${rbcd} object(s) (msDS-AllowedToActOnBehalfOfOtherIdentity populated)")
        fi
        # dSHeuristics: 1-indexed character 7 == 0-based index 6; ONLY the value '2' enables
        # anonymous LDAP operations. Empty/short dSHeuristics = secure default (no finding).
        if [[ -n "$dsheur" && ${#dsheur} -ge 7 && "${dsheur:6:1}" == "2" ]]; then
            problems+=("HIGH: dSHeuristics=${dsheur} (char 7 = 2) — anonymous LDAP operations permitted (fLDAPBlockAnonOps relaxed); ties to anon-enum exposure")
        fi
        if [[ "$laps_readable" =~ ^[0-9]+$ && "$laps_readable" -gt 0 ]]; then
            problems+=("HIGH: LAPS local-admin password readable by the bound principal on ${laps_readable} computer object(s) — ACL over-exposed (plaintext NOT requested/shown)")
        fi
        if [[ "$adcs_cas" =~ ^[0-9]+$ && "$adcs_cas" -gt 0 ]]; then
            problems+=("INFO: ${adcs_cas} AD CS enrollment service(s) (pKIEnrollmentService) in the forest — review templates for ESC1-ESC8${adcs_sample:+ [${adcs_sample}]}")
        fi
        if [[ "$admincount" =~ ^[0-9]+$ && "$admincount" -gt 0 ]]; then
            problems+=("INFO: ${admincount} adminCount=1 principal(s) — current/historical privileged accounts (AdminSDHolder-protected)${adm_sample:+ [${adm_sample}]}")
        fi
        if [[ "$krbtgt_age" =~ ^[0-9]+$ && "$krbtgt_age" -gt 180 ]]; then
            problems+=("INFO: krbtgt password last set ${krbtgt_age} day(s) ago (>180d) — hygiene; weakens golden-ticket / noPac remediation posture")
        fi
    fi

    [[ ${#problems[@]} -gt 0 ]] && EXIT_CODE=1
    # A credentialed bind the operator ASKED for but that did NOT run => exit 2 (precondition),
    # dominating the findings-based exit 1 so "posture not assessed" never reads as "clean".
    [[ ${authed_requested_not_done} -eq 1 ]] && EXIT_CODE=2

    # --- output --------------------------------------------------------------
    if [[ ${JSON} -eq 1 ]]; then
        local pj="" first=1 p
        for p in "${problems[@]:-}"; do [[ -z "$p" ]] && continue
            [[ $first -eq 0 ]] && pj+=","; pj+="\"$(jesc "$p")\""; first=0; done
        local cw_json=null
        [[ "$cldap_writable" == "true" ]] && cw_json=true
        [[ "$cldap_writable" == "false" ]] && cw_json=false
        printf '{"tool":"ldap-audit","host":"%s","port":"%s","reachable":true,' "$(jesc "$host")" "$(jesc "$port")"
        printf '"anon_bind":%s,"ldaps":%s,"starttls":%s,' "$anon_bind" "$ldaps" "$starttls"
        printf '"naming_contexts":"%s","default_nc":"%s","dfl":"%s","ffl":"%s","dns_host":"%s","sasl_mechs":"%s",' \
            "$(jesc "$naming_contexts")" "$(jesc "$default_nc")" "$(jesc "${dfl_num:+$dfl_num ($dfl)}")" "$(jesc "${ffl_num:+$ffl_num ($ffl)}")" "$(jesc "$dnshost")" "$(jesc "$sasl")"
        printf '"cldap":%s,"cldap_forest":"%s","cldap_dc_dns":"%s","cldap_site":"%s","cldap_roles":"%s","cldap_writable":%s,' \
            "$cldap_ok" "$(jesc "$cldap_forest")" "$(jesc "$cldap_dcdns")" "$(jesc "$cldap_site")" "$(jesc "$cldap_roles")" "$cw_json"
        printf '"anon_enum_count":%s,"anon_enum_sample":"%s","signing_required":%s,' \
            "$([[ "$enum_count" =~ ^[0-9]+$ ]] && echo "$enum_count" || echo null)" \
            "$(jesc "$enum_sample")" "$signing_required"
        if [[ ${DO_BIND} -eq 1 ]]; then
            printf '"auth_mode":"%s","authenticated_bind":%s,"tls_established":%s,"tls_verified":%s,' \
                "$AUTH_MODE" "$authed_bind" "$tls_established" "$tls_verified"
            printf '"machine_account_quota":%s,"dsheuristics":"%s","unconstrained_deleg":%s,"constrained_deleg":%s,' \
                "$([[ "$maq" =~ ^[0-9]+$ ]] && echo "$maq" || echo null)" "$(jesc "$dsheur")" "$unc_deleg" "$con_deleg"
            printf '"rbcd":%s,"admincount":%s,"laps_readable":%s,"adcs_cas":%s,"krbtgt_age_days":%s,' \
                "$rbcd" "$admincount" "$laps_readable" "$adcs_cas" \
                "$([[ "$krbtgt_age" =~ ^[0-9]+$ ]] && echo "$krbtgt_age" || echo null)"
            printf '"unconstrained_sample":"%s","constrained_sample":"%s","admincount_sample":"%s","adcs_sample":"%s",' \
                "$(jesc "$unc_sample")" "$(jesc "$con_sample")" "$(jesc "$adm_sample")" "$(jesc "$adcs_sample")"
        fi
        printf '"problems":[%s]}\n' "$pj"
        return
    fi

    section "${host}:${port}"
    field "Reachable"   "yes"
    field "Anon bind"   "$anon_bind"
    [[ -n "$naming_contexts" ]] && field "Naming contexts" "$naming_contexts"
    [[ -n "$default_nc"      ]] && field "Default NC"       "$default_nc"
    [[ -n "$dfl_num"         ]] && field "Domain level"     "${dfl_num} (${dfl})"
    [[ -n "$ffl_num"         ]] && field "Forest level"     "${ffl_num} (${ffl})"
    [[ -n "$dnshost"         ]] && field "DNS host"         "$dnshost"
    if [[ "$cldap_ok" == "true" ]]; then
        field "CLDAP" "forest=${cldap_forest:-?} site=${cldap_site:-?} roles=${cldap_roles:-?}$([[ "$cldap_writable" == "false" ]] && echo " [RODC]")"
    fi
    [[ -n "$sasl"            ]] && field "SASL mechs"       "$sasl"
    field "LDAPS (636)"  "$ldaps${tlsver:+ ($tlsver)}"
    field "StartTLS"     "$starttls"
    [[ "$enum_count" =~ ^[0-9]+$ && "$enum_count" -ge 0 ]] && field "Anon enum" "${enum_count} object(s)${enum_sample:+ — $enum_sample}"
    [[ ${DO_SIGNING} -eq 1 ]] && field "Signing req" "$signing_required"
    if [[ ${DO_BIND} -eq 1 ]]; then
        field "Auth bind" "${AUTH_MODE} bound=${authed_bind}$([[ "$authed_bind" == "true" && "$AUTH_MODE" == "simple" ]] && echo " tls_verified=${tls_verified}")"
        if [[ "$authed_bind" == "true" ]]; then
            [[ "$maq" =~ ^[0-9]+$ ]] && field "MachineAcctQuota" "$maq"
            [[ -n "$dsheur" ]] && field "dSHeuristics" "$dsheur"
            field "Delegation" "unconstrained=${unc_deleg} constrained=${con_deleg} rbcd=${rbcd}"
            field "LAPS readable" "$laps_readable"
            field "adminCount=1" "$admincount"
            field "AD CS CAs" "$adcs_cas"
            [[ "$krbtgt_age" =~ ^[0-9]+$ ]] && field "krbtgt age (d)" "$krbtgt_age"
        fi
    fi
    if [[ ${#problems[@]} -eq 0 ]]; then ok "no exposures detected"
    else local p; for p in "${problems[@]}"; do warn "$p"; done; fi
}

# ---------------------------------------------------------------------- main --
if [[ ${JSON} -eq 0 ]]; then
    bk="python3"; { [[ ${PREFER_NMAP} -eq 1 ]] && have nmap; } && bk="nmap NSE + python3"
    info "ldap-audit — ${#TARGETS[@]} target(s), backend=${bk}, timeout ${TIMEOUT}s"
    warn "authorized-use only: probe directories you own or are permitted to test"
fi
# credentialed banner always to stderr (never pollutes stdout / --json)
[[ ${DO_BIND} -eq 1 ]] && printf '%s[!]%s %s\n' "${C_Y}" "${C_RST}" \
    "credentialed READ-ONLY bind enabled (${AUTH_MODE}); one bind, no spray, no writes — AD logs this (DS event 1644 / SIEM)" >&2
for t in "${TARGETS[@]}"; do audit_target "$t"; done
exit "${EXIT_CODE}"
