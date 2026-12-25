#!/usr/bin/env bash
#
# ftp-audit.sh — FTP / FTPS service security analyser
# =============================================================================
#   Read-only posture check for one or more FTP services (21 / 990-implicit).
#   Reports:
#     * banner / version      — vsFTPd / ProFTPD / Pure-FTPd disclosure (→ cve-lookup)
#     * anonymous login       — does USER anonymous succeed? (read-only; no upload)
#     * transport security    — explicit AUTH TLS/SSL (FEAT) or implicit FTPS (990);
#                               flags cleartext-only servers
#     * FTPS certificate       — negotiated, cert present (cross-ref ssl-audit)
#     * FTP bounce / FXP       — PORT-to-third-host bounce exposure (nmap ftp-bounce)
#     * anon writable dir      — MLST perm= facts (control channel only; NO upload)
#     * FEAT grading           — PROT/CCC/MLST; AUTH-TLS-offered-but-not-enforced,
#                               data-channel-cleartext (no PROT), control downgrade (CCC)
#     * SITE surface           — advertised SITE commands (e.g. SITE EXEC); read-only
#     * known backdoors/RCE    — vsFTPd 2.3.4 CVE-2011-2523, ProFTPD mod_copy
#                               CVE-2015-3306, Serv-U CVE-2024-28995 (KEV) — flagged by
#                               version; active NSE trigger is opt-in via --nse-intrusive
#   Default engine is nmap NSE; a self-contained python3 engine is the fallback.
#   AUTHORIZED USE ONLY.
# =============================================================================
#
#   Guaranteed backend: nmap OR python3 (one is enough). curl optional.
#
#   Quick start:
#     ./ftp-audit.sh ftp.example.com
#     ./ftp-audit.sh ftp.example.com:21 ftp.example.com:990
#     ./ftp-audit.sh --json ftp.example.com
#     ./ftp-audit.sh --nse-intrusive ftp.example.com    # actively test backdoors
#     ./ftp-audit.sh --no-nse ftp.example.com           # force python engine
#     ./ftp-audit.sh --creds-file creds.txt ftps.example.com:990   # gated authed read-only enum
#
set -uo pipefail

SCRIPT_NAME="$(basename "$0")"

PORTS_DEFAULT="21"
TIMEOUT=10
JSON=0
USE_NSE=1
NSE_INTRUSIVE=0
CREDS=""                 # --creds USER:PASS  (raw; dropped from shell state after parse)
CREDS_FILE=""            # --creds-file FILE  (argv-free; preferred)
DO_AUTH=0                # gated authenticated read-only mode — DEFAULT OFF
ALLOW_CLEARTEXT_AUTH=0   # send creds on a cleartext control channel — DEFAULT OFF
CRED_USER=""
CRED_PASS=""
CREDS_SOURCE=""          # masked label for --json (never the password)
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
err()     { printf '%s[x]%s %s\n'  "${C_R}"   "${C_RST}" "$*"; }
field()   { printf '    %s%-16s%s %s\n' "${C_DIM}" "$1" "${C_RST}" "$2"; }
section() { printf '\n%s%s== %s ==%s\n' "${C_BOLD}" "${C_C}" "$*" "${C_RST}"; }
have()    { command -v "$1" >/dev/null 2>&1; }
jesc()    { local s="${1//$'\r'/}"; s="${s//$'\t'/ }"; s="${s//$'\n'/ }"; s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; s="$(printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037\177')"; printf '%s' "$s"; }

usage() {
    cat <<EOF
${C_BOLD}${SCRIPT_NAME}${C_RST} — FTP / FTPS service security analyser

USAGE:
    ${SCRIPT_NAME} [options] <host[:port]> [host[:port] ...]

OPTIONS:
    -p, --ports LIST     Default ports when host has none (default: ${PORTS_DEFAULT}; e.g. 21,990)
        --nse-intrusive  Actively test vsftpd/proftpd backdoors (runs the exploit's
                         harmless 'id' probe — NOT read-only; off by default)
        --no-nse         Force the python3 engine even if nmap is installed
        --creds U:P      Gated authenticated READ-ONLY enum (login dir, writable
                         dirs via MLSD perm=, post-auth FEAT/SITE HELP). Single
                         target only; prefer --creds-file / FTP_PASS. Default OFF.
        --creds-file F   Read 'user:pass' (1 line) or user/pass (2 lines); argv-free
        --allow-cleartext-auth
                         Permit sending creds on a non-TLS channel (default OFF)
    -t, --timeout SEC    Connection timeout seconds (default: ${TIMEOUT})
        --json           Emit JSON (one object per host:port) instead of text
    -h, --help           Show this help

EXIT STATUS:
    0  no weaknesses found
    1  at least one weakness / finding
    2  usage error

SAFETY:
    Read-only by default. Anonymous login is tested but NOTHING is uploaded or
    deleted. Known-backdoor CVEs are flagged from the banner version only; the
    active backdoor trigger runs ONLY with --nse-intrusive. The authenticated
    mode (--creds) does ONE login and only read-only verbs (LIST/NLST/MLSD/MLST/
    SIZE/MDTM/FEAT/SITE HELP) — never STOR/DELE/MKD/RMD/etc., no spray, no upload;
    creds are sent over TLS unless --allow-cleartext-auth (TLS certs unverified).
    AUTHORIZED USE ONLY.
EOF
}

# ------------------------------------------------------------- arg parsing --
while [[ $# -gt 0 ]]; do
    case "$1" in
        -p|--ports)      PORTS_DEFAULT="${2:?}"; shift 2 ;;
        --nse-intrusive) NSE_INTRUSIVE=1; shift ;;
        --no-nse)        USE_NSE=0; shift ;;
        --creds)                CREDS="${2:?}"; DO_AUTH=1; shift 2 ;;
        --creds-file)           CREDS_FILE="${2:?}"; DO_AUTH=1; shift 2 ;;
        --allow-cleartext-auth) ALLOW_CLEARTEXT_AUTH=1; shift ;;
        -t|--timeout)    TIMEOUT="${2:?}"; shift 2 ;;
        --json)          JSON=1; shift ;;
        -h|--help)       usage; exit 0 ;;
        --)              shift; while [[ $# -gt 0 ]]; do TARGETS+=("$1"); shift; done ;;
        -*)              err "unknown option: $1"; usage; exit 2 ;;
        *)               TARGETS+=("$1"); shift ;;
    esac
done
[[ ${#TARGETS[@]} -eq 0 ]] && { err "no hosts given"; usage; exit 2; }

# ---- gated authenticated mode: load credentials (argv-free preferred) -------
# The secret is parsed into CRED_USER/CRED_PASS here and handed to the engine
# ONLY via an environment assignment-prefix (never a child's argv, never disk).
if [[ ${DO_AUTH} -eq 1 ]]; then
    [[ ${#TARGETS[@]} -gt 1 ]] && { err "authenticated FTP enumeration is single-target; host lists / credential reuse are Mimir's lane"; exit 2; }
    if [[ "${TARGETS[0]}" != *:* && "$PORTS_DEFAULT" == *,* ]]; then
        err "authenticated mode: give one explicit host:port (not a multi-port default) so credentials target a single service"; exit 2
    fi
    if [[ -n "$CREDS_FILE" ]]; then
        [[ -f "$CREDS_FILE" && -r "$CREDS_FILE" ]] || { err "--creds-file not a readable regular file: $CREDS_FILE"; exit 2; }
        _l1=""; _l2=""
        { IFS= read -r _l1 || true; IFS= read -r _l2 || true; } < "$CREDS_FILE"   # contents never echoed
        _l1="${_l1%$'\r'}"; _l2="${_l2%$'\r'}"                                    # CRLF-tolerant
        if [[ "$_l1" == *:* ]]; then CRED_USER="${_l1%%:*}"; CRED_PASS="${_l1#*:}"; else CRED_USER="$_l1"; CRED_PASS="$_l2"; fi
        unset _l1 _l2
    elif [[ "$CREDS" == *:* ]]; then
        CRED_USER="${CREDS%%:*}"; CRED_PASS="${CREDS#*:}"      # password may itself contain ':'
    else
        CRED_USER="$CREDS"
        [[ -n "${FTP_PASS:-}" ]] || { err "--creds without ':' needs the password in the FTP_PASS env var (keeps it off argv); or use --creds-file"; exit 2; }
        CRED_PASS="$FTP_PASS"
    fi
    [[ -n "$CRED_USER" ]] || { err "--creds requires a username"; exit 2; }
    CREDS=""; unset FTP_PASS   # drop the argv/env-sourced copies; the engine gets the pass only via CRED_PASS
    CREDS_SOURCE="${CRED_USER}:***"
    if ! have python3; then
        printf '%s[!]%s authenticated enumeration needs python3 (not found); running unauthenticated checks only\n' "${C_Y}" "${C_RST}" >&2
        DO_AUTH=0; CREDS_SOURCE=""
    fi
    [[ ${DO_AUTH} -eq 1 ]] && printf '%s[ftp-audit]%s authenticated read-only enumeration — authorized/lab use only; credentials go to ONE host, over TLS unless --allow-cleartext-auth\n' "${C_Y}" "${C_RST}" >&2
fi

ENGINE=""
if [[ ${USE_NSE} -eq 1 ]] && have nmap; then ENGINE="nmap"
elif have python3; then ENGINE="python3"
elif have nmap; then ENGINE="nmap"
else err "need nmap or python3"; exit 2; fi

# ---- embedded python3 FTP engine (banner, FEAT, AUTH TLS, anon login) -------
read -r -d '' FTP_PY <<'PYEOF' || true
import sys, socket, ssl, re, os
try: sys.stdout.reconfigure(newline="\n", errors="backslashreplace")   # LF-only TSV + tolerate un-encodable server bytes (cp1252/C locale)
except Exception: pass
host=sys.argv[1]; port=int(sys.argv[2]); timeout=float(sys.argv[3])
implicit = (port==990)

def out(k,v):
    v=str(v).replace("\r"," ").replace("\n"," ").replace("\t"," ")
    sys.stdout.write("%s\t%s\n"%(k,v))

def recv(s):
    data=b""
    try:
        while True:
            chunk=s.recv(4096)
            if not chunk: break
            data+=chunk
            if len(data) > 262144: break          # byte cap: a trickling server cannot balloon memory
            t=data.decode("latin1","replace")
            last=[l for l in t.split("\n") if l.strip()]
            if last:
                ll=last[-1].rstrip("\r")
                if (len(ll)>=4 and ll[3]==" ") or len(ll)==3: break
    except Exception:
        pass
    return data.decode("latin1","replace")

def code(resp):
    for l in resp.split("\n"):
        l=l.strip()
        if len(l)>=3 and l[:3].isdigit(): return l[:3]
    return ""

def send(s,cmd):
    # swallow socket errors (recv() already does) so a dropped/hostile connection
    # mid-sequence degrades to empty replies instead of crashing the engine
    try: s.sendall((cmd+"\r\n").encode("latin1","replace"))
    except Exception: pass

# ---- GATED authenticated read-only enumeration (--creds) --------------------
auth_user   = os.environ.get("FTP_USER", "")
auth_pass   = os.environ.get("FTP_PASS", "")        # NEVER written to stdout/TSV/--json
allow_clear = os.environ.get("FTP_ALLOW_CLEARTEXT", "0") == "1"
# Hard read-only allow-list: ONLY these verbs may ever reach the socket in the
# authenticated path. SITE is permitted solely as the exact form "SITE HELP";
# every write/delete/rename verb (STOR STOU APPE DELE MKD RMD RNFR RNTO) and
# every other SITE subcommand (EXEC CHMOD CPFR CPTO ...) is refused here, so it
# can never reach the wire even if a future edit tried to send it.
RO_CMDS = {"USER","PASS","AUTH","FEAT","PWD","TYPE","PASV","EPSV","MLSD","MLST",
           "LIST","NLST","SIZE","MDTM","PBSZ","PROT","QUIT"}
def rsend(sock, cmd):
    verb = cmd.split(" ", 1)[0].upper()
    if verb == "SITE":
        if cmd.strip().upper() != "SITE HELP": raise RuntimeError("blocked non-read-only command")
    elif verb not in RO_CMDS:
        raise RuntimeError("blocked non-read-only command")
    try: sock.sendall((cmd + "\r\n").encode("latin1", "replace"))
    except Exception: pass

def secure_channel(sock, host, implicit):
    # Returns (sock, tls_used). tls_used is True ONLY after wrap_socket() returns
    # AND a cipher is negotiated; any failure returns the ORIGINAL socket + False,
    # so the caller never mistakes a failed handshake (or a bare 234 reply) for an
    # encrypted channel and send the operator's password in cleartext.
    if implicit:
        try:
            w = ssl._create_unverified_context().wrap_socket(sock, server_hostname=host)
            return (w, True) if w.cipher() else (sock, False)
        except Exception:
            return sock, False
    try:
        rsend(sock, "AUTH TLS")
        if code(recv(sock)) == "234":
            w = ssl._create_unverified_context().wrap_socket(sock, server_hostname=host)
            if w.cipher(): return w, True
    except Exception:
        pass
    return sock, False

def _dataconn(sock, host, timeout, tls_used, caps):
    # Prefer EPSV (returns a port only). On PASV, DISCARD the server-advertised IP
    # and reconnect to the ORIGINAL host (anti FTP-bounce / SSRF). On a TLS control
    # channel require PROT P — never downgrade the data channel to cleartext.
    if tls_used:
        rsend(sock, "PBSZ 0"); recv(sock)
        rsend(sock, "PROT P")
        if code(recv(sock)) != "200": return None
    rsend(sock, "EPSV"); er = recv(sock); dport = None
    m = re.search(r"\((.)\1\1(\d+)\1\)", er)                  # 229 (|||port|)
    if code(er) == "229" and m:
        dport = int(m.group(2))
    else:
        rsend(sock, "PASV"); pr = recv(sock)
        mp = re.search(r"(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)", pr)
        if code(pr) == "227" and mp: dport = int(mp.group(5)) * 256 + int(mp.group(6))   # IP discarded on purpose
    if not dport or dport < 1 or dport > 65535: return None
    try:
        d = socket.create_connection((host, dport), timeout=timeout); d.settimeout(timeout)
        if tls_used: d = ssl._create_unverified_context().wrap_socket(d, server_hostname=host)
        return d
    except Exception:
        return None

def authed_enum(host, port, timeout, implicit, user, pw, allow_clear):
    # NOTE: only non-secret labels/counts are ever emitted via out() below;
    # auth_pass is NEVER passed to out(), a log, or any TSV/--json field.
    try:
        raw2 = socket.create_connection((host, port), timeout=timeout); raw2.settimeout(timeout)
    except Exception:
        out("AUTH_RESULT", "failed"); out("AUTH_NOTE", "connect failed"); return
    if implicit:
        sock, tls_used = secure_channel(raw2, host, True)
        if not tls_used:
            out("AUTH_RESULT", "skipped"); out("AUTH_NOTE", "implicit TLS failed")
            try: raw2.close()
            except Exception: pass
            return
        recv(sock)                                # banner (post-wrap)
    else:
        sock = raw2
        recv(sock)                                # cleartext banner
        sock, tls_used = secure_channel(sock, host, False)
    out("AUTH_TLS_USED", "yes" if tls_used else "no")
    if not tls_used and not allow_clear:
        out("AUTH_RESULT", "refused_cleartext")
        out("AUTH_NOTE", "cleartext control channel; credentials withheld (set --allow-cleartext-auth to override)")
        try: rsend(sock, "QUIT"); recv(sock)
        except Exception: pass
        return
    rsend(sock, "USER " + user); recv(sock)
    rsend(sock, "PASS " + pw);   pr = recv(sock)
    if code(pr) != "230":
        out("AUTH_RESULT", "failed"); out("AUTH_NOTE", "authentication failed (one attempt; not retried)")
        try: rsend(sock, "QUIT"); recv(sock)
        except Exception: pass
        return
    out("AUTH_RESULT", "success")
    rsend(sock, "PWD"); pr = recv(sock)
    m = re.search(r'257 "((?:[^"]|"")*)"', pr); cwd = (m.group(1).replace('""', '"') if m else "")
    out("AUTH_CWD", cwd)
    rsend(sock, "FEAT"); feat2 = recv(sock); caps2 = set()
    for line in feat2.split("\n"):
        f = line.strip().upper()
        if f[:3].isdigit(): f = f[4:].strip() if len(f) > 4 else f
        for cap in ("PROT","PBSZ","CCC","MLST","MLSD","REST","SIZE","EPSV","UTF8"):
            if f.startswith(cap): caps2.add(cap)
    if caps2: out("AUTH_FEAT", ",".join(sorted(caps2)))
    # MLST of the login dir => does THIS account have write perms on its OWN cwd?
    try:
        rsend(sock, "MLST"); ml = recv(sock)
        mp = re.search(r"perm=([A-Za-z]+)", ml)
        if mp:
            perm = mp.group(1).lower(); out("AUTH_PERM", perm)
            if any(ch in perm for ch in "acdfmpw"):
                out("AUTH_WRITABLE", "yes"); out("AUTH_WDIR", cwd)
    except Exception: pass
    # bounded read-only listing of the login dir (<=256 KiB, <=2000 entries)
    try:
        d = _dataconn(sock, host, timeout, tls_used, caps2)
        if d is None:
            out("AUTH_NOTE", "no data channel (listing skipped)")
        else:
            rsend(sock, "MLSD" if "MLSD" in caps2 else "LIST"); recv(sock)
            buf = b""
            try:
                while len(buf) < 262144:
                    chunk = d.recv(4096)
                    if not chunk: break
                    buf += chunk
            except Exception: pass
            try: d.close()
            except Exception: pass
            try: recv(sock)                       # completion reply
            except Exception: pass
            rows = [l for l in buf.decode("latin1", "replace").split("\n") if l.strip()][:2000]
            out("AUTH_ENTRIES", str(len(rows)))
            sample = []
            for l in rows:
                parts = l.strip().split()
                nm = l.split(";")[-1].strip() if ";" in l else (parts[-1] if parts else "")
                if nm and len(sample) < 10: sample.append(nm)
            if sample: out("AUTH_SAMPLE", ",".join(sample)[:300])
    except Exception:
        out("AUTH_NOTE", "listing error")
    # SITE HELP surface (read-only; rsend permits only the exact "SITE HELP" form)
    try:
        rsend(sock, "SITE HELP"); sh = recv(sock)
        words = set(w for w in re.findall(r"[A-Z]{3,}", sh.upper())
                    if w not in ("SITE","HELP","THE","FOLLOWING","COMMANDS","RECOGNIZED","ARE","AND"))
        if words: out("AUTH_SITE", ",".join(sorted(words))[:300])
    except Exception: pass
    try: rsend(sock, "QUIT"); recv(sock)
    except Exception: pass

try:
    raw=socket.create_connection((host,port),timeout=timeout)
except Exception as e:
    out("ERR","connect failed: %s"%e); sys.exit(0)
raw.settimeout(timeout)
s=raw
if implicit:
    try:
        ctx=ssl._create_unverified_context()
        s=ctx.wrap_socket(raw,server_hostname=host)
        ci=s.cipher()
        if ci: out("TLS_VERSION",ci[1])
        out("IMPLICIT_TLS","yes")
    except Exception as e:
        out("ERR","implicit TLS failed: %s"%e); sys.exit(0)

banner=recv(s)
out("BANNER", banner.split("\n")[0].strip())

# FEAT: enumerate extensions (AUTH TLS/SSL, PBSZ, PROT, CCC, MLST, EPSV, SIZE, REST)
send(s,"FEAT"); feat=recv(s)
auth_tls=False; caps=set()
for line in feat.split("\n"):
    f=line.strip().upper()
    if f[:3].isdigit(): f=f[4:].strip() if len(f)>4 else f
    if not f or f.startswith("211"): continue
    out("FEAT", f)
    if f.startswith("AUTH") and ("TLS" in f or "SSL" in f): auth_tls=True
    for cap in ("PROT","PBSZ","CCC","MLST","MLSD","REST","SIZE","EPSV","UTF8"):
        if f.startswith(cap): caps.add(cap)
out("FEAT_CAPS", ",".join(sorted(caps)))

# if FEAT hid it, confirm explicit TLS by trying AUTH TLS (no data channel used)
if not implicit and not auth_tls:
    send(s,"AUTH TLS"); r=recv(s)
    if code(r)=="234":
        auth_tls=True
        try:
            ctx=ssl._create_unverified_context()
            s=ctx.wrap_socket(raw,server_hostname=host)
            ci=s.cipher()
            if ci: out("TLS_VERSION",ci[1])
        except Exception: pass
out("AUTH_TLS","yes" if (auth_tls or implicit) else "no")

# anonymous login (read-only: metadata/command-surface only; nothing is written)
send(s,"USER anonymous"); u=recv(s); uc=code(u)
anon="no"
if uc in ("331","332"):
    send(s,"PASS anonymous@arsenal-audit.example"); p=recv(s)
    if code(p)=="230":
        anon="yes"
        send(s,"SYST"); sy=recv(s)
        for l in sy.split("\n"):
            if l.strip()[:3]=="215": out("SYST", l.strip()[4:])
        send(s,"PWD"); recv(s)
elif uc=="230":
    anon="yes"
out("ANON", anon)

# post-login, read-only surface mapping (metadata + advertised commands; no file ops)
if anon=="yes":
    # MLST reads directory FACTS on the control channel (no data connection, no upload).
    # perm= letters a/c/d/f/m/p/w imply the anon account can write/modify/delete.
    try:
        send(s,"MLST"); ml=recv(s)
        mp=re.search(r"perm=([A-Za-z]+)", ml)
        if mp:
            perm=mp.group(1).lower(); out("PERM", perm)
            if any(ch in perm for ch in "acdfmpw"): out("WRITABLE","yes")
    except Exception: pass
    # SITE HELP lists server-specific SITE commands (surface only; nothing executed)
    try:
        send(s,"SITE HELP"); sh=recv(s)
        words=set(w for w in re.findall(r"[A-Z]{3,}", sh.upper())
                  if w not in ("SITE","HELP","THE","FOLLOWING","COMMANDS","RECOGNIZED","ARE","AND"))
        if words: out("SITE_CMDS", ",".join(sorted(words))[:300])
    except Exception: pass
try: send(s,"QUIT"); recv(s)
except Exception: pass

# GATED: one authenticated read-only login + enumeration on a SEPARATE socket
if auth_user:
    try: authed_enum(host, port, timeout, implicit, auth_user, auth_pass, allow_clear)
    except Exception:
        out("AUTH_RESULT", "failed"); out("AUTH_NOTE", "auth/enum error")
PYEOF

# ---- known-vuln FTP fingerprint from banner --------------------------------
flag_ftp_cves() {  # <banner>
    local b="$1" v
    # vsFTPd 2.3.4 laughing-smiley backdoor — CVE-2011-2523 (shell on 6200/tcp)
    if echo "$b" | grep -qiE 'vsftpd'; then
        v="$(echo "$b" | grep -oiE 'vsftpd[ _]?[0-9][0-9.]*' | grep -oE '[0-9][0-9.]*' | head -1)"
        [[ "$v" == "2.3.4" ]] && PROBLEMS+=("vsFTPd 2.3.4 — CVE-2011-2523 backdoor (shell on 6200/tcp); --nse-intrusive to confirm")
    fi
    # ProFTPD mod_copy unauth RCE — CVE-2015-3306 (SITE CPFR/CPTO)
    if echo "$b" | grep -qiE 'proftpd'; then
        v="$(echo "$b" | grep -oiE 'proftpd[ _]?[0-9][0-9.a-z]*' | grep -oiE '1\.3\.[0-9][0-9a-z]*' | head -1)"
        echo "$v" | grep -qiE '^1\.3\.5$|^1\.3\.6rc[0-9]' && \
            PROBLEMS+=("ProFTPD ${v} — CVE-2015-3306 mod_copy unauth file read/write RCE (SITE CPFR/CPTO); verify with cve-lookup")
    fi
    # SolarWinds Serv-U — CVE-2024-28995 (unauth directory traversal / arbitrary file read, KEV)
    if echo "$b" | grep -qiE 'serv-?u'; then
        v="$(echo "$b" | grep -oiE '[0-9]+\.[0-9]+[0-9.]*' | head -1)"
        PROBLEMS+=("Serv-U ${v:-?} — if <= 15.4.2 HF1 see CVE-2024-28995 (unauth path traversal/file read, KEV); verify with cve-lookup")
    fi
}

# ---- banner -> product/version (feeds cve-lookup / vulndb / the graph) ------
FTP_PRODUCT=""; FTP_VERSION=""
parse_ftp_product() {  # <banner>
    local b="$1"
    FTP_PRODUCT=""; FTP_VERSION=""
    if   echo "$b" | grep -qiE 'vsftpd';      then FTP_PRODUCT="vsftpd";          FTP_VERSION="$(echo "$b" | grep -oiE 'vsftpd[ _]?[0-9][0-9.]*' | grep -oE '[0-9][0-9.]*' | head -1)"
    elif echo "$b" | grep -qiE 'proftpd';     then FTP_PRODUCT="proftpd";         FTP_VERSION="$(echo "$b" | grep -oiE '1\.3\.[0-9][0-9a-z]*' | head -1)"
    elif echo "$b" | grep -qiE 'pure-?ftpd';  then FTP_PRODUCT="pure-ftpd";       FTP_VERSION="$(echo "$b" | grep -oiE '[0-9]+\.[0-9]+[0-9.a-z]*' | head -1)"
    elif echo "$b" | grep -qiE 'filezilla';   then FTP_PRODUCT="filezilla server";FTP_VERSION="$(echo "$b" | grep -oiE '[0-9]+\.[0-9]+[0-9.]*' | head -1)"
    elif echo "$b" | grep -qiE 'serv-?u';     then FTP_PRODUCT="serv-u";          FTP_VERSION="$(echo "$b" | grep -oiE '[0-9]+\.[0-9]+[0-9.]*' | head -1)"
    elif echo "$b" | grep -qiE 'microsoft ftp'; then FTP_PRODUCT="microsoft ftp"; FTP_VERSION="$(echo "$b" | grep -oiE '[0-9]+\.[0-9]+' | head -1)"
    fi
}

# ---- nmap NSE engine --------------------------------------------------------
nse_probe() {  # <host> <port>
    local host="$1" port="$2" out scripts
    scripts="ftp-anon,ftp-syst,ftp-bounce,ssl-cert"
    [[ ${NSE_INTRUSIVE} -eq 1 ]] && scripts="${scripts},ftp-vsftpd-backdoor,ftp-proftpd-backdoor"
    out="$(nmap -Pn -p "$port" --script "$scripts" --host-timeout "$((TIMEOUT*6))"s "$host" 2>/dev/null)"
    # only an OPEN port yields a banner — a 'closed'/'filtered' port line must not be mistaken for one
    NSE_BANNER="$(echo "$out" | grep -iE "^${port}/tcp[[:space:]]+open" | sed -E 's#.*/tcp[[:space:]]+open[[:space:]]+[^[:space:]]+[[:space:]]*##' | head -1 | tr -d '\r')"
    [[ -z "$NSE_BANNER" ]] && NSE_BANNER="$(echo "$out" | grep -iE 'Service Info:' | head -1 | sed 's/Service Info: //' | tr -d '\r')"
    echo "$out" | grep -qiE 'ftp-anon:.*Anonymous FTP login allowed' && NSE_ANON="yes" || NSE_ANON="no"
    echo "$out" | grep -qiE 'ftp-bounce:.*bounce working|FXP' && PROBLEMS+=("FTP bounce (FXP) allowed: nmap ftp-bounce reports PORT-to-third-host working")
    echo "$out" | grep -qiE 'ssl-cert:|AUTH TLS|AUTH SSL' && NSE_AUTHTLS="yes" || NSE_AUTHTLS="no"
    echo "$out" | grep -qiE 'vsftpd-backdoor:.*VULNERABLE|This is a backdoor' && PROBLEMS+=("vsFTPd backdoor CONFIRMED by nmap (CVE-2011-2523)")
    echo "$out" | grep -qiE 'proftpd-backdoor:.*VULNERABLE' && PROBLEMS+=("ProFTPD backdoor CONFIRMED by nmap")
}

# ---- python3 engine ---------------------------------------------------------
py_probe() {  # <host> <port>
    local host="$1" port="$2" k v
    PY_BANNER=""; PY_ANON=""; PY_AUTHTLS=""; PY_IMPLICIT=""; PY_TLS=""; PY_SYST=""; PY_DEAD=1
    PY_CAPS=""; PY_PERM=""; PY_WRITABLE=""; PY_SITE=""
    PY_AUTH_RESULT=""; PY_AUTH_TLS=""; PY_AUTH_CWD=""; PY_AUTH_ENTRIES=""; PY_AUTH_SAMPLE=""; PY_AUTH_WRITABLE=""; PY_AUTH_WDIR=""; PY_AUTH_PERM=""; PY_AUTH_FEAT=""; PY_AUTH_SITE=""; PY_AUTH_NOTE=""
    while IFS=$'\t' read -r k v; do
        case "$k" in
            BANNER)       PY_BANNER="$v"; PY_DEAD=0 ;;
            ANON)         PY_ANON="$v" ;;
            AUTH_TLS)     PY_AUTHTLS="$v" ;;
            IMPLICIT_TLS) PY_IMPLICIT="$v" ;;
            TLS_VERSION)  PY_TLS="$v" ;;
            SYST)         PY_SYST="$v" ;;
            FEAT_CAPS)    PY_CAPS="$v" ;;
            PERM)         PY_PERM="$v" ;;
            WRITABLE)     PY_WRITABLE="$v" ;;
            SITE_CMDS)    PY_SITE="$v" ;;
            AUTH_RESULT)   PY_AUTH_RESULT="$v" ;;
            AUTH_TLS_USED) PY_AUTH_TLS="$v" ;;
            AUTH_CWD)      PY_AUTH_CWD="$v" ;;
            AUTH_ENTRIES)  PY_AUTH_ENTRIES="$v" ;;
            AUTH_SAMPLE)   PY_AUTH_SAMPLE="$v" ;;
            AUTH_WRITABLE) PY_AUTH_WRITABLE="$v" ;;
            AUTH_WDIR)     PY_AUTH_WDIR="$v" ;;
            AUTH_PERM)     PY_AUTH_PERM="$v" ;;
            AUTH_FEAT)     PY_AUTH_FEAT="$v" ;;
            AUTH_SITE)     PY_AUTH_SITE="$v" ;;
            AUTH_NOTE)     PY_AUTH_NOTE="$v" ;;
            ERR)          PROBLEMS+=("probe error: $v") ;;
        esac
    done < <(FTP_USER="$CRED_USER" FTP_PASS="$CRED_PASS" FTP_ALLOW_CLEARTEXT="$ALLOW_CLEARTEXT_AUTH" \
             python3 -I -c "$FTP_PY" "$host" "$port" "$TIMEOUT" 2>/dev/null)
}

# ------------------------------------------------------------------- audit --
audit_target() {
    local target="$1" host port
    host="${target%%:*}"
    if [[ "$target" == *:* ]]; then port="${target##*:}"; else port="${PORTS_DEFAULT%%,*}"; fi

    PROBLEMS=()
    local banner="" anon="" authtls="" tls="" syst="" reachable="true"
    NSE_BANNER=""; NSE_ANON=""; NSE_AUTHTLS=""
    PY_BANNER=""; PY_ANON=""; PY_AUTHTLS=""; PY_IMPLICIT=""; PY_TLS=""; PY_SYST=""; PY_DEAD=1
    PY_CAPS=""; PY_PERM=""; PY_WRITABLE=""; PY_SITE=""
    PY_AUTH_RESULT=""; PY_AUTH_TLS=""; PY_AUTH_CWD=""; PY_AUTH_ENTRIES=""; PY_AUTH_SAMPLE=""; PY_AUTH_WRITABLE=""; PY_AUTH_WDIR=""; PY_AUTH_PERM=""; PY_AUTH_FEAT=""; PY_AUTH_SITE=""; PY_AUTH_NOTE=""

    if [[ "$ENGINE" == "nmap" ]]; then
        nse_probe "$host" "$port"
        banner="$NSE_BANNER"; anon="$NSE_ANON"; authtls="$NSE_AUTHTLS"
        [[ -z "$banner" && "$anon" != "yes" ]] && reachable="false"
        # the python engine also runs to get FEAT/AUTH-TLS detail nmap may miss
        if have python3; then
            py_probe "$host" "$port"
            [[ -z "$banner" ]] && banner="$PY_BANNER"
            [[ "$PY_ANON" == "yes" ]] && anon="yes"
            [[ "$PY_AUTHTLS" == "yes" || "$PY_IMPLICIT" == "yes" ]] && authtls="yes"
            tls="$PY_TLS"; syst="$PY_SYST"
            [[ ${PY_DEAD} -eq 0 ]] && reachable="true"
        fi
    else
        py_probe "$host" "$port"
        banner="$PY_BANNER"; anon="$PY_ANON"; tls="$PY_TLS"; syst="$PY_SYST"
        [[ "$PY_AUTHTLS" == "yes" || "$PY_IMPLICIT" == "yes" ]] && authtls="yes" || authtls="no"
        [[ ${PY_DEAD} -eq 1 ]] && reachable="false"
    fi

    if [[ "$reachable" == "false" ]]; then
        [[ ${JSON} -eq 0 ]] && { section "${host}:${port}  (engine: ${ENGINE})"; err "no FTP response (host down, filtered, or not FTP)"; }
        [[ ${JSON} -eq 1 ]] && printf '{"tool":"ftp-audit","host":"%s","port":"%s","reachable":false,"problems":[]}\n' "$(jesc "$host")" "$(jesc "$port")"
        return   # unreachable is not a security finding (exit stays 0), matching snmp/smtp/db
    fi

    # findings
    [[ "$anon" == "yes" ]] && PROBLEMS+=("anonymous login allowed (USER anonymous accepted; verify what is exposed)")
    if [[ "$authtls" != "yes" && "$port" != "990" ]]; then
        PROBLEMS+=("no explicit AUTH TLS/SSL — credentials & data sent in cleartext")
    fi
    flag_ftp_cves "$banner"
    parse_ftp_product "$banner"

    # anonymous writable directory (from MLST perm facts; no upload was performed)
    [[ "$PY_WRITABLE" == "yes" ]] && PROBLEMS+=("anonymous account can write/modify a directory (MLST perm=${PY_PERM:-?}; no upload attempted)")
    # FTPS available but not enforced — we completed a cleartext login though TLS is offered
    [[ "$authtls" == "yes" && "$anon" == "yes" && "$port" != "990" ]] && PROBLEMS+=("FTPS available but cleartext login still permitted (AUTH TLS not enforced)")
    # data-channel / downgrade posture from FEAT capabilities
    if [[ "$authtls" == "yes" && -n "$PY_CAPS" ]]; then
        echo "$PY_CAPS" | grep -qiE '(^|,)PROT(,|$)' || PROBLEMS+=("AUTH TLS offered but PROT not advertised (data channel may stay cleartext)")
    fi
    echo "$PY_CAPS" | grep -qiE '(^|,)CCC(,|$)' && PROBLEMS+=("CCC advertised: control channel can be downgraded to cleartext mid-session")
    # weak control-channel TLS version
    echo "$tls" | grep -qiE 'TLSv1($|\.0)|TLSv1\.1|SSLv' && PROBLEMS+=("weak control-channel TLS: $tls")
    # dangerous SITE command surface
    echo "$PY_SITE" | grep -qiE '(^|,)EXEC(,|$)' && PROBLEMS+=("SITE EXEC advertised (command-execution surface; verify authorization)")

    # --- GATED authenticated read-only enumeration findings (--creds) --------
    # A low-priv account writing to its OWN login dir is NORMAL (reported as an
    # INFO context field, not a finding). Only a writable server ROOT '/' (a
    # shared/system location) or an exposed SITE RCE/copy surface is a finding.
    if [[ ${DO_AUTH} -eq 1 && "$PY_AUTH_RESULT" == "success" ]]; then
        [[ "$PY_AUTH_WRITABLE" == "yes" && "$PY_AUTH_WDIR" == "/" ]] && \
            PROBLEMS+=("authenticated account can write to the server ROOT '/' (MLST perm=${PY_AUTH_PERM:-?}; no STOR attempted) — shared/system write exposure")
        echo "$PY_AUTH_SITE" | grep -qiE '(^|,)(CPFR|CPTO)(,|$)' && \
            PROBLEMS+=("authenticated SITE CPFR/CPTO exposed to this account — ProFTPD mod_copy file read/write surface (CVE-2015-3306); verify with cve-lookup")
        echo "$PY_AUTH_SITE" | grep -qiE '(^|,)EXEC(,|$)' && \
            PROBLEMS+=("authenticated SITE EXEC exposed to this account (command-execution surface; verify authorization)")
        [[ "$PY_AUTH_TLS" == "no" ]] && \
            PROBLEMS+=("credentials were accepted over a CLEARTEXT control channel (--allow-cleartext-auth) — TLS was not used for this login")
    fi

    [[ ${#PROBLEMS[@]} -gt 0 ]] && EXIT_CODE=1

    if [[ ${JSON} -eq 1 ]]; then
        local pj="" first=1 p
        for p in "${PROBLEMS[@]:-}"; do [[ -z "$p" ]] && continue
            [[ $first -eq 0 ]] && pj+=","; pj+="\"$(jesc "$p")\""; first=0; done
        printf '{"tool":"ftp-audit","host":"%s","port":"%s","reachable":true,"engine":"%s",' \
            "$(jesc "$host")" "$(jesc "$port")" "$ENGINE"
        printf '"banner":"%s","product":"%s","version":"%s","anonymous":"%s","auth_tls":"%s","tls":"%s",' \
            "$(jesc "$banner")" "$(jesc "$FTP_PRODUCT")" "$(jesc "$FTP_VERSION")" "$(jesc "$anon")" "$(jesc "$authtls")" "$(jesc "$tls")"
        printf '"syst":"%s","feat_caps":"%s","writable":"%s","perm":"%s","site_commands":"%s",' \
            "$(jesc "$syst")" "$(jesc "$PY_CAPS")" "$(jesc "${PY_WRITABLE:-no}")" "$(jesc "$PY_PERM")" "$(jesc "$PY_SITE")"
        if [[ ${DO_AUTH} -eq 1 ]]; then
            printf '"creds_source":"%s","auth_result":"%s","auth_tls_used":"%s","auth_cwd":"%s","auth_entries":"%s","auth_writable":"%s","auth_writable_dir":"%s","auth_perm":"%s","auth_sample":"%s","auth_feat":"%s","auth_site":"%s","auth_note":"%s",' \
                "$(jesc "$CREDS_SOURCE")" "$(jesc "$PY_AUTH_RESULT")" "$(jesc "$PY_AUTH_TLS")" "$(jesc "$PY_AUTH_CWD")" "$(jesc "$PY_AUTH_ENTRIES")" "$(jesc "${PY_AUTH_WRITABLE:-no}")" "$(jesc "$PY_AUTH_WDIR")" "$(jesc "$PY_AUTH_PERM")" "$(jesc "$PY_AUTH_SAMPLE")" "$(jesc "$PY_AUTH_FEAT")" "$(jesc "$PY_AUTH_SITE")" "$(jesc "$PY_AUTH_NOTE")"
        fi
        printf '"problems":[%s]}\n' "$pj"
        return
    fi

    section "${host}:${port}  (engine: ${ENGINE})"
    field "Banner"   "${banner:-?}"
    [[ -n "$FTP_PRODUCT" ]] && field "Product" "${FTP_PRODUCT}${FTP_VERSION:+ $FTP_VERSION}"
    field "Anonymous" "${anon:-?}"
    field "AUTH TLS" "${authtls:-?}"
    [[ -n "$tls" ]]  && field "TLS" "$tls"
    [[ -n "$PY_CAPS" ]] && field "FEAT caps" "$PY_CAPS"
    [[ "$PY_WRITABLE" == "yes" ]] && field "Anon writable" "yes (perm=${PY_PERM})"
    [[ -n "$syst" ]] && field "SYST" "$syst"
    if [[ ${DO_AUTH} -eq 1 ]]; then
        field "Auth user"  "${CRED_USER} (result=${PY_AUTH_RESULT:-?}, TLS=${PY_AUTH_TLS:-?}; password hidden)"
        [[ -n "$PY_AUTH_CWD" ]]     && field "Auth cwd"     "$PY_AUTH_CWD"
        [[ -n "$PY_AUTH_ENTRIES" ]] && field "Auth listing" "${PY_AUTH_ENTRIES} entries${PY_AUTH_SAMPLE:+ — ${PY_AUTH_SAMPLE}}"
        [[ "$PY_AUTH_WRITABLE" == "yes" ]] && field "Auth writable" "yes (dir=${PY_AUTH_WDIR:-?} perm=${PY_AUTH_PERM:-?}; no STOR attempted)"
        [[ -n "$PY_AUTH_FEAT" ]]    && field "Auth FEAT"    "$PY_AUTH_FEAT"
        [[ -n "$PY_AUTH_SITE" ]]    && field "Auth SITE"    "$PY_AUTH_SITE"
        [[ -n "$PY_AUTH_NOTE" ]]    && field "Auth note"    "$PY_AUTH_NOTE"
    fi
    if [[ ${#PROBLEMS[@]} -eq 0 ]]; then ok "no issues detected"
    else local p; for p in "${PROBLEMS[@]}"; do warn "$p"; done; fi
}

[[ ${JSON} -eq 0 ]] && info "ftp-audit — ${#TARGETS[@]} target(s), engine=${ENGINE}, timeout ${TIMEOUT}s  (AUTHORIZED USE ONLY)"
for t in "${TARGETS[@]}"; do
    if [[ "$t" == *:* ]]; then
        audit_target "$t"
    else
        IFS=',' read -ra plist <<<"$PORTS_DEFAULT"
        for pp in "${plist[@]}"; do audit_target "${t}:${pp}"; done
    fi
done
exit "${EXIT_CODE}"
