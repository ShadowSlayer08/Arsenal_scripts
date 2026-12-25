#!/usr/bin/env bash
#
# defensive-arsenal.sh (v1) — blue-team / DFIR / NSM tooling installer
# =============================================================================
#   FOR AUTHORIZED / LAB / SOC / DFIR USE ONLY. Install on systems you own or
#   are authorized to operate. Several tools here (Suricata/Zeek/Arkime sensors,
#   osquery/Sysmon/auditd telemetry, host-hardening scanners) change system
#   state when you *run* them; this script only installs and, with --configure,
#   does safe idempotent post-install setup. It never ships data off the box.
# =============================================================================
#
#   The defensive counterpart to kali-arsenal.sh. Same design language:
#   data-driven catalogs, apt-first with release-binary fallback, idempotent,
#   feature-detected, dry-run-safe. Tools RUN ON your analysis/sensor box and
#   are staged under /opt/defensive-tools (+ symlinked into /usr/local/bin).
#
#   Disciplines (fresh Kali/Debian/Ubuntu/Parrot box):
#     NSM        Network Security Monitoring — Suricata, Zeek, capture, flow
#     DFIR       Disk & memory forensics, triage, timelining, Velociraptor
#     DETECT     Detection engineering & hunting — Sigma, chainsaw, YARA, capa
#     ENDPOINT   Telemetry, auditing & host hardening — osquery, auditd, Lynis
#
#   Quick start:
#     ./defensive-arsenal.sh                    # interactive discipline menu
#     ./defensive-arsenal.sh --category nsm     # just the NSM sensor tools
#     ./defensive-arsenal.sh --profile analyst  # DFIR + Detection workstation
#     ./defensive-arsenal.sh --all              # every discipline
#     ./defensive-arsenal.sh --list | --health | --check-urls | --dry-run
#
#   Design: run as your normal user (sudo used internally only for apt + /opt).
#   Tools not in distro repos are fetched from first-party GitHub releases;
#   tools that require a VENDOR apt repo (Sysmon/Falco/Wazuh/Auditbeat/ntopng,
#   and Zeek off Kali) are NOT auto-installed — the exact official command is
#   printed as a manual follow-up so you opt in deliberately.
#
set -uo pipefail

# ------------------------------------------------------------------ constants --
SCRIPT_NAME="$(basename "$0")"
OPT_DIR="/opt/defensive-tools"
LOG_DIR="/var/log/defensive-arsenal"
LOG_FILE=""
FORCE=0
DRY_RUN=0

if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    REAL_USER="${SUDO_USER}"
else
    REAL_USER="$(id -un)"
fi
REAL_HOME="$(getent passwd "${REAL_USER}" | cut -d: -f6)"
[[ -z "${REAL_HOME}" ]] && REAL_HOME="${HOME}"

SUDO=""
[[ ${EUID} -ne 0 ]] && SUDO="sudo"

GH_HDR=()
[[ -n "${GITHUB_TOKEN:-}" ]] && GH_HDR=(-H "Authorization: Bearer ${GITHUB_TOKEN}")

INSTALLED=0; SKIPPED=0; FAILED=0
declare -a FAILED_ITEMS=()
declare -a MANUAL_NOTES=()

# ------------------------------------------------------------------- colours --
if [[ -t 1 ]]; then
    C_RST=$'\e[0m'; C_R=$'\e[31m'; C_G=$'\e[32m'; C_Y=$'\e[33m'
    C_B=$'\e[34m'; C_C=$'\e[36m'; C_BOLD=$'\e[1m'; C_DIM=$'\e[2m'
else
    C_RST=""; C_R=""; C_G=""; C_Y=""; C_B=""; C_C=""; C_BOLD=""; C_DIM=""
fi
_log()    { [[ -n "${LOG_FILE}" ]] && printf '%s %s\n' "$(date '+%F %T')" "$*" >>"${LOG_FILE}" 2>/dev/null; }
info()    { printf '%s[*]%s %s\n' "${C_B}"   "${C_RST}" "$*"; _log "[*] $*"; }
ok()      { printf '%s[+]%s %s\n' "${C_G}"   "${C_RST}" "$*"; _log "[+] $*"; }
warn()    { printf '%s[!]%s %s\n' "${C_Y}"   "${C_RST}" "$*"; _log "[!] $*"; }
err()     { printf '%s[x]%s %s\n' "${C_R}"   "${C_RST}" "$*"; _log "[x] $*"; }
skip()    { printf '%s[=]%s %s\n' "${C_DIM}" "${C_RST}" "$*"; _log "[=] $*"; }
section() { printf '\n%s%s== %s ==%s\n' "${C_BOLD}" "${C_C}" "$*" "${C_RST}"; _log "== $* =="; }
note_manual() { MANUAL_NOTES+=("$*"); }

# ------------------------------------------------------------------- helpers --
run_as_user() {
    if [[ ${EUID} -eq 0 && "${REAL_USER}" != "root" ]]; then
        sudo -u "${REAL_USER}" -H bash -lc "$*"
    else
        bash -lc "$*"
    fi
}
have() { command -v "$1" >/dev/null 2>&1; }

apt_install() {  # apt_install <pkg...> ; returns 0 if ok; real error -> logfile
    if [[ -n "${LOG_FILE}" ]]; then
        ${SUDO} DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >>"${LOG_FILE}" 2>&1
    else
        ${SUDO} DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null 2>&1
    fi
}

apt_prepare() {
    # returns 0 if apt looks usable, 1 if repos are unreachable/broken.
    # captures real errors to the logfile and self-heals an interrupted dpkg.
    local upd_err; upd_err="$(mktemp)"
    if ${SUDO} apt-get update -qq >"${upd_err}" 2>&1; then rm -f "${upd_err}"; return 0; fi
    cat "${upd_err}" >>"${LOG_FILE}" 2>/dev/null
    warn "apt-get update failed — attempting self-repair (dpkg --configure -a, apt -f install)"
    ${SUDO} dpkg --configure -a >>"${LOG_FILE}" 2>&1 || true
    ${SUDO} apt-get -f install -y -qq >>"${LOG_FILE}" 2>&1 || true
    if ${SUDO} apt-get update -qq >>"${LOG_FILE}" 2>&1; then rm -f "${upd_err}"; return 0; fi
    local hint="unknown"
    if   grep -qiE 'could not resolve|temporary failure in name|no address' "${upd_err}"; then hint="DNS/network — the box can't resolve mirrors"
    elif grep -qiE 'connection timed out|failed to fetch|unable to connect|network is unreachable' "${upd_err}"; then hint="no route to mirrors — offline, or blocked by a proxy/firewall"
    elif grep -qiE 'not valid yet|expired|clearsigned|NO_PUBKEY|signature'          "${upd_err}"; then hint="repo signature/clock — check 'date' (a wrong system clock breaks GPG)"
    elif grep -qiE 'held broken packages|unmet dependencies'                         "${upd_err}"; then hint="broken dpkg state — try 'sudo apt --fix-broken install'"
    fi
    err "APT is not usable (${hint}). Full error in the log."
    rm -f "${upd_err}"; return 1
}

gh_tag() {
    local owner="$1" repo="$2" tag=""
    tag="$(curl -fsSL -o /dev/null -w '%{url_effective}' \
            "https://github.com/${owner}/${repo}/releases/latest" 2>/dev/null \
          | sed -n 's#.*/tag/##p')"
    if [[ -z "${tag}" ]]; then
        tag="$(curl -fsSL "${GH_HDR[@]}" \
                "https://api.github.com/repos/${owner}/${repo}/releases/latest" 2>/dev/null \
              | grep -oP '"tag_name":\s*"\K[^"]+' | head -n1)"
    fi
    printf '%s' "${tag}"
}

# ================================================================ CATALOGS =====
# Every catalog entry is keyed by a CANONICAL name (the apt pkg, the pipx bin,
# the release/hunter symlink, the .deb probe, or the git dir). The discipline
# category sets below reference those same tokens so --category can filter.

# apt packages — distro-first. On Kali most are present; on Debian/Ubuntu/Parrot
# a few (zeek, snort, bulk-extractor, arkime) may be absent and will warn (the
# vendor-notes section prints the official alternative for those).
APT_PKGS=(
    # [NSM] capture / IDS / flow / protocol analysis
    suricata zeek snort arkime tcpdump tshark termshark netsniff-ng stenographer
    nfdump argus-client argus-server p0f dnstop
    # [DFIR] disk & memory forensics, triage, timelining
    sleuthkit autopsy plaso dc3dd ewf-tools afflib-tools bulk-extractor foremost
    regripper libimage-exiftool-perl libvshadow-utils libbde-utils
    # [DETECT] malware triage / pattern matching
    yara clamav upx-ucl ssdeep
    # [ENDPOINT] telemetry, auditing, hardening
    auditd lynis aide rkhunter chkrootkit fail2ban debsums
    openscap-scanner ssg-debian ssg-debderived
    clamav-daemon clamav-freshclam
    # build / runtime deps — always installed with --apt (see CAT_ALWAYS)
    curl wget git jq unzip p7zip-full ca-certificates gnupg python3-venv pipx
)

# pipx apps: "pypi_pkg::binary"
PIPX_PKGS=(
    "volatility3::vol"                 # [DFIR] memory forensics (CLI: vol)
    "dissect.target::target-query"     # [DFIR] Fox-IT triage framework (target-* CLIs)
    "sigma-cli::sigma"                 # [DETECT] Sigma rule converter (CLI: sigma)
    "flare-capa::capa"                 # [DETECT] capability detection
    "flare-floss::floss"               # [DETECT] obfuscated string solver
    "oletools::olevba"                 # [DETECT] OLE/Office maldoc triage
)

# single-binary GitHub releases installed via stage(): method|src|asset|out|member|sha256
RELEASE_BINS=(
    "versioned|Velocidex/velociraptor|velociraptor-{TAG}-linux-amd64.gz|velociraptor|"   # [DFIR] endpoint DFIR / hunting
)

# whole-archive GitHub releases (binary ships WITH data dirs that must stay beside it):
#   method|src|asset|dir|binpath(relative to OPT_DIR/dir; {V}/{TAG} substituted)|symlink
HUNTERS=(
    "latest|WithSecureLabs/chainsaw|chainsaw_x86_64-unknown-linux-gnu.tar.gz|chainsaw|chainsaw/chainsaw|chainsaw"   # [DETECT] EVTX Sigma hunting (+mappings/)
    "versioned|Yamato-Security/hayabusa|hayabusa-{V}-lin-x64-gnu.zip|hayabusa|hayabusa-{V}-lin-x64-gnu|hayabusa"    # [DETECT] EVTX timeline (+config/ rules/)
    "versioned|wagga40/Zircolite|Zircolite-{V}-linux-x64.zip|zircolite|Zircolite-{V}-linux-x64/Zircolite|zircolite" # [DETECT] Sigma-on-logs (PyInstaller onedir)
)

# GitHub release .deb packages (not in any distro repo): name|src|asset|probe_bin
DEB_FALLBACKS=(
    "osquery|osquery/osquery|osquery_{V}-1.linux_amd64.deb|osqueryi"   # [ENDPOINT] host instrumentation
)

# git repos -> OPT_DIR : url|name  (rule-sets + source-only scanners)
GIT_REPOS=(
    "https://github.com/SigmaHQ/sigma|sigma"                                  # [DETECT] Sigma rule base
    "https://github.com/Neo23x0/signature-base|signature-base"               # [DETECT] YARA/IOC base (LOKI/THOR)
    "https://github.com/Yara-Rules/rules|yara-rules"                         # [DETECT] community YARA rules
    "https://github.com/Neo23x0/Loki|Loki"                                  # [DETECT] IOC + YARA host scanner
    "https://github.com/DidierStevens/DidierStevensSuite|DidierStevensSuite"  # [DETECT] maldoc / PDF triage
)
# usage notes for cloned repos (gated to the tool's discipline)
BUILD_GIT_NOTES=(
    "sigma|SigmaHQ rules under ${OPT_DIR}/sigma/rules — feed to 'sigma convert', chainsaw '-s', hayabusa, or zircolite."
    "signature-base|YARA/IOC rules under ${OPT_DIR}/signature-base — scan with 'yara -r ${OPT_DIR}/signature-base/yara/<rule>.yar <path>'."
    "yara-rules|community YARA rules under ${OPT_DIR}/yara-rules — e.g. 'yara -r ${OPT_DIR}/yara-rules/index.yar <path>'."
    "Loki|IOC+YARA scanner: cd ${OPT_DIR}/Loki && python3 -m pip install -r requirements.txt && python3 loki-upgrader.py ; scan: sudo python3 loki.py -p /"
    "DidierStevensSuite|maldoc triage: python3 ${OPT_DIR}/DidierStevensSuite/pdfid.py <pdf> ; pdf-parser.py <pdf> ; oledump.py <doc>"
)

# ============================================================ CATEGORIES =======
# Discipline menu: map each catalog token to a DISCIPLINE so a fresh-install user
# picks NSM / DFIR / DETECT / ENDPOINT instead of install methods. A tool may sit
# in >1 discipline (e.g. clamav). Selecting all four is equivalent to --all.
CATEGORY_MODE=0            # 0 = install whole method arrays (profiles / --all / method flags)
CAT_SELECTED_NAMES=""      # union of chosen disciplines' canonical names (when CATEGORY_MODE=1)

# essential build/runtime deps — installed with --apt regardless of chosen discipline
CAT_ALWAYS="curl wget git jq unzip p7zip-full ca-certificates gnupg python3-venv pipx"

# [NSM] Network Security Monitoring
CAT_NSM="suricata zeek snort arkime tcpdump tshark termshark netsniff-ng stenographer nfdump argus-client argus-server p0f dnstop"

# [DFIR] disk & memory forensics, triage, timelining
CAT_DFIR="sleuthkit autopsy plaso dc3dd ewf-tools afflib-tools bulk-extractor foremost regripper libimage-exiftool-perl libvshadow-utils libbde-utils vol target-query velociraptor"

# [DETECT] detection engineering, log/EVTX hunting, malware triage
CAT_DETECT="yara clamav upx-ucl ssdeep sigma capa floss olevba chainsaw hayabusa zircolite signature-base yara-rules Loki DidierStevensSuite"

# [ENDPOINT] telemetry, auditing, hardening
CAT_ENDPOINT="auditd lynis aide rkhunter chkrootkit fail2ban debsums openscap-scanner ssg-debian ssg-debderived clamav clamav-daemon clamav-freshclam osquery"

# [rules] detection rule-sets only (subset of DETECT git repos)
CAT_RULES="sigma signature-base yara-rules"

cat_skip() {   # $1 = canonical name; return 0 (skip) when category mode is on and name NOT selected
    [[ ${CATEGORY_MODE} -eq 1 ]] || return 1          # no category filter -> never skip
    local n="$1"
    [[ " ${CAT_ALWAYS} " == *" ${n} "* ]] && return 1 # essential deps always install
    [[ " ${CAT_SELECTED_NAMES} " == *" ${n} "* ]] && return 1
    return 0
}

select_category() {   # set DO_* method flags + accumulate the discipline's canonical names
    case "$1" in
        nsm)      CATEGORY_MODE=1; DO_APT=1;                                 CAT_SELECTED_NAMES+=" ${CAT_NSM}" ;;
        dfir)     CATEGORY_MODE=1; DO_APT=1; DO_PIPX=1; DO_RELEASE=1;        CAT_SELECTED_NAMES+=" ${CAT_DFIR}" ;;
        detect)   CATEGORY_MODE=1; DO_APT=1; DO_PIPX=1; DO_HUNT=1; DO_GIT=1; CAT_SELECTED_NAMES+=" ${CAT_DETECT}" ;;
        endpoint) CATEGORY_MODE=1; DO_APT=1; DO_DEB=1;                       CAT_SELECTED_NAMES+=" ${CAT_ENDPOINT}" ;;
        rules)    CATEGORY_MODE=1; DO_GIT=1;                                 CAT_SELECTED_NAMES+=" ${CAT_RULES}" ;;
        configure)   DO_CONFIGURE=1 ;;
        everything|all) CATEGORY_MODE=0; DO_APT=1; DO_PIPX=1; DO_RELEASE=1; DO_HUNT=1; DO_DEB=1; DO_GIT=1 ;;
        *) err "unknown category '$1' (nsm|dfir|detect|endpoint|rules|configure|everything)"; return 2 ;;
    esac
}

# ================================================================ stage() ======
spec_name() {
    local method src asset out
    IFS='|' read -r method src asset out _ <<<"$1"
    if   [[ -n "${out}" ]];        then printf '%s' "${out}"
    elif [[ "${method}" == raw ]]; then printf '%s' "$(basename "${src%%\?*}")"
    else printf '%s' "${asset}"; fi
}

stage() {
    local dir="$1" spec="$2"
    local method src asset out member verify_sha256
    IFS='|' read -r method src asset out member verify_sha256 <<<"${spec}"
    [[ "${method}" == "raw" && -z "${out}" ]] && out="$(basename "${src%%\?*}")"
    local label="${out:-${asset}}" target="${dir}/${out}"

    if [[ -e "${target}" && "${FORCE}" -ne 1 ]]; then
        skip "${label} (exists)"; ((SKIPPED++)); return 0
    fi

    local url tag ver name
    case "${method}" in
        raw)    url="${src}" ;;
        latest) url="https://github.com/${src}/releases/latest/download/${asset}" ;;
        versioned)
            tag="$(gh_tag "${src%%/*}" "${src##*/}")"
            [[ -z "${tag}" ]] && { err "${label} (no release tag)"; FAILED_ITEMS+=("${label}"); ((FAILED++)); return 1; }
            ver="${tag#v}"; asset="${asset//\{V\}/${ver}}"; asset="${asset//\{TAG\}/${tag}}"
            url="https://github.com/${src}/releases/download/${tag}/${asset}" ;;
        *) err "${label} (bad method '${method}')"; FAILED_ITEMS+=("${label}"); ((FAILED++)); return 1 ;;
    esac
    name="${asset:-$(basename "${url%%\?*}")}"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        local sha_note=""; [[ "${verify_sha256}" == "sha256" ]] && sha_note=" [+sha256]"
        info "would fetch ${label}${sha_note}  <-  ${url}"; return 0
    fi

    mkdir -p "${dir}"
    local tmp; tmp="$(mktemp)"
    if ! curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors --connect-timeout 25 --max-time 1800 "${GH_HDR[@]}" -o "${tmp}" "${url}"; then
        err "${label} (download failed)"; rm -f "${tmp}"; FAILED_ITEMS+=("${label}"); ((FAILED++)); return 1
    fi

    if [[ "${verify_sha256}" == "sha256" ]]; then
        local sha_tmp; sha_tmp="$(mktemp)"
        if curl -fsSL --connect-timeout 15 "${GH_HDR[@]}" -o "${sha_tmp}" "${url}.sha256" 2>/dev/null; then
            local expected actual
            expected="$(awk '{print $1}' "${sha_tmp}")"
            actual="$(sha256sum "${tmp}" | awk '{print $1}')"
            if [[ "${expected}" != "${actual}" ]]; then
                err "${label} (SHA256 MISMATCH — expected ${expected} got ${actual})"
                rm -f "${tmp}" "${sha_tmp}"; FAILED_ITEMS+=("${label}"); ((FAILED++)); return 1
            fi
            ok "${label} sha256 verified"
        else
            warn "${label} (sha256 sidecar not reachable — proceeding unverified)"
        fi
        rm -f "${sha_tmp}"
    fi

    local produced="" rc=0
    case "${name}" in
        *.tar.gz|*.tgz) tar -xzf "${tmp}" -C "${dir}" "${member}" 2>/dev/null && produced="${dir}/${member}" || rc=1 ;;
        *.zip)          unzip -o -j -q "${tmp}" "${member}" -d "${dir}" 2>/dev/null && produced="${dir}/$(basename "${member}")" || rc=1 ;;
        *.gz)           gunzip -c "${tmp}" > "${target}" 2>/dev/null && produced="${target}" || rc=1 ;;
        *)              mv -f "${tmp}" "${target}" && produced="${target}" || rc=1 ;;
    esac
    rm -f "${tmp}"

    if [[ ${rc} -ne 0 || -z "${produced}" || ! -e "${produced}" ]]; then
        err "${label} (extract failed — asset naming may have changed)"; FAILED_ITEMS+=("${label}"); ((FAILED++)); return 1
    fi
    [[ "${produced}" != "${target}" ]] && mv -f "${produced}" "${target}"
    chmod +x "${target}" 2>/dev/null || true
    ok "${label}"; ((INSTALLED++)); return 0
}

# ============================================================== installers =====
setup_dirs() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        info "would prepare ${OPT_DIR}"; return
    fi
    info "Preparing ${OPT_DIR}"
    ${SUDO} mkdir -p "${OPT_DIR}"
    ${SUDO} chown "${REAL_USER}":"${REAL_USER}" "${OPT_DIR}" 2>/dev/null || true
}

install_apt() {
    section "APT packages (${#APT_PKGS[@]})"
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        local _p _list=()
        for _p in "${APT_PKGS[@]}"; do cat_skip "${_p}" || _list+=("${_p}"); done
        info "would apt-get install (${#_list[@]}): ${_list[*]:-<none>}"
        return
    fi
    if ! apt_prepare; then
        warn "Skipping apt packages this run. Fix apt, then re-run:  ${SCRIPT_NAME} --apt"
        note_manual "APT unreachable — 0 apt packages installed. Fix connectivity/clock/sources (see log), then re-run --apt."
        return
    fi
    local p attempted=0 failed_here=0
    for p in "${APT_PKGS[@]}"; do
        cat_skip "${p}" && continue
        if dpkg -s "${p}" >/dev/null 2>&1; then skip "${p}"; ((SKIPPED++)); continue; fi
        ((attempted++))
        if apt_install "${p}"; then ok "${p}"; ((INSTALLED++))
        else warn "${p} (not in this distro's apt / failed — see log)"; FAILED_ITEMS+=("apt:${p}"); ((FAILED++)); ((failed_here++)); fi
    done
    if (( attempted > 0 && failed_here * 2 >= attempted )); then
        warn "${failed_here}/${attempted} apt installs failed — this distro may not ship some tools (zeek/snort/arkime/bulk-extractor are Kali-only in apt). See the vendor notes at the end."
    fi
}

install_pipx() {
    section "pipx apps (${#PIPX_PKGS[@]})"
    if ! run_as_user "command -v pipx" >/dev/null 2>&1; then
        warn "pipx missing — installing via apt"
        [[ "${DRY_RUN}" -eq 1 ]] || ${SUDO} apt-get install -y -qq pipx >/dev/null 2>&1
    fi
    [[ "${DRY_RUN}" -eq 1 ]] || run_as_user "pipx ensurepath >/dev/null 2>&1" || true
    local entry spec bin flag
    for entry in "${PIPX_PKGS[@]}"; do
        spec="${entry%%::*}"; bin="${entry##*::}"
        cat_skip "${bin}" && continue
        if run_as_user "command -v ${bin}" >/dev/null 2>&1 && [[ "${FORCE}" -ne 1 ]]; then
            skip "${spec} (${bin})"; ((SKIPPED++)); continue
        fi
        if [[ "${DRY_RUN}" -eq 1 ]]; then info "would pipx install ${spec}"; continue; fi
        flag=""; [[ "${FORCE}" -eq 1 ]] && flag="--force"
        if run_as_user "pipx install ${flag} ${spec} >>'${LOG_FILE:-/dev/null}' 2>&1"; then ok "${spec}"; ((INSTALLED++))
        else err "${spec} (pipx failed — see log)"; FAILED_ITEMS+=("pipx:${spec}"); ((FAILED++)); fi
    done
    note_manual "volatility3: symbol tables auto-download on first run; invoke as 'vol -f <dump> <plugin>'."
}

install_release() {
    section "Release binaries -> ${OPT_DIR} (${#RELEASE_BINS[@]})"
    local spec name bindir
    for spec in "${RELEASE_BINS[@]}"; do
        name="$(spec_name "${spec}")"
        cat_skip "${name}" && continue
        bindir="${OPT_DIR}/${name}"
        mkdir -p "${bindir}"
        stage "${bindir}" "${spec}"
        if [[ "${DRY_RUN}" -ne 1 && -x "${bindir}/${name}" ]]; then
            ${SUDO} ln -sf "${bindir}/${name}" "/usr/local/bin/${name}" 2>/dev/null || true
        fi
    done
    [[ "${DRY_RUN}" -eq 1 ]] || ${SUDO} chown -R "${REAL_USER}":"${REAL_USER}" "${OPT_DIR}" 2>/dev/null || true
    note_manual "velociraptor: 'velociraptor gui' for local offline triage, or 'velociraptor config generate -i' to build a server/client deployment."
}

install_hunters() {
    section "Log / EVTX hunters -> ${OPT_DIR} (${#HUNTERS[@]})"
    local spec method src asset dir binpath symlink tag ver url tmp destdir rc
    for spec in "${HUNTERS[@]}"; do
        IFS='|' read -r method src asset dir binpath symlink <<<"${spec}"
        cat_skip "${symlink}" && continue
        destdir="${OPT_DIR}/${dir}"
        if { [[ -x "${destdir}/${binpath}" ]] || have "${symlink}"; } && [[ "${FORCE}" -ne 1 ]]; then
            skip "${symlink} (installed)"; ((SKIPPED++)); continue
        fi
        if [[ "${method}" == "versioned" ]]; then
            tag="$(gh_tag "${src%%/*}" "${src##*/}")"
            [[ -z "${tag}" ]] && { err "${symlink} (no release tag)"; FAILED_ITEMS+=("${symlink}"); ((FAILED++)); continue; }
            ver="${tag#v}"
            asset="${asset//\{V\}/${ver}}";   asset="${asset//\{TAG\}/${tag}}"
            binpath="${binpath//\{V\}/${ver}}"; binpath="${binpath//\{TAG\}/${tag}}"
            url="https://github.com/${src}/releases/download/${tag}/${asset}"
        else
            url="https://github.com/${src}/releases/latest/download/${asset}"
        fi
        if [[ "${DRY_RUN}" -eq 1 ]]; then info "would fetch + extract ${symlink}  <-  ${url}"; continue; fi
        mkdir -p "${destdir}"
        tmp="$(mktemp)"
        if ! curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors --connect-timeout 25 --max-time 1800 "${GH_HDR[@]}" -o "${tmp}" "${url}"; then
            err "${symlink} (download failed)"; rm -f "${tmp}"; FAILED_ITEMS+=("${symlink}"); ((FAILED++)); continue
        fi
        rc=0
        case "${asset}" in
            *.tar.gz|*.tgz) tar -xzf "${tmp}" -C "${destdir}" 2>/dev/null || rc=1 ;;
            *.zip)          unzip -o -q "${tmp}" -d "${destdir}" 2>/dev/null || rc=1 ;;
            *)              rc=1 ;;
        esac
        rm -f "${tmp}"
        if [[ ${rc} -ne 0 || ! -e "${destdir}/${binpath}" ]]; then
            err "${symlink} (extract failed — archive layout may have changed)"; FAILED_ITEMS+=("${symlink}"); ((FAILED++)); continue
        fi
        chmod +x "${destdir}/${binpath}" 2>/dev/null || true
        ${SUDO} ln -sf "${destdir}/${binpath}" "/usr/local/bin/${symlink}" 2>/dev/null || true
        ${SUDO} chown -R "${REAL_USER}":"${REAL_USER}" "${destdir}" 2>/dev/null || true
        ok "${symlink} (-> ${destdir}/${binpath})"; ((INSTALLED++))
    done
    ! cat_skip "chainsaw" && note_manual "chainsaw: 'chainsaw hunt <evtx> -s ${OPT_DIR}/sigma/rules --mapping ${OPT_DIR}/chainsaw/chainsaw/mappings/sigma-event-logs-all.yml' (clone the 'sigma' repo for rules)."
    ! cat_skip "hayabusa" && note_manual "hayabusa: 'hayabusa update-rules' then 'hayabusa csv-timeline -d <evtx_dir> -o timeline.csv'."
    ! cat_skip "zircolite" && note_manual "zircolite: 'zircolite --evtx <dir> --ruleset ${OPT_DIR}/sigma/rules' (ships its own rulesets too)."
    return 0
}

install_deb() {
    section "Release .deb packages (${#DEB_FALLBACKS[@]})"
    local spec name src asset probe tag ver url tmp
    for spec in "${DEB_FALLBACKS[@]}"; do
        IFS='|' read -r name src asset probe <<<"${spec}"
        cat_skip "${name}" && continue
        if have "${probe}" && [[ "${FORCE}" -ne 1 ]]; then skip "${name} (${probe} present)"; ((SKIPPED++)); continue; fi
        tag="$(gh_tag "${src%%/*}" "${src##*/}")"
        [[ -z "${tag}" ]] && { err "${name} (no release tag)"; FAILED_ITEMS+=("${name}"); ((FAILED++)); continue; }
        ver="${tag#v}"; asset="${asset//\{V\}/${ver}}"; asset="${asset//\{TAG\}/${tag}}"
        url="https://github.com/${src}/releases/download/${tag}/${asset}"
        if [[ "${DRY_RUN}" -eq 1 ]]; then info "would fetch + dpkg -i ${name}  <-  ${url}"; continue; fi
        tmp="$(mktemp --suffix=.deb)"
        if curl -fsSL --retry 3 --connect-timeout 25 "${GH_HDR[@]}" -o "${tmp}" "${url}" 2>/dev/null \
            && ${SUDO} dpkg -i "${tmp}" >>"${LOG_FILE:-/dev/null}" 2>&1; then
            ${SUDO} apt-get -f install -y -qq >>"${LOG_FILE:-/dev/null}" 2>&1 || true
            ok "${name} (release .deb)"; ((INSTALLED++))
        else
            err "${name} (.deb install failed — see log)"; FAILED_ITEMS+=("${name}"); ((FAILED++))
        fi
        rm -f "${tmp}"
    done
    ! cat_skip "osquery" && note_manual "osquery: 'osqueryi' is the interactive shell; 'osqueryd' the telemetry agent. Auto-updating alternative = the official apt repo (pkg.osquery.io/deb)."
    return 0
}

clone_repo() {  # url dest
    local url="$1" dest="$2"
    if [[ -d "${dest}/.git" ]]; then
        if [[ "${FORCE}" -eq 1 && "${DRY_RUN}" -ne 1 ]]; then
            ( cd "${dest}" && git pull --ff-only -q ) && ok "$(basename "${dest}") (pulled)" || warn "$(basename "${dest}") (pull failed)"
        else skip "$(basename "${dest}") (cloned)"; ((SKIPPED++)); fi
        return 0
    fi
    if [[ "${DRY_RUN}" -eq 1 ]]; then info "would git clone ${url}"; return 0; fi
    if git clone --depth 1 -q "${url}" "${dest}"; then ok "$(basename "${dest}")"; ((INSTALLED++))
    else err "$(basename "${dest}") (clone failed)"; FAILED_ITEMS+=("git:$(basename "${dest}")"); ((FAILED++)); fi
}

install_git() {
    section "Git repos -> ${OPT_DIR} (${#GIT_REPOS[@]})"
    local entry url name
    for entry in "${GIT_REPOS[@]}"; do
        url="${entry%%|*}"; name="${entry##*|}"
        cat_skip "${name}" && continue
        clone_repo "${url}" "${OPT_DIR}/${name}"
    done
    [[ "${DRY_RUN}" -eq 1 ]] || ${SUDO} chown -R "${REAL_USER}":"${REAL_USER}" "${OPT_DIR}" 2>/dev/null || true
    local note_entry tool note
    for note_entry in "${BUILD_GIT_NOTES[@]}"; do
        tool="${note_entry%%|*}"; note="${note_entry##*|}"
        cat_skip "${tool}" && continue
        note_manual "${tool}: ${note}"
    done
}

vendor_notes() {
    # Tools that need a VENDOR apt repo or a manual step — NOT auto-installed.
    # Each note is gated to its discipline via a representative token.
    if ! cat_skip "suricata"; then
        note_manual "zeek: apt only on Kali. On Debian/Ubuntu/Parrot use Zeek's official OBS repo (installs to /opt/zeek): see docs.zeek.org/en/stable/install (add /opt/zeek/bin to PATH)."
        note_manual "ntopng: not reliable in default repos — use ntop's apt repo (packages.ntop.org, apt-ntop-stable.deb; needs redis-server)."
        note_manual "arkime: apt on Kali; elsewhere grab the distro-codename .deb from github.com/arkime/arkime/releases, then run /opt/arkime/bin/Configure (needs an OpenSearch/Elasticsearch backend)."
        note_manual "suricata: after install run 'sudo suricata-update' (ET Open rules) and set HOME_NET + the capture iface in /etc/suricata/suricata.yaml (or use --configure)."
    fi
    if ! cat_skip "sleuthkit"; then
        note_manual "bulk-extractor: apt only on Kali (non-free). Elsewhere build from github.com/simsong/bulk_extractor (./bootstrap.sh && ./configure && make; needs libewf-dev)."
        note_manual "Autopsy 4.x (modern GUI): not in apt — the apt 'autopsy' is the legacy 2.24 browser. For 4.x grab the release + run unix_setup.sh (Java 17) or 'snap install autopsy'."
    fi
    if ! cat_skip "auditd"; then
        note_manual "sysmonforlinux: Microsoft repo — install packages-microsoft-prod.deb then 'apt install sysinternalsebpf sysmonforlinux'; then 'sysmon -accepteula -i <config.xml>' (needs an eBPF kernel >= 4.18)."
        note_manual "falco: download.falco.org apt repo — see falco.org/docs quickstart; prefer the modern eBPF driver (no kernel headers needed)."
        note_manual "wazuh-agent: packages.wazuh.com/4.x apt repo; set WAZUH_MANAGER=<manager-ip> before 'apt install wazuh-agent', then 'systemctl enable --now wazuh-agent'."
        note_manual "auditbeat: artifacts.elastic.co/packages/8.x apt repo (or the direct .deb); configure outputs in /etc/auditbeat/auditbeat.yml."
        note_manual "auditd rules: drop a ruleset in /etc/audit/rules.d/ (e.g. Neo23x0/auditd) then 'sudo augenrules --load'."
    fi
}

# ============================================================ list / health ====
_resolve_url() {  # method src asset  ->  final URL (with {V}/{TAG} substituted) or empty
    local method="$1" src="$2" asset="$3" tag ver
    case "${method}" in
        raw)    printf '%s' "${asset}" ;;
        latest) printf 'https://github.com/%s/releases/latest/download/%s' "${src}" "${asset}" ;;
        versioned)
            tag="$(gh_tag "${src%%/*}" "${src##*/}")"; [[ -z "${tag}" ]] && return 1
            ver="${tag#v}"; asset="${asset//\{V\}/${ver}}"; asset="${asset//\{TAG\}/${tag}}"
            printf 'https://github.com/%s/releases/download/%s/%s' "${src}" "${tag}" "${asset}" ;;
        *) return 1 ;;
    esac
}

check_urls() {
    section "URL validation — resolves + probes every release asset (no install)"
    info "catches renamed assets / moved repos before a deployment"
    local bad=0 tot=0 code url name method src asset spec
    section "RELEASE_BINS"
    for spec in "${RELEASE_BINS[@]}"; do
        IFS='|' read -r method src asset _ _ _ <<<"${spec}"
        ((tot++)); name="$(spec_name "${spec}")"; url="$(_resolve_url "${method}" "${src}" "${asset}")"
        if [[ -z "${url}" ]]; then err "${name} (unresolved tag/repo)"; ((bad++)); continue; fi
        code="$(curl -fsSL -o /dev/null -w '%{http_code}' -r 0-0 --connect-timeout 20 "${GH_HDR[@]}" "${url}" 2>/dev/null)"
        case "${code}" in 200|206|302) ok "${name}  [${code}]" ;; *) err "${name}  [${code:-000}]  ${url}"; ((bad++)) ;; esac
    done
    section "HUNTERS"
    for spec in "${HUNTERS[@]}"; do
        IFS='|' read -r method src asset _ _ name <<<"${spec}"
        ((tot++)); url="$(_resolve_url "${method}" "${src}" "${asset}")"
        if [[ -z "${url}" ]]; then err "${name} (unresolved tag/repo)"; ((bad++)); continue; fi
        code="$(curl -fsSL -o /dev/null -w '%{http_code}' -r 0-0 --connect-timeout 20 "${GH_HDR[@]}" "${url}" 2>/dev/null)"
        case "${code}" in 200|206|302) ok "${name}  [${code}]" ;; *) err "${name}  [${code:-000}]  ${url}"; ((bad++)) ;; esac
    done
    section "DEB_FALLBACKS"
    for spec in "${DEB_FALLBACKS[@]}"; do
        IFS='|' read -r name src asset _ <<<"${spec}"
        ((tot++)); url="$(_resolve_url versioned "${src}" "${asset}")"
        if [[ -z "${url}" ]]; then err "${name} (unresolved tag/repo)"; ((bad++)); continue; fi
        code="$(curl -fsSL -o /dev/null -w '%{http_code}' -r 0-0 --connect-timeout 20 "${GH_HDR[@]}" "${url}" 2>/dev/null)"
        case "${code}" in 200|206|302) ok "${name}  [${code}]" ;; *) err "${name}  [${code:-000}]  ${url}"; ((bad++)) ;; esac
    done
    section "URL check summary"
    if (( bad == 0 )); then ok "all ${tot} assets reachable"
    else warn "${bad}/${tot} assets FAILED — update the catalog entry or grab manually"; fi
}

install_configure() {
    # Safe, idempotent post-install setup. Dry-run aware.
    section "Post-install configuration"
    local did=0
    if have suricata-update; then
        if [[ "${DRY_RUN}" -eq 1 ]]; then info "would: suricata-update (fetch ET Open rules)"
        else info "fetching Suricata ET Open rules (suricata-update)..."
             ${SUDO} suricata-update >>"${LOG_FILE:-/dev/null}" 2>&1 && ok "suricata-update" || warn "suricata-update failed (see log)"; ((did++)); fi
    fi
    if have freshclam; then
        if [[ "${DRY_RUN}" -eq 1 ]]; then info "would: freshclam (update ClamAV signatures)"
        else info "updating ClamAV signatures (freshclam)..."
             ${SUDO} freshclam >>"${LOG_FILE:-/dev/null}" 2>&1 && ok "freshclam" || warn "freshclam failed (the clamav-freshclam service can hold the lock — that's fine)"; ((did++)); fi
    fi
    if have rkhunter; then
        if [[ "${DRY_RUN}" -eq 1 ]]; then info "would: rkhunter --update && rkhunter --propupd (baseline)"
        else info "updating rkhunter + baselining file properties..."
             ${SUDO} rkhunter --update >>"${LOG_FILE:-/dev/null}" 2>&1 || true
             ${SUDO} rkhunter --propupd >>"${LOG_FILE:-/dev/null}" 2>&1 && ok "rkhunter baseline (--propupd)" || warn "rkhunter --propupd failed"; ((did++)); fi
    fi
    if have hayabusa; then
        if [[ "${DRY_RUN}" -eq 1 ]]; then info "would: hayabusa update-rules"
        else run_as_user "hayabusa update-rules >>'${LOG_FILE:-/dev/null}' 2>&1" && ok "hayabusa rules updated" || warn "hayabusa update-rules failed"; ((did++)); fi
    fi
    note_manual "AIDE baseline is not auto-run (can be slow): 'sudo aideinit' then schedule 'sudo aide --check'. Store the DB off-host."
    note_manual "Run lynis any time: 'sudo lynis audit system' for a hardening index + suggestions."
    [[ ${did} -eq 0 ]] && skip "nothing to configure (no configurable tools installed yet)"
}

do_list() {
    printf '%sInstall targets%s\n' "${C_BOLD}" "${C_RST}"
    section "APT (${#APT_PKGS[@]})";          printf '  %s\n' "${APT_PKGS[*]}"
    section "pipx (${#PIPX_PKGS[@]})";         printf '  %s\n' "${PIPX_PKGS[@]%%::*}"
    section "release-bins (${#RELEASE_BINS[@]})"; local e; for e in "${RELEASE_BINS[@]}"; do echo "  $(spec_name "$e")"; done
    section "hunters (${#HUNTERS[@]})";        for e in "${HUNTERS[@]}"; do echo "  ${e##*|}"; done
    section "release .deb (${#DEB_FALLBACKS[@]})"; for e in "${DEB_FALLBACKS[@]}"; do echo "  ${e%%|*}"; done
    section "git -> ${OPT_DIR}";               printf '  %s\n' "${GIT_REPOS[@]##*|}"
    section "disciplines";                     printf '  nsm  dfir  detect  endpoint   (rules = detection rule-sets only)\n'
    section "vendor-repo (manual; see notes)"; printf '  zeek(non-Kali) ntopng arkime(non-Kali) sysmonforlinux falco wazuh-agent auditbeat\n'
}

check_cmd()  { if have "$1"; then ok "$1"; else err "$1 (missing)"; fi; }
check_user() { if run_as_user "command -v $1" >/dev/null 2>&1; then ok "$1"; else err "$1 (missing)"; fi; }
check_dir()  { if [[ -d "$1" ]]; then ok "$(basename "$1") ($1)"; else err "$(basename "$1") (missing)"; fi; }

do_health() {
    section "NSM"
    local t
    for t in suricata zeek tshark tcpdump netsniff-ng nfdump stenographer p0f dnstop; do check_cmd "${t}"; done
    section "DFIR"
    for t in fls mmls icat ewfmount vshadowmount bdemount dc3dd foremost regripper exiftool plaso-log2timeline velociraptor; do check_cmd "${t}"; done
    for t in vol target-query; do check_user "${t}"; done
    section "DETECT"
    for t in yara clamscan upx ssdeep chainsaw hayabusa zircolite; do check_cmd "${t}"; done
    for t in sigma capa floss olevba; do check_user "${t}"; done
    section "DETECT rule-sets"
    check_dir "${OPT_DIR}/sigma"; check_dir "${OPT_DIR}/signature-base"; check_dir "${OPT_DIR}/yara-rules"
    check_dir "${OPT_DIR}/Loki"; check_dir "${OPT_DIR}/DidierStevensSuite"
    section "ENDPOINT"
    for t in osqueryi auditctl lynis aide rkhunter chkrootkit fail2ban-client debsums oscap; do check_cmd "${t}"; done
}

# ================================================================ summary =======
summary() {
    section "Summary"
    printf '  %sinstalled:%s %d   %sskipped:%s %d   %sfailed:%s %d\n' \
        "${C_G}" "${C_RST}" "${INSTALLED}" "${C_DIM}" "${C_RST}" "${SKIPPED}" "${C_R}" "${C_RST}" "${FAILED}"
    if ((${#FAILED_ITEMS[@]})); then
        warn "Failed (re-run --update or grab manually):"; printf '    - %s\n' "${FAILED_ITEMS[@]}"
    fi
    if ((${#MANUAL_NOTES[@]})); then section "Manual follow-ups"; printf '  * %s\n' "${MANUAL_NOTES[@]}"; fi
    [[ -n "${LOG_FILE}" ]] && info "Log: ${LOG_FILE}"
}

# ================================================================== menu ========
# token|label|description
MENU_ITEMS=(
    "nsm|NSM|Network Security Monitoring: Suricata, Zeek, capture, flow"
    "dfir|DFIR|Disk & memory forensics, triage, timelining, Velociraptor"
    "detect|Detection & Hunting|Sigma, chainsaw, hayabusa, YARA, capa, maldoc triage"
    "endpoint|Endpoint & Hardening|osquery, auditd, Lynis, AIDE, rkhunter, ClamAV"
    "rules|Detection rule-sets|SigmaHQ + YARA signature repos only"
    "configure|Post-install config|suricata-update, freshclam, rkhunter baseline"
    "everything|Everything|All disciplines (= --all)"
)

run_menu() {
    local tokens=() it key title desc
    if have whiptail && [[ -t 0 && -t 1 ]]; then
        local wargs=()
        for it in "${MENU_ITEMS[@]}"; do
            IFS='|' read -r key title desc <<<"${it}"
            wargs+=("${key}" "${title} — ${desc}" OFF)
        done
        local sel
        sel="$(whiptail --title "defensive-arsenal v1 — select disciplines to install" \
                --separate-output \
                --checklist $'Space toggles, Tab to <Ok>, Enter confirms.\nAuthorized / lab / SOC / DFIR use only.' \
                22 94 "${#MENU_ITEMS[@]}" "${wargs[@]}" 3>&1 1>&2 2>&3)" \
            || { info "menu cancelled"; exit 0; }
        local line
        while IFS= read -r line; do [[ -n "${line}" ]] && tokens+=("${line}"); done <<<"${sel}"
    else
        printf '\n%sdefensive-arsenal v1%s — select disciplines %s(authorized / lab / SOC / DFIR only)%s\n\n' \
            "${C_BOLD}" "${C_RST}" "${C_DIM}" "${C_RST}"
        local i=1
        for it in "${MENU_ITEMS[@]}"; do
            IFS='|' read -r key title desc <<<"${it}"
            printf '  %s%2d%s) %s%-20s%s %s\n' "${C_C}" "${i}" "${C_RST}" "${C_BOLD}" "${title}" "${C_RST}" "${desc}"
            ((i++))
        done
        printf '\nEnter numbers separated by spaces (e.g. "1 3"), or q to quit: '
        local line n; read -r line || { echo; info "no selection — exiting"; exit 0; }
        [[ -z "${line// }" || "${line}" =~ ^[Qq]$ ]] && { info "nothing selected"; exit 0; }
        for n in ${line}; do
            [[ "${n}" =~ ^[0-9]+$ ]] && (( n >= 1 && n <= ${#MENU_ITEMS[@]} )) \
                && tokens+=("${MENU_ITEMS[$((n-1))]%%|*}") \
                || warn "ignoring invalid choice '${n}'"
        done
    fi
    [[ ${#tokens[@]} -eq 0 ]] && { info "nothing selected — exiting"; exit 0; }
    local t
    for t in "${tokens[@]}"; do select_category "${t}" || exit 2; done
    info "selected: ${tokens[*]}"
}

# ================================================================= usage ========
usage() {
    cat <<EOF
${C_BOLD}${SCRIPT_NAME} v1${C_RST} — blue-team / DFIR / NSM installer (Kali/Debian/Ubuntu/Parrot)
${C_DIM}Authorized / lab / SOC / DFIR use only.${C_RST}

Usage: ${SCRIPT_NAME} [disciplines | --profile <name>] [options]
       ${SCRIPT_NAME}                 # no args on a terminal -> interactive menu

Discipline menu (fresh-install friendly):
  --menu            interactive checklist (whiptail, or a numbered text menu)
  --category <csv>  non-interactive, e.g. --category nsm,detect
     nsm        Network Security Monitoring: Suricata, Zeek, capture, flow
     dfir       Disk & memory forensics, triage, timelining, Velociraptor
     detect     Detection engineering & hunting: Sigma, chainsaw, YARA, capa
     endpoint   Telemetry, auditing & hardening: osquery, auditd, Lynis, AIDE
     rules      detection rule-sets only (SigmaHQ + YARA signature repos)
     everything all disciplines (= --all)
  (essential build/runtime deps always install; selecting all = --all)

Profiles:
  --profile sensor     NSM sensor box
  --profile analyst    DFIR + Detection workstation
  --profile hardening  Endpoint telemetry + host hardening
  --profile full       Everything (= --all)

Targets (individual method flags):
  --all         every discipline
  --apt --pipx --release --hunters --deb --git
  --rules       clone detection rule-sets only

Options:
  --configure     post-install: suricata-update, freshclam, rkhunter baseline
  --update        refresh/redownload things that already exist
  --dry-run       show what would happen, change nothing
  --list          print the full catalog and exit
  --check-urls    resolve + probe every release asset (no install)
  --health        verify installed tools and cloned rule-sets

Examples:
  ${SCRIPT_NAME}                             # interactive discipline menu
  ${SCRIPT_NAME} --category nsm              # just the NSM sensor tools
  ${SCRIPT_NAME} --profile analyst --dry-run # preview a DFIR+Detect box
  ${SCRIPT_NAME} --all --configure           # install everything + safe setup
  ${SCRIPT_NAME} --check-urls                # pre-flight release-asset check

Env:  GITHUB_TOKEN=<token>   avoids GitHub API rate limits
Install location:  ${OPT_DIR}  (+ symlinks in /usr/local/bin)
Vendor-repo tools (Sysmon/Falco/Wazuh/Auditbeat/ntopng, Zeek off Kali) are NOT
auto-installed — the official command is printed as a manual follow-up.
EOF
}

# -------------------------------------------------------------- profiles ------
apply_profile() {
    case "$1" in
        sensor)    select_category nsm ;;
        analyst)   select_category dfir; select_category detect ;;
        hardening) select_category endpoint ;;
        full)      select_category everything ;;
        *) err "Unknown profile '$1'. Available: sensor analyst hardening full"; exit 2 ;;
    esac
    info "Profile: $1"
}

# =============================================================== arg parse ======
DO_APT=0; DO_PIPX=0; DO_RELEASE=0; DO_HUNT=0; DO_DEB=0; DO_GIT=0; DO_CONFIGURE=0
ACTION="run"
if [[ $# -eq 0 ]]; then
    if [[ -t 0 && -t 1 ]]; then ACTION="menu"
    else usage; exit 0; fi
fi
_cats=(); _c=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --menu)       ACTION="menu" ;;
        --category)   shift; [[ -z "${1:-}" ]] && { err "--category needs a name (nsm,dfir,detect,endpoint,rules,configure,everything)"; exit 2; }
                      IFS=',' read -r -a _cats <<<"$1"
                      for _c in "${_cats[@]}"; do select_category "${_c}" || exit 2; done ;;
        --all)        DO_APT=1; DO_PIPX=1; DO_RELEASE=1; DO_HUNT=1; DO_DEB=1; DO_GIT=1 ;;
        --apt)        DO_APT=1 ;;
        --pipx)       DO_PIPX=1 ;;
        --release)    DO_RELEASE=1 ;;
        --hunters)    DO_HUNT=1 ;;
        --deb)        DO_DEB=1 ;;
        --git)        DO_GIT=1 ;;
        --rules)      select_category rules || exit 2 ;;
        --configure)  DO_CONFIGURE=1 ;;
        --profile)
            shift; [[ -z "${1:-}" ]] && { err "--profile requires a name (sensor|analyst|hardening|full)"; exit 2; }
            apply_profile "$1" ;;
        --update|--force) FORCE=1 ;;
        --dry-run)    DRY_RUN=1 ;;
        --list)       ACTION="list" ;;
        --check-urls) ACTION="checkurls" ;;
        --health)     ACTION="health" ;;
        -h|--help)    usage; exit 0 ;;
        *) err "Unknown argument: $1"; echo; usage; exit 2 ;;
    esac
    shift
done

# resolve an interactive menu selection into DO_* flags, then proceed as a normal run
if [[ "${ACTION}" == "menu" ]]; then run_menu; ACTION="run"; fi

# ================================================================== main ========
if [[ "${DRY_RUN}" -ne 1 && "${ACTION}" == "run" ]]; then
    if ${SUDO} mkdir -p "${LOG_DIR}" 2>/dev/null && ${SUDO} chown "${REAL_USER}":"${REAL_USER}" "${LOG_DIR}" 2>/dev/null; then
        LOG_FILE="${LOG_DIR}/$(date '+%Y%m%d-%H%M%S').log"
    else
        LOG_FILE="${OPT_DIR}/defensive-arsenal.log"
    fi
fi

printf '%s%s v1%s  %s(authorized / lab / SOC / DFIR use only)%s\n' "${C_BOLD}" "${SCRIPT_NAME}" "${C_RST}" "${C_DIM}" "${C_RST}"
info "user=${REAL_USER}  home=${REAL_HOME}  opt=${OPT_DIR}"

case "${ACTION}" in
    list)      do_list;    exit 0 ;;
    checkurls) check_urls; exit 0 ;;
    health)    do_health;  exit 0 ;;
esac

# a run with no discipline/method selected -> show usage instead of doing nothing
if (( DO_APT + DO_PIPX + DO_RELEASE + DO_HUNT + DO_DEB + DO_GIT + DO_CONFIGURE == 0 )); then
    warn "nothing selected — pick a discipline (--category ...), a --profile, --all, or run with no args for the menu."
    echo; usage; exit 2
fi

if ! have curl; then
    warn "curl missing — installing"
    [[ "${DRY_RUN}" -eq 1 ]] || { ${SUDO} apt-get update -qq && ${SUDO} apt-get install -y -qq curl; }
fi

setup_dirs
[[ ${DO_APT}       -eq 1 ]] && install_apt
[[ ${DO_PIPX}      -eq 1 ]] && install_pipx
[[ ${DO_RELEASE}   -eq 1 ]] && install_release
[[ ${DO_HUNT}      -eq 1 ]] && install_hunters
[[ ${DO_DEB}       -eq 1 ]] && install_deb
[[ ${DO_GIT}       -eq 1 ]] && install_git
vendor_notes
[[ ${DO_CONFIGURE} -eq 1 ]] && install_configure

summary
exit 0
