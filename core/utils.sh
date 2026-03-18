#!/usr/bin/env bash
# Fortify — core/utils.sh
# Colors, logging, OS detection, privilege checks, validators

# ── Strict mode ──────────────────────────────────────────────
set -euo pipefail

# ── Color & formatting ──────────────────────────────────────
if [[ -t 1 ]] && [[ "${TERM:-dumb}" != "dumb" ]] && [[ -z "${NO_COLOR:-}" ]] && [[ -z "${FORTIFY_NO_COLOR:-}" ]]; then
    readonly C_RESET='\033[0m'
    readonly C_BOLD='\033[1m'
    readonly C_DIM='\033[2m'
    readonly C_ITALIC='\033[3m'
    readonly C_UNDERLINE='\033[4m'

    readonly C_RED='\033[0;31m'
    readonly C_GREEN='\033[0;32m'
    readonly C_YELLOW='\033[0;33m'
    readonly C_BLUE='\033[0;34m'
    readonly C_MAGENTA='\033[0;35m'
    readonly C_CYAN='\033[0;36m'
    readonly C_WHITE='\033[0;37m'

    readonly C_BRED='\033[1;31m'
    readonly C_BGREEN='\033[1;32m'
    readonly C_BYELLOW='\033[1;33m'
    readonly C_BBLUE='\033[1;34m'
    readonly C_BMAGENTA='\033[1;35m'
    readonly C_BCYAN='\033[1;36m'
    readonly C_BWHITE='\033[1;37m'

    # Background colors
    readonly C_BG_RED='\033[41m'
    readonly C_BG_GREEN='\033[42m'
    readonly C_BG_YELLOW='\033[43m'
    readonly C_BG_BLUE='\033[44m'
else
    readonly C_RESET='' C_BOLD='' C_DIM='' C_ITALIC='' C_UNDERLINE=''
    readonly C_RED='' C_GREEN='' C_YELLOW='' C_BLUE='' C_MAGENTA='' C_CYAN='' C_WHITE=''
    readonly C_BRED='' C_BGREEN='' C_BYELLOW='' C_BBLUE='' C_BMAGENTA='' C_BCYAN='' C_BWHITE=''
    readonly C_BG_RED='' C_BG_GREEN='' C_BG_YELLOW='' C_BG_BLUE=''
fi

# ── Unicode symbols ─────────────────────────────────────────
readonly SYM_CHECK="✓"
readonly SYM_CROSS="✗"
readonly SYM_WARN="⚠"
readonly SYM_ARROW="→"
readonly SYM_BULLET="•"
readonly SYM_SHIELD="⚡"
readonly SYM_LOCK="🔒"
readonly SYM_FIRE="🔥"

# ── Globals ─────────────────────────────────────────────────
FORTIFY_VERSION="0.9"
FORTIFY_DIR="${FORTIFY_DIR:-/opt/fortify}"
FORTIFY_LOG="/var/log/fortify.log"
FORTIFY_BACKUP_DIR="/var/lib/fortify/backups"
FORTIFY_DRY_RUN="${FORTIFY_DRY_RUN:-0}"

# ── Tunable constants ──────────────────────────────────────
readonly FORTIFY_MAX_BACKUPS=10
readonly FORTIFY_NOTIFY_RETRIES=3
readonly FORTIFY_NOTIFY_RETRY_DELAY=2
readonly FORTIFY_CURL_TIMEOUT=10
readonly FORTIFY_GEODAT_MIN_SIZE=1000000
readonly FORTIFY_SYN_RATE="30/second"
readonly FORTIFY_SYN_BURST=50

# ── Logging ─────────────────────────────────────────────────
_log() {
    local level="$1"; shift
    local msg="$*"
    # Use bash builtin printf %(...)T to avoid forking date (bash 4.2+)
    printf '%(%Y-%m-%d %H:%M:%S)T [%s] %s\n' -1 "$level" "$msg" >> "${FORTIFY_LOG}" 2>/dev/null || true
}

log_info()  { _log "INFO"  "$@"; }
log_warn()  { _log "WARN"  "$@"; }
log_error() { _log "ERROR" "$@"; }
log_debug() { [[ "${FORTIFY_DEBUG:-0}" == "1" ]] && _log "DEBUG" "$@" || true; }

# Structured security audit log (module, action, target, detail)
log_security() {
    local action="$1" module="${2:-system}" target="${3:-}" detail="${4:-}"
    printf '%(%Y-%m-%d %H:%M:%S)T [SECURITY] module=%s action=%s target=%s detail=%s\n' \
        -1 "$module" "$action" "$target" "$detail" \
        >> "${FORTIFY_LOG}" 2>/dev/null || true
}

# ── Dry-run guard ──────────────────────────────────────────
# Returns 0 (true) if dry-run mode is active, meaning caller should skip the action.
# Usage: dry_run_guard "description of action" && return 0
dry_run_guard() {
    if [[ "${FORTIFY_DRY_RUN:-0}" == "1" ]]; then
        msg_info "[DRY-RUN] Would: $1"
        log_info "[DRY-RUN] $1"
        return 0
    fi
    return 1
}

# ── Print helpers (to terminal) ─────────────────────────────
msg()      { echo -e "${C_WHITE}${*}${C_RESET}"; }
msg_ok()   { echo -e " ${C_GREEN}${SYM_CHECK}${C_RESET} ${*}"; }
msg_warn() { echo -e " ${C_YELLOW}${SYM_WARN}${C_RESET} ${*}" >&2; }
msg_err()  { echo -e " ${C_RED}${SYM_CROSS}${C_RESET} ${*}" >&2; }
msg_info() { echo -e " ${C_CYAN}${SYM_ARROW}${C_RESET} ${*}"; }

# Bold section header
msg_header() {
    echo ""
    echo -e "${C_BOLD}${C_CYAN}  ${*}${C_RESET}"
    local _hdr_line="" _i
    for (( _i=0; _i<${#*}; _i++ )); do _hdr_line+="─"; done
    echo -e "${C_DIM}  ${_hdr_line}${C_RESET}"
}

# ── OS Detection ────────────────────────────────────────────
detect_os() {
    OS_ID="unknown"
    OS_VERSION=""
    OS_FAMILY="unknown"
    INIT_SYSTEM="unknown"
    PKG_MANAGER="unknown"

    if [[ -f /etc/os-release ]]; then
        # Parse key=value safely without sourcing (avoids arbitrary code execution)
        OS_ID=$(grep -m1 '^ID=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')
        OS_ID="${OS_ID:-unknown}"
        OS_VERSION=$(grep -m1 '^VERSION_ID=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')
    elif [[ -f /etc/redhat-release ]]; then
        OS_ID="centos"
        OS_VERSION=$(grep -oE '[0-9]+' /etc/redhat-release | head -1)
    fi

    # Determine family
    case "${OS_ID}" in
        ubuntu|debian|linuxmint|pop|kali)
            OS_FAMILY="debian"
            PKG_MANAGER="apt"
            ;;
        centos|rhel|rocky|almalinux|fedora|ol)
            OS_FAMILY="rhel"
            if command -v dnf &>/dev/null; then
                PKG_MANAGER="dnf"
            else
                PKG_MANAGER="yum"
            fi
            ;;
        alpine)
            OS_FAMILY="alpine"
            PKG_MANAGER="apk"
            ;;
        arch|manjaro)
            OS_FAMILY="arch"
            PKG_MANAGER="pacman"
            ;;
    esac

    # Detect init system (most specific first)
    if command -v systemctl &>/dev/null && [[ -d /run/systemd/system ]]; then
        INIT_SYSTEM="systemd"
    elif command -v rc-service &>/dev/null && [[ -d /etc/runlevels ]]; then
        INIT_SYSTEM="openrc"
    elif [[ -d /etc/init.d ]] && [[ ! -d /run/systemd/system ]]; then
        INIT_SYSTEM="sysvinit"
    fi

    export OS_ID OS_VERSION OS_FAMILY INIT_SYSTEM PKG_MANAGER
}

# ── Privilege check ─────────────────────────────────────────
require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        msg_err "Fortify must be run as root."
        msg_info "Try: ${C_BOLD}sudo fortify${C_RESET}"
        exit 1
    fi
}

# ── Dependency check ────────────────────────────────────────
check_bash_version() {
    local major="${BASH_VERSINFO[0]:-0}"
    local minor="${BASH_VERSINFO[1]:-0}"
    if [[ $major -lt 4 || ( $major -eq 4 && $minor -lt 4 ) ]]; then
        msg_err "Bash 4.4+ required (found ${BASH_VERSION})."
        exit 1
    fi
}

# Check if a command exists
has_cmd() {
    command -v "$1" &>/dev/null
}

# ── Portable tool wrappers (fallbacks for minimal systems) ──

# Human-readable byte sizes (no numfmt dependency)
_human_bytes() {
    local bytes="$1"
    if has_cmd numfmt; then
        numfmt --to=iec "$bytes" 2>/dev/null && return
    fi
    # Pure bash fallback
    if (( bytes >= 1073741824 )); then
        printf '%d.%dG' $((bytes/1073741824)) $(((bytes%1073741824)*10/1073741824))
    elif (( bytes >= 1048576 )); then
        printf '%d.%dM' $((bytes/1048576)) $(((bytes%1048576)*10/1048576))
    elif (( bytes >= 1024 )); then
        printf '%d.%dK' $((bytes/1024)) $(((bytes%1024)*10/1024))
    else
        printf '%d B' "$bytes"
    fi
}

# Portable pgrep -x (exact process name match)
_pgrep_x() {
    local name="$1"
    if has_cmd pgrep; then
        pgrep -x "$name" 2>/dev/null
    else
        ps -eo pid,comm 2>/dev/null | awk -v n="$name" '$2 == n {print $1}'
    fi
}

# Portable pgrep -f (pattern match on full command line)
_pgrep_f() {
    local pattern="$1"
    if has_cmd pgrep; then
        pgrep -f "$pattern" 2>/dev/null
    else
        ps -eo pid,args 2>/dev/null | awk -v p="$pattern" '$0 ~ p && !/awk/ {print $1}'
    fi
}

# Portable sed -i (works on GNU sed, BusyBox sed, and BSD sed)
_sed_inplace() {
    if sed --version 2>/dev/null | grep -q 'GNU'; then
        sed -i "$@"
    else
        # BusyBox/BSD: write to temp then move
        local file="${@: -1}"
        local args=("${@:1:$#-1}")
        sed "${args[@]}" "$file" > "${file}.fortify.tmp" && mv "${file}.fortify.tmp" "$file"
    fi
}

# ── Atomic sysctl.conf helper ──────────────────────────────
# Usage: _sysctl_persist "net.ipv4.tcp_syncookies" "1"
# Applies immediately via sysctl -w AND persists to /etc/sysctl.conf atomically
_sysctl_persist() {
    local key="$1" value="$2"
    local sysctl_file="/etc/sysctl.conf"
    local escaped_key="${key//./\\.}"

    # Apply immediately
    sysctl -w "${key}=${value}" &>/dev/null || log_warn "sysctl -w ${key}=${value} failed"

    # Persist atomically: read file, update/append key, write via temp+mv
    local tmpfile
    tmpfile=$(mktemp "${sysctl_file}.fortify.XXXXXX") || { log_error "Failed to create sysctl temp file"; return 1; }

    if [[ -f "$sysctl_file" ]]; then
        if grep -q "^[[:space:]]*${escaped_key}[[:space:]]*=" "$sysctl_file" 2>/dev/null; then
            # Key exists — replace it
            sed "s/^[[:space:]]*${escaped_key}[[:space:]]*=.*/${key} = ${value}/" "$sysctl_file" > "$tmpfile"
        else
            # Key absent — append
            { cat "$sysctl_file"; printf '\n%s = %s\n' "$key" "$value"; } > "$tmpfile"
        fi
    else
        printf '%s = %s\n' "$key" "$value" > "$tmpfile"
    fi

    chmod 644 "$tmpfile" 2>/dev/null
    mv "$tmpfile" "$sysctl_file" || { log_error "Failed to update ${sysctl_file}"; rm -f "$tmpfile"; return 1; }
}

# Install a package if missing
ensure_pkg() {
    local cmd="$1"
    local pkg="${2:-$1}"
    if has_cmd "$cmd"; then
        return 0
    fi
    msg_info "Installing ${pkg}..."
    case "${PKG_MANAGER}" in
        apt)     apt-get update -qq && apt-get install -y -qq "$pkg" ;;
        dnf|yum) "${PKG_MANAGER}" install -y -q "$pkg" ;;
        apk)     apk add --quiet "$pkg" ;;
        pacman)  pacman -S --noconfirm --quiet "$pkg" ;;
        *)       msg_err "Cannot install ${pkg}: unknown package manager"; return 1 ;;
    esac
}

# ── Service helpers ─────────────────────────────────────────
service_is_active() {
    local svc="$1"
    case "${INIT_SYSTEM}" in
        systemd)  systemctl is-active --quiet "$svc" 2>/dev/null ;;
        openrc)   rc-service "$svc" status &>/dev/null ;;
        *)        [[ -f "/var/run/${svc}.pid" ]] ;;
    esac
}

service_restart() {
    local svc="$1"
    dry_run_guard "restart service ${svc}" && return 0
    log_info "Restarting service: ${svc}"
    log_security "service_restart" "system" "$svc"
    case "${INIT_SYSTEM}" in
        systemd)  systemctl restart "$svc" ;;
        openrc)   rc-service "$svc" restart ;;
        *)        "/etc/init.d/${svc}" restart ;;
    esac
}

service_stop() {
    local svc="$1"
    log_info "Stopping service: ${svc}"
    case "${INIT_SYSTEM}" in
        systemd)  systemctl stop "$svc" ;;
        openrc)   rc-service "$svc" stop ;;
        *)        "/etc/init.d/${svc}" stop ;;
    esac
}

# ── Terminal helpers ────────────────────────────────────────
get_term_width() {
    # Use cached TUI dimensions if available (avoids tput fork)
    if [[ "${_TUI_COLS:-0}" -gt 0 ]]; then
        echo "$_TUI_COLS"
    else
        tput cols 2>/dev/null || echo 80
    fi
}

get_term_height() {
    local height
    height=$(tput lines 2>/dev/null || echo 24)
    echo "$height"
}

# ── Validation helpers ──────────────────────────────────────
is_valid_port() {
    local port="${1:-}"
    [[ -n "$port" ]] || return 1
    [[ "$port" =~ ^[0-9]+$ ]] && [[ $port -ge 1 && $port -le 65535 ]]
}

is_valid_ip() {
    local ip="${1:-}"
    [[ -n "$ip" ]] || return 1
    # IPv6 validation (contains colon)
    if [[ "$ip" == *:* ]]; then
        # Basic IPv6 format: hex groups separated by colons, allow :: shorthand
        [[ "$ip" =~ ^[0-9a-fA-F:]+$ ]] || return 1
        # Must have at least one colon, no more than 7 colon groups
        local colons="${ip//[^:]}"
        [[ ${#colons} -ge 1 && ${#colons} -le 7 ]] || return 1
        return 0
    fi
    # IPv4 validation
    [[ "$ip" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || return 1
    # Validate each octet is 0-255
    local IFS='.'
    local -a octets=($ip)
    local o
    for o in "${octets[@]}"; do
        [[ "$o" =~ ^0[0-9] ]] && return 1  # reject leading zeros (octal ambiguity)
        [[ $o -le 255 ]] || return 1
    done
    return 0
}

is_valid_cidr() {
    local cidr="${1:-}"
    [[ -n "$cidr" ]] || return 1
    # IPv6 CIDR (e.g., 2001:db8::/32)
    if [[ "$cidr" == *:* ]]; then
        [[ "$cidr" =~ ^([0-9a-fA-F:]+)/([0-9]{1,3})$ ]] || return 1
        local ip="${BASH_REMATCH[1]}"
        local prefix="${BASH_REMATCH[2]}"
        is_valid_ip "$ip" || return 1
        [[ $prefix -le 128 ]] || return 1
        return 0
    fi
    # IPv4 CIDR
    [[ "$cidr" =~ ^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})/([0-9]{1,2})$ ]] || return 1
    local ip="${BASH_REMATCH[1]}"
    local prefix="${BASH_REMATCH[2]}"
    is_valid_ip "$ip" || return 1
    [[ $prefix -le 32 ]] || return 1
    return 0
}

is_valid_country_code() {
    local code="${1:-}"
    [[ -n "$code" ]] || return 1
    [[ "$code" =~ ^[a-zA-Z]{2}$ ]]
}

# ── Portable sed helpers ───────────────────────────────────
# Replace only the first matching line in a file (portable: works on BusyBox/Alpine)
# GNU sed supports `0,/pattern/s/.../.../' but BusyBox sed does not.
# Usage: sed_first_replace "pattern" "replacement" "file"
sed_first_replace() {
    local pattern="$1" replacement="$2" file="$3"
    if sed --version 2>/dev/null | { grep -q 'GNU' || false; }; then
        # GNU sed: use 0,/pattern/ for first-occurrence
        sed -i "0,/${pattern}/s|${pattern}|${replacement}|" "$file"
    else
        # Portable: awk-based first-occurrence replace
        awk -v p="$pattern" -v r="$replacement" '
            !done && $0 ~ p { sub(p, r); done=1 }
            { print }
        ' "$file" > "${file}.fortify.tmp" && mv "${file}.fortify.tmp" "$file"
    fi
}

# Portable timeout wrapper (uses timeout if available, else background+kill)
run_with_timeout() {
    local secs="$1"; shift
    if has_cmd timeout; then
        timeout "$secs" "$@"
    else
        "$@" &
        local pid=$!
        ( sleep "$secs" && kill "$pid" 2>/dev/null ) &
        local watcher=$!
        wait "$pid" 2>/dev/null
        local rc=$?
        kill "$watcher" 2>/dev/null
        wait "$watcher" 2>/dev/null
        return $rc
    fi
}

# ── Network helpers (ss with netstat fallback) ─────────────
# List listening TCP sockets (portable: ss → netstat fallback)
# Output format: one line per listener, ss-compatible output
list_listen_tcp() {
    if has_cmd ss; then
        ss -tlnp 2>/dev/null
    elif has_cmd netstat; then
        netstat -tlnp 2>/dev/null
    else
        log_warn "Neither ss nor netstat available — cannot list listening sockets"
        return 1
    fi
}

# List listening UDP sockets
list_listen_udp() {
    if has_cmd ss; then
        ss -ulnp 2>/dev/null
    elif has_cmd netstat; then
        netstat -ulnp 2>/dev/null
    else
        log_warn "Neither ss nor netstat available"
        return 1
    fi
}

# Count listening TCP ports
count_listen_tcp() {
    { list_listen_tcp 2>/dev/null || true; } | { grep -c 'LISTEN' || echo "0"; }
}

# ── Profile INI parsing helper ─────────────────────────────
# Extract a value from an INI section string. Returns empty string if key not found.
# Usage: val=$(_profile_val "$section" "key_name")
# Zero-fork: pure bash string matching (no grep/cut/tr)
_profile_val() {
    local section="$1" key="$2" line
    while IFS= read -r line; do
        if [[ "$line" == "${key}="* ]]; then
            local val="${line#*=}"
            # Trim whitespace (no tr fork)
            val="${val#"${val%%[! ]*}"}"
            val="${val%"${val##*[! ]}"}"
            printf '%s' "$val"
            return
        fi
    done <<< "$section"
}

# Same but preserves spaces in value (for comma-separated lists, etc.)
_profile_val_raw() {
    local section="$1" key="$2" line
    while IFS= read -r line; do
        if [[ "$line" == "${key}="* ]]; then
            printf '%s' "${line#*=}"
            return
        fi
    done <<< "$section"
}

# Portable ISO 8601 timestamp (works on GNU, busybox, and BSD date)
_iso_timestamp() {
    date '+%Y-%m-%dT%H:%M:%S%z' 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S' 2>/dev/null
}

# ── JSON helpers (minimal, no jq required) ──────────────────
# Extract a simple string value from JSON (flat, no nesting)
# For complex JSON manipulation, we'll check for jq
json_has_jq() {
    has_cmd jq
}

json_get() {
    local file="$1"
    local key="$2"
    if json_has_jq; then
        jq -r --arg k "$key" '.[$k] // empty' "$file" 2>/dev/null
    else
        # Fallback: simple grep+sed extraction (limited to flat keys)
        grep -F "\"${key}\"" "$file" 2>/dev/null | sed -n '1s/.*"'"${key}"'"[[:space:]]*:[[:space:]]*"\{0,1\}\([^",}]*\).*/\1/p'
    fi
}

# ── File helpers ────────────────────────────────────────────
# Safely write to a file (atomic via temp + mv)
safe_write() {
    local target="$1"
    local content="$2"
    dry_run_guard "write ${target}" && return 0

    local tmpfile
    tmpfile=$(mktemp "${target}.fortify.XXXXXX")

    if ! printf '%s\n' "$content" > "$tmpfile"; then
        log_error "Failed to write temp file for ${target}"
        rm -f "$tmpfile"
        return 1
    fi

    # Verify non-empty write if content was non-empty (disk-full protection)
    if [[ ! -s "$tmpfile" ]] && [[ -n "$content" ]]; then
        log_error "Temp file is empty after write — possible disk-full: ${target}"
        rm -f "$tmpfile"
        return 1
    fi

    # Preserve original file permissions and ownership (portable: GNU fallback to stat)
    if [[ -f "$target" ]]; then
        if ! chmod --reference="$target" "$tmpfile" 2>/dev/null; then
            local _perms
            _perms=$(stat -c '%a' "$target" 2>/dev/null || stat -f '%Lp' "$target" 2>/dev/null)
            [[ -n "${_perms:-}" ]] && chmod "$_perms" "$tmpfile" 2>/dev/null || true
        fi
        if ! chown --reference="$target" "$tmpfile" 2>/dev/null; then
            local _owner _group
            _owner=$(stat -c '%U' "$target" 2>/dev/null || stat -f '%Su' "$target" 2>/dev/null)
            _group=$(stat -c '%G' "$target" 2>/dev/null || stat -f '%Sg' "$target" 2>/dev/null)
            [[ -n "${_owner:-}" && -n "${_group:-}" ]] && chown "${_owner}:${_group}" "$tmpfile" 2>/dev/null || true
        fi
    fi

    sync "$tmpfile" 2>/dev/null || true

    if ! mv "$tmpfile" "$target"; then
        log_error "Failed to move temp file to ${target}"
        rm -f "$tmpfile"
        return 1
    fi

    log_info "Wrote ${target}"
}

# ── Confirmation prompt ─────────────────────────────────────
confirm() {
    local prompt="${1:-Continue?}"
    local default="${2:-n}"
    local yn_hint
    if [[ "$default" == "y" ]]; then
        yn_hint="[Y/n]"
    else
        yn_hint="[y/N]"
    fi
    echo -ne " ${C_YELLOW}${prompt} ${yn_hint}${C_RESET} "
    read -r answer || true
    answer="${answer:-$default}"
    [[ "${answer,,}" == "y" ]]
}

# ── Init ────────────────────────────────────────────────────
utils_init() {
    # Create required directories
    mkdir -p "$(dirname "$FORTIFY_LOG")" 2>/dev/null || true
    mkdir -p "${FORTIFY_BACKUP_DIR}" 2>/dev/null || true
    touch "${FORTIFY_LOG}" 2>/dev/null || true
    chmod 600 "${FORTIFY_LOG}" 2>/dev/null || true

    # Enforce FORTIFY_DIR ownership/permissions (prevent module injection)
    if [[ -d "${FORTIFY_DIR}" ]]; then
        chmod 755 "${FORTIFY_DIR}" 2>/dev/null || true
        chmod 755 "${FORTIFY_DIR}/core" 2>/dev/null || true
        chmod 755 "${FORTIFY_DIR}/modules" 2>/dev/null || true
        # Module files should not be world-writable
        find "${FORTIFY_DIR}" -name "*.sh" -perm /o+w -exec chmod o-w {} \; 2>/dev/null || true
    fi

    detect_os
    check_bash_version
    log_info "Fortify ${FORTIFY_VERSION} starting on ${OS_ID} ${OS_VERSION} (${INIT_SYSTEM})"
}
