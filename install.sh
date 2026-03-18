#!/usr/bin/env bash
# ╔══════════════════════════════════════════════════════════╗
# ║  Fortify Installer                                      ║
# ║  curl -sL https://raw.githubusercontent.com/.../install.sh | bash  ║
# ╚══════════════════════════════════════════════════════════╝

set -euo pipefail

readonly INSTALL_DIR="/opt/fortify"
readonly BIN_LINK="/usr/local/bin/fortify"
readonly REPO_URL="https://github.com/samnet/fortify"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

msg()    { echo -e "${CYAN}[Fortify]${RESET} $*"; }
ok()     { echo -e "${GREEN}  ✓${RESET} $*"; }
warn()   { echo -e "${YELLOW}  ⚠${RESET} $*"; }
err()    { echo -e "${RED}  ✗${RESET} $*"; }

# ── Root check ──────────────────────────────────────────────
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    err "Installer must be run as root"
    echo -e "  Try: ${BOLD}sudo bash install.sh${RESET}"
    exit 1
fi

# ── Banner ──────────────────────────────────────────────────
echo ""
echo -e "${CYAN}${BOLD}"
echo "  ╔═══════════════════════════════════════════╗"
echo "  ║     ⚡ Fortify Installer                  ║"
echo "  ║     Harden everything. Trust nothing.     ║"
echo "  ║     by Sam — SamNet Technologies          ║"
echo "  ╚═══════════════════════════════════════════╝"
echo -e "${RESET}"

# ── Detect OS ───────────────────────────────────────────────
msg "Detecting system..."

OS_ID="unknown"
PKG_MANAGER=""
if [[ -f /etc/os-release ]]; then
    # Parse safely without sourcing (avoids arbitrary code execution)
    OS_ID=$(grep -m1 '^ID=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')
    OS_ID="${OS_ID:-unknown}"
fi

case "${OS_ID}" in
    ubuntu|debian|linuxmint|pop|kali)  PKG_MANAGER="apt" ;;
    centos|rhel|rocky|almalinux|fedora) PKG_MANAGER="dnf"
        command -v dnf &>/dev/null || PKG_MANAGER="yum" ;;
    alpine) PKG_MANAGER="apk" ;;
    arch|manjaro) PKG_MANAGER="pacman" ;;
esac

ok "OS: ${OS_ID} (${PKG_MANAGER:-unknown package manager})"

# ── Check bash version ──────────────────────────────────────
BASH_MAJOR="${BASH_VERSINFO[0]:-0}"
BASH_MINOR="${BASH_VERSINFO[1]:-0}"
if [[ $BASH_MAJOR -lt 4 || ( $BASH_MAJOR -eq 4 && $BASH_MINOR -lt 4 ) ]]; then
    err "Bash 4.4+ required (found ${BASH_VERSION})"
    exit 1
fi
ok "Bash ${BASH_VERSION}"

# ── Install dependencies ────────────────────────────────────
msg "Checking dependencies..."

install_pkg() {
    local cmd="$1"
    local pkg="${2:-$1}"
    if command -v "$cmd" &>/dev/null; then
        ok "${cmd} already installed"
        return
    fi
    msg "Installing ${pkg}..."
    local rc=0
    case "${PKG_MANAGER}" in
        apt)     apt-get update -qq && apt-get install -y -qq "$pkg" || rc=$? ;;
        dnf|yum) "${PKG_MANAGER}" install -y -q "$pkg" || rc=$? ;;
        apk)     apk add --quiet "$pkg" || rc=$? ;;
        pacman)  pacman -S --noconfirm --quiet "$pkg" || rc=$? ;;
        *)       err "Cannot install ${pkg}: unsupported package manager '${PKG_MANAGER}'"; return 1 ;;
    esac
    if [[ $rc -ne 0 ]]; then
        err "Failed to install ${pkg}"
        return 1
    fi
    ok "${pkg} installed"
}

# jq is strongly recommended but not strictly required
install_pkg jq jq || warn "jq not available — some Xray features will be limited"

# ── Download / Copy files ───────────────────────────────────
msg "Installing Fortify to ${INSTALL_DIR}..."

# If running from cloned repo, copy files
if [[ -n "${BASH_SOURCE[0]:-}" && "${BASH_SOURCE[0]}" != "bash" && "${BASH_SOURCE[0]}" != "/dev/stdin" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
else
    SCRIPT_DIR=""
fi

if [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/fortify.sh" ]]; then
    # Local install from repo
    msg "Installing from local source..."

    # Backup existing installation before removing
    if [[ -d "${INSTALL_DIR}" && -f "${INSTALL_DIR}/fortify.sh" ]]; then
        local_backup="${INSTALL_DIR}.backup.$(date +%s)"
        warn "Existing installation found — backing up to ${local_backup}"
        cp -a "${INSTALL_DIR}" "${local_backup}"
        ok "Backup created"
    fi

    rm -rf "${INSTALL_DIR}"
    mkdir -p "${INSTALL_DIR}" || { echo "ERROR: Failed to create ${INSTALL_DIR}"; exit 1; }

    # Copy all files
    cp -r "${SCRIPT_DIR}/fortify.sh" "${INSTALL_DIR}/"
    cp -r "${SCRIPT_DIR}/core" "${INSTALL_DIR}/"
    cp -r "${SCRIPT_DIR}/modules" "${INSTALL_DIR}/"
    cp -r "${SCRIPT_DIR}/profiles" "${INSTALL_DIR}/"
    cp -r "${SCRIPT_DIR}/data" "${INSTALL_DIR}/"

    # Copy fail2ban configs if they exist
    if [[ -d "${SCRIPT_DIR}/fail2ban" ]]; then
        cp -r "${SCRIPT_DIR}/fail2ban" "${INSTALL_DIR}/"
    fi

    ok "Files copied from local source"
else
    # Remote install — download from GitHub
    msg "Downloading from GitHub..."

    if ! command -v git &>/dev/null; then
        err "git is required for remote install"
        msg "Install git first: ${PKG_MANAGER} install git"
        exit 1
    fi

    # Backup existing installation before removing
    if [[ -d "${INSTALL_DIR}" && -f "${INSTALL_DIR}/fortify.sh" ]]; then
        remote_backup="${INSTALL_DIR}.backup.$(date +%s)"
        warn "Existing installation found — backing up to ${remote_backup}"
        cp -a "${INSTALL_DIR}" "${remote_backup}"
        ok "Backup created"
    fi

    rm -rf "${INSTALL_DIR}"
    git clone --depth 1 "${REPO_URL}.git" "${INSTALL_DIR}" 2>/dev/null || {
        err "Failed to clone repository"
        exit 1
    }

    ok "Downloaded from GitHub"
fi

# ── Set permissions ─────────────────────────────────────────
chmod +x "${INSTALL_DIR}/fortify.sh"
chmod +x "${INSTALL_DIR}/install.sh" 2>/dev/null || true
find "${INSTALL_DIR}" -name "*.sh" -exec chmod +x {} + 2>/dev/null || true

# ── Create symlink ──────────────────────────────────────────
# Check for existing non-symlink file before creating symlink
if [[ -e "${BIN_LINK}" && ! -L "${BIN_LINK}" ]]; then
    err "${BIN_LINK} already exists and is not a symlink. Refusing to overwrite."
    exit 1
fi
ln -sf "${INSTALL_DIR}/fortify.sh" "${BIN_LINK}"
ok "Created symlink: ${BIN_LINK} → ${INSTALL_DIR}/fortify.sh"

# ── Create directories ──────────────────────────────────────
mkdir -p /var/log || { echo "ERROR: Failed to create /var/log"; exit 1; }
mkdir -p -m 700 /var/lib/fortify/backups || { echo "ERROR: Failed to create backup directory"; exit 1; }
install -m 600 /dev/null /var/log/fortify.log 2>/dev/null || { touch /var/log/fortify.log; chmod 600 /var/log/fortify.log; }

ok "Log file: /var/log/fortify.log"
ok "Backups: /var/lib/fortify/backups/"

# ── Install logrotate config ─────────────────────────────
if [[ -d /etc/logrotate.d ]] && [[ -f "${INSTALL_DIR}/data/logrotate.d/fortify" ]]; then
    cp "${INSTALL_DIR}/data/logrotate.d/fortify" /etc/logrotate.d/fortify
    chmod 644 /etc/logrotate.d/fortify
    ok "Logrotate config installed"
fi

# ── Verify installation ────────────────────────────────────
msg "Verifying installation..."

if "${BIN_LINK}" --version &>/dev/null; then
    VERSION=$("${BIN_LINK}" --version)
    ok "${VERSION} installed successfully"
else
    err "Installation verification failed"
    exit 1
fi

# ── Done ────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}${BOLD}  ✓ Fortify installed successfully!${RESET}"
echo ""
echo -e "  ${BOLD}Usage:${RESET}"
echo -e "    ${CYAN}fortify${RESET}          Launch interactive TUI"
echo -e "    ${CYAN}fortify --scan${RESET}   Quick security scan"
echo -e "    ${CYAN}fortify --help${RESET}   Show all options"
echo ""
echo -e "  ${BOLD}Quick start:${RESET}"
echo -e "    ${CYAN}fortify --profile public-share${RESET}  Apply public sharing preset"
echo ""
