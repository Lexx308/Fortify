#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/ssh.sh
# SSH hardening + fail2ban integration

readonly SSH_CONFIG="/etc/ssh/sshd_config"
readonly SSH_CONFIG_DIR="/etc/ssh/sshd_config.d"

# ── Metadata ────────────────────────────────────────────────

ssh_name() { echo "SSH"; }
ssh_describe() { echo "SSH hardening, fail2ban, key-only auth"; }

# ── Detection ───────────────────────────────────────────────

ssh_detect() {
    # SSH is virtually always present
    [[ -f "$SSH_CONFIG" ]] || return 1
    _pgrep_x sshd &>/dev/null || service_is_active sshd || service_is_active ssh
}

ssh_info() {
    local port
    port=$(_ssh_get_port)
    local auth
    auth=$(_ssh_get_password_auth)
    local root
    root=$(_ssh_get_root_login)

    local info="SSH"
    [[ "$port" != "22" ]] && info+=" :${port}" || info+=" :22 ${C_YELLOW}(default!)${C_RESET}"
    [[ "$auth" == "no" ]] && info+=" key-only" || info+=" ${C_YELLOW}password-auth${C_RESET}"
    echo "$info"
}

# ── Scoring ─────────────────────────────────────────────────

ssh_score() {
    local score=100

    # Port still default?
    [[ "$(_ssh_get_port)" == "22" ]] && score=$((score - 10))

    # Password auth enabled?
    [[ "$(_ssh_get_password_auth)" != "no" ]] && score=$((score - 25))

    # Root login allowed?
    local root_login
    root_login=$(_ssh_get_root_login)
    [[ "$root_login" != "no" && "$root_login" != "prohibit-password" ]] && score=$((score - 20))

    # MaxAuthTries > 4? (4 is minimum safe value for multi-key SSH)
    local max_auth
    max_auth=$(_ssh_get_value "MaxAuthTries" "6")
    [[ "$max_auth" =~ ^[0-9]+$ ]] || max_auth=6
    [[ $max_auth -gt 4 ]] && score=$((score - 10))

    # No fail2ban?
    if ! _ssh_has_fail2ban; then
        score=$((score - 15))
    fi

    # No authorized keys for any user?
    if [[ ! -f /root/.ssh/authorized_keys ]] || [[ ! -s /root/.ssh/authorized_keys ]]; then
        score=$((score - 10))
    fi

    # X11 forwarding enabled?
    [[ "$(_ssh_get_value "X11Forwarding" "no")" == "yes" ]] && score=$((score - 5))

    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

ssh_findings() {
    [[ "$(_ssh_get_port)" == "22" ]] && \
        echo "WARN:SSH using default port 22 (easy target for scanners)"

    [[ "$(_ssh_get_password_auth)" != "no" ]] && \
        echo "CRITICAL:SSH password authentication enabled (brute-force risk)"

    local root_login
    root_login=$(_ssh_get_root_login)
    [[ "$root_login" != "no" && "$root_login" != "prohibit-password" ]] && \
        echo "WARN:SSH root login permitted"

    if ! _ssh_has_fail2ban; then
        echo "WARN:fail2ban not installed (no brute-force protection)"
    else
        echo "OK:fail2ban is active"
    fi

    [[ "$(_ssh_get_password_auth)" == "no" ]] && \
        echo "OK:SSH using key-only authentication"
    return 0
}

# ── Menu ────────────────────────────────────────────────────

ssh_menu() {
    set +e
    while true; do
        local opts=(
            "Disable password authentication (key-only)"
            "Change SSH port"
            "Disable root login"
            "Set MaxAuthTries to 3"
            "Disable X11 forwarding"
            "Install & configure fail2ban"
            "Set idle timeout (5 min)"
            "Harden ciphers & key exchange"
            "View current SSH config"
            "Apply all recommended"
            "Back"
        )
        local descs=(
            "$(_ssh_status_tag "$(_ssh_get_password_auth)" "no" "disabled" "enabled")"
            "Current: $(_ssh_get_port)"
            "$(_ssh_status_tag "$(_ssh_get_root_login)" "no" "disabled" "enabled")"
            "Current: $(_ssh_get_value MaxAuthTries 6)"
            "$(_ssh_status_tag "$(_ssh_get_value X11Forwarding yes)" "no" "disabled" "enabled")"
            "$(_ssh_fail2ban_status)"
            "ClientAliveInterval + ClientAliveCountMax"
            "Remove weak algorithms"
            ""
            "Apply all settings above"
            ""
        )

        if tui_menu "SSH Hardening" opts descs; then
            case $MENU_RESULT in
                0) _ssh_disable_password_auth ;;
                1) _ssh_change_port ;;
                2) _ssh_disable_root_login ;;
                3) _ssh_set_max_auth_tries ;;
                4) _ssh_disable_x11 ;;
                5) _ssh_setup_fail2ban ;;
                6) _ssh_set_idle_timeout ;;
                7) _ssh_harden_ciphers ;;
                8) _ssh_view_config ;;
                9) _ssh_apply_all ;;
                10) return ;;
            esac
        else
            return
        fi
    done
}

# ── Backup paths ────────────────────────────────────────────

ssh_backup_paths() {
    echo "$SSH_CONFIG"
    [[ -f /etc/fail2ban/jail.local ]] && echo "/etc/fail2ban/jail.local"
}

# ── Profile support ─────────────────────────────────────────

ssh_apply_profile() {
    local profile_file="$1"
    local section
    section=$(sed -n '/^\[ssh\]/,/^\[/p' "$profile_file" 2>/dev/null)
    [[ -z "$section" ]] && return

    local key_only root_login max_auth fail2ban
    key_only=$(_profile_val "$section" "key_only")
    root_login=$(_profile_val "$section" "root_login")
    max_auth=$(_profile_val "$section" "max_auth_tries")
    fail2ban=$(_profile_val "$section" "fail2ban")

    backup_before_change "ssh" "$SSH_CONFIG" || log_warn "SSH: backup failed, continuing with profile apply"

    # Safety: if disabling password auth, verify at least one SSH key is authorized
    if [[ "$key_only" == "yes" ]]; then
        if [[ -f ~/.ssh/authorized_keys ]] && grep -q . ~/.ssh/authorized_keys 2>/dev/null; then
            _ssh_set_value "PasswordAuthentication" "no"
            _ssh_set_value "ChallengeResponseAuthentication" "no"
        else
            log_warn "SSH: skipping key-only mode — no authorized_keys found (would lock you out)"
            msg_warn "Skipping key-only: no SSH keys found in ~/.ssh/authorized_keys"
        fi
    fi

    # Handle root_login: no, prohibit-password, yes
    case "$root_login" in
        no) _ssh_set_value "PermitRootLogin" "no" ;;
        prohibit-password) _ssh_set_value "PermitRootLogin" "prohibit-password" ;;
    esac

    # Enforce minimum MaxAuthTries of 4 to avoid lockout with multiple keys
    if [[ -n "$max_auth" && "$max_auth" =~ ^[0-9]+$ ]]; then
        [[ "$max_auth" -lt 4 ]] && max_auth=4
        _ssh_set_value "MaxAuthTries" "$max_auth"
    fi

    [[ "$fail2ban" == "yes" ]] && _ssh_setup_fail2ban_silent

    _ssh_reload
}

# ── Internal helpers ────────────────────────────────────────

_ssh_get_value() {
    local key="$1"
    local default="${2:-}"
    local value
    # Check config.d first, then main config
    if [[ -d "$SSH_CONFIG_DIR" ]]; then
        value=$(grep -rh -E "^${key}([[:space:]]|$)" "$SSH_CONFIG_DIR" 2>/dev/null | awk 'NR==1 {print $2; exit}')
    fi
    [[ -z "$value" ]] && value=$(awk -v k="$key" '$0 ~ "^[[:space:]]*"k"([[:space:]]|$)" {v=$2} END {print v}' "$SSH_CONFIG" 2>/dev/null)
    echo "${value:-$default}"
}

_ssh_set_value() {
    local key="$1"
    local value="$2"
    # Escape sed special chars in value (| is our delimiter, & and \ are special)
    local escaped_value
    escaped_value=$(printf '%s' "$value" | sed 's/[&\|\\]/\\&/g')

    # Match key followed by whitespace or end-of-line (avoid prefix-matching e.g. Port vs PortForwarding)
    if grep -qE "^[[:space:]]*#?[[:space:]]*${key}([[:space:]]|$)" "$SSH_CONFIG" 2>/dev/null; then
        sed_first_replace "^[[:space:]]*#*[[:space:]]*${key}[[:space:]].*" "${key} ${escaped_value}" "$SSH_CONFIG"
        sed_first_replace "^[[:space:]]*#*[[:space:]]*${key}$" "${key} ${escaped_value}" "$SSH_CONFIG"
    else
        echo "${key} ${value}" >> "$SSH_CONFIG" || {
            log_error "SSH: failed to append ${key} to ${SSH_CONFIG}"
            return 1
        }
    fi
    log_info "SSH: set ${key} = ${value}"
}

_ssh_get_port() {
    _ssh_get_value "Port" "22"
}

_ssh_get_password_auth() {
    _ssh_get_value "PasswordAuthentication" "yes"
}

_ssh_get_root_login() {
    _ssh_get_value "PermitRootLogin" "yes"
}

_ssh_has_fail2ban() {
    has_cmd fail2ban-client && service_is_active fail2ban 2>/dev/null
}

_ssh_fail2ban_status() {
    if _ssh_has_fail2ban; then
        echo "${C_GREEN}active${C_RESET}"
    elif has_cmd fail2ban-client; then
        echo "${C_YELLOW}installed but not running${C_RESET}"
    else
        echo "${C_RED}not installed${C_RESET}"
    fi
}

_ssh_status_tag() {
    local current="$1" good_val="$2" good_label="$3" bad_label="$4"
    if [[ "$current" == "$good_val" ]]; then
        echo "${C_GREEN}${good_label}${C_RESET}"
    else
        echo "${C_YELLOW}${bad_label}${C_RESET}"
    fi
}

_ssh_reload() {
    # Test config before reloading
    if sshd -t 2>/dev/null; then
        if service_restart sshd 2>/dev/null || service_restart ssh 2>/dev/null; then
            msg_ok "SSH service reloaded"
            return 0
        else
            msg_warn "SSH config valid but service restart failed"
            return 1
        fi
    else
        msg_err "SSH config test failed! Not reloading."
        msg_warn "Fix the config manually or restore from backup"
        return 1
    fi
}

_ssh_disable_password_auth() {
    # Safety check: ensure authorized_keys exists
    if [[ ! -f /root/.ssh/authorized_keys ]] || [[ ! -s /root/.ssh/authorized_keys ]]; then
        tui_alert "warn" "No SSH keys found!" \
            "No authorized_keys found for root. Disabling password auth\n   could lock you out! Add an SSH key first."

        if ! tui_confirm "Continue anyway? (DANGEROUS)"; then
            return
        fi
    fi

    backup_before_change "ssh" "$SSH_CONFIG"
    _ssh_set_value "PasswordAuthentication" "no"
    _ssh_set_value "ChallengeResponseAuthentication" "no"
    _ssh_set_value "UsePAM" "yes"
    if _ssh_reload; then
        msg_ok "Password authentication disabled"
    fi
    tui_pause
}

_ssh_change_port() {
    local current
    current=$(_ssh_get_port)
    local new_port
    new_port=$(tui_prompt "New SSH port" "$current")

    if ! is_valid_port "$new_port"; then
        msg_err "Invalid port number"
        tui_pause
        return
    fi

    if [[ $new_port -eq $current ]]; then
        msg_info "Port unchanged"
        tui_pause
        return
    fi

    backup_before_change "ssh" "$SSH_CONFIG"
    _ssh_set_value "Port" "$new_port"

    # Remove old safety rules, add new for correct port
    fw_remove_by_comment "fortify-ssh-safety" &>/dev/null || true
    fw_remove_by_comment "fortify-ssh" &>/dev/null || true

    # Re-add safety rule for new port (this is the lockout-prevention rule)
    case "${FW_BACKEND}" in
        nft)
            nft insert rule inet fortify input tcp dport "$new_port" accept \
                comment "\"fortify-ssh-safety\"" 2>/dev/null || true
            ;;
        iptables)
            _ipt_dual -I "${FORTIFY_CHAIN}_IN" 1 -p tcp --dport "$new_port" -j ACCEPT \
                -m comment --comment "fortify-ssh-safety" 2>/dev/null || true
            ;;
    esac
    fw_save &>/dev/null || true
    msg_info "Firewall updated: port ${new_port} always allowed (lockout prevention)"

    if _ssh_reload; then
        msg_ok "SSH port changed to ${new_port}"
    fi
    msg_warn "Make sure you can connect on port ${new_port} before closing this session!"
    tui_pause
}

_ssh_disable_root_login() {
    backup_before_change "ssh" "$SSH_CONFIG"
    # Safety: check if SSH keys exist for any user before fully disabling root login
    if [[ -f /root/.ssh/authorized_keys ]] && [[ -s /root/.ssh/authorized_keys ]]; then
        _ssh_set_value "PermitRootLogin" "no"
        if _ssh_reload; then
            msg_ok "Root login disabled"
        fi
    else
        _ssh_set_value "PermitRootLogin" "prohibit-password"
        if _ssh_reload; then
            msg_ok "Root login set to prohibit-password (no SSH keys found — full disable unsafe)"
        fi
        msg_warn "Add SSH keys first, then disable root login completely"
    fi
    tui_pause
}

_ssh_set_max_auth_tries() {
    backup_before_change "ssh" "$SSH_CONFIG"
    _ssh_set_value "MaxAuthTries" "4"
    if _ssh_reload; then
        msg_ok "MaxAuthTries set to 4 (minimum safe value for multi-key SSH)"
    fi
    tui_pause
}

_ssh_disable_x11() {
    backup_before_change "ssh" "$SSH_CONFIG"
    _ssh_set_value "X11Forwarding" "no"
    if _ssh_reload; then
        msg_ok "X11 forwarding disabled"
    fi
    tui_pause
}

_ssh_set_idle_timeout() {
    backup_before_change "ssh" "$SSH_CONFIG"
    _ssh_set_value "ClientAliveInterval" "300"
    _ssh_set_value "ClientAliveCountMax" "2"
    if _ssh_reload; then
        msg_ok "Idle timeout set to 5 minutes (2 missed keepalives)"
    fi
    tui_pause
}

_ssh_harden_ciphers() {
    backup_before_change "ssh" "$SSH_CONFIG"

    _ssh_set_value "KexAlgorithms" "curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512"
    _ssh_set_value "Ciphers" "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com"
    _ssh_set_value "MACs" "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com"
    _ssh_set_value "HostKeyAlgorithms" "ssh-ed25519,rsa-sha2-512,rsa-sha2-256"

    if _ssh_reload; then
        msg_ok "Ciphers, MACs, and key exchange algorithms hardened"
    fi
    tui_pause
}

_ssh_view_config() {
    msg_header "Current SSH Configuration"
    grep -vE '^\s*#|^\s*$' "$SSH_CONFIG" 2>/dev/null | sort | sed 's/^/  /'
    tui_pause
}

_ssh_setup_fail2ban() {
    if ! has_cmd fail2ban-client; then
        msg_info "Installing fail2ban..."
        ensure_pkg fail2ban fail2ban
    fi

    if _ssh_setup_fail2ban_silent; then
        msg_ok "fail2ban configured and started"
    else
        msg_warn "fail2ban configured but may not have started correctly"
    fi
    tui_pause
}

_ssh_setup_fail2ban_silent() {
    # Create jail config
    local jail_file="/etc/fail2ban/jail.d/fortify-ssh.conf"
    local ssh_port
    ssh_port=$(_ssh_get_port)

    if ! mkdir -p /etc/fail2ban/jail.d 2>/dev/null; then
        log_error "Failed to create /etc/fail2ban/jail.d"
        msg_err "Cannot create fail2ban config directory"
        return 1
    fi

    if ! cat > "$jail_file" <<EOF
# Managed by Fortify
[sshd]
enabled  = true
port     = ${ssh_port}
filter   = sshd
logpath  = /var/log/auth.log
maxretry = 3
bantime  = 3600
findtime = 600

EOF
    then
        log_error "Failed to write fail2ban config: ${jail_file}"
        msg_err "Cannot write fail2ban configuration"
        return 1
    fi

    # Only add sshd-ddos jail if the filter exists (removed in fail2ban >= 0.10)
    if [[ -f /etc/fail2ban/filter.d/sshd-ddos.conf ]]; then
        cat >> "$jail_file" <<EOF

[sshd-ddos]
enabled  = true
port     = ${ssh_port}
filter   = sshd-ddos
logpath  = /var/log/auth.log
maxretry = 5
bantime  = 7200
findtime = 300
EOF
    else
        # fail2ban >= 0.10: use aggressive mode in main sshd filter
        _sed_inplace 's/filter   = sshd/filter   = sshd[mode=aggressive]/' "$jail_file" 2>/dev/null || true
    fi

    # Re-open the heredoc delimiter for the rest of the function
    true

    # Handle different log paths
    if [[ -f /var/log/secure ]] && [[ ! -f /var/log/auth.log ]]; then
        _sed_inplace 's|/var/log/auth.log|/var/log/secure|g' "$jail_file"
    fi

    # Enable and start
    case "${INIT_SYSTEM}" in
        systemd)
            systemctl enable fail2ban 2>/dev/null
            systemctl restart fail2ban 2>/dev/null
            ;;
        openrc)
            rc-update add fail2ban 2>/dev/null
            rc-service fail2ban restart 2>/dev/null
            ;;
    esac

    log_info "fail2ban configured for SSH on port ${ssh_port}"
}

_ssh_apply_all() {
    if ! tui_confirm "Apply all recommended SSH hardening settings?"; then
        return
    fi

    backup_before_change "ssh" "$SSH_CONFIG"

    msg_info "Disabling password auth..."
    # Only if keys exist
    if [[ -f /root/.ssh/authorized_keys ]] && [[ -s /root/.ssh/authorized_keys ]]; then
        _ssh_set_value "PasswordAuthentication" "no"
        _ssh_set_value "ChallengeResponseAuthentication" "no"
    else
        msg_warn "Skipping password auth disable (no SSH keys found)"
    fi

    msg_info "Disabling root login..."
    if [[ -f /root/.ssh/authorized_keys ]] && [[ -s /root/.ssh/authorized_keys ]]; then
        _ssh_set_value "PermitRootLogin" "no"
    else
        _ssh_set_value "PermitRootLogin" "prohibit-password"
        msg_warn "Root login set to prohibit-password (no SSH keys found — full disable unsafe)"
    fi

    msg_info "Setting MaxAuthTries..."
    _ssh_set_value "MaxAuthTries" "4"

    msg_info "Disabling X11..."
    _ssh_set_value "X11Forwarding" "no"

    msg_info "Setting idle timeout..."
    _ssh_set_value "ClientAliveInterval" "300"
    _ssh_set_value "ClientAliveCountMax" "2"

    msg_info "Hardening ciphers..."
    _ssh_set_value "KexAlgorithms" "curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512"
    _ssh_set_value "Ciphers" "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com"
    _ssh_set_value "MACs" "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com"
    _ssh_set_value "HostKeyAlgorithms" "ssh-ed25519,rsa-sha2-512,rsa-sha2-256"

    msg_info "Setting up fail2ban..."
    if ! has_cmd fail2ban-client; then
        ensure_pkg fail2ban fail2ban
    fi
    _ssh_setup_fail2ban_silent

    if _ssh_reload; then
        msg_ok "All SSH hardening applied!"
    else
        msg_warn "Settings applied but SSH reload failed — check config"
    fi
    tui_pause
}
