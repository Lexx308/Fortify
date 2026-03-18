#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/openvpn.sh
# OpenVPN security hardening

OVPN_CONFIG=""
OVPN_CONFIG_DIR="/etc/openvpn"
OVPN_SERVER_CONF=""
OVPN_PID=""

# ── Metadata ────────────────────────────────────────────────

openvpn_name() { echo "OpenVPN"; }
openvpn_describe() { echo "TLS hardening, cipher strength, client isolation"; }

# ── Detection ───────────────────────────────────────────────

openvpn_detect() {
    has_cmd openvpn || return 1

    OVPN_PID=$(_pgrep_x openvpn 2>/dev/null | head -1 || true)
    [[ "$OVPN_PID" =~ ^[0-9]+$ ]] || OVPN_PID=""

    # Find server config
    for path in \
        /etc/openvpn/server.conf \
        /etc/openvpn/server/server.conf \
        /etc/openvpn/openvpn.conf; do
        [[ -f "$path" ]] && { OVPN_SERVER_CONF="$path"; break; }
    done

    # Also search config dir
    if [[ -z "$OVPN_SERVER_CONF" && -d "$OVPN_CONFIG_DIR" ]]; then
        OVPN_SERVER_CONF=$(find "$OVPN_CONFIG_DIR" -maxdepth 2 -name "*.conf" -exec grep -l -E "^server[[:space:]]|^mode[[:space:]]+server([[:space:]]|$)" {} \; 2>/dev/null | head -1)
    fi

    [[ -n "$OVPN_SERVER_CONF" && -f "$OVPN_SERVER_CONF" ]]
}

openvpn_info() {
    local info="OpenVPN"
    local version
    version=$(openvpn --version 2>/dev/null | head -1 | sed -n 's/.*OpenVPN \([0-9.]*\).*/\1/p')
    [[ -n "$version" ]] && info+=" v${version}"

    if [[ -n "$OVPN_PID" ]]; then
        local port
        port=$(awk '/^[[:space:]]*port[[:space:]]+/ { gsub(/[^0-9]/, "", $2); print $2; exit }' "$OVPN_SERVER_CONF" 2>/dev/null)
        [[ -z "$port" ]] && port="1194"
        info+=" :${port}"
    else
        info+=" ${C_RED}(stopped)${C_RESET}"
    fi
    echo "$info"
}

# ── Scoring ─────────────────────────────────────────────────

openvpn_score() {
    local score=100
    [[ ! -f "$OVPN_SERVER_CONF" ]] && { echo "0"; return; }

    # TLS auth / TLS crypt
    _ovpn_has "tls-crypt|tls-auth" || score=$((score - 20))

    # Strong cipher
    local cipher
    cipher=$(_ovpn_get_value "cipher")
    case "${cipher,,}" in
        *aes-256-gcm*) ;;
        *aes-128-gcm*) score=$((score - 5)) ;;
        *aes-256-cbc*) score=$((score - 10)) ;;
        "") score=$((score - 15)) ;;
        *) score=$((score - 15)) ;;
    esac

    # Client-to-client isolation
    _ovpn_has "client-to-client" && score=$((score - 10))  # having it is BAD

    # DNS push
    _ovpn_has "push.*dhcp-option.*DNS" || score=$((score - 10))

    # Duplicate CN prevention
    _ovpn_has "duplicate-cn" && score=$((score - 10))  # having it is BAD

    # Log configured
    _ovpn_has "^log|^log-append|^status" || score=$((score - 5))

    # DH params (not needed with ECDH but check)
    _ovpn_has "dh[[:space:]]" || _ovpn_has "ecdh-curve" || score=$((score - 10))

    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

openvpn_findings() {
    [[ ! -f "$OVPN_SERVER_CONF" ]] && { echo "CRITICAL:OpenVPN config not found"; return; }

    _ovpn_has "tls-crypt" && echo "OK:TLS-crypt enabled (best)" || {
        _ovpn_has "tls-auth" && echo "OK:TLS-auth enabled (good)" || \
            echo "CRITICAL:No TLS-auth or TLS-crypt (vulnerable to DoS)"
    }

    local cipher
    cipher=$(_ovpn_get_value "cipher")
    case "${cipher,,}" in
        *aes-256-gcm*) echo "OK:Strong cipher (AES-256-GCM)" ;;
        *aes-128-gcm*) echo "OK:Good cipher (AES-128-GCM)" ;;
        *) echo "WARN:Cipher '${cipher:-default}' may be weak" ;;
    esac

    _ovpn_has "client-to-client" && \
        echo "WARN:client-to-client enabled (clients can see each other)" || \
        echo "OK:Client isolation enforced"

    _ovpn_has "duplicate-cn" && \
        echo "WARN:duplicate-cn allowed (multiple sessions per cert)"
    return 0
}

# ── Menu ────────────────────────────────────────────────────

openvpn_menu() {
    set +e
    while true; do
        local opts=(
            "Enable TLS-crypt"
            "Set AES-256-GCM cipher"
            "Disable client-to-client"
            "Push DNS through tunnel"
            "Disable duplicate-cn"
            "Firewall: allow only OpenVPN port"
            "Block SMTP through VPN"
            "View current config"
            "Back"
        )
        local descs=(
            "$(_ovpn_tls_status)"
            "$(_ovpn_cipher_status)"
            "$(_ovpn_c2c_status)"
            ""
            ""
            ""
            ""
            ""
            ""
        )

        if tui_menu "OpenVPN Security" opts descs; then
            case $MENU_RESULT in
                0) _ovpn_enable_tls_crypt ;;
                1) _ovpn_set_cipher ;;
                2) _ovpn_disable_c2c ;;
                3) _ovpn_push_dns ;;
                4) _ovpn_disable_dup_cn ;;
                5) _ovpn_firewall_config ;;
                6) _ovpn_block_smtp ;;
                7) _ovpn_view_config ;;
                8) return ;;
            esac
        else
            return
        fi
    done
}

openvpn_backup_paths() {
    [[ -n "$OVPN_SERVER_CONF" ]] && echo "$OVPN_SERVER_CONF"
}

# ══════════════════════════════════════════════════════════════
# Internal helpers
# ══════════════════════════════════════════════════════════════

_ovpn_has() {
    awk -v pat="$1" 'BEGIN{IGNORECASE=1} !/^[[:space:]]*(#|;)/ && $0 ~ pat { found=1; exit } END { exit !found }' "$OVPN_SERVER_CONF" 2>/dev/null
}

_ovpn_get_value() {
    local key="$1"
    awk -v k="$key" '$1 == k { sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+/, ""); gsub(/"/, ""); print; exit }' "$OVPN_SERVER_CONF" 2>/dev/null
}

_ovpn_set_value() {
    local key="$1"
    local value="$2"
    # Escape value for sed pipe delimiter
    local escaped_value
    escaped_value=$(printf '%s' "$value" | sed 's/[|&\\]/\\&/g')
    # Use word boundary: match key followed by whitespace or end-of-line
    if grep -qE "^[[:space:]]*#?[[:space:]]*${key}([[:space:]]|$)" "$OVPN_SERVER_CONF" 2>/dev/null; then
        sed_first_replace "^[[:space:]]*#*[[:space:]]*${key}[[:space:]].*" "${key} ${escaped_value}" "$OVPN_SERVER_CONF"
        sed_first_replace "^[[:space:]]*#*[[:space:]]*${key}$" "${key} ${escaped_value}" "$OVPN_SERVER_CONF"
    else
        echo "${key} ${value}" >> "$OVPN_SERVER_CONF"
    fi
    log_info "OpenVPN: set ${key} = ${value}"
}

_ovpn_remove_directive() {
    local key="$1"
    _sed_inplace "/^[[:space:]]*${key}/d" "$OVPN_SERVER_CONF" 2>/dev/null
}

_ovpn_restart() {
    if service_restart openvpn 2>/dev/null || \
       service_restart "openvpn-server@server" 2>/dev/null || \
       service_restart openvpn-server 2>/dev/null; then
        msg_ok "OpenVPN restarted"
    else
        msg_err "Failed to restart OpenVPN"
        return 1
    fi
}

_ovpn_tls_status() {
    if _ovpn_has "tls-crypt"; then
        echo "${C_GREEN}tls-crypt${C_RESET}"
    elif _ovpn_has "tls-auth"; then
        echo "${C_YELLOW}tls-auth${C_RESET}"
    else
        echo "${C_RED}none${C_RESET}"
    fi
}

_ovpn_cipher_status() {
    local c; c=$(_ovpn_get_value "cipher")
    [[ -n "$c" ]] && echo "${c}" || echo "${C_DIM}default${C_RESET}"
}

_ovpn_c2c_status() {
    _ovpn_has "client-to-client" && echo "${C_YELLOW}enabled${C_RESET}" || echo "${C_GREEN}disabled${C_RESET}"
}

_ovpn_enable_tls_crypt() {
    if _ovpn_has "tls-crypt"; then
        msg_ok "TLS-crypt already enabled"
        tui_pause
        return
    fi

    # Generate TLS-crypt key
    local key_path="${OVPN_CONFIG_DIR}/ta.key"
    if [[ ! -f "$key_path" ]]; then
        msg_info "Generating TLS-crypt key..."
        openvpn --genkey secret "$key_path" 2>/dev/null || {
            # Newer syntax
            openvpn --genkey tls-crypt "$key_path" 2>/dev/null || {
                msg_err "Failed to generate key"
                tui_pause
                return
            }
        }
    fi

    backup_before_change "openvpn" "$OVPN_SERVER_CONF"

    # Remove tls-auth if present (tls-crypt replaces it)
    _ovpn_remove_directive "tls-auth"
    _ovpn_set_value "tls-crypt" "$key_path"

    if _ovpn_restart; then
        msg_ok "TLS-crypt enabled with key: ${key_path}"
    fi
    msg_warn "Distribute ${key_path} to all clients!"
    tui_pause
}

_ovpn_set_cipher() {
    backup_before_change "openvpn" "$OVPN_SERVER_CONF"
    _ovpn_set_value "cipher" "AES-256-GCM"
    _ovpn_set_value "data-ciphers" "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"
    _ovpn_set_value "auth" "SHA256"
    if _ovpn_restart; then
        msg_ok "Cipher set to AES-256-GCM (with negotiation fallbacks)"
    fi
    tui_pause
}

_ovpn_disable_c2c() {
    backup_before_change "openvpn" "$OVPN_SERVER_CONF"
    _ovpn_remove_directive "client-to-client"
    if _ovpn_restart; then
        msg_ok "client-to-client disabled (clients isolated)"
    fi
    tui_pause
}

_ovpn_push_dns() {
    backup_before_change "openvpn" "$OVPN_SERVER_CONF"

    # Remove existing DNS pushes
    _sed_inplace '/push.*dhcp-option.*DNS/d' "$OVPN_SERVER_CONF" 2>/dev/null

    # Add secure DNS
    echo 'push "dhcp-option DNS 1.1.1.1"' >> "$OVPN_SERVER_CONF"
    echo 'push "dhcp-option DNS 8.8.8.8"' >> "$OVPN_SERVER_CONF"
    echo 'push "block-outside-dns"' >> "$OVPN_SERVER_CONF"

    if _ovpn_restart; then
        msg_ok "DNS pushed through tunnel (1.1.1.1, 8.8.8.8) + block-outside-dns"
    fi
    tui_pause
}

_ovpn_disable_dup_cn() {
    backup_before_change "openvpn" "$OVPN_SERVER_CONF"
    _ovpn_remove_directive "duplicate-cn"
    if _ovpn_restart; then
        msg_ok "duplicate-cn disabled (one session per certificate)"
    fi
    tui_pause
}

_ovpn_firewall_config() {
    local port proto
    port=$(_ovpn_get_value "port")
    [[ -z "$port" ]] && port="1194"
    proto=$(_ovpn_get_value "proto")
    [[ -z "$proto" ]] && proto="udp"
    # Normalize
    proto="${proto%%[0-9]*}"  # Remove 4/6 suffix

    if tui_confirm "Allow only ${proto}/${port} for OpenVPN?"; then
        fw_init_chains
        fw_allow_port_in "$port" "$proto" "fortify-openvpn"
        fw_save
        msg_ok "Firewall: ${proto}/${port} allowed for OpenVPN"
    fi
    tui_pause
}

_ovpn_block_smtp() {
    fw_init_chains
    fw_block_port_out "25" "tcp" "fortify-openvpn-smtp"
    fw_block_port_out "465" "tcp" "fortify-openvpn-smtp"
    fw_block_port_out "587" "tcp" "fortify-openvpn-smtp"
    fw_save
    msg_ok "SMTP ports blocked outbound"
    tui_pause
}

_ovpn_view_config() {
    msg_header "OpenVPN Server Config"
    echo -e "\n  ${C_DIM}Config: ${OVPN_SERVER_CONF}${C_RESET}\n"
    # Mask sensitive values
    grep -vE '^[[:space:]]*#|^[[:space:]]*$' "$OVPN_SERVER_CONF" 2>/dev/null | \
        sed -E 's/(secret|key|cert)[[:space:]].*/\1 ********/g' | sed 's/^/  /'
    tui_pause
}
