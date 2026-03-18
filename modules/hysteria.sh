#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/hysteria.sh
# Hysteria / Hysteria2 security hardening

HY_BINARY=""
HY_CONFIG=""
HY_VERSION=""
HY_PID=""
HY_PROTO=""  # "hysteria" or "hysteria2"

# ── Metadata ────────────────────────────────────────────────

hysteria_name() { echo "Hysteria"; }
hysteria_describe() { echo "Obfuscation, bandwidth limits, firewall, auth hardening"; }

# ── Detection ───────────────────────────────────────────────

hysteria_detect() {
    # Check Hysteria2 first (newer)
    for bin in /usr/local/bin/hysteria /usr/bin/hysteria /opt/hysteria/hysteria; do
        [[ -x "$bin" ]] && { HY_BINARY="$bin"; break; }
    done
    [[ -z "$HY_BINARY" ]] && HY_BINARY=$(which hysteria 2>/dev/null || true)
    [[ -z "$HY_BINARY" ]] && return 1

    # Determine version/proto
    local ver_output
    ver_output=$("$HY_BINARY" version 2>/dev/null || "$HY_BINARY" -v 2>/dev/null || echo "")
    if echo "$ver_output" | grep -qi "hysteria 2\|v2\."; then
        HY_PROTO="hysteria2"
    else
        HY_PROTO="hysteria"
    fi
    HY_VERSION=$(echo "$ver_output" | { grep -oE '[0-9]+\.[0-9]+\.[0-9]+' || true; } | head -1)
    [[ -z "$HY_VERSION" ]] && HY_VERSION="unknown"

    HY_PID=$(_pgrep_f "hysteria server" 2>/dev/null | head -1 || true)
    [[ "$HY_PID" =~ ^[0-9]+$ ]] || HY_PID=""

    # Find config
    for path in \
        /etc/hysteria/config.yaml \
        /etc/hysteria/config.json \
        /etc/hysteria2/config.yaml \
        /etc/hysteria2/config.json \
        /root/hysteria/config.yaml \
        /root/hysteria2/config.yaml \
        /opt/hysteria/config.yaml; do
        [[ -f "$path" ]] && { HY_CONFIG="$path"; break; }
    done

    [[ -n "$HY_CONFIG" && -f "$HY_CONFIG" ]]
}

hysteria_info() {
    local info="${HY_PROTO} v${HY_VERSION}"
    if [[ -n "$HY_PID" ]]; then
        # Find listen port
        local port
        port=$({ list_listen_udp || true; } | awk -v pid="pid=${HY_PID}" '$0 ~ pid { match($0, /:[0-9]+/); if (RSTART) { print substr($0, RSTART+1, RLENGTH-1); exit } }')
        [[ -n "$port" ]] && info+=" :${port}"
    else
        info+=" ${C_RED}(stopped)${C_RESET}"
    fi
    echo "$info"
}

# ── Scoring ─────────────────────────────────────────────────

hysteria_score() {
    local score=100
    [[ ! -f "$HY_CONFIG" ]] && { echo "0"; return; }

    # Check obfuscation (salamander)
    _hy_has_obfs || score=$((score - 20))

    # Check if TLS is configured
    _hy_has_tls || score=$((score - 25))

    # Check auth
    _hy_has_auth || score=$((score - 20))

    # Check bandwidth limits
    _hy_has_bandwidth_limit || score=$((score - 10))

    # Check firewall — only hysteria UDP port should be open
    if [[ -n "$HY_PID" ]]; then
        local port
        port=$({ list_listen_udp || true; } | awk -v pid="pid=${HY_PID}" '$0 ~ pid { match($0, /:[0-9]+/); if (RSTART) { print substr($0, RSTART+1, RLENGTH-1); exit } }')
        if [[ -n "$port" ]] && has_cmd iptables; then
            iptables -C "${FORTIFY_CHAIN}_IN" -p udp --dport "$port" -j ACCEPT 2>/dev/null || score=$((score - 10))
        fi
    fi

    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

hysteria_findings() {
    [[ ! -f "$HY_CONFIG" ]] && { echo "CRITICAL:Hysteria config not found"; return; }

    _hy_has_obfs && \
        echo "OK:Traffic obfuscation (salamander) enabled" || \
        echo "WARN:No obfuscation — traffic pattern visible to DPI"

    _hy_has_tls && \
        echo "OK:TLS configured" || \
        echo "CRITICAL:TLS not configured"

    _hy_has_auth && \
        echo "OK:Authentication configured" || \
        echo "CRITICAL:No authentication — open relay"

    _hy_has_bandwidth_limit && \
        echo "OK:Bandwidth limits set" || \
        echo "WARN:No bandwidth limits (abuse risk)"
}

# ── Menu ────────────────────────────────────────────────────

hysteria_menu() {
    set +e
    while true; do
        local opts=(
            "View current config"
            "Firewall: allow only Hysteria port"
            "Block SMTP through Hysteria"
            "Block torrent ports"
            "Check TLS certificate"
            "Back"
        )
        local descs=(
            ""
            ""
            "$(_hy_fw_smtp_status)"
            "$(_hy_fw_torrent_status)"
            ""
            ""
        )

        if tui_menu "Hysteria Security (${HY_PROTO} v${HY_VERSION})" opts descs; then
            case $MENU_RESULT in
                0) _hy_view_config ;;
                1) _hy_firewall_config ;;
                2) _hy_block_smtp ;;
                3) _hy_block_torrent ;;
                4) _hy_check_tls ;;
                5) return ;;
            esac
        else
            return
        fi
    done
}

hysteria_backup_paths() {
    [[ -n "$HY_CONFIG" ]] && echo "$HY_CONFIG"
}

# ══════════════════════════════════════════════════════════════
# Internal helpers
# ══════════════════════════════════════════════════════════════

_hy_has_obfs() {
    grep -qi 'obfs\|salamander' "$HY_CONFIG" 2>/dev/null
}

_hy_has_tls() {
    grep -qi 'tls\|cert\|certificate\|acme' "$HY_CONFIG" 2>/dev/null
}

_hy_has_auth() {
    grep -qi 'auth\|password\|userpass' "$HY_CONFIG" 2>/dev/null
}

_hy_has_bandwidth_limit() {
    grep -qi 'bandwidth\|up_mbps\|down_mbps\|up:\|down:' "$HY_CONFIG" 2>/dev/null
}

_hy_get_port() {
    if [[ -n "$HY_PID" ]]; then
        { list_listen_udp || true; } | awk -v pid="pid=${HY_PID}" \
            '$0 ~ pid { match($0, /:[0-9]+/); if (RSTART) { print substr($0, RSTART+1, RLENGTH-1); exit } }'
    else
        # Try from config — extract port (single awk, no grep chain)
        awk -v IGNORECASE=1 '/(listen|port)[[:space:]]*[:=]/ { match($0, /:[0-9]+/); if (RSTART) print substr($0, RSTART+1, RLENGTH-1); exit }' \
            "$HY_CONFIG" 2>/dev/null
    fi
}

_hy_fw_smtp_status() {
    has_cmd iptables && iptables -C "${FORTIFY_CHAIN}_OUT" -p tcp --dport 25 -j DROP 2>/dev/null && \
        echo "${C_GREEN}blocked${C_RESET}" || echo "${C_RED}open${C_RESET}"
}

_hy_fw_torrent_status() {
    has_cmd iptables && iptables -C "${FORTIFY_CHAIN}_OUT" -p tcp --dport 6881 -j DROP 2>/dev/null && \
        echo "${C_GREEN}blocked${C_RESET}" || echo "${C_RED}open${C_RESET}"
}

_hy_view_config() {
    msg_header "Hysteria Configuration"
    echo -e "\n  ${C_DIM}Config: ${HY_CONFIG}${C_RESET}\n"

    # Mask passwords/keys in output
    sed -E 's/(password|secret|key)[[:space:]]*[:=].*/\1: ********/gi' "$HY_CONFIG" 2>/dev/null | sed 's/^/  /'
    tui_pause
}

_hy_firewall_config() {
    local port
    port=$(_hy_get_port)
    if [[ -z "$port" ]]; then
        msg_err "Could not determine Hysteria listen port"
        tui_pause
        return
    fi

    if tui_confirm "Allow only UDP ${port} for Hysteria?"; then
        fw_init_chains
        fw_allow_port_in "$port" "udp" "fortify-hysteria"
        fw_save
        msg_ok "Firewall: UDP ${port} allowed for Hysteria"
    fi
    tui_pause
}

_hy_block_smtp() {
    fw_init_chains
    fw_block_port_out "25" "tcp" "fortify-hysteria-smtp"
    fw_block_port_out "465" "tcp" "fortify-hysteria-smtp"
    fw_block_port_out "587" "tcp" "fortify-hysteria-smtp"
    fw_save
    msg_ok "SMTP ports blocked outbound"
    tui_pause
}

_hy_block_torrent() {
    fw_init_chains
    for port in 6881 6882 6883 6884 6885 6886 6887 6888 6889 6969 1337; do
        fw_block_port_out "$port" "tcp" "fortify-hysteria-torrent"
        fw_block_port_out "$port" "udp" "fortify-hysteria-torrent"
    done
    fw_save
    msg_ok "Torrent ports blocked outbound"
    tui_pause
}

_hy_check_tls() {
    msg_header "Hysteria TLS Check"

    if ! _hy_has_tls; then
        msg_err "No TLS configuration found!"
        msg_warn "Hysteria should use TLS for security"
        tui_pause
        return
    fi

    # Try to find cert path
    local cert_path
    cert_path=$(awk -v IGNORECASE=1 '/^[[:space:]]*(cert|certificate)[[:space:]]*[:=]/ && !/^[[:space:]]*#/ {
        sub(/^[^:=]*[:=][[:space:]]*/, ""); gsub(/["'"'"']/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); print; exit
    }' "$HY_CONFIG" 2>/dev/null)

    if [[ -n "$cert_path" && -f "$cert_path" ]]; then
        msg_ok "Certificate found: ${cert_path}"

        # Check expiry
        local expiry
        expiry=$(openssl x509 -enddate -noout -in "$cert_path" 2>/dev/null | cut -d= -f2-)
        if [[ -n "$expiry" ]]; then
            local expiry_epoch
            expiry_epoch=$(date -d "$expiry" +%s 2>/dev/null || \
                date -jf "%b %d %T %Y %Z" "$expiry" +%s 2>/dev/null || \
                python3 -c "import email.utils,calendar,sys;print(calendar.timegm(email.utils.parsedate(sys.argv[1])))" "$expiry" 2>/dev/null || \
                echo "0")
            if [[ "$expiry_epoch" == "0" ]]; then
                msg_warn "Cannot parse certificate expiry date on this platform"
                tui_pause
                return
            fi
            local now
            now=$(date +%s)
            [[ "$expiry_epoch" =~ ^-?[0-9]+$ ]] || expiry_epoch=0
            local days_left=$(( (expiry_epoch - now) / 86400 ))

            if [[ $days_left -lt 0 ]]; then
                msg_err "Certificate EXPIRED $(( -days_left )) days ago!"
            elif [[ $days_left -lt 7 ]]; then
                msg_warn "Certificate expires in ${days_left} days!"
            elif [[ $days_left -lt 30 ]]; then
                msg_warn "Certificate expires in ${days_left} days"
            else
                msg_ok "Certificate valid for ${days_left} more days"
            fi
        fi
    elif grep -qi "acme" "$HY_CONFIG" 2>/dev/null; then
        msg_ok "ACME auto-certificate configured"
    else
        msg_warn "Certificate file not found at expected path"
    fi

    tui_pause
}
