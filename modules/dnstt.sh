#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/dnstt.sh
# DNSTT DNS tunnel server security hardening

DNSTT_PID=""
DNSTT_PORT=""
DNSTT_BINARY=""

# ── Metadata ────────────────────────────────────────────────

dnstt_name() { echo "DNSTT"; }
dnstt_describe() { echo "DNS tunnel rate-limiting, abuse protection, firewall"; }

# ── Detection ───────────────────────────────────────────────

dnstt_detect() {
    # Check for dnstt-server process
    DNSTT_PID=$(_pgrep_f "dnstt-server" 2>/dev/null | head -1 || true)
    [[ "$DNSTT_PID" =~ ^[0-9]+$ ]] || DNSTT_PID=""
    [[ -n "$DNSTT_PID" ]] || service_is_active dnstt 2>/dev/null || return 1

    # Find binary
    for bin in /usr/local/bin/dnstt-server /usr/bin/dnstt-server /opt/dnstt/dnstt-server; do
        [[ -x "$bin" ]] && { DNSTT_BINARY="$bin"; break; }
    done
    [[ -z "$DNSTT_BINARY" ]] && DNSTT_BINARY=$(which dnstt-server 2>/dev/null || true)

    # Find listening port (use POSIX ERE — grep -oP unavailable on Alpine/BusyBox)
    if [[ -n "$DNSTT_PID" ]]; then
        DNSTT_PORT=$({ list_listen_udp || true; } | awk -v pid="pid=${DNSTT_PID}" '$0 ~ pid { match($0, /:[0-9]+/); if (RSTART) { print substr($0, RSTART+1, RLENGTH-1); exit } }' || true)
    fi
    [[ -z "$DNSTT_PORT" ]] && DNSTT_PORT="53"

    return 0
}

dnstt_info() {
    local info="DNSTT server"
    if [[ -n "$DNSTT_PID" ]]; then
        info+=" :${DNSTT_PORT} (PID ${DNSTT_PID})"
    else
        info+=" ${C_RED}(stopped)${C_RESET}"
    fi
    echo "$info"
}

# ── Scoring ─────────────────────────────────────────────────

dnstt_score() {
    local score=100

    # Check if rate limiting is configured on DNS port
    if has_cmd iptables; then
        if ! iptables -L "${FORTIFY_CHAIN}_IN" -n 2>/dev/null | grep -q "hashlimit.*dpt:${DNSTT_PORT}"; then
            score=$((score - 30))
        fi
    fi

    # Check connection limit on SOCKS port (usually 7000)
    if has_cmd iptables; then
        if ! iptables -L "${FORTIFY_CHAIN}_IN" -n 2>/dev/null | grep -q "connlimit.*dpt:7000"; then
            score=$((score - 20))
        fi
    fi

    # Check if SMTP ports are blocked via firewall
    if has_cmd iptables; then
        iptables -C "${FORTIFY_CHAIN}_OUT" -p tcp --dport 25 -j DROP 2>/dev/null || score=$((score - 20))
    fi

    # Check if only DNS port is open (not everything)
    local open_udp=0
    if [[ -n "$DNSTT_PID" ]]; then
        open_udp=$({ list_listen_udp || true; } | grep -c "pid=${DNSTT_PID}" || echo "0")
    fi
    [[ $open_udp -gt 2 ]] && score=$((score - 10))

    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

dnstt_findings() {
    if has_cmd iptables; then
        if iptables -L "${FORTIFY_CHAIN}_IN" -n 2>/dev/null | grep -q "hashlimit.*dpt:${DNSTT_PORT}"; then
            echo "OK:DNS query rate limiting active"
        else
            echo "CRITICAL:No rate limiting on DNS port (abuse/amplification risk)"
        fi

        if iptables -C "${FORTIFY_CHAIN}_OUT" -p tcp --dport 25 -j DROP 2>/dev/null; then
            echo "OK:SMTP blocked through tunnel"
        else
            echo "WARN:SMTP not blocked (tunnel can be used for spam)"
        fi
    fi
}

# ── Menu ────────────────────────────────────────────────────

dnstt_menu() {
    set +e
    while true; do
        local opts=(
            "Rate-limit DNS queries per IP"
            "Limit SOCKS5 connections per IP"
            "Block SMTP through tunnel"
            "Block torrent ports through tunnel"
            "Firewall: only allow DNS port"
            "View DNSTT status"
            "Back"
        )
        local descs=(
            "Prevent DNS amplification/abuse"
            "Limit concurrent tunnel connections"
            "Block ports 25,465,587 outbound"
            "Block common torrent ports outbound"
            "Close all other UDP ports"
            ""
            ""
        )

        if tui_menu "DNSTT Security (:${DNSTT_PORT})" opts descs; then
            case $MENU_RESULT in
                0) _dnstt_rate_limit ;;
                1) _dnstt_conn_limit ;;
                2) _dnstt_block_smtp ;;
                3) _dnstt_block_torrent ;;
                4) _dnstt_firewall ;;
                5) _dnstt_status ;;
                6) return ;;
            esac
        else
            return
        fi
    done
}

# ── Internal ────────────────────────────────────────────────

_dnstt_rate_limit() {
    local rate
    rate=$(tui_prompt "Max DNS queries per IP per minute" "30")
    [[ "$rate" =~ ^[0-9]+$ && "$rate" -gt 0 ]] || { msg_err "Invalid rate: must be a positive number"; tui_pause; return; }

    fw_init_chains
    fw_rate_limit "${DNSTT_PORT}" "udp" "${rate}/minute" "fortify-dnstt-ratelimit"

    msg_ok "DNS queries rate-limited to ${rate}/min per IP"
    fw_save
    tui_pause
}

_dnstt_conn_limit() {
    local socks_port
    socks_port=$(tui_prompt "DNSTT SOCKS5 port" "7000")
    is_valid_port "$socks_port" || { msg_err "Invalid port"; tui_pause; return; }
    local max
    max=$(tui_prompt "Max concurrent connections per IP" "10")
    [[ "$max" =~ ^[0-9]+$ && "$max" -gt 0 ]] || { msg_err "Invalid limit: must be a positive number"; tui_pause; return; }

    fw_init_chains
    fw_conn_limit "$socks_port" "tcp" "$max" "fortify-dnstt-connlimit"

    msg_ok "SOCKS5 connections limited to ${max} per IP"
    fw_save
    tui_pause
}

_dnstt_block_smtp() {
    fw_init_chains
    fw_block_port_out "25" "tcp" "fortify-dnstt-smtp"
    fw_block_port_out "465" "tcp" "fortify-dnstt-smtp"
    fw_block_port_out "587" "tcp" "fortify-dnstt-smtp"

    msg_ok "SMTP ports blocked outbound (anti-spam)"
    fw_save
    tui_pause
}

_dnstt_block_torrent() {
    fw_init_chains
    # Block common torrent ports outbound
    for port in 6881 6882 6883 6884 6885 6886 6887 6888 6889 6969 1337; do
        fw_block_port_out "$port" "tcp" "fortify-dnstt-torrent"
        fw_block_port_out "$port" "udp" "fortify-dnstt-torrent"
    done

    msg_ok "Common torrent ports blocked outbound"
    fw_save
    tui_pause
}

_dnstt_firewall() {
    if tui_confirm "Configure firewall to only allow UDP ${DNSTT_PORT} for DNSTT?"; then
        fw_init_chains
        fw_allow_port_in "${DNSTT_PORT}" "udp" "fortify-dnstt"
        msg_ok "Firewall: UDP ${DNSTT_PORT} allowed for DNSTT"
        fw_save
    fi
    tui_pause
}

dnstt_backup_paths() {
    # DNSTT is configured via command-line args, not a config file.
    # Back up the systemd unit which captures the launch parameters.
    local unit="/etc/systemd/system/dnstt.service"
    [[ -f "$unit" ]] && echo "$unit"
}

_dnstt_status() {
    msg_header "DNSTT Status"

    if [[ -n "$DNSTT_PID" ]]; then
        msg_ok "dnstt-server running (PID ${DNSTT_PID})"
        echo ""
        echo -e "  ${C_DIM}Process:${C_RESET}"
        ps -p "$DNSTT_PID" -o pid,user,vsz,rss,args 2>/dev/null | sed 's/^/    /'
        echo ""
        echo -e "  ${C_DIM}Listening sockets:${C_RESET}"
        { list_listen_udp || true; } | { grep "pid=${DNSTT_PID}" || true; } | sed 's/^/    /'
    else
        msg_warn "dnstt-server is not running"
    fi

    tui_pause
}
