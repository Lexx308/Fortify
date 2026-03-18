#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/antabuse.sh
# Cross-protocol anti-abuse: torrent, SMTP, flood detection & blocking

# ── Metadata ────────────────────────────────────────────────

antabuse_name() { echo "Anti-Abuse"; }
antabuse_describe() { echo "Torrent/SMTP/flood blocking, auto-ban, monitoring"; }

# ── Detection ───────────────────────────────────────────────

antabuse_detect() {
    # Active whenever any proxy/VPN service is running
    # Note: can't rely on ACTIVE_MODULES here — antabuse sorts first alphabetically,
    # so ACTIVE_MODULES may not be populated yet during scan_services()
    # _pgrep_x matches exact names; use a loop for each process
    local _proc
    for _proc in xray v2ray wg-quick wireguard dnstt-server sing-box hysteria openvpn; do
        _pgrep_x "$_proc" &>/dev/null && return 0
    done

    # Check for active services
    for svc in xray x-ui marzban sing-box hysteria openvpn; do
        service_is_active "$svc" 2>/dev/null && return 0
    done

    # Also active if WireGuard interfaces exist
    has_cmd wg && [[ -n "$(wg show interfaces 2>/dev/null)" ]] && return 0

    # Fallback: active if there are fortify firewall rules
    has_cmd iptables && iptables -L "${FORTIFY_CHAIN}_OUT" -n &>/dev/null 2>&1 && return 0
    return 1
}

antabuse_info() {
    local protections=()
    _aa_is_smtp_blocked && protections+=("SMTP")
    _aa_is_torrent_blocked && protections+=("torrent")
    _aa_has_rate_limits && protections+=("rate-limit")

    if [[ ${#protections[@]} -gt 0 ]]; then
        echo "Anti-Abuse (${protections[*]})"
    else
        echo "Anti-Abuse ${C_YELLOW}(no protections active)${C_RESET}"
    fi
}

# ── Scoring ─────────────────────────────────────────────────

antabuse_score() {
    local score=100

    _aa_is_smtp_blocked || score=$((score - 30))
    _aa_is_torrent_blocked || score=$((score - 25))
    _aa_has_rate_limits || score=$((score - 20))

    # Check conntrack limits
    local conntrack_max
    conntrack_max=$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo "0")
    [[ "$conntrack_max" =~ ^[0-9]+$ ]] || conntrack_max=0
    [[ $conntrack_max -eq 0 || $conntrack_max -gt 500000 ]] && score=$((score - 10))

    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

antabuse_findings() {
    _aa_is_smtp_blocked && \
        echo "OK:SMTP ports blocked outbound (anti-spam)" || \
        echo "CRITICAL:SMTP ports open — server can send spam"

    _aa_is_torrent_blocked && \
        echo "OK:Torrent ports blocked outbound" || \
        echo "WARN:Torrent ports open (DMCA/abuse risk)"

    _aa_has_rate_limits && \
        echo "OK:Connection rate limiting active" || \
        echo "WARN:No rate limiting (flood risk)"
}

# ── Menu ────────────────────────────────────────────────────

antabuse_menu() {
    set +e
    while true; do
        # Dynamic labels: show block/unblock based on current state
        local smtp_label smtp_action torrent_label torrent_action rate_label rate_action
        if _aa_is_smtp_blocked; then
            smtp_label="Unblock SMTP"; smtp_action="unblock_smtp"
        else
            smtp_label="Block SMTP (anti-spam)"; smtp_action="block_smtp"
        fi
        if _aa_is_torrent_blocked; then
            torrent_label="Unblock torrent ports"; torrent_action="unblock_torrent"
        else
            torrent_label="Block torrent ports"; torrent_action="block_torrent"
        fi
        if _aa_has_rate_limits; then
            rate_label="Disable rate limiting"; rate_action="unblock_rate"
        else
            rate_label="Enable connection rate limiting"; rate_action="block_rate"
        fi

        local opts=(
            "$smtp_label"
            "$torrent_label"
            "Block torrent via DPI strings"
            "$rate_label"
            "Set conntrack limits"
            "Block IP or range"
            "Whitelist IP or range"
            "View blocked IPs"
            "Remove all anti-abuse rules"
            "Apply all recommended"
            "Back"
        )
        local descs=(
            "$(_aa_smtp_status) — ports 25,465,587 outbound"
            "$(_aa_torrent_status) — common P2P ports"
            "Deep packet inspection for BitTorrent"
            "$(_aa_rate_status) — per-IP SYN flood limit"
            "Max concurrent connections tracked"
            "Block single IP or CIDR range (e.g. 1.2.3.0/24)"
            "Allow IP/range to bypass all blocks"
            ""
            "Clean removal of all Fortify anti-abuse rules"
            "Enable all anti-abuse protections"
            ""
        )

        if tui_menu "Anti-Abuse Protection" opts descs; then
            case $MENU_RESULT in
                0) [[ "$smtp_action" == "block_smtp" ]] && _aa_block_smtp || _aa_unblock_smtp ;;
                1) [[ "$torrent_action" == "block_torrent" ]] && _aa_block_torrent_ports || _aa_unblock_torrent ;;
                2) _aa_block_torrent_dpi ;;
                3) [[ "$rate_action" == "block_rate" ]] && _aa_enable_rate_limiting || _aa_unblock_rate ;;
                4) _aa_set_conntrack ;;
                5) _aa_block_ip_interactive ;;
                6) _aa_whitelist_ip_interactive ;;
                7) _aa_view_blocked ;;
                8) _aa_remove_all ;;
                9) _aa_apply_all ;;
                10) return ;;
            esac
        else
            return
        fi
    done
}

antabuse_backup_paths() {
    # Antabuse modifies sysctl — back up the config
    echo "/etc/sysctl.conf"
}

antabuse_apply_profile() {
    local profile_file="$1"
    local section
    section=$(sed -n '/^\[antabuse\]/,/^\[/p' "$profile_file" 2>/dev/null)
    [[ -z "$section" ]] && return

    local smtp_block torrent_block torrent_dpi flood_detection flood_threshold
    smtp_block=$(_profile_val "$section" "smtp_block")
    torrent_block=$(_profile_val "$section" "torrent_block")
    torrent_dpi=$(_profile_val "$section" "torrent_dpi")
    flood_detection=$(_profile_val "$section" "flood_detection")
    flood_threshold=$(_profile_val "$section" "flood_threshold")

    fw_init_chains

    if [[ "$smtp_block" == "yes" ]]; then
        fw_block_port_out "25" "tcp" "fortify-antabuse-smtp"
        fw_block_port_out "465" "tcp" "fortify-antabuse-smtp"
        fw_block_port_out "587" "tcp" "fortify-antabuse-smtp"
        msg_ok "SMTP blocked (profile)"
    fi

    if [[ "$torrent_block" == "yes" ]]; then
        for port in 6881 6882 6883 6884 6885 6886 6887 6888 6889 6969 1337 2710 4662 4672 51413 58261 58262; do
            fw_block_port_out "$port" "tcp" "fortify-antabuse-torrent"
            fw_block_port_out "$port" "udp" "fortify-antabuse-torrent"
        done
        msg_ok "Torrent ports blocked (profile)"
    fi

    if [[ "$torrent_dpi" == "yes" ]]; then
        _aa_block_torrent_dpi_silent
        msg_ok "Torrent DPI blocking enabled (profile)"
    fi

    if [[ "$flood_detection" == "yes" ]]; then
        local rate="${flood_threshold:-30}"
        [[ "$rate" =~ ^[0-9]+$ && "$rate" -gt 0 ]] || rate=30
        case "${FW_BACKEND}" in
            iptables)
                if ! iptables -C "${FORTIFY_CHAIN}_IN" -p tcp --syn \
                    -m hashlimit --hashlimit-above "${rate}/minute" --hashlimit-mode srcip \
                    --hashlimit-name "fortify_global" -j DROP 2>/dev/null; then
                    iptables -A "${FORTIFY_CHAIN}_IN" -p tcp --syn \
                        -m hashlimit --hashlimit-above "${rate}/minute" --hashlimit-mode srcip \
                        --hashlimit-name "fortify_global" -j DROP \
                        -m comment --comment "fortify-antabuse-ratelimit"
                fi
                ;;
            nft)
                if ! nft list chain inet fortify input 2>/dev/null | grep "fortify-antabuse-ratelimit" >/dev/null 2>&1; then
                    nft add rule inet fortify input tcp flags syn \
                        meter fortify_global "{ ip saddr limit rate over ${rate}/minute }" drop \
                        comment "\"fortify-antabuse-ratelimit\"" 2>/dev/null || log_warn "nft rate limit rule failed"
                fi
                ;;
        esac
        msg_ok "Flood detection enabled at ${rate}/min (profile)"
    fi

    fw_save
}

# Silent DPI blocking for profile use (no tui_pause)
_aa_block_torrent_dpi_silent() {
    case "${FW_BACKEND}" in
        iptables)
            if ! iptables -C "${FORTIFY_CHAIN}_OUT" -m string --string "BitTorrent" --algo bm -j DROP 2>/dev/null; then
                iptables -A "${FORTIFY_CHAIN}_OUT" -m string --string "BitTorrent" --algo bm -j DROP \
                    -m comment --comment "fortify-antabuse-bt-dpi"
            fi
            if ! iptables -C "${FORTIFY_CHAIN}_OUT" -m string --string "BitTorrent protocol" --algo bm -j DROP 2>/dev/null; then
                iptables -A "${FORTIFY_CHAIN}_OUT" -m string --string "BitTorrent protocol" --algo bm -j DROP \
                    -m comment --comment "fortify-antabuse-bt-dpi"
            fi
            if ! iptables -C "${FORTIFY_CHAIN}_OUT" -m string --string "d1:ad2:id20:" --algo bm -j DROP 2>/dev/null; then
                iptables -A "${FORTIFY_CHAIN}_OUT" -m string --string "d1:ad2:id20:" --algo bm -j DROP \
                    -m comment --comment "fortify-antabuse-dht-dpi"
            fi
            if ! iptables -C "${FORTIFY_CHAIN}_OUT" -p tcp -m string --string "GET /announce" --algo bm -j DROP 2>/dev/null; then
                iptables -A "${FORTIFY_CHAIN}_OUT" -p tcp -m string --string "GET /announce" --algo bm -j DROP \
                    -m comment --comment "fortify-antabuse-announce-dpi"
            fi
            ;;
        nft)
            log_warn "DPI string matching not available for nftables"
            ;;
    esac
}

# ── Internal: Status checks ─────────────────────────────────

_aa_is_smtp_blocked() {
    [[ -z "$FW_BACKEND" ]] && fw_detect_backend
    case "${FW_BACKEND}" in
        iptables)
            iptables -C "${FORTIFY_CHAIN}_OUT" -p tcp --dport 25 -j DROP 2>/dev/null && \
            iptables -C "${FORTIFY_CHAIN}_OUT" -p tcp --dport 465 -j DROP 2>/dev/null && \
            iptables -C "${FORTIFY_CHAIN}_OUT" -p tcp --dport 587 -j DROP 2>/dev/null
            ;;
        nft)
            # Use grep > /dev/null (not -q) to avoid SIGPIPE with pipefail
            nft list chain inet fortify output 2>/dev/null | grep "fortify-antabuse-smtp" >/dev/null 2>&1
            ;;
        *) return 1 ;;
    esac
}

_aa_is_torrent_blocked() {
    [[ -z "$FW_BACKEND" ]] && fw_detect_backend
    case "${FW_BACKEND}" in
        iptables)
            iptables -C "${FORTIFY_CHAIN}_OUT" -p tcp --dport 6881 -j DROP 2>/dev/null
            ;;
        nft)
            nft list chain inet fortify output 2>/dev/null | grep "fortify-antabuse-torrent" >/dev/null 2>&1
            ;;
        *) return 1 ;;
    esac
}

_aa_has_rate_limits() {
    [[ -z "$FW_BACKEND" ]] && fw_detect_backend
    case "${FW_BACKEND}" in
        iptables)
            iptables -L "${FORTIFY_CHAIN}_IN" -n 2>/dev/null | grep -q "hashlimit"
            ;;
        nft)
            nft list chain inet fortify input 2>/dev/null | grep "fortify-antabuse-ratelimit" >/dev/null 2>&1
            ;;
        *) return 1 ;;
    esac
}

_aa_smtp_status() {
    _aa_is_smtp_blocked && echo "${C_GREEN}blocked${C_RESET}" || echo "${C_RED}open${C_RESET}"
}

_aa_torrent_status() {
    _aa_is_torrent_blocked && echo "${C_GREEN}blocked${C_RESET}" || echo "${C_RED}open${C_RESET}"
}

_aa_rate_status() {
    _aa_has_rate_limits && echo "${C_GREEN}active${C_RESET}" || echo "${C_YELLOW}not configured${C_RESET}"
}

# ── Internal: Unblock/Remove actions ───────────────────────

_aa_unblock_smtp() {
    fw_remove_by_comment "fortify-antabuse-smtp"
    fw_save
    msg_ok "SMTP ports unblocked"
    log_info "Anti-abuse: SMTP unblocked"
    tui_pause
}

_aa_unblock_torrent() {
    fw_remove_by_comment "fortify-antabuse-torrent"
    fw_save
    msg_ok "Torrent ports unblocked"
    log_info "Anti-abuse: Torrent unblocked"
    tui_pause
}

_aa_unblock_rate() {
    fw_remove_by_comment "fortify-antabuse-ratelimit"
    fw_save
    msg_ok "Rate limiting removed"
    log_info "Anti-abuse: Rate limiting removed"
    tui_pause
}

_aa_remove_all() {
    if ! tui_confirm "Remove ALL anti-abuse firewall rules?"; then
        return
    fi
    # Remove all rules tagged with fortify-antabuse-*
    fw_remove_by_comment "fortify-antabuse-smtp"
    fw_remove_by_comment "fortify-antabuse-torrent"
    fw_remove_by_comment "fortify-antabuse-ratelimit"
    fw_remove_by_comment "fortify-antabuse-bt-dpi"
    fw_remove_by_comment "fortify-antabuse-dht-dpi"
    fw_remove_by_comment "fortify-antabuse-announce-dpi"
    fw_save
    msg_ok "All anti-abuse rules removed"
    log_info "Anti-abuse: All rules removed"
    tui_pause
}

# ── Internal: Block actions ────────────────────────────────

_aa_block_smtp() {
    fw_init_chains

    # Block outgoing SMTP on all common ports
    fw_block_port_out "25" "tcp" "fortify-antabuse-smtp"
    fw_block_port_out "465" "tcp" "fortify-antabuse-smtp"
    fw_block_port_out "587" "tcp" "fortify-antabuse-smtp"

    fw_save
    msg_ok "SMTP ports (25, 465, 587) blocked outbound"
    log_info "Anti-abuse: SMTP blocked"
    tui_pause
}

_aa_block_torrent_ports() {
    fw_init_chains

    # Common BitTorrent tracker and peer ports
    local torrent_ports=(
        6881 6882 6883 6884 6885 6886 6887 6888 6889  # Standard BT range
        6969        # Common tracker port
        1337        # Common tracker port
        2710        # UDP tracker
        4662 4672   # eDonkey/eMule
        51413       # Transmission default
        58261 58262 # Other common
    )

    for port in "${torrent_ports[@]}"; do
        fw_block_port_out "$port" "tcp" "fortify-antabuse-torrent"
        fw_block_port_out "$port" "udp" "fortify-antabuse-torrent"
    done

    fw_save
    msg_ok "Torrent ports blocked (${#torrent_ports[@]} ports, TCP+UDP)"
    log_info "Anti-abuse: torrent ports blocked"
    tui_pause
}

_aa_block_torrent_dpi() {
    fw_init_chains

    # String matching for BitTorrent protocol headers
    # This catches torrent traffic even on non-standard ports
    case "${FW_BACKEND}" in
        iptables)
            # BitTorrent protocol string
            if ! iptables -C "${FORTIFY_CHAIN}_OUT" -m string --string "BitTorrent" --algo bm -j DROP 2>/dev/null; then
                iptables -A "${FORTIFY_CHAIN}_OUT" -m string --string "BitTorrent" --algo bm -j DROP \
                    -m comment --comment "fortify-antabuse-bt-dpi"
            fi
            if ! iptables -C "${FORTIFY_CHAIN}_OUT" -m string --string "BitTorrent protocol" --algo bm -j DROP 2>/dev/null; then
                iptables -A "${FORTIFY_CHAIN}_OUT" -m string --string "BitTorrent protocol" --algo bm -j DROP \
                    -m comment --comment "fortify-antabuse-bt-dpi"
            fi
            # DHT
            if ! iptables -C "${FORTIFY_CHAIN}_OUT" -m string --string "d1:ad2:id20:" --algo bm -j DROP 2>/dev/null; then
                iptables -A "${FORTIFY_CHAIN}_OUT" -m string --string "d1:ad2:id20:" --algo bm -j DROP \
                    -m comment --comment "fortify-antabuse-dht-dpi"
            fi
            # Announce
            if ! iptables -C "${FORTIFY_CHAIN}_OUT" -p tcp -m string --string "GET /announce" --algo bm -j DROP 2>/dev/null; then
                iptables -A "${FORTIFY_CHAIN}_OUT" -p tcp -m string --string "GET /announce" --algo bm -j DROP \
                    -m comment --comment "fortify-antabuse-announce-dpi"
            fi

            fw_save
            msg_ok "BitTorrent DPI string matching enabled"
            ;;
        nft)
            msg_warn "DPI string matching not yet implemented for nftables"
            msg_info "Consider using port-based blocking instead"
            ;;
        *)
            msg_err "DPI not supported on ${FW_BACKEND}"
            ;;
    esac

    tui_pause
}

_aa_enable_rate_limiting() {
    local rate
    rate=$(tui_prompt "Max new connections per IP per minute" "30")
    [[ "$rate" =~ ^[0-9]+$ && "$rate" -gt 0 ]] || { msg_err "Invalid rate: must be a positive number"; tui_pause; return; }

    fw_init_chains

    # Rate limit new incoming connections globally
    case "${FW_BACKEND}" in
        iptables)
            if ! iptables -C "${FORTIFY_CHAIN}_IN" -p tcp --syn \
                -m hashlimit --hashlimit-above "${rate}/minute" --hashlimit-mode srcip \
                --hashlimit-name "fortify_global" -j DROP 2>/dev/null; then
                iptables -A "${FORTIFY_CHAIN}_IN" -p tcp --syn \
                    -m hashlimit --hashlimit-above "${rate}/minute" --hashlimit-mode srcip \
                    --hashlimit-name "fortify_global" -j DROP \
                    -m comment --comment "fortify-antabuse-ratelimit"
            fi
            ;;
        nft)
            if ! nft list chain inet fortify input 2>/dev/null | grep "fortify-antabuse-ratelimit" >/dev/null 2>&1; then
                nft add rule inet fortify input tcp flags syn \
                    meter fortify_global "{ ip saddr limit rate over ${rate}/minute }" drop \
                    comment "\"fortify-antabuse-ratelimit\"" 2>/dev/null || log_warn "nft rate limit rule failed"
            fi
            ;;
    esac

    fw_save
    msg_ok "Connection rate limited to ${rate}/min per IP"
    tui_pause
}

_aa_set_conntrack() {
    local current
    current=$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo "unknown")
    msg_info "Current conntrack max: ${current}"

    local new_max
    new_max=$(tui_prompt "New conntrack max" "131072")
    [[ "$new_max" =~ ^[0-9]+$ && "$new_max" -ge 1024 ]] || { msg_err "Invalid value: must be numeric and >= 1024"; tui_pause; return; }

    _sysctl_persist "net.netfilter.nf_conntrack_max" "$new_max"

    msg_ok "conntrack max set to ${new_max}"
    tui_pause
}

_aa_block_ip_interactive() {
    local ip
    ip=$(tui_prompt "IP or CIDR range to block (e.g. 1.2.3.4 or 10.0.0.0/8)")

    if [[ -z "$ip" ]]; then
        return
    fi

    if ! is_valid_ip "$ip" && ! is_valid_cidr "$ip"; then
        msg_err "Invalid IP/CIDR: ${ip}"
        tui_pause
        return
    fi

    fw_init_chains
    fw_block_ip "$ip" "fortify-antabuse-manual"
    fw_save
    msg_ok "Blocked: ${ip}"
    tui_pause
}

_aa_whitelist_ip_interactive() {
    local ip
    ip=$(tui_prompt "IP or CIDR range to whitelist (e.g. 1.2.3.4 or 10.0.0.0/8)")

    if [[ -z "$ip" ]]; then
        return
    fi

    if ! is_valid_ip "$ip" && ! is_valid_cidr "$ip"; then
        msg_err "Invalid IP address: ${ip}"
        tui_pause
        return
    fi

    fw_init_chains
    fw_allow_ip "$ip" "fortify-antabuse-whitelist"
    fw_save
    msg_ok "Whitelisted: ${ip}"
    tui_pause
}

_aa_view_blocked() {
    msg_header "Blocked IPs (Fortify-managed)"

    case "${FW_BACKEND}" in
        iptables)
            echo ""
            iptables -L "${FORTIFY_CHAIN}_IN" -n 2>/dev/null | \
                awk '/DROP/ && !/dpt:/ {print "  " $4}' | sort -u
            echo ""
            local count
            count=$(iptables -L "${FORTIFY_CHAIN}_IN" -n 2>/dev/null | awk '/DROP/ && !/dpt:/ {c++} END {print c+0}')
            msg_info "${count} IPs blocked"
            ;;
        nft)
            nft list chain inet fortify input 2>/dev/null | awk '/drop/ && /saddr/ { print "  " $0 }'
            ;;
        *)
            msg_info "View not available for ${FW_BACKEND}"
            ;;
    esac

    tui_pause
}

_aa_apply_all() {
    if ! tui_confirm "Enable all anti-abuse protections?"; then
        return
    fi

    fw_init_chains

    msg_info "Blocking SMTP..."
    fw_block_port_out "25" "tcp" "fortify-antabuse-smtp"
    fw_block_port_out "465" "tcp" "fortify-antabuse-smtp"
    fw_block_port_out "587" "tcp" "fortify-antabuse-smtp"

    msg_info "Blocking torrent ports..."
    for port in 6881 6882 6883 6884 6885 6886 6887 6888 6889 6969 1337 2710 4662 4672 51413 58261 58262; do
        fw_block_port_out "$port" "tcp" "fortify-antabuse-torrent"
        fw_block_port_out "$port" "udp" "fortify-antabuse-torrent"
    done

    msg_info "Enabling connection rate limiting (30/min per IP)..."
    case "${FW_BACKEND}" in
        iptables)
            if ! iptables -C "${FORTIFY_CHAIN}_IN" -p tcp --syn \
                -m hashlimit --hashlimit-above "30/minute" --hashlimit-mode srcip \
                --hashlimit-name "fortify_global" -j DROP 2>/dev/null; then
                iptables -A "${FORTIFY_CHAIN}_IN" -p tcp --syn \
                    -m hashlimit --hashlimit-above "30/minute" --hashlimit-mode srcip \
                    --hashlimit-name "fortify_global" -j DROP \
                    -m comment --comment "fortify-antabuse-ratelimit"
            fi
            ;;
        nft)
            if ! nft list chain inet fortify input 2>/dev/null | grep "fortify-antabuse-ratelimit" >/dev/null 2>&1; then
                nft add rule inet fortify input tcp flags syn \
                    meter fortify_global "{ ip saddr limit rate over 30/minute }" drop \
                    comment "\"fortify-antabuse-ratelimit\"" 2>/dev/null || log_warn "nft rate limit rule failed"
            fi
            ;;
    esac

    msg_info "Setting conntrack limits..."
    _sysctl_persist "net.netfilter.nf_conntrack_max" "131072" 2>/dev/null || true

    fw_save
    msg_ok "All anti-abuse protections enabled!"
    tui_pause
}
