#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/firewall_mod.sh
# System firewall audit & hardening

# ── Metadata ────────────────────────────────────────────────

firewall_mod_name() { echo "Firewall"; }
firewall_mod_describe() { echo "System firewall audit, SYN flood, port scan protection"; }

# ── Detection (always active) ───────────────────────────────

firewall_mod_detect() {
    # Always active — every server has networking
    return 0
}

firewall_mod_info() {
    local info="Firewall"
    case "${FW_BACKEND}" in
        iptables)  info+=" (iptables)" ;;
        nft)       info+=" (nftables)" ;;
        ufw)       info+=" (ufw)" ;;
        firewalld) info+=" (firewalld)" ;;
        none)      info+=" ${C_RED}(NONE DETECTED)${C_RESET}" ;;
    esac

    # Count open ports
    local open_ports
    open_ports=$(count_listen_tcp)
    info+=" ${open_ports} ports open"

    echo "$info"
}

# ── Scoring ─────────────────────────────────────────────────

firewall_mod_score() {
    local score=100

    # No firewall at all
    [[ "$FW_BACKEND" == "none" ]] && { echo "0"; return; }

    # Check SYN cookies
    local syncookies
    syncookies=$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null || echo "0")
    [[ $syncookies -ne 1 ]] && score=$((score - 15))

    # Check if too many ports open (more than 10)
    local open_ports
    open_ports=$(count_listen_tcp)
    [[ $open_ports -gt 10 ]] && score=$((score - 10))
    [[ $open_ports -gt 20 ]] && score=$((score - 10))

    # Check if IPv6 is enabled but not filtered
    if [[ -f /proc/sys/net/ipv6/conf/all/disable_ipv6 ]]; then
        local ipv6_disabled
        ipv6_disabled=$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null || echo "0")
        if [[ $ipv6_disabled -eq 0 ]]; then
            # IPv6 enabled — check if ip6tables has rules
            if has_cmd ip6tables; then
                local ip6_rules
                ip6_rules=$(ip6tables -L -n 2>/dev/null | grep -cEv '^$|Chain|target' || echo "0")
                [[ $ip6_rules -lt 3 ]] && score=$((score - 15))
            fi
        fi
    fi

    # Check ICMP (ping) — not rate limited = minor issue
    if has_cmd iptables; then
        { iptables -L "${FORTIFY_CHAIN}_IN" -n 2>/dev/null || true; } | grep -q "icmp.*echo-request.*limit" || score=$((score - 5))
    fi

    # Check TCP flags validation
    case "${FW_BACKEND}" in
        iptables)
            iptables -C "${FORTIFY_CHAIN}_IN" -p tcp --tcp-flags SYN,FIN SYN,FIN -j DROP 2>/dev/null || score=$((score - 5))
            ;;
        nft)
            { nft list chain inet fortify input 2>/dev/null || true; } | grep -q '"fortify-bad-flags"' || score=$((score - 5))
            ;;
    esac

    # Check for Fortify chains/tables (are we managing this?)
    case "${FW_BACKEND}" in
        iptables)
            iptables -L "${FORTIFY_CHAIN}_IN" -n &>/dev/null || score=$((score - 10))
            ;;
        nft)
            nft list table inet fortify &>/dev/null || score=$((score - 10))
            ;;
    esac

    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

firewall_mod_findings() {
    [[ "$FW_BACKEND" == "none" ]] && { echo "CRITICAL:No firewall detected"; return; }

    echo "OK:Firewall active (${FW_BACKEND})"

    local syncookies
    syncookies=$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null || echo "0")
    [[ $syncookies -eq 1 ]] && echo "OK:SYN cookies enabled" || echo "WARN:SYN cookies disabled (SYN flood risk)"

    # Check TCP flags validation
    case "${FW_BACKEND}" in
        iptables)
            iptables -C "${FORTIFY_CHAIN}_IN" -p tcp --tcp-flags SYN,FIN SYN,FIN -j DROP 2>/dev/null && \
                echo "OK:TCP flags validation active" || echo "WARN:No TCP flags validation (malformed packet risk)"
            ;;
        nft)
            if nft list chain inet fortify input 2>/dev/null | grep -q '"fortify-bad-flags"'; then
                echo "OK:TCP flags validation active"
            else
                echo "WARN:No TCP flags validation (malformed packet risk)"
            fi
            ;;
    esac

    local open_ports
    open_ports=$(count_listen_tcp)
    [[ $open_ports -gt 10 ]] && echo "WARN:${open_ports} ports listening (review for unnecessary services)"
    return 0
}

# ── Menu ────────────────────────────────────────────────────

firewall_mod_menu() {
    set +e
    [[ -z "$FW_BACKEND" ]] && fw_detect_backend
    while true; do
        # Dynamic status checks for nft
        local _syn_st _inv_st _flags_st _icmp_st
        case "${FW_BACKEND}" in
            nft)
                nft list chain inet fortify input 2>/dev/null | grep "fortify-syn-limit" >/dev/null 2>&1 && _syn_st="${C_GREEN}active${C_RESET}" || _syn_st="${C_YELLOW}off${C_RESET}"
                nft list chain inet fortify input 2>/dev/null | grep "fortify-drop-invalid" >/dev/null 2>&1 && _inv_st="${C_GREEN}active${C_RESET}" || _inv_st="${C_YELLOW}off${C_RESET}"
                nft list chain inet fortify input 2>/dev/null | grep "fortify-bad-flags" >/dev/null 2>&1 && _flags_st="${C_GREEN}active${C_RESET}" || _flags_st="${C_YELLOW}off${C_RESET}"
                nft list chain inet fortify input 2>/dev/null | grep "fortify-icmp-limit" >/dev/null 2>&1 && _icmp_st="${C_GREEN}active${C_RESET}" || _icmp_st="${C_YELLOW}off${C_RESET}"
                ;;
            *)
                _syn_st="$(_fw_syn_status)"
                _inv_st=""; _flags_st=""; _icmp_st=""
                ;;
        esac

        local opts=(
            "Audit open ports"
            "SYN flood protection"
            "Invalid packet dropping"
            "TCP flags validation"
            "ICMP rate-limit (ping)"
            "Harden IPv6"
            "View Fortify firewall rules"
            "Flush all Fortify rules"
            "Save rules (persist reboot)"
            "Back"
        )
        local descs=(
            "Show all listening ports"
            "$_syn_st"
            "$_inv_st"
            "$_flags_st"
            "$_icmp_st"
            "Disable or filter IPv6"
            ""
            "Remove all rules managed by Fortify"
            ""
            ""
        )

        if tui_menu "Firewall Hardening (${FW_BACKEND})" opts descs; then
            case $MENU_RESULT in
                0) _fw_audit_ports ;;
                1) _fw_enable_syn_protection ;;
                2) _fw_enable_drop_invalid ;;
                3) fw_init_chains; fw_drop_bad_flags; msg_ok "TCP flags validation enabled"; tui_pause ;;
                4) _fw_enable_icmp_limit ;;
                5) _fw_harden_ipv6 ;;
                6) fw_status; tui_pause ;;
                7)
                    if tui_confirm "Remove all Fortify-managed firewall rules?"; then
                        fw_flush_fortify
                    fi
                    tui_pause
                    ;;
                8) fw_save; msg_ok "Rules saved"; tui_pause ;;
                9) return ;;
            esac
        else
            return
        fi
    done
}

firewall_mod_apply_profile() {
    local profile_file="$1"
    local section
    section=$(sed -n '/^\[firewall_mod\]/,/^\[/p' "$profile_file" 2>/dev/null)
    [[ -z "$section" ]] && return

    local syn_flood icmp ipv6 drop_invalid
    syn_flood=$(_profile_val "$section" "syn_flood_protection")
    icmp=$(_profile_val "$section" "icmp")
    ipv6=$(_profile_val "$section" "ipv6")
    drop_invalid=$(_profile_val "$section" "drop_invalid")

    fw_init_chains

    if [[ "$syn_flood" == "yes" ]]; then
        _sysctl_persist "net.ipv4.tcp_syncookies" "1"
        fw_syn_flood_protect
        msg_ok "SYN flood protection enabled (profile)"
    fi

    if [[ "$drop_invalid" == "yes" ]]; then
        fw_drop_invalid
        fw_drop_bad_flags
        msg_ok "Invalid packet and bad TCP flags dropping enabled (profile)"
    fi

    case "$icmp" in
        disable)
            fw_init_chains
            case "${FW_BACKEND}" in
                iptables)
                    if ! iptables -C "${FORTIFY_CHAIN}_IN" -p icmp --icmp-type echo-request -j DROP 2>/dev/null; then
                        iptables -A "${FORTIFY_CHAIN}_IN" -p icmp --icmp-type echo-request -j DROP \
                            -m comment --comment "fortify-icmp-block"
                    fi
                    ;;
                nft)
                    if ! nft list chain inet fortify input 2>/dev/null | grep -q '"fortify-icmp-block"'; then
                        nft add rule inet fortify input icmp type echo-request drop \
                            comment "\"fortify-icmp-block\""
                    fi
                    ;;
            esac
            msg_ok "ICMP disabled (profile)"
            ;;
        rate-limit)
            fw_icmp_ratelimit
            msg_ok "ICMP rate limited (profile)"
            ;;
    esac

    if [[ "$ipv6" == "disable" ]]; then
        _sysctl_persist "net.ipv6.conf.all.disable_ipv6" "1"
        _sysctl_persist "net.ipv6.conf.default.disable_ipv6" "1"
        msg_ok "IPv6 disabled (profile)"
    fi

    fw_save
}

firewall_mod_backup_paths() {
    [[ -f /etc/iptables/rules.v4 ]] && echo "/etc/iptables/rules.v4"
    [[ -f /etc/iptables/rules.v6 ]] && echo "/etc/iptables/rules.v6"
    [[ -f /etc/nftables.d/fortify.nft ]] && echo "/etc/nftables.d/fortify.nft"
}

# ── Internal helpers ────────────────────────────────────────

_fw_syn_status() {
    local val
    val=$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null || echo "0")
    if [[ $val -eq 1 ]]; then
        echo "${C_GREEN}enabled${C_RESET}"
    else
        echo "${C_RED}disabled${C_RESET}"
    fi
}

_fw_audit_ports() {
    msg_header "Open Ports Audit"
    echo ""
    echo -e "  ${C_BOLD}Proto  Port   Process${C_RESET}"
    echo -e "  ${C_DIM}─────  ─────  ───────${C_RESET}"

    { list_listen_tcp 2>/dev/null || true; } | grep LISTEN | while read -r _ _ _ local_addr _ _ process || [[ -n "$local_addr" ]]; do
        # Extract port after last colon (no forks)
        local port="${local_addr##*:}"
        local proto="tcp"
        # Extract process name via bash regex (no sed fork)
        local proc_name="unknown"
        [[ "$process" =~ users:\(\(\"([^\"]+) ]] && proc_name="${BASH_REMATCH[1]}"

        # Color-code known dangerous ports
        local color="${C_WHITE}"
        case "$port" in
            22)   color="${C_YELLOW}" ;;
            25|465|587) color="${C_RED}" ;;
            3306|5432|6379|27017) color="${C_RED}" ;;
            3389|23) color="${C_RED}" ;;
        esac

        printf "  ${color}%-6s %-6s %s${C_RESET}\n" "$proto" "$port" "$proc_name"
    done

    # Also UDP
    { list_listen_udp 2>/dev/null || true; } | grep -v '^State' | while read -r _ _ _ local_addr _ process || [[ -n "$local_addr" ]]; do
        local port="${local_addr##*:}"
        local proc_name="unknown"
        [[ "$process" =~ users:\(\(\"([^\"]+) ]] && proc_name="${BASH_REMATCH[1]}"
        printf "  %-6s %-6s %s\n" "udp" "$port" "$proc_name"
    done

    echo ""
    tui_pause
}

_fw_enable_syn_protection() {
    fw_init_chains
    _sysctl_persist "net.ipv4.tcp_syncookies" "1"
    fw_syn_flood_protect
    msg_ok "SYN flood protection enabled"
    tui_pause
}

_fw_enable_drop_invalid() {
    fw_init_chains
    fw_drop_invalid
    msg_ok "Invalid packet dropping enabled"
    tui_pause
}

_fw_enable_icmp_limit() {
    fw_init_chains
    fw_icmp_ratelimit
    msg_ok "ICMP rate limiting enabled (1/sec, burst 4)"
    tui_pause
}

_fw_harden_ipv6() {
    set +e
    local _ipv6_opts=("Disable IPv6 completely" "Keep IPv6 but add filters" "Back")
    local _ipv6_descs=("Safest if you don't need IPv6" "For servers that need IPv6" "")

    if tui_menu "IPv6 Hardening" _ipv6_opts _ipv6_descs; then
        case $MENU_RESULT in
            0)
                if tui_confirm "Disable IPv6? (requires reboot for full effect)"; then
                    _sysctl_persist "net.ipv6.conf.all.disable_ipv6" "1"
                    _sysctl_persist "net.ipv6.conf.default.disable_ipv6" "1"
                    msg_ok "IPv6 disabled"
                fi
                ;;
            1)
                msg_info "Adding basic IPv6 filter rules..."
                if has_cmd ip6tables; then
                    fw_init_chains
                    ip6tables -C "${FORTIFY_CHAIN}_IN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || \
                        ip6tables -A "${FORTIFY_CHAIN}_IN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null
                    ip6tables -C "${FORTIFY_CHAIN}_IN" -i lo -j ACCEPT 2>/dev/null || \
                        ip6tables -A "${FORTIFY_CHAIN}_IN" -i lo -j ACCEPT 2>/dev/null
                    ip6tables -C "${FORTIFY_CHAIN}_IN" -p ipv6-icmp -j ACCEPT 2>/dev/null || \
                        ip6tables -A "${FORTIFY_CHAIN}_IN" -p ipv6-icmp -j ACCEPT 2>/dev/null
                    msg_ok "Basic IPv6 filtering applied"
                else
                    msg_err "ip6tables not available"
                fi
                ;;
            2) return ;;
        esac
    fi
    tui_pause
}
