#!/usr/bin/env bash
# ╔══════════════════════════════════════════════════════════╗
# ║  Fortify — Universal Proxy & VPN Security Hardener      ║
# ║  https://github.com/samnet/fortify                      ║
# ║  Harden everything. Trust nothing.                      ║
# ╚══════════════════════════════════════════════════════════╝

set -euo pipefail

# ── Resolve install directory ───────────────────────────────
# Resolve symlinks to find real install directory
_self="${BASH_SOURCE[0]}"
_self="$(readlink -f "$_self" 2>/dev/null || echo "$_self")"
SCRIPT_DIR="$(cd "$(dirname "$_self")" && pwd)"
export FORTIFY_DIR="${FORTIFY_DIR:-${SCRIPT_DIR}}"

# ── Source core modules ─────────────────────────────────────
for _src in utils tui backup firewall loader scorer notify updater deployer; do
    source "${FORTIFY_DIR}/core/${_src}.sh" || { echo "FATAL: Failed to load core/${_src}.sh"; exit 1; }
done

# ── CLI argument parsing ────────────────────────────────────
ACTION=""
ACTION_ARG=""

_set_action() {
    [[ -n "$ACTION" ]] && { echo "Error: conflicting flags --${ACTION} and $1" >&2; exit 1; }
    ACTION="$2"
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --scan)        _set_action "$1" "scan" ;;
            --profile)
                _set_action "$1" "profile"
                ACTION_ARG="${2:-}"
                [[ -z "$ACTION_ARG" ]] && { echo "Error: --profile requires a name"; exit 1; }
                shift
                ;;
            --harden-all)  _set_action "$1" "harden-all" ;;
            --deploy)      _set_action "$1" "deploy" ;;
            --backup)      _set_action "$1" "backup" ;;
            --restore)
                _set_action "$1" "restore"
                ACTION_ARG="${2:-}"
                [[ -z "$ACTION_ARG" ]] && { echo "Error: --restore requires a backup name"; exit 1; }
                shift
                ;;
            --update)      _set_action "$1" "update" ;;
            --update-geodat) _set_action "$1" "update-geodat" ;;
            --uninstall)   _set_action "$1" "uninstall" ;;
            --status)      _set_action "$1" "status" ;;
            --json)        _set_action "$1" "json" ;;
            --dry-run)     export FORTIFY_DRY_RUN=1 ;;
            --verify)      _set_action "$1" "verify" ;;
            --debug)       export FORTIFY_DEBUG=1 ;;
            --help|-h)     _set_action "$1" "help" ;;
            --version|-v)  _set_action "$1" "version" ;;
            *)
                msg_err "Unknown option: $1"
                msg_info "Run 'fortify --help' for usage"
                exit 1
                ;;
        esac
        shift
    done
}

# ── Help ────────────────────────────────────────────────────
show_help() {
    echo -e "${C_BOLD}Fortify${C_RESET} v${FORTIFY_VERSION} — Universal Proxy & VPN Security Hardener"
    echo ""
    echo -e "${C_BOLD}Usage:${C_RESET}"
    echo "  fortify                       Launch interactive TUI"
    echo "  fortify --scan                Scan and print security score"
    echo "  fortify --profile <name>      Apply a security profile"
    echo "  fortify --harden-all          Apply all recommended hardening"
    echo "  fortify --backup              Backup all managed configs"
    echo "  fortify --restore <name>      Restore from a backup"
    echo "  fortify --deploy              Deploy new proxy/VPN backend"
    echo "  fortify --update              Update Fortify + geo-databases"
    echo "  fortify --update-geodat       Update only geo-databases"
    echo "  fortify --status              One-line status (for monitoring)"
    echo "  fortify --json                JSON security report"
    echo "  fortify --verify              Health check — verify rules and services"
    echo "  fortify --uninstall           Remove Fortify cleanly"
    echo ""
    echo -e "${C_BOLD}Options:${C_RESET}"
    echo "  --dry-run                     Preview changes without applying them"
    echo "  --debug                       Enable debug logging (combine with any command)"
    echo "  --help, -h                    Show this help"
    echo "  --version, -v                 Show version"
    echo ""
    echo -e "${C_BOLD}Profiles:${C_RESET}"
    echo "  public-share     Maximum security for publicly shared configs"
    echo "  private-use      Moderate security for personal use"
    echo "  reseller         Anti-abuse + monitoring for resellers"
    echo "  paranoid          Maximum lockdown"
}

# ── Non-interactive: Scan ───────────────────────────────────
do_scan() {
    msg_header "Fortify Security Scan"
    spinner_start "Scanning services..."
    load_modules || { spinner_stop; msg_err "Failed to load modules"; exit 1; }
    scan_services || { log_warn "scan_services encountered errors"; msg_warn "Some services could not be scanned"; }
    score_all_modules || { log_warn "score_all_modules encountered errors"; msg_warn "Some modules could not be scored"; }
    spinner_stop

    # Print detected services
    echo -e "\n  ${C_BOLD}Detected Services:${C_RESET}"
    if [[ ${#ACTIVE_MODULES[@]} -eq 0 ]]; then
        echo -e "  ${C_DIM}No services detected${C_RESET}"
    else
    local total=${#ACTIVE_MODULES[@]}
    local idx=0
    for mod in "${ACTIVE_MODULES[@]}"; do
        idx=$((idx + 1))
        local is_last=0
        [[ $idx -eq $total ]] && is_last=1
        local info
        info=$("${mod}_info" 2>/dev/null | head -1)
        [[ -z "$info" ]] && info=$("${mod}_name")
        local score=${MODULE_SCORES[$mod]:-0}
        local status="green"
        [[ $score -lt 70 ]] && status="yellow"
        [[ $score -lt 40 ]] && status="red"
        tui_tree_item "$is_last" "${info} (score: ${score})" "$status"
    done
    fi

    echo ""
    print_score_dashboard
    echo ""
    print_findings_summary
}

# ── Non-interactive: Status ─────────────────────────────────
do_status() {
    load_modules 2>>"${FORTIFY_LOG}" || { echo "fortify error=module_load_failed"; return 1; }
    scan_services 2>>"${FORTIFY_LOG}" || log_warn "scan_services failed in do_status"
    score_all_modules 2>>"${FORTIFY_LOG}" || log_warn "score_all_modules failed in do_status"
    local overall
    overall=$(calculate_overall_score)
    local grade
    grade=$(get_grade "$overall")
    echo "fortify score=${overall} grade=${grade} modules=${#ACTIVE_MODULES[@]}"
}

# ── Non-interactive: JSON report ────────────────────────────
do_json() {
    load_modules 2>>"${FORTIFY_LOG}" || { echo '{"error":"module_load_failed"}'; return 1; }
    scan_services 2>>"${FORTIFY_LOG}" || log_warn "scan_services failed in do_json"
    score_all_modules 2>>"${FORTIFY_LOG}" || log_warn "score_all_modules failed in do_json"
    generate_json_report
}

# ── Non-interactive: Backup ─────────────────────────────────
do_backup() {
    load_modules || { msg_err "Failed to load modules"; return 1; }
    scan_services || { log_warn "scan_services encountered errors in do_backup"; msg_warn "Some services could not be scanned"; }
    local paths=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && paths+=("$line")
    done < <(get_all_backup_paths)

    if [[ ${#paths[@]} -eq 0 ]]; then
        msg_warn "No config paths found to backup"
        return
    fi

    backup_create "manual" "${paths[@]}"
}

# ── Uninstall ──────────────────────────────────────────────
do_uninstall() {
    echo ""
    msg_warn "This will remove Fortify from your system:"
    echo -e "  - Remove ${FORTIFY_DIR}"
    echo -e "  - Remove /usr/local/bin/fortify symlink"
    echo -e "  - Remove Fortify firewall chains"
    echo -e "  - Remove /etc/cron.d/fortify-geodat"
    echo -e "  - Keep /var/lib/fortify/backups (your backups are safe)"
    echo -e "  - Keep /var/log/fortify.log"
    echo -e "  - Keep sysctl changes in /etc/sysctl.conf (manual review recommended)"
    echo ""

    if ! confirm "Proceed with uninstall?" "n"; then
        msg_info "Uninstall cancelled"
        return
    fi

    # Remove firewall rules
    fw_detect_backend
    fw_flush_fortify 2>/dev/null || true

    # Remove iptables chains
    if has_cmd iptables; then
        for chain in "${FORTIFY_CHAIN}_IN" "${FORTIFY_CHAIN}_OUT" "${FORTIFY_CHAIN}_FWD"; do
            iptables -D INPUT -j "$chain" 2>/dev/null || true
            iptables -D OUTPUT -j "$chain" 2>/dev/null || true
            iptables -D FORWARD -j "$chain" 2>/dev/null || true
            iptables -F "$chain" 2>/dev/null || true
            iptables -X "$chain" 2>/dev/null || true
        done
    fi

    # Remove ip6tables chains
    if has_cmd ip6tables; then
        for chain in "${FORTIFY_CHAIN}_IN" "${FORTIFY_CHAIN}_OUT" "${FORTIFY_CHAIN}_FWD"; do
            ip6tables -D INPUT -j "$chain" 2>/dev/null || true
            ip6tables -D OUTPUT -j "$chain" 2>/dev/null || true
            ip6tables -D FORWARD -j "$chain" 2>/dev/null || true
            ip6tables -F "$chain" 2>/dev/null || true
            ip6tables -X "$chain" 2>/dev/null || true
        done
    fi

    # Remove nft table
    if has_cmd nft; then
        nft delete table inet fortify 2>/dev/null || true
    fi

    # Remove cron
    rm -f /etc/cron.d/fortify-geodat

    # Remove fail2ban jails
    rm -f /etc/fail2ban/filter.d/fortify-*.conf
    rm -f /etc/fail2ban/jail.d/fortify*.conf
    service_restart fail2ban 2>/dev/null || true

    # Remove logrotate config
    rm -f /etc/logrotate.d/fortify

    # Remove notification config
    rm -f /etc/fortify/notify.conf
    rmdir /etc/fortify 2>/dev/null || true

    # Remove symlink
    rm -f /usr/local/bin/fortify

    # Remove install dir (safety: validate path prefix)
    if [[ -z "$FORTIFY_DIR" ]]; then
        msg_err "Refusing to rm -rf: FORTIFY_DIR is empty"
        return 1
    fi
    local uninstalled=0
    case "$FORTIFY_DIR" in
        /opt/fortify|/opt/fortify/*|/usr/local/fortify|/usr/local/fortify/*)
            if [[ -d "$FORTIFY_DIR" && -f "${FORTIFY_DIR}/fortify.sh" ]]; then
                rm -rf "${FORTIFY_DIR}"
                uninstalled=1
            else
                msg_err "Refusing to rm -rf: ${FORTIFY_DIR} missing fortify.sh"
                return 1
            fi
            ;;
        *)
            msg_err "Refusing to rm -rf: FORTIFY_DIR '${FORTIFY_DIR}' is not under an expected prefix"
            return 1
            ;;
    esac

    [[ $uninstalled -eq 1 ]] && msg_ok "Fortify has been uninstalled."
    msg_info "Backups preserved at /var/lib/fortify/backups/"
    msg_info "Log preserved at /var/log/fortify.log"
}

# ── Non-interactive: Health check ─────────────────────────
do_health_check() {
    msg_header "Fortify Health Check"

    local pass=0 fail=0

    # Check modules load
    if load_modules 2>/dev/null; then
        msg_ok "Module loader: OK (${#LOADED_MODULES[@]} modules)"
        pass=$((pass + 1))
    else
        msg_err "Module loader: FAILED"
        fail=$((fail + 1))
    fi

    # Check service detection
    if scan_services 2>/dev/null; then
        msg_ok "Service detection: OK (${#ACTIVE_MODULES[@]} active)"
        pass=$((pass + 1))
    else
        msg_err "Service detection: FAILED"
        fail=$((fail + 1))
    fi

    # Check firewall backend
    if [[ "$FW_BACKEND" != "none" ]]; then
        msg_ok "Firewall backend: ${FW_BACKEND}"
        pass=$((pass + 1))

        # Verify fortify chains exist
        case "$FW_BACKEND" in
            iptables)
                if iptables -L "${FORTIFY_CHAIN}_IN" -n &>/dev/null; then
                    msg_ok "Firewall chains: present"
                    pass=$((pass + 1))
                else
                    msg_warn "Firewall chains: not initialized (run a module to create them)"
                    fail=$((fail + 1))
                fi
                ;;
            nft)
                if nft list table inet fortify &>/dev/null; then
                    msg_ok "Firewall table: present"
                    pass=$((pass + 1))
                else
                    msg_warn "Firewall table: not initialized"
                    fail=$((fail + 1))
                fi
                ;;
        esac
    else
        msg_warn "Firewall backend: none detected"
        fail=$((fail + 1))
    fi

    # Check log file
    if [[ -w "$FORTIFY_LOG" ]]; then
        msg_ok "Log file: writable"
        pass=$((pass + 1))
    else
        msg_err "Log file: not writable (${FORTIFY_LOG})"
        fail=$((fail + 1))
    fi

    # Check backup directory
    if [[ -d "$FORTIFY_BACKUP_DIR" ]]; then
        msg_ok "Backup directory: exists"
        pass=$((pass + 1))
    else
        msg_warn "Backup directory: missing (${FORTIFY_BACKUP_DIR})"
        fail=$((fail + 1))
    fi

    # Summary
    echo ""
    if [[ $fail -eq 0 ]]; then
        msg_ok "${C_BOLD}Health check passed${C_RESET} (${pass} checks OK)"
    else
        msg_warn "${C_BOLD}Health check: ${pass} passed, ${fail} failed${C_RESET}"
    fi

    return $fail
}

# ── Interactive TUI: Main Dashboard ─────────────────────────
draw_dashboard() {
    set +e
    local w
    w=$(get_term_width)
    [[ $w -gt 68 ]] && w=68

    # Clean redraw (cursor home + clear to end — no flicker, no stale content)
    echo -ne '\033[H\033[J'

    # Header
    tui_box_top "$w"
    tui_box_line "$w" "  ${C_BOLD}${SYM_SHIELD} Fortify${C_RESET} v${FORTIFY_VERSION}" "left"
    tui_box_line "$w" "  ${C_DIM}Harden everything. Trust nothing.${C_RESET}" "left"
    tui_box_line "$w" "  ${C_DIM}by Sam — SamNet Technologies${C_RESET}" "left"
    tui_box_sep "$w"
    tui_box_line "$w" "  ${C_BOLD}Detected Services:${C_RESET}"

    local total=${#ACTIVE_MODULES[@]}
    if [[ $total -eq 0 ]]; then
        tui_box_line "$w" "  ${C_DIM}  No services detected${C_RESET}"
    else
        local idx=0
        for mod in "${ACTIVE_MODULES[@]}"; do
            idx=$((idx + 1))
            local is_last=0
            [[ $idx -eq $total ]] && is_last=1

            local info_line
            info_line=$("${mod}_info" 2>/dev/null | head -1)
            [[ -z "$info_line" ]] && info_line=$("${mod}_name")

            local score=${MODULE_SCORES[$mod]:-0}
            local status="green"
            [[ $score -lt 70 ]] && status="yellow"
            [[ $score -lt 40 ]] && status="red"

            local connector
            if [[ "$is_last" == "1" ]]; then
                connector="${BOX_TREE_L}${BOX_THIN_H}${BOX_THIN_H}"
            else
                connector="${BOX_TREE_T}${BOX_THIN_H}${BOX_THIN_H}"
            fi

            local sym
            case "$status" in
                green)  sym="${C_GREEN}${SYM_CHECK}${C_RESET}" ;;
                yellow) sym="${C_YELLOW}${SYM_WARN}${C_RESET}" ;;
                red)    sym="${C_RED}${SYM_CROSS}${C_RESET}" ;;
            esac

            tui_box_line "$w" "  ${C_DIM}${connector}${C_RESET} ${sym} ${info_line}"
        done
    fi

    tui_box_empty "$w"

    # Security score
    local overall
    overall=$(calculate_overall_score)
    local grade
    grade=$(get_grade "$overall")
    local grade_color
    grade_color=$(get_grade_color "$overall")

    tui_box_line "$w" "  ${C_BOLD}Security Score:${C_RESET} $(tui_progress_bar "$overall" 100 20)  ${grade_color}[${grade}]${C_RESET}"

    # Top findings
    tui_box_empty "$w"
    local findings_output
    findings_output=$(print_findings_summary 2>/dev/null)
    if [[ -n "$findings_output" ]]; then
        while IFS= read -r line; do
            tui_box_line "$w" "$line"
        done <<< "$findings_output"
    fi

    tui_box_empty "$w"
    tui_box_sep "$w"

    # Menu options — show active modules as numbered options
    tui_box_empty "$w"
    local menu_idx=1
    for mod in "${ACTIVE_MODULES[@]}"; do
        local name desc
        name=$("${mod}_name")
        desc=$("${mod}_describe")
        local score_label="${MODULE_SCORES[$mod]:-0}"
        tui_box_line "$w" "  ${C_CYAN}[${menu_idx}]${C_RESET} ${C_BOLD}${name}${C_RESET}  ${C_DIM}(${score_label}/100)${C_RESET}"
        menu_idx=$((menu_idx + 1))
    done

    tui_box_empty "$w"
    tui_box_line "$w" "  ${C_DIM}[d] Deploy  [p] Profile  [b] Backup  [n] Notify  [u] Update  [h] Help  [q] Quit${C_RESET}"
    tui_box_bottom "$w"
}

# ── Interactive TUI: Main loop ──────────────────────────────
run_tui() {
    if [[ ! -t 0 ]]; then
        msg_err "TUI requires an interactive terminal. Use --scan for non-interactive mode."
        exit 1
    fi
    tui_init
    cursor_hide

    # Disable set -e for interactive TUI (menus return non-zero on cancel, which is normal)
    set +e

    # Initial scan
    spinner_start "Scanning services..."
    load_modules || { spinner_stop; msg_err "Failed to load modules"; exit 1; }
    scan_services || log_warn "scan_services encountered errors during TUI init"
    score_all_modules || log_warn "score_all_modules encountered errors during TUI init"
    spinner_stop
    set +e  # TUI loop: menus/actions return non-zero on cancel — that's normal, not an error

    while true; do
        draw_dashboard

        echo ""
        printf '  %bEnter choice:%b ' "${C_CYAN}" "${C_RESET}"
        cursor_show
        # Flush any leftover input from previous menu
        while IFS= read -rsn1 -t 0.05 _ 2>/dev/null; do :; done
        local key
        key=$(read_key)
        cursor_hide

        case "$key" in
            [1-9])
                local idx=$((key - 1))
                if [[ $idx -lt ${#ACTIVE_MODULES[@]} ]]; then
                    local mod="${ACTIVE_MODULES[$idx]}"
                    cursor_show
                    "${mod}_menu"
                    cursor_hide
                    invalidate_scores
                    score_all_modules || true
                fi
                ;;
            d|D)
                cursor_show
                run_deploy_menu
                cursor_hide
                # Rescan after deploy
                spinner_start "Rescanning..."
                scan_services || true
                invalidate_scores
                score_all_modules || true
                spinner_stop
                ;;
            p|P)
                cursor_show
                run_profile_picker
                cursor_hide
                invalidate_scores
                score_all_modules || log_warn "Re-scoring failed after profile apply"
                ;;
            b|B)
                cursor_show
                run_backup_menu
                cursor_hide
                ;;
            n|N)
                cursor_show
                notify_setup_menu
                cursor_hide
                ;;
            u|U)
                cursor_show
                updater_menu
                cursor_hide
                ;;
            h|H)
                cursor_show
                run_help_menu
                cursor_hide
                ;;
            r|R)
                spinner_start "Rescanning..."
                scan_services || log_warn "Rescan encountered errors"
                invalidate_scores
                score_all_modules || log_warn "Re-scoring encountered errors"
                spinner_stop
                ;;
            q|Q)
                cursor_show
                screen_clear
                msg_ok "Fortify session ended. Stay secure!"
                exit 0
                ;;
        esac
    done
}

# ── Help system ────────────────────────────────────────────
run_help_menu() {
    local opts=(
        "About Fortify"
        "Xray / VLESS / VMess"
        "WireGuard"
        "DNS Tunneling (DNSTT)"
        "sing-box"
        "Hysteria 2"
        "OpenVPN"
        "SSH Hardening"
        "Firewall & Anti-Abuse"
        "Profiles & Scoring"
        "Back"
    )
    local descs=(
        "What is Fortify and how it works"
        "Xray-core, 3X-UI, Marzban, Reality"
        "Fast modern VPN with peer management"
        "Route traffic through DNS queries"
        "Universal proxy platform"
        "QUIC-based high-speed proxy"
        "Traditional VPN with TLS hardening"
        "SSH security, fail2ban, key-only auth"
        "iptables/nft rules, rate limiting, DPI"
        "Security profiles and scoring system"
        "Return to dashboard"
    )

    while true; do
        if tui_menu "Help & Documentation" opts descs; then
            case $MENU_RESULT in
                0)  _help_about ;;
                1)  _help_xray ;;
                2)  _help_wireguard ;;
                3)  _help_dnstt ;;
                4)  _help_singbox ;;
                5)  _help_hysteria ;;
                6)  _help_openvpn ;;
                7)  _help_ssh ;;
                8)  _help_firewall ;;
                9)  _help_profiles ;;
                10) return ;;
            esac
        else
            return
        fi
    done
}

_help_page() {
    local title="$1"; shift
    echo ""
    msg_header "$title"
    echo ""
    for line in "$@"; do
        echo -e "  $line"
    done
    echo ""
    tui_pause
}

_help_about() {
    _help_page "About Fortify" \
        "${C_BOLD}Fortify${C_RESET} v${FORTIFY_VERSION}" \
        "${C_DIM}Harden everything. Trust nothing.${C_RESET}" \
        "" \
        "Universal security hardener for proxy and VPN servers." \
        "Auto-detects running services, scores their security posture," \
        "and hardens them with one-click profiles or granular controls." \
        "" \
        "${C_BOLD}Supported backends:${C_RESET}" \
        "  Xray (VLESS/VMess/Trojan) | WireGuard | sing-box" \
        "  Hysteria 2 | OpenVPN | DNSTT | SSH | nftables/iptables" \
        "" \
        "${C_BOLD}Recommended workflow:${C_RESET}" \
        "  1. Install your proxy/VPN backend separately" \
        "  2. Run ${C_CYAN}fortify${C_RESET} to auto-detect and harden it" \
        "  3. Use the Deploy menu for quick setup if needed" \
        "" \
        "${C_BOLD}CLI usage:${C_RESET}" \
        "  ${C_CYAN}fortify${C_RESET}                  Interactive TUI" \
        "  ${C_CYAN}fortify --scan${C_RESET}            Full security scan" \
        "  ${C_CYAN}fortify --status${C_RESET}          One-line score" \
        "  ${C_CYAN}fortify --json${C_RESET}            JSON report" \
        "  ${C_CYAN}fortify --profile NAME${C_RESET}    Apply hardening profile" \
        "  ${C_CYAN}fortify --deploy${C_RESET}          Deploy a new backend" \
        "  ${C_CYAN}fortify --backup${C_RESET}          Backup all configs" \
        "" \
        "${C_BOLD}Install:${C_RESET}" \
        "  ${C_CYAN}bash <(curl -sL https://github.com/SamNet-dev/fortify/raw/main/install.sh)${C_RESET}" \
        "" \
        "${C_BOLD}Path:${C_RESET} /opt/fortify/ | ${C_BOLD}Binary:${C_RESET} /usr/local/bin/fortify" \
        "" \
        "${C_DIM}Created by ${C_RESET}${C_BOLD}Sam — SamNet Technologies${C_RESET}" \
        "${C_DIM}github.com/SamNet-dev/fortify${C_RESET}"
}

_help_xray() {
    _help_page "Xray / VLESS / VMess" \
        "${C_BOLD}Xray-core${C_RESET} is a high-performance proxy platform supporting" \
        "VLESS, VMess, Trojan, and Shadowsocks protocols." \
        "" \
        "${C_BOLD}What Fortify does:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Detects Xray, 3X-UI, Marzban, and Hiddify panels" \
        "  ${C_CYAN}*${C_RESET} Enables traffic sniffing (protocol detection)" \
        "  ${C_CYAN}*${C_RESET} Blocks geo-regions (CN, RU, IR, etc.)" \
        "  ${C_CYAN}*${C_RESET} Blocks private IP ranges (anti-probe)" \
        "  ${C_CYAN}*${C_RESET} Blocks torrent/SMTP/database ports via routing" \
        "  ${C_CYAN}*${C_RESET} Ads/malware domain blocking via geosite" \
        "" \
        "${C_BOLD}Deploy options:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Xray-core standalone (VLESS+TCP, VLESS+WS, VMess+WS)" \
        "  ${C_CYAN}*${C_RESET} 3X-UI panel — web UI with user management" \
        "  ${C_CYAN}*${C_RESET} Marzban panel — Docker-based multi-protocol"
}

_help_wireguard() {
    _help_page "WireGuard" \
        "${C_BOLD}WireGuard${C_RESET} is a modern, fast VPN with minimal attack surface." \
        "Uses state-of-the-art cryptography (Curve25519, ChaCha20)." \
        "" \
        "${C_BOLD}What Fortify does:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Detects active WireGuard interfaces and peers" \
        "  ${C_CYAN}*${C_RESET} Audits config file permissions (must be 600)" \
        "  ${C_CYAN}*${C_RESET} Checks for PresharedKey on every peer" \
        "  ${C_CYAN}*${C_RESET} Detects stale peers (no handshake)" \
        "  ${C_CYAN}*${C_RESET} Opens firewall port for WireGuard traffic" \
        "" \
        "${C_BOLD}Deploy:${C_RESET} Generates server keys, creates wg0 config," \
        "enables IP forwarding, and starts the interface."
}

_help_dnstt() {
    _help_page "DNS Tunneling (DNSTT)" \
        "${C_BOLD}DNSTT${C_RESET} routes traffic through DNS queries, bypassing" \
        "most firewalls and deep packet inspection (DPI) systems." \
        "" \
        "${C_BOLD}What Fortify does:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Detects running dnstt-server process" \
        "  ${C_CYAN}*${C_RESET} Checks listening port and firewall rules" \
        "  ${C_CYAN}*${C_RESET} Monitors upstream connectivity" \
        "" \
        "${C_BOLD}Deploy:${C_RESET} Uses ${C_BOLD}dnstm-setup${C_RESET} by SamNet Technologies" \
        "for full interactive deployment including:" \
        "  ${C_CYAN}*${C_RESET} NoizDNS (DPI-resistant fork)" \
        "  ${C_CYAN}*${C_RESET} SOCKS5 upstream proxy" \
        "  ${C_CYAN}*${C_RESET} Systemd service creation" \
        "" \
        "${C_DIM}github.com/SamNet-dev/dnstm-setup${C_RESET}"
}

_help_singbox() {
    _help_page "sing-box" \
        "${C_BOLD}sing-box${C_RESET} is a universal proxy platform supporting" \
        "Shadowsocks, VMess, VLESS, Trojan, Hysteria, TUIC, and more." \
        "" \
        "${C_BOLD}What Fortify does:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Detects sing-box process and config" \
        "  ${C_CYAN}*${C_RESET} Validates JSON configuration" \
        "  ${C_CYAN}*${C_RESET} Checks route rules and DNS settings" \
        "  ${C_CYAN}*${C_RESET} Opens firewall ports" \
        "" \
        "${C_BOLD}Deploy:${C_RESET} Downloads latest release for your architecture" \
        "and creates a systemd service."
}

_help_hysteria() {
    _help_page "Hysteria 2" \
        "${C_BOLD}Hysteria 2${C_RESET} is a QUIC-based proxy designed for" \
        "high-speed, low-latency connections in hostile networks." \
        "" \
        "${C_BOLD}What Fortify does:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Detects Hysteria process and version" \
        "  ${C_CYAN}*${C_RESET} Validates TLS certificate configuration" \
        "  ${C_CYAN}*${C_RESET} Checks auth password strength" \
        "  ${C_CYAN}*${C_RESET} Monitors masquerade settings" \
        "" \
        "${C_BOLD}Deploy:${C_RESET} Installs via official installer, prompts for" \
        "port and auth password, generates config file."
}

_help_openvpn() {
    _help_page "OpenVPN" \
        "${C_BOLD}OpenVPN${C_RESET} is a battle-tested VPN solution using" \
        "TLS for key exchange and AES/ChaCha20 for data encryption." \
        "" \
        "${C_BOLD}What Fortify does:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Detects OpenVPN server config and process" \
        "  ${C_CYAN}*${C_RESET} Enforces TLS 1.2+ minimum" \
        "  ${C_CYAN}*${C_RESET} Checks for tls-auth/tls-crypt (DoS protection)" \
        "  ${C_CYAN}*${C_RESET} Validates cipher strength (AES-256-GCM)" \
        "  ${C_CYAN}*${C_RESET} Configures DNS leak prevention" \
        "" \
        "${C_BOLD}Deploy:${C_RESET} Uses angristan/openvpn-install interactive" \
        "script for full PKI + server setup."
}

_help_ssh() {
    _help_page "SSH Hardening" \
        "${C_BOLD}SSH${C_RESET} is always detected and hardened by Fortify." \
        "" \
        "${C_BOLD}What Fortify does:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Detects password vs key-only authentication" \
        "  ${C_CYAN}*${C_RESET} Checks PermitRootLogin setting" \
        "  ${C_CYAN}*${C_RESET} Validates MaxAuthTries (min 4 enforced)" \
        "  ${C_CYAN}*${C_RESET} Installs and configures fail2ban" \
        "  ${C_CYAN}*${C_RESET} Disables X11Forwarding" \
        "" \
        "${C_BOLD}Safety:${C_RESET} Fortify ${C_RED}never${C_RESET} locks you out:" \
        "  ${C_CYAN}*${C_RESET} SSH port always allowed in firewall rules" \
        "  ${C_CYAN}*${C_RESET} Key-only mode skipped if no authorized_keys" \
        "  ${C_CYAN}*${C_RESET} MaxAuthTries minimum of 4 enforced" \
        "  ${C_CYAN}*${C_RESET} Root login set to prohibit-password, not disabled"
}

_help_firewall() {
    _help_page "Firewall & Anti-Abuse" \
        "${C_BOLD}Firewall${C_RESET} module manages iptables/nftables rules." \
        "${C_BOLD}Anti-Abuse${C_RESET} module blocks common abuse patterns." \
        "" \
        "${C_BOLD}Firewall features:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Dual-stack IPv4+IPv6 with automatic mirroring" \
        "  ${C_CYAN}*${C_RESET} SYN flood protection with per-IP rate limiting" \
        "  ${C_CYAN}*${C_RESET} Invalid TCP flag detection (7 bad combos)" \
        "  ${C_CYAN}*${C_RESET} ICMP rate limiting" \
        "  ${C_CYAN}*${C_RESET} Connection limiting per IP" \
        "" \
        "${C_BOLD}Anti-Abuse features:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} SMTP port blocking (25, 465, 587)" \
        "  ${C_CYAN}*${C_RESET} Torrent port and DPI blocking" \
        "  ${C_CYAN}*${C_RESET} Connection flood detection" \
        "  ${C_CYAN}*${C_RESET} IP blacklisting"
}

_help_profiles() {
    _help_page "Profiles & Scoring" \
        "${C_BOLD}Profiles${C_RESET} apply predefined security settings across" \
        "all detected modules with a single command." \
        "" \
        "${C_BOLD}Available profiles:${C_RESET}" \
        "  ${C_CYAN}paranoid${C_RESET}      — Maximum lockdown (geo-block, DPI, strict SSH)" \
        "  ${C_CYAN}public-share${C_RESET}  — For shared/resold configs" \
        "  ${C_CYAN}private-use${C_RESET}   — Personal server hardening" \
        "  ${C_CYAN}reseller${C_RESET}      — Panel operator preset" \
        "" \
        "${C_BOLD}Scoring:${C_RESET} Each module scores 0-100 based on:" \
        "  ${C_CYAN}*${C_RESET} Configuration security (encryption, auth)" \
        "  ${C_CYAN}*${C_RESET} Firewall rules (ports, rate limits)" \
        "  ${C_CYAN}*${C_RESET} Anti-abuse measures (SMTP, torrent, flood)" \
        "  ${C_CYAN}*${C_RESET} Best practices (key-only SSH, TLS 1.2+)" \
        "" \
        "Grades: ${C_GREEN}A+${C_RESET}(90+) ${C_GREEN}A${C_RESET}(80+) ${C_CYAN}B${C_RESET}(70+) ${C_YELLOW}C${C_RESET}(60+) ${C_RED}D${C_RESET}(40+) ${C_RED}F${C_RESET}(<40)"
}

# ── Deploy menu ─────────────────────────────────────────────
run_deploy_menu() {
    # Build list of deployable services (exclude already-detected ones)
    local deploy_opts=() deploy_descs=() deploy_funcs=()
    local -A active_set=()
    for mod in "${ACTIVE_MODULES[@]}"; do
        active_set[$mod]=1
    done

    # Available deployers
    if [[ -z "${active_set[xray]+x}" ]]; then
        deploy_opts+=("Xray / Panel")
        deploy_descs+=("Deploy Xray-core, 3X-UI, or Marzban")
        deploy_funcs+=("deploy_xray")
    fi
    if [[ -z "${active_set[wireguard]+x}" ]]; then
        deploy_opts+=("WireGuard")
        deploy_descs+=("Deploy WireGuard VPN server")
        deploy_funcs+=("deploy_wireguard")
    fi
    if [[ -z "${active_set[dnstt]+x}" ]]; then
        deploy_opts+=("DNS Tunnel (DNSTT)")
        deploy_descs+=("Deploy dnstt-server or full dnstm-setup")
        deploy_funcs+=("deploy_dnstt")
    fi
    if [[ -z "${active_set[singbox]+x}" ]]; then
        deploy_opts+=("sing-box")
        deploy_descs+=("Deploy sing-box proxy server")
        deploy_funcs+=("deploy_singbox")
    fi
    if [[ -z "${active_set[hysteria]+x}" ]]; then
        deploy_opts+=("Hysteria 2")
        deploy_descs+=("Deploy Hysteria 2 proxy server")
        deploy_funcs+=("deploy_hysteria")
    fi
    if [[ -z "${active_set[openvpn]+x}" ]]; then
        deploy_opts+=("OpenVPN")
        deploy_descs+=("Deploy OpenVPN server")
        deploy_funcs+=("deploy_openvpn")
    fi

    if [[ ${#deploy_opts[@]} -eq 0 ]]; then
        msg_ok "All supported services are already deployed!"
        tui_pause
        return
    fi

    deploy_opts+=("Back")
    deploy_descs+=("Return to main menu")

    while true; do
        if tui_menu "Deploy New Service" deploy_opts deploy_descs; then
            local idx=$MENU_RESULT
            if [[ $idx -eq $((${#deploy_opts[@]} - 1)) ]]; then
                return
            fi
            "${deploy_funcs[$idx]}" || msg_err "Deployment failed"
            tui_pause
            return  # Return to main to rescan
        else
            return
        fi
    done
}

# ── Profile picker ──────────────────────────────────────────
run_profile_picker() {
    local profiles_dir="${FORTIFY_DIR}/profiles"
    local profile_names=()
    local profile_descs=()

    for pf in "${profiles_dir}"/*.conf; do
        [[ ! -f "$pf" ]] && continue
        # No-fork basename
        local name="${pf##*/}"
        name="${name%.conf}"
        # Read description without grep fork
        local desc="" _line
        while IFS= read -r _line; do
            if [[ "$_line" == description=* ]]; then
                desc="${_line#description=}"
                break
            fi
        done < "$pf"
        [[ -z "$desc" ]] && desc="$name"
        profile_names+=("$name")
        profile_descs+=("$desc")
    done

    profile_names+=("Back")
    profile_descs+=("Return to main menu")

    if tui_menu "Apply Security Profile" profile_names profile_descs; then
        local idx=$MENU_RESULT
        if [[ $idx -lt $((${#profile_names[@]} - 1)) ]]; then
            local selected="${profile_names[$idx]}"
            if tui_confirm "Apply profile '${selected}' to all detected services?"; then
                apply_profile_all "$selected"
                invalidate_scores
                tui_pause
            fi
        fi
    fi
}

# ── Backup menu ─────────────────────────────────────────────
run_backup_menu() {
    local opts=("Create backup" "List backups" "Restore backup" "Clean old backups" "Back")
    local descs=("Snapshot all managed configs" "Show available backups" "Restore from a backup" "Keep only last ${FORTIFY_MAX_BACKUPS}" "Return to main menu")

    while true; do
        if tui_menu "Backup & Restore" opts descs; then
            case $MENU_RESULT in
                0)  # Create
                    do_backup
                    tui_pause
                    ;;
                1)  # List
                    backup_list
                    tui_pause
                    ;;
                2)  # Restore
                    backup_list
                    local name
                    name=$(tui_prompt "Enter backup name to restore")
                    if [[ -n "$name" ]]; then
                        if tui_confirm "Restore from '${name}'? Current configs will be overwritten."; then
                            backup_restore "$name"
                        fi
                    fi
                    tui_pause
                    ;;
                3)  # Clean
                    backup_cleanup "${FORTIFY_MAX_BACKUPS}"
                    tui_pause
                    ;;
                4)  return ;;
            esac
        else
            return
        fi
    done
}

# ── Main ────────────────────────────────────────────────────
main() {
    parse_args "$@"

    # Non-root actions that don't need privileges
    case "${ACTION}" in
        help)    show_help; exit 0 ;;
        version) echo "Fortify v${FORTIFY_VERSION}"; exit 0 ;;
    esac

    # Initialize
    require_root
    utils_init
    fw_detect_backend

    # Non-interactive modes skip TUI init (avoid cursor escape in output)
    case "${ACTION}" in
        scan|status|json|backup|restore|update|update-geodat|uninstall)
            : ;;  # No TUI needed
        *)
            tui_init ;;  # TUI mode: register cleanup traps
    esac

    # Dispatch
    case "${ACTION}" in
        scan)       do_scan ;;
        status)     do_status ;;
        json)       do_json ;;
        backup)     do_backup ;;
        restore)    backup_restore "${ACTION_ARG}" ;;
        profile)    load_modules; scan_services || true; apply_profile_all "${ACTION_ARG}" ;;
        deploy)     load_modules; scan_services || true; run_deploy_menu ;;
        harden-all) load_modules; scan_services || true; score_all_modules || true; apply_profile_all "paranoid" ;;
        update)         updater_self_update || true; updater_update_geodat || true ;;
        update-geodat)  updater_update_geodat ;;
        verify)         do_health_check ;;
        uninstall)      do_uninstall ;;
        "")         run_tui ;;  # Default: interactive TUI
        *)          show_help; exit 1 ;;
    esac
}

main "$@"
