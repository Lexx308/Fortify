#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/singbox.sh
# sing-box standalone security hardening

SB_BINARY=""
SB_CONFIG=""
SB_VERSION=""
SB_PID=""
SB_SERVICE="sing-box"

# ── Metadata ────────────────────────────────────────────────

singbox_name() { echo "sing-box"; }
singbox_describe() { echo "sing-box route rules, sniff, port/protocol blocking"; }

# ── Detection ───────────────────────────────────────────────

singbox_detect() {
    # Don't detect if xray module already found a panel managing sing-box
    # This is for standalone sing-box only

    for bin in /usr/local/bin/sing-box /usr/bin/sing-box /opt/sing-box/sing-box; do
        [[ -x "$bin" ]] && { SB_BINARY="$bin"; break; }
    done
    [[ -z "$SB_BINARY" ]] && SB_BINARY=$(which sing-box 2>/dev/null || true)
    [[ -z "$SB_BINARY" ]] && return 1

    SB_VERSION=$("$SB_BINARY" version 2>/dev/null | head -1 | sed -n 's/.*sing-box version \([0-9.]*\).*/\1/p')
    [[ -z "$SB_VERSION" ]] && SB_VERSION="unknown"
    SB_PID=$(_pgrep_f "sing-box run" 2>/dev/null | head -1 || true)
    [[ "$SB_PID" =~ ^[0-9]+$ ]] || SB_PID=""

    # Find config
    for path in \
        /etc/sing-box/config.json \
        /usr/local/etc/sing-box/config.json \
        /root/sbox/sbconfig_server.json \
        /opt/sing-box/config.json; do
        [[ -f "$path" ]] && { SB_CONFIG="$path"; break; }
    done

    # Try from systemd unit or common locations
    if [[ -z "$SB_CONFIG" ]]; then
        local unit_file=""
        # Portable: check known unit file paths directly (no systemctl dependency)
        for _uf in /etc/systemd/system/sing-box.service /lib/systemd/system/sing-box.service \
                   /usr/lib/systemd/system/sing-box.service; do
            [[ -f "$_uf" ]] && { unit_file="$_uf"; break; }
        done
        # Fallback: systemctl show if available
        if [[ -z "$unit_file" ]] && has_cmd systemctl; then
            unit_file=$(systemctl show -p FragmentPath sing-box 2>/dev/null | cut -d= -f2-)
        fi
        if [[ -n "$unit_file" && -f "$unit_file" ]]; then
            SB_CONFIG=$(sed -n -E 's/.*(-c|--config)[[:space:]]*([^[:space:]]+).*/\2/p' "$unit_file" 2>/dev/null | head -1)
        fi
        # Last resort: common config paths
        if [[ -z "$SB_CONFIG" ]]; then
            for _cfg in /etc/sing-box/config.json /usr/local/etc/sing-box/config.json /opt/sing-box/config.json; do
                [[ -f "$_cfg" ]] && { SB_CONFIG="$_cfg"; break; }
            done
        fi
    fi

    [[ -n "$SB_CONFIG" && -f "$SB_CONFIG" ]]
}

singbox_info() {
    local info="sing-box v${SB_VERSION}"
    if [[ -n "$SB_PID" ]]; then
        info+=" (PID ${SB_PID})"
    else
        info+=" ${C_RED}(stopped)${C_RESET}"
    fi
    echo "$info"
}

# ── Scoring ─────────────────────────────────────────────────

singbox_score() {
    local score=100
    [[ ! -f "$SB_CONFIG" ]] && { echo "0"; return; }

    # Check for route rules
    _sb_has_route_rules || score=$((score - 30))

    # Check for sniff
    _sb_has_sniff || score=$((score - 15))

    # Check for geoip private block
    _sb_has_rule "private" || score=$((score - 15))

    # Check for protocol blocking (bittorrent)
    _sb_has_rule "bittorrent" || score=$((score - 15))

    # Check for SMTP port blocking
    _sb_has_rule "25" || score=$((score - 15))

    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

singbox_findings() {
    [[ ! -f "$SB_CONFIG" ]] && { echo "CRITICAL:sing-box config not found"; return; }

    _sb_has_route_rules && \
        echo "OK:Route rules configured" || \
        echo "CRITICAL:No route rules configured"

    _sb_has_sniff && \
        echo "OK:Protocol sniffing enabled" || \
        echo "WARN:Sniffing not enabled"

    _sb_has_rule "private" && \
        echo "OK:Private IPs blocked" || \
        echo "CRITICAL:Private IPs not blocked"

    _sb_has_rule "bittorrent" && \
        echo "OK:BitTorrent blocked" || \
        echo "WARN:BitTorrent not blocked"

    _sb_has_rule "25" && \
        echo "OK:SMTP blocked" || \
        echo "CRITICAL:SMTP ports open"
}

# ── Menu ────────────────────────────────────────────────────

singbox_menu() {
    set +e
    while true; do
        local opts=(
            "Block private IPs"
            "Block dangerous ports (SMTP/DB/Remote)"
            "Block BitTorrent protocol"
            "Enable sniffing"
            "Block ads/malware domains"
            "View current route rules"
            "Apply all recommended"
            "Back"
        )
        local descs=(
            "$(_sb_rule_status "private")"
            "$(_sb_rule_status "25")"
            "$(_sb_rule_status "bittorrent")"
            "$(_sb_sniff_status)"
            "$(_sb_rule_status "category-ads")"
            ""
            ""
            ""
        )

        if tui_menu "sing-box Security (v${SB_VERSION})" opts descs; then
            case $MENU_RESULT in
                0) _sb_add_geoip_block "private" ;;
                1) _sb_block_ports ;;
                2) _sb_block_bittorrent ;;
                3) _sb_enable_sniff ;;
                4) _sb_block_ads ;;
                5) _sb_view_rules ;;
                6) _sb_apply_all ;;
                7) return ;;
            esac
        else
            return
        fi
    done
}

singbox_backup_paths() {
    [[ -n "$SB_CONFIG" ]] && echo "$SB_CONFIG"
}

# ══════════════════════════════════════════════════════════════
# Internal helpers
# ══════════════════════════════════════════════════════════════

_sb_require_jq() {
    if ! json_has_jq; then
        msg_info "Installing jq..."
        ensure_pkg jq jq || { msg_err "jq required for sing-box config editing"; return 1; }
    fi
}

_sb_has_route_rules() {
    [[ -f "$SB_CONFIG" ]] && grep -q '"route"' "$SB_CONFIG" 2>/dev/null && \
        grep -q '"rules"' "$SB_CONFIG" 2>/dev/null
}

_sb_has_sniff() {
    [[ -f "$SB_CONFIG" ]] && grep -q '"sniff"' "$SB_CONFIG" 2>/dev/null && \
        grep -qE '"sniff"[[:space:]]*:[[:space:]]*true' "$SB_CONFIG" 2>/dev/null
}

_sb_has_rule() {
    local pattern="$1"
    [[ -f "$SB_CONFIG" ]] || return 1
    # Use jq for matching when available, fall back to grep
    if json_has_jq; then
        jq -e --arg p "$pattern" '.. | strings | select(test($p; "i"))' "$SB_CONFIG" &>/dev/null
    else
        grep -qEi "$pattern" "$SB_CONFIG" 2>/dev/null
    fi
}

_sb_rule_status() {
    local pattern="$1"
    _sb_has_rule "$pattern" && echo "${C_GREEN}blocked${C_RESET}" || echo "${C_RED}not blocked${C_RESET}"
}

_sb_sniff_status() {
    _sb_has_sniff && echo "${C_GREEN}enabled${C_RESET}" || echo "${C_YELLOW}disabled${C_RESET}"
}

_sb_restart() {
    # Validate first
    if [[ -n "$SB_BINARY" ]]; then
        if ! "$SB_BINARY" check -c "$SB_CONFIG" &>/dev/null; then
            msg_err "sing-box config validation FAILED! Not restarting."
            return 1
        fi
    fi

    if service_restart "$SB_SERVICE" 2>/dev/null; then
        msg_ok "sing-box restarted"
    elif docker restart sing-box 2>/dev/null; then
        msg_ok "sing-box restarted (docker)"
    else
        msg_err "Failed to restart sing-box"
        return 1
    fi
}

_sb_ensure_route() {
    _sb_require_jq || return 1

    # Ensure route object exists
    if ! jq -e '.route' "$SB_CONFIG" &>/dev/null; then
        local tmp; tmp=$(mktemp)
        jq '. + {"route": {"rules": []}}' "$SB_CONFIG" > "$tmp" && mv "$tmp" "$SB_CONFIG"
        rm -f "$tmp"
    fi
    if ! jq -e '.route.rules | type == "array"' "$SB_CONFIG" &>/dev/null; then
        local tmp; tmp=$(mktemp)
        jq '.route.rules = []' "$SB_CONFIG" > "$tmp" && mv "$tmp" "$SB_CONFIG"
        rm -f "$tmp"
    fi
}

_sb_add_geoip_block() {
    local code="$1"
    if _sb_has_rule "geoip.*${code}|ip_is_private"; then
        msg_ok "Already blocked: ${code}"
        tui_pause
        return
    fi

    backup_before_change "singbox" "$SB_CONFIG"
    _sb_ensure_route || return

    local tmp; tmp=$(mktemp)

    if [[ "$code" == "private" ]]; then
        # sing-box uses ip_is_private
        jq '.route.rules += [{"ip_is_private": true, "outbound": "block"}]' \
            "$SB_CONFIG" > "$tmp" && mv "$tmp" "$SB_CONFIG"
    else
        jq --arg cc "$code" '.route.rules += [{"geoip": [$cc], "outbound": "block"}]' \
            "$SB_CONFIG" > "$tmp" && mv "$tmp" "$SB_CONFIG"
    fi

    rm -f "$tmp"
    if _sb_restart; then
        msg_ok "Blocked: ${code}"
    else
        msg_warn "Config updated but sing-box restart failed"
    fi
    tui_pause
}

_sb_block_ports() {
    if _sb_has_rule "25" && _sb_has_rule "3306"; then
        msg_ok "Dangerous ports already blocked"
        tui_pause
        return
    fi

    backup_before_change "singbox" "$SB_CONFIG"
    _sb_ensure_route || return

    local tmp; tmp=$(mktemp)

    # Block SMTP, DB, remote access ports
    jq '.route.rules += [
        {"port": [25, 465, 587], "outbound": "block"},
        {"port": [1433, 3306, 5432, 6379, 27017], "outbound": "block"},
        {"port": [23, 3389], "outbound": "block"}
    ]' "$SB_CONFIG" > "$tmp" && mv "$tmp" "$SB_CONFIG"

    rm -f "$tmp"
    if _sb_restart; then
        msg_ok "Dangerous ports blocked (SMTP, DB, remote access)"
    else
        msg_warn "Config updated but sing-box restart failed"
    fi
    tui_pause
}

_sb_block_bittorrent() {
    if _sb_has_rule "bittorrent"; then
        msg_ok "BitTorrent already blocked"
        tui_pause
        return
    fi

    backup_before_change "singbox" "$SB_CONFIG"
    _sb_ensure_route || return

    local tmp; tmp=$(mktemp)
    jq '.route.rules += [{"protocol": ["bittorrent"], "outbound": "block"}]' \
        "$SB_CONFIG" > "$tmp" && mv "$tmp" "$SB_CONFIG"

    rm -f "$tmp"
    if _sb_restart; then
        msg_ok "BitTorrent protocol blocked"
    else
        msg_warn "Config updated but sing-box restart failed"
    fi
    tui_pause
}

_sb_enable_sniff() {
    backup_before_change "singbox" "$SB_CONFIG"
    _sb_require_jq || return

    local tmp; tmp=$(mktemp)

    # Enable sniff on all inbounds
    jq '(.inbounds[]?) |= (
        if .sniff == null then . + {"sniff": true, "sniff_override_destination": false}
        else .sniff = true
        end
    )' "$SB_CONFIG" > "$tmp" && mv "$tmp" "$SB_CONFIG"

    rm -f "$tmp"
    if _sb_restart; then
        msg_ok "Sniffing enabled on all inbounds"
    else
        msg_warn "Config updated but sing-box restart failed"
    fi
    tui_pause
}

_sb_block_ads() {
    backup_before_change "singbox" "$SB_CONFIG"
    _sb_ensure_route || return

    local tmp; tmp=$(mktemp)
    jq '.route.rules += [{"geosite": ["category-ads-all"], "outbound": "block"}]' \
        "$SB_CONFIG" > "$tmp" && mv "$tmp" "$SB_CONFIG"

    rm -f "$tmp"
    if _sb_restart; then
        msg_ok "Ad/malware domains blocked"
    else
        msg_warn "Config updated but sing-box restart failed"
    fi
    tui_pause
}

_sb_view_rules() {
    msg_header "sing-box Route Rules"
    echo -e "\n  ${C_DIM}Config: ${SB_CONFIG}${C_RESET}\n"
    if json_has_jq; then
        jq '.route' "$SB_CONFIG" 2>/dev/null | sed 's/^/  /'
    else
        grep -A 100 '"route"' "$SB_CONFIG" 2>/dev/null | head -60 | sed 's/^/  /'
    fi
    tui_pause
}

_sb_apply_all() {
    if ! tui_confirm "Apply all recommended sing-box security rules?"; then
        return
    fi

    backup_before_change "singbox" "$SB_CONFIG"
    _sb_ensure_route || return

    local tmp; tmp=$(mktemp)

    jq '
        # Enable sniff on inbounds
        (.inbounds[]?) |= (if .sniff == null then . + {"sniff": true} else .sniff = true end)
        |
        # Add route rules
        .route.rules += [
            {"ip_is_private": true, "outbound": "block"},
            {"protocol": ["bittorrent"], "outbound": "block"},
            {"port": [25, 465, 587], "outbound": "block"},
            {"port": [1433, 3306, 5432, 6379, 27017], "outbound": "block"},
            {"port": [23, 3389], "outbound": "block"},
            {"port": [6881, 6882, 6883, 6884, 6885, 6886, 6887, 6888, 6889, 6969], "outbound": "block"}
        ]
    ' "$SB_CONFIG" > "$tmp" && mv "$tmp" "$SB_CONFIG"

    rm -f "$tmp"
    if _sb_restart; then
        msg_ok "All recommended sing-box rules applied!"
    else
        msg_warn "Config updated but sing-box restart failed"
    fi
    tui_pause
}
