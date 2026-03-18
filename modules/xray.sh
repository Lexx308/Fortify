#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/xray.sh
# Xray-core + 3X-UI + Marzban + Hiddify security hardening

# ── State ───────────────────────────────────────────────────
XRAY_BINARY=""
XRAY_CONFIG=""
XRAY_VERSION=""
XRAY_PANEL=""         # "3xui", "marzban", "hiddify", "standalone"
XRAY_PANEL_VERSION=""
XRAY_PID=""
XRAY_SERVICE=""       # systemd service name

# ── Metadata ────────────────────────────────────────────────

xray_name() { echo "Xray/Panel"; }
xray_describe() { echo "Xray routing, geo-block, port-block, torrent-block"; }

# ── Detection ───────────────────────────────────────────────

xray_detect() {
    # Try to find xray binary
    for bin in /usr/local/bin/xray /usr/bin/xray /opt/xray/xray; do
        if [[ -x "$bin" ]]; then
            XRAY_BINARY="$bin"
            break
        fi
    done
    [[ -z "$XRAY_BINARY" ]] && XRAY_BINARY=$(which xray 2>/dev/null || true)
    [[ -z "$XRAY_BINARY" ]] && return 1

    # Get version
    XRAY_VERSION=$("$XRAY_BINARY" version 2>/dev/null | head -1 | sed -n 's/.*Xray \([0-9.]*\).*/\1/p')
    [[ -z "$XRAY_VERSION" ]] && XRAY_VERSION="unknown"

    # Detect panel type
    _xray_detect_panel

    # Check if running (must be before _xray_find_config for /proc fallback)
    XRAY_PID=$(_pgrep_f "xray run" 2>/dev/null | head -1 || true)
    [[ "$XRAY_PID" =~ ^[0-9]+$ ]] || XRAY_PID=""

    # Find config path
    _xray_find_config

    [[ -n "$XRAY_CONFIG" ]] || return 1
    return 0
}

xray_info() {
    local info="Xray v${XRAY_VERSION}"
    if [[ -n "$XRAY_PANEL" && "$XRAY_PANEL" != "standalone" ]]; then
        info+=" (${XRAY_PANEL}"
        [[ -n "$XRAY_PANEL_VERSION" ]] && info+=" v${XRAY_PANEL_VERSION}"
        info+=")"
    fi
    if [[ -n "$XRAY_PID" ]]; then
        info+=""
    else
        info+=" ${C_RED}(stopped)${C_RESET}"
    fi
    echo "$info"
}

# ── Scoring ─────────────────────────────────────────────────

xray_score() {
    local score=100
    [[ ! -f "$XRAY_CONFIG" ]] && { echo "0"; return; }

    # Check for geoip:private blocking
    _xray_has_rule "geoip:private" || score=$((score - 15))

    # Check for SMTP port blocking
    _xray_has_port_blocked "25" || score=$((score - 15))
    _xray_has_port_blocked "587" || score=$((score - 5))
    _xray_has_port_blocked "465" || score=$((score - 5))

    # Check for torrent blocking (BitTorrent protocol)
    _xray_has_rule "bittorrent" || score=$((score - 20))

    # Check for sniffing enabled
    _xray_has_sniffing || score=$((score - 10))

    # Check for any geo-blocking
    _xray_has_any_geoblock || score=$((score - 10))

    # Check for database port blocking
    _xray_has_port_blocked "3306" || score=$((score - 5))

    # Check for ads/malware blocking
    _xray_has_rule "category-ads" || score=$((score - 5))

    # Check routing section exists at all
    if ! _xray_has_routing; then
        score=10
    fi

    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

xray_findings() {
    [[ ! -f "$XRAY_CONFIG" ]] && { echo "CRITICAL:Xray config not found"; return; }

    if ! _xray_has_routing; then
        echo "CRITICAL:No routing rules configured at all"
        return
    fi

    _xray_has_rule "geoip:private" && \
        echo "OK:Private IPs blocked" || \
        echo "CRITICAL:Private IPs not blocked (internal network exposure)"

    _xray_has_port_blocked "25" && \
        echo "OK:SMTP port 25 blocked" || \
        echo "CRITICAL:SMTP port 25 open (spam/abuse risk)"

    _xray_has_rule "bittorrent" && \
        echo "OK:BitTorrent blocked" || \
        echo "WARN:BitTorrent not blocked (DMCA/abuse risk)"

    _xray_has_sniffing && \
        echo "OK:Protocol sniffing enabled" || \
        echo "WARN:Sniffing disabled (torrent blocking may not work)"

    _xray_has_any_geoblock && \
        echo "OK:Geo-blocking active" || \
        echo "WARN:No geo-blocking configured"

    _xray_has_rule "category-ads" && \
        echo "OK:Ad/malware blocking active"
}

# ── Menu ────────────────────────────────────────────────────

xray_menu() {
    set +e
    while true; do
        # Dynamic start/stop label
        local _svc_label _svc_desc
        if [[ -n "$XRAY_PID" ]]; then
            _svc_label="Stop / Restart Xray"
            _svc_desc="Service is running (PID ${XRAY_PID})"
        else
            _svc_label="Start Xray"
            _svc_desc="Service is stopped"
        fi

        local opts=(
            "Geo-Block Countries"
            "Block Dangerous Ports"
            "Block BitTorrent"
            "Block Private IPs"
            "Block Ads/Malware/Porn"
            "Enable Protocol Sniffing"
            "$_svc_label"
            "View Panel / Connection Info"
            "View Current Routing Rules"
            "Validate Config Safety"
            "Apply All Recommended"
            "Back"
        )
        local descs=(
            "$(_xray_geoblock_status)"
            "$(_xray_portblock_status)"
            "$(_xray_bt_status)"
            "$(_xray_private_status)"
            "$(_xray_content_status)"
            "$(_xray_sniffing_status)"
            "$_svc_desc"
            "Panel URL, config path, ports"
            ""
            "Check if config is safe for public sharing"
            "Apply all recommended security rules"
            ""
        )

        if tui_menu "Xray/Panel Security ($(xray_info))" opts descs; then
            case $MENU_RESULT in
                0) _xray_geoblock_menu ;;
                1) _xray_portblock_menu ;;
                2) _xray_block_torrent ;;
                3) _xray_block_private_ips ;;
                4) _xray_block_content_menu ;;
                5) _xray_enable_sniffing ;;
                6) _xray_service_control ;;
                7) _xray_show_panel_info ;;
                8) _xray_view_routing ;;
                9) _xray_validate_safety ;;
                10) _xray_apply_all ;;
                11) return ;;
            esac
        else
            return
        fi
    done
}

# ── Backup paths ────────────────────────────────────────────

xray_backup_paths() {
    [[ -n "$XRAY_CONFIG" ]] && echo "$XRAY_CONFIG"
}

# ── Profile support ─────────────────────────────────────────

xray_apply_profile() {
    local profile_file="$1"
    local section
    section=$(sed -n '/^\[xray\]/,/^\[/p' "$profile_file" 2>/dev/null)
    [[ -z "$section" ]] && return

    backup_before_change "xray" "$XRAY_CONFIG"

    # Ensure routing structure exists
    _xray_ensure_routing

    # Geo-blocking
    local geoblock
    geoblock=$(_profile_val_raw "$section" "geoblock")
    if [[ -n "$geoblock" ]]; then
        IFS=',' read -ra countries <<< "$geoblock"
        for cc in "${countries[@]}"; do
            cc="${cc// /}"  # Trim spaces (no fork)
            _xray_add_geoip_rule "$cc" "block"
        done
    fi

    # Port blocking
    local block_ports
    block_ports=$(_profile_val_raw "$section" "block_ports")
    if [[ -n "$block_ports" ]]; then
        IFS=',' read -ra profiles <<< "$block_ports"
        for profile in "${profiles[@]}"; do
            profile="${profile// /}"
            _xray_apply_port_profile "$profile"
        done
    fi

    # Torrent
    [[ "$(_profile_val "$section" "block_torrent")" == "yes" ]] && \
        _xray_add_protocol_rule "bittorrent" "block"

    # Private IPs
    [[ "$(_profile_val "$section" "block_private_ips")" == "yes" ]] && \
        _xray_add_geoip_rule "private" "block"

    # Ads
    [[ "$(_profile_val "$section" "block_ads")" == "yes" ]] && \
        _xray_add_geosite_rule "category-ads-all" "block"

    # Sniffing
    [[ "$(_profile_val "$section" "enable_sniffing")" == "yes" ]] && \
        _xray_inject_sniffing

    _xray_restart
}

# ══════════════════════════════════════════════════════════════
# Internal: Panel detection
# ══════════════════════════════════════════════════════════════

_xray_detect_panel() {
    XRAY_PANEL="standalone"
    XRAY_PANEL_VERSION=""

    # 3X-UI
    if [[ -f /usr/local/x-ui/x-ui ]] || service_is_active x-ui 2>/dev/null; then
        XRAY_PANEL="3X-UI"
        XRAY_SERVICE="x-ui"
        XRAY_PANEL_VERSION=$(/usr/local/x-ui/x-ui version 2>/dev/null | grep -oE '[0-9.]+' || echo "")
        return
    fi

    # Marzban
    if [[ -d /opt/marzban ]] || docker ps 2>/dev/null | grep -q marzban; then
        XRAY_PANEL="Marzban"
        XRAY_SERVICE="marzban"
        return
    fi

    # Hiddify
    if [[ -d /opt/hiddify-manager ]] || service_is_active hiddify 2>/dev/null; then
        XRAY_PANEL="Hiddify"
        XRAY_SERVICE="hiddify"
        return
    fi

    # Standalone xray
    XRAY_SERVICE="xray"
}

_xray_find_config() {
    XRAY_CONFIG=""

    case "$XRAY_PANEL" in
        "3X-UI")
            # 3X-UI stores config in various locations
            for path in \
                /usr/local/x-ui/bin/config.json \
                /usr/local/x-ui/bin/xray/config.json \
                /etc/x-ui/config.json; do
                [[ -f "$path" ]] && { XRAY_CONFIG="$path"; return; }
            done
            # Try to find via process (requires XRAY_PID)
            if [[ -n "${XRAY_PID:-}" ]]; then
                XRAY_CONFIG=$(tr '\0' ' ' < /proc/"${XRAY_PID}"/cmdline 2>/dev/null | sed -n 's/.*\(-c\|--config\)[[:space:]]*\([^[:space:]]\+\).*/\2/p' | head -1 || true)
            fi
            ;;
        "Marzban")
            # Check .env for XRAY_JSON
            if [[ -f /opt/marzban/.env ]]; then
                XRAY_CONFIG=$(grep '^XRAY_JSON' /opt/marzban/.env 2>/dev/null | cut -d= -f2- | tr -d '"' || true)
            fi
            [[ -z "$XRAY_CONFIG" ]] && XRAY_CONFIG="/var/lib/marzban/xray_config.json"
            [[ -f "$XRAY_CONFIG" ]] || XRAY_CONFIG=""
            ;;
        "Hiddify")
            for path in /etc/xray/config.json /opt/hiddify-manager/xray/config.json; do
                [[ -f "$path" ]] && { XRAY_CONFIG="$path"; return; }
            done
            ;;
        *)
            # Standalone
            for path in \
                /usr/local/etc/xray/config.json \
                /etc/xray/config.json \
                /etc/v2ray/config.json; do
                [[ -f "$path" ]] && { XRAY_CONFIG="$path"; return; }
            done
            ;;
    esac
}

# ══════════════════════════════════════════════════════════════
# Internal: Config inspection helpers
# ══════════════════════════════════════════════════════════════

_xray_has_routing() {
    [[ -f "$XRAY_CONFIG" ]] && grep -q '"routing"' "$XRAY_CONFIG" 2>/dev/null
}

_xray_has_rule() {
    local pattern="$1"
    [[ -f "$XRAY_CONFIG" ]] && grep -qi "$pattern" "$XRAY_CONFIG" 2>/dev/null
}

_xray_has_port_blocked() {
    local port="$1"
    # Check if port appears in a blocked rule
    if json_has_jq; then
        jq -e --arg p "$port" '.routing.rules[]? | select(.outboundTag == "blocked" or .outboundTag == "block") | .port? // empty | tostring | split(",") | map(. == $p or (split("-") | length == 2 and (.[0] | tonumber) <= ($p | tonumber) and (.[1] | tonumber) >= ($p | tonumber))) | any' "$XRAY_CONFIG" &>/dev/null
    else
        grep -qE "(\"${port}\"|\"${port},|,${port}\"|,${port},)" "$XRAY_CONFIG" 2>/dev/null && _xray_has_rule "block"
    fi
}

_xray_has_sniffing() {
    [[ -f "$XRAY_CONFIG" ]] || return 1
    if json_has_jq; then
        jq -e '.inbounds[]? | .sniffing.enabled == true' "$XRAY_CONFIG" &>/dev/null
    else
        grep -q '"sniffing"' "$XRAY_CONFIG" 2>/dev/null && \
            grep -qE '"enabled"[[:space:]]*:[[:space:]]*true' "$XRAY_CONFIG" 2>/dev/null
    fi
}

_xray_has_any_geoblock() {
    [[ -f "$XRAY_CONFIG" ]] || return 1
    # Check for geoip country codes (not "private")
    # Use portable ERE: match geoip:XX patterns and exclude "private"
    awk 'tolower($0) ~ /"geoip:[a-z][a-z]"/ && tolower($0) !~ /"geoip:private"/ { found=1; exit } END { exit !found }' "$XRAY_CONFIG" 2>/dev/null
}

_xray_has_blackhole() {
    [[ -f "$XRAY_CONFIG" ]] && grep -q '"blackhole"' "$XRAY_CONFIG" 2>/dev/null
}

# ── Status tags for menu ────────────────────────────────────

_xray_geoblock_status() {
    if _xray_has_any_geoblock; then
        local count
        count=$(awk 'tolower($0) ~ /"geoip:[a-z][a-z]"/ { s=tolower($0); while (match(s, /"geoip:[a-z][a-z]"/)) { seen[substr(s,RSTART,RLENGTH)]=1; s=substr(s,RSTART+RLENGTH) } } END { print length(seen) }' "$XRAY_CONFIG" 2>/dev/null)
        echo "${C_GREEN}${count} countries blocked${C_RESET}"
    else
        echo "${C_YELLOW}not configured${C_RESET}"
    fi
}

_xray_portblock_status() {
    if _xray_has_port_blocked "25"; then
        echo "${C_GREEN}active${C_RESET}"
    else
        echo "${C_RED}no ports blocked${C_RESET}"
    fi
}

_xray_bt_status() {
    if _xray_has_rule "bittorrent"; then
        echo "${C_GREEN}blocked${C_RESET}"
    else
        echo "${C_RED}not blocked${C_RESET}"
    fi
}

_xray_private_status() {
    if _xray_has_rule "geoip:private"; then
        echo "${C_GREEN}blocked${C_RESET}"
    else
        echo "${C_RED}not blocked${C_RESET}"
    fi
}

_xray_content_status() {
    local active=()
    _xray_has_rule "category-ads" && active+=("ads")
    _xray_has_rule "category-porn" && active+=("porn")
    _xray_has_rule "malware" && active+=("malware")
    if [[ ${#active[@]} -gt 0 ]]; then
        echo "${C_GREEN}${active[*]}${C_RESET}"
    else
        echo "${C_YELLOW}none${C_RESET}"
    fi
}

_xray_sniffing_status() {
    if _xray_has_sniffing; then
        echo "${C_GREEN}enabled${C_RESET}"
    else
        echo "${C_YELLOW}disabled${C_RESET}"
    fi
}

# ══════════════════════════════════════════════════════════════
# Internal: Config modification (requires jq)
# ══════════════════════════════════════════════════════════════

_xray_require_jq() {
    if ! json_has_jq; then
        msg_info "Installing jq (required for JSON config editing)..."
        ensure_pkg jq jq || {
            msg_err "Failed to install jq. Cannot modify Xray config."
            return 1
        }
    fi
}

_xray_ensure_routing() {
    _xray_require_jq || return 1

    local tmp
    tmp=$(mktemp)

    # Ensure outbounds have "direct" and "blocked"
    if ! jq -e '.outbounds[]? | select(.tag == "direct")' "$XRAY_CONFIG" &>/dev/null; then
        jq '.outbounds += [{"protocol": "freedom", "tag": "direct"}]' "$XRAY_CONFIG" > "$tmp" && mv "$tmp" "$XRAY_CONFIG"
    fi

    if ! jq -e '.outbounds[]? | select(.tag == "blocked")' "$XRAY_CONFIG" &>/dev/null; then
        jq '.outbounds += [{"protocol": "blackhole", "tag": "blocked", "settings": {"response": {"type": "http"}}}]' "$XRAY_CONFIG" > "$tmp" && mv "$tmp" "$XRAY_CONFIG"
    fi

    # Ensure routing object exists
    if ! jq -e '.routing' "$XRAY_CONFIG" &>/dev/null; then
        jq '. + {"routing": {"domainStrategy": "AsIs", "rules": []}}' "$XRAY_CONFIG" > "$tmp" && mv "$tmp" "$XRAY_CONFIG"
    fi

    # Ensure routing.rules is an array
    if ! jq -e '.routing.rules | type == "array"' "$XRAY_CONFIG" &>/dev/null; then
        jq '.routing.rules = []' "$XRAY_CONFIG" > "$tmp" && mv "$tmp" "$XRAY_CONFIG"
    fi

    rm -f "$tmp"
}

_xray_add_geoip_rule() {
    local code="$1"
    local action="${2:-block}"
    local tag="blocked"
    [[ "$action" == "direct" ]] && tag="direct"

    _xray_require_jq || return 1

    # Check if rule already exists
    local geoip_val="geoip:${code}"
    if jq -e --arg t "$tag" --arg gip "$geoip_val" '.routing.rules[]? | select(.outboundTag == $t) | .ip? // [] | any(. == $gip)' "$XRAY_CONFIG" &>/dev/null; then
        log_debug "geoip:${code} already in ${tag} rules"
        return 0
    fi

    local tmp
    tmp=$(mktemp)

    # Try to add to existing geoip block rule (first match only), or create new one
    if jq -e --arg t "$tag" '.routing.rules[] | select(.outboundTag == $t and .ip != null)' "$XRAY_CONFIG" &>/dev/null; then
        # Add to first matching rule only (use index to avoid modifying all matches)
        jq --arg t "$tag" --arg gip "$geoip_val" '
            (.routing.rules | to_entries | map(select(.value.outboundTag == $t and .value.ip != null)) | .[0].key) as $idx |
            if $idx != null then .routing.rules[$idx].ip = (.routing.rules[$idx].ip + [$gip] | unique) else . end
        ' "$XRAY_CONFIG" > "$tmp" && mv "$tmp" "$XRAY_CONFIG"
    else
        # Create new rule
        jq --arg t "$tag" --arg gip "$geoip_val" '.routing.rules += [{"type": "field", "outboundTag": $t, "ip": [$gip]}]' "$XRAY_CONFIG" > "$tmp" && mv "$tmp" "$XRAY_CONFIG"
    fi

    rm -f "$tmp"
    log_info "Added geoip:${code} to ${tag} rules"
}

_xray_add_geosite_rule() {
    local tag_name="$1"
    local action="${2:-block}"
    local outbound="blocked"
    [[ "$action" == "direct" ]] && outbound="direct"

    _xray_require_jq || return 1

    # Validate geosite tag exists (prevent crash)
    if ! _xray_validate_geosite "$tag_name"; then
        msg_warn "geosite:${tag_name} may not exist — skipping to prevent Xray crash"
        return 1
    fi

    local geosite_val="geosite:${tag_name}"

    # Check if rule already exists
    if jq -e --arg ob "$outbound" --arg gs "$geosite_val" '.routing.rules[]? | select(.outboundTag == $ob) | .domain? // [] | any(. == $gs)' "$XRAY_CONFIG" &>/dev/null; then
        log_debug "geosite:${tag_name} already in ${outbound} rules"
        return 0
    fi

    local tmp
    tmp=$(mktemp)

    if jq -e --arg ob "$outbound" '.routing.rules[] | select(.outboundTag == $ob and .domain != null)' "$XRAY_CONFIG" &>/dev/null; then
        # First match only
        jq --arg ob "$outbound" --arg gs "$geosite_val" '
            (.routing.rules | to_entries | map(select(.value.outboundTag == $ob and .value.domain != null)) | .[0].key) as $idx |
            if $idx != null then .routing.rules[$idx].domain += [$gs] else . end
        ' "$XRAY_CONFIG" > "$tmp" && mv "$tmp" "$XRAY_CONFIG"
    else
        jq --arg ob "$outbound" --arg gs "$geosite_val" '.routing.rules += [{"type": "field", "outboundTag": $ob, "domain": [$gs]}]' "$XRAY_CONFIG" > "$tmp" && mv "$tmp" "$XRAY_CONFIG"
    fi

    rm -f "$tmp"
    log_info "Added geosite:${tag_name} to ${outbound} rules"
}

_xray_add_port_rule() {
    local ports="$1"  # comma-separated or range like "25,465,587"
    local action="${2:-block}"
    local outbound="blocked"
    [[ "$action" == "direct" ]] && outbound="direct"

    _xray_require_jq || return 1

    local tmp
    tmp=$(mktemp)

    # Check if a port-based block rule exists
    if jq -e --arg ob "$outbound" '.routing.rules[] | select(.outboundTag == $ob and .port != null)' "$XRAY_CONFIG" &>/dev/null; then
        # Get existing ports from first match and merge
        local existing
        existing=$(jq -r --arg ob "$outbound" '
            [.routing.rules[] | select(.outboundTag == $ob and .port != null) | .port][0]
        ' "$XRAY_CONFIG")
        if [[ -n "$existing" && "$existing" != "null" ]]; then
            local merged="${existing},${ports}"
            # Deduplicate (handles ranges like "6881-6889" as single items)
            # Deduplicate with bash array (no forks)
            IFS=',' read -ra _items <<< "$merged"
            declare -A _seen=()
            local _deduped=""
            local _item
            for _item in "${_items[@]}"; do
                [[ -z "${_seen[$_item]+x}" ]] && { _deduped+="${_item},"; _seen[$_item]=1; }
            done
            merged="${_deduped%,}"
            unset _seen
            # Update first match only
            jq --arg ob "$outbound" --arg m "$merged" '
                (.routing.rules | to_entries | map(select(.value.outboundTag == $ob and .value.port != null)) | .[0].key) as $idx |
                if $idx != null then .routing.rules[$idx].port = $m else . end
            ' "$XRAY_CONFIG" > "$tmp" && mv "$tmp" "$XRAY_CONFIG"
        fi
    else
        jq --arg ob "$outbound" --arg p "$ports" '.routing.rules += [{"type": "field", "outboundTag": $ob, "port": $p, "network": "tcp,udp"}]' "$XRAY_CONFIG" > "$tmp" && mv "$tmp" "$XRAY_CONFIG"
    fi

    rm -f "$tmp"
    log_info "Added port rule: ${ports} → ${outbound}"
}

_xray_add_protocol_rule() {
    local protocol="$1"
    local action="${2:-block}"
    local outbound="blocked"
    [[ "$action" == "direct" ]] && outbound="direct"

    _xray_require_jq || return 1

    # Check if rule already exists
    if jq -e --arg ob "$outbound" --arg proto "$protocol" '.routing.rules[]? | select(.outboundTag == $ob) | .protocol? // [] | any(. == $proto)' "$XRAY_CONFIG" &>/dev/null; then
        log_debug "Protocol ${protocol} already in ${outbound} rules"
        return 0
    fi

    local tmp
    tmp=$(mktemp)
    jq --arg ob "$outbound" --arg proto "$protocol" '.routing.rules += [{"type": "field", "outboundTag": $ob, "protocol": [$proto]}]' "$XRAY_CONFIG" > "$tmp" && mv "$tmp" "$XRAY_CONFIG"
    rm -f "$tmp"
    log_info "Added protocol rule: ${protocol} → ${outbound}"
}

_xray_inject_sniffing() {
    _xray_require_jq || return 1

    local tmp
    tmp=$(mktemp)

    # Enable sniffing on all inbounds
    jq '(.inbounds[]?) |= (
        if .sniffing == null then
            . + {"sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic", "fakedns"]}}
        else
            .sniffing.enabled = true |
            .sniffing.destOverride = ((.sniffing.destOverride // []) + ["http", "tls", "quic", "fakedns"] | unique)
        end
    )' "$XRAY_CONFIG" > "$tmp"

    if [[ $? -eq 0 ]] && [[ -s "$tmp" ]]; then
        mv "$tmp" "$XRAY_CONFIG"
        log_info "Sniffing enabled on all inbounds"
    else
        log_error "Failed to inject sniffing config"
        msg_err "Failed to enable sniffing"
    fi
    rm -f "$tmp"
}

_xray_validate_geosite() {
    local tag="$1"

    # Known-good geosite tags (keep in sync with data/geosite-valid.list)
    local valid_tags=(
        "cn" "category-ads-all" "category-porn"
        "google" "facebook" "twitter" "tiktok" "instagram"
        "netflix" "spotify" "amazon" "apple" "microsoft"
        "telegram" "whatsapp" "signal"
        "youtube" "github" "reddit" "wikipedia"
        "steam" "twitch" "discord"
    )

    # Check against valid list
    for vt in "${valid_tags[@]}"; do
        [[ "$tag" == "$vt" ]] && return 0
    done

    # Check data file if exists
    local valid_list="${FORTIFY_DIR}/data/geosite-valid.list"
    if [[ -f "$valid_list" ]]; then
        grep -qxF "$tag" "$valid_list" 2>/dev/null && return 0
    fi

    # Unknown tag — warn but don't block
    log_warn "geosite:${tag} not in validated list"
    return 1
}

_xray_apply_port_profile() {
    local profile="$1"
    # Validate profile name (no path traversal)
    [[ "$profile" =~ ^[a-zA-Z0-9_-]+$ ]] || { log_warn "Invalid port profile name: ${profile}"; return 1; }
    local ports_file="${FORTIFY_DIR}/data/ports/${profile}.list"

    if [[ ! -f "$ports_file" ]]; then
        log_warn "Port profile not found: ${profile}"
        return 1
    fi

    local ports
    ports=$(awk '!/^#/ && !/^$/ { printf "%s%s", sep, $0; sep="," }' "$ports_file")
    [[ -n "$ports" ]] && _xray_add_port_rule "$ports" "block"
}

_xray_restart() {
    # Validate config first
    if [[ -n "$XRAY_BINARY" ]]; then
        if ! "$XRAY_BINARY" run -test -c "$XRAY_CONFIG" &>/dev/null; then
            msg_err "Xray config validation FAILED! Not restarting."
            msg_warn "Check config: $XRAY_BINARY run -test -c $XRAY_CONFIG"
            return 1
        fi
    fi

    # Restart appropriate service
    case "$XRAY_PANEL" in
        "3X-UI")   service_restart x-ui 2>/dev/null || true ;;
        "Marzban")
            if docker ps 2>/dev/null | grep -q marzban; then
                docker restart marzban 2>/dev/null
            else
                service_restart marzban 2>/dev/null || true
            fi
            ;;
        "Hiddify") service_restart hiddify 2>/dev/null || true ;;
        *)         service_restart xray 2>/dev/null || true ;;
    esac

    msg_ok "Xray service restarted"
}

# ══════════════════════════════════════════════════════════════
# Interactive menu handlers
# ══════════════════════════════════════════════════════════════

_xray_geoblock_menu() {
    set +e

    # Country code to name mapping
    declare -A _cc_names=(
        [cn]="China" [ru]="Russia" [kp]="North Korea" [sy]="Syria"
        [cu]="Cuba" [ve]="Venezuela" [by]="Belarus" [mm]="Myanmar"
        [tr]="Turkey" [de]="Germany" [in]="India" [pk]="Pakistan"
        [us]="United States" [gb]="United Kingdom" [fr]="France"
        [br]="Brazil" [sa]="Saudi Arabia" [ae]="UAE" [eg]="Egypt"
        [vn]="Vietnam" [th]="Thailand" [id]="Indonesia" [ph]="Philippines"
        [private]="Private IPs"
    )

    # Start with preset countries
    local countries=("cn" "ru" "kp" "sy" "cu" "ve" "by" "mm")

    # Load any extra countries already in the config (from previous custom adds)
    if has_cmd jq && [[ -f "$XRAY_CONFIG" ]]; then
        local _existing
        _existing=$(jq -r '.routing.rules[]? | select(.outboundTag == "blocked" and .ip != null) | .ip[]?' "$XRAY_CONFIG" 2>/dev/null | grep "^geoip:" | sed 's/geoip://' | sort -u)
        local _cc
        for _cc in $_existing; do
            [[ "$_cc" == "private" ]] && continue
            # Add if not already in preset list
            local _found=0
            for _p in "${countries[@]}"; do
                [[ "$_p" == "$_cc" ]] && { _found=1; break; }
            done
            [[ $_found -eq 0 ]] && countries+=("$_cc")
        done
    fi

    # Build labels from country codes
    local labels=()
    for cc in "${countries[@]}"; do
        labels+=("${_cc_names[$cc]:-${cc^^}}")
    done
    labels+=("Custom country...")
    countries+=("_custom")

    local selected=()
    # Check which are already blocked
    for cc in "${countries[@]}"; do
        if [[ "$cc" == "_custom" ]]; then
            selected+=(0)
        elif _xray_has_rule "geoip:${cc}"; then
            selected+=(1)
        else
            selected+=(0)
        fi
    done

    if tui_multiselect "Geo-Block Countries (toggle to block)" labels selected; then
        backup_before_change "xray" "$XRAY_CONFIG"
        _xray_ensure_routing

        local count=0
        for i in "${!countries[@]}"; do
            [[ "${countries[$i]}" == "_custom" ]] && continue
            if [[ ${selected[i]} -ne 0 ]]; then
                _xray_add_geoip_rule "${countries[$i]}" "block"
                count=$((count + 1))
            fi
        done

        # Handle custom country if selected
        local custom_idx=$((${#countries[@]} - 1))
        if [[ ${selected[$custom_idx]} -ne 0 ]]; then
            cursor_show
            echo ""
            local custom_cc
            read -rp "  Enter 2-letter country code (e.g. TR, DE, IN, PK): " custom_cc
            if [[ -n "$custom_cc" ]]; then
                custom_cc="${custom_cc,,}"
                custom_cc="${custom_cc// /}"
                if [[ "$custom_cc" =~ ^[a-z]{2}$ ]]; then
                    _xray_add_geoip_rule "$custom_cc" "block"
                    count=$((count + 1))
                    msg_ok "Added: ${custom_cc^^}"
                else
                    msg_warn "Invalid country code: ${custom_cc}"
                fi
            fi
        fi

        if _xray_restart; then
            msg_ok "Geo-blocking updated: ${count} countries blocked"
        else
            msg_warn "Rules added but Xray restart failed — check config"
        fi
    fi
    tui_pause
}

_xray_portblock_menu() {
    set +e
    local profiles=("SMTP (25,465,587)" "Remote Access (22,23,3389,5900)" "Database (1433,3306,5432,6379,9200,9300,27017)" "Torrent Ports (6881-6889,6969,1337,...)" "Custom ports")
    local selected=(0 0 0 0 0)

    # Pre-check what's already blocked
    _xray_has_port_blocked "25" && selected[0]=1
    _xray_has_port_blocked "3389" && selected[1]=1
    _xray_has_port_blocked "3306" && selected[2]=1
    _xray_has_port_blocked "6881" && selected[3]=1

    # If custom is selected, prompt for ports FIRST (before processing)
    local custom_ports=""
    if tui_multiselect "Block Dangerous Ports" profiles selected; then
        if [[ ${selected[4]} -ne 0 ]]; then
            custom_ports=$(tui_prompt "Enter ports to block (comma-separated, e.g. 8080,9090)")
            custom_ports="${custom_ports// /}"
            if [[ -n "$custom_ports" && ! "$custom_ports" =~ ^[0-9,-]+$ ]]; then
                msg_err "Invalid port format — use digits, commas, dashes only"
                custom_ports=""
            fi
            # Validate each port
            if [[ -n "$custom_ports" ]]; then
                local _port_valid=1 _p
                IFS=',' read -ra _ports <<< "$custom_ports"
                for _p in "${_ports[@]}"; do
                    local _lo="${_p%%-*}" _hi="${_p##*-}"
                    if ! is_valid_port "$_lo" || ! is_valid_port "$_hi"; then
                        msg_warn "Invalid port: ${_p}"
                        _port_valid=0; break
                    fi
                done
                [[ $_port_valid -eq 0 ]] && custom_ports=""
            fi
        fi

        backup_before_change "xray" "$XRAY_CONFIG"
        _xray_ensure_routing

        # Only apply categories that are newly selected (skip if already blocked)
        local _changed=0
        if [[ ${selected[0]} -ne 0 ]] && ! _xray_has_port_blocked "25"; then
            _xray_add_port_rule "25,465,587" "block"; _changed=1
        fi
        if [[ ${selected[1]} -ne 0 ]] && ! _xray_has_port_blocked "3389"; then
            _xray_add_port_rule "22,23,3389,5900" "block"; _changed=1
        fi
        if [[ ${selected[2]} -ne 0 ]] && ! _xray_has_port_blocked "3306"; then
            _xray_add_port_rule "1433,3306,5432,6379,9200,9300,27017" "block"; _changed=1
        fi
        if [[ ${selected[3]} -ne 0 ]] && ! _xray_has_port_blocked "6881"; then
            _xray_add_port_rule "6881-6889,6969,1337,2710,4662,4672,51413,58261,58262" "block"; _changed=1
        fi
        if [[ -n "$custom_ports" ]]; then
            _xray_add_port_rule "$custom_ports" "block"; _changed=1
        fi

        if [[ $_changed -eq 1 ]]; then
            if _xray_restart; then
                msg_ok "Port blocking rules applied"
            else
                msg_warn "Rules added but Xray restart failed — check config"
            fi
        else
            msg_ok "All selected ports already blocked — no changes needed"
        fi
    fi
    tui_pause
}

_xray_block_torrent() {
    if _xray_has_rule "bittorrent"; then
        msg_ok "BitTorrent is already blocked"
        tui_pause
        return
    fi

    if tui_confirm "Block BitTorrent protocol? (requires sniffing enabled)"; then
        backup_before_change "xray" "$XRAY_CONFIG"
        _xray_ensure_routing

        # Enable sniffing first (required for protocol detection)
        _xray_inject_sniffing
        _xray_add_protocol_rule "bittorrent" "block"

        if _xray_restart; then
            msg_ok "BitTorrent blocked (sniffing enabled)"
        else
            msg_warn "Rules added but Xray restart failed — check config"
        fi
    fi
    tui_pause
}

_xray_block_private_ips() {
    if _xray_has_rule "geoip:private"; then
        msg_ok "Private IPs are already blocked"
        tui_pause
        return
    fi

    if tui_confirm "Block private/internal IP ranges? (prevents network reconnaissance)"; then
        backup_before_change "xray" "$XRAY_CONFIG"
        _xray_ensure_routing
        _xray_add_geoip_rule "private" "block"
        if _xray_restart; then
            msg_ok "Private IP ranges blocked"
        else
            msg_warn "Rule added but Xray restart failed — check config"
        fi
    fi
    tui_pause
}

_xray_block_content_menu() {
    set +e
    local categories=("Ads (category-ads-all)" "Porn (category-porn)" "Malware sites")
    local selected=(0 0 0)

    _xray_has_rule "category-ads" && selected[0]=1
    _xray_has_rule "category-porn" && selected[1]=1

    if tui_multiselect "Block Content Categories" categories selected; then
        backup_before_change "xray" "$XRAY_CONFIG"
        _xray_ensure_routing

        [[ ${selected[0]} -ne 0 ]] && _xray_add_geosite_rule "category-ads-all" "block"
        [[ ${selected[1]} -ne 0 ]] && _xray_add_geosite_rule "category-porn" "block"
        # Note: malware geosite may not exist in default dat — handle gracefully

        if _xray_restart; then
            msg_ok "Content blocking rules applied"
        else
            msg_warn "Rules added but Xray restart failed — check config"
        fi
    fi
    tui_pause
}

_xray_enable_sniffing() {
    if _xray_has_sniffing; then
        msg_ok "Sniffing is already enabled"
        tui_pause
        return
    fi

    if tui_confirm "Enable protocol sniffing on all inbounds?"; then
        backup_before_change "xray" "$XRAY_CONFIG"
        _xray_inject_sniffing
        if _xray_restart; then
            msg_ok "Protocol sniffing enabled on all inbounds"
        else
            msg_warn "Sniffing added but Xray restart failed — check config"
        fi
    fi
    tui_pause
}

_xray_service_control() {
    set +e
    if [[ -n "$XRAY_PID" ]]; then
        local _svc_opts=("Restart Xray" "Stop Xray" "Back")
        local _svc_descs=("Restart the Xray service" "Stop Xray completely" "")
        if tui_menu "Xray Service" _svc_opts _svc_descs; then
            case $MENU_RESULT in
                0)
                    service_restart xray 2>/dev/null && msg_ok "Xray restarted" || msg_err "Restart failed"
                    XRAY_PID=$(_pgrep_f "xray run" 2>/dev/null | head -1 || true)
                    ;;
                1)
                    service_stop xray 2>/dev/null && msg_ok "Xray stopped" || msg_err "Stop failed"
                    XRAY_PID=""
                    ;;
            esac
            tui_pause
        fi
    else
        service_restart xray 2>/dev/null && msg_ok "Xray started" || msg_err "Start failed"
        XRAY_PID=$(_pgrep_f "xray run" 2>/dev/null | head -1 || true)
        tui_pause
    fi
}

_xray_show_panel_info() {
    set +e
    msg_header "Xray / Panel Information"
    echo ""

    local server_ip
    server_ip=$(curl -s4 --max-time 3 ifconfig.me 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}' || echo "unknown")

    local _xray_ver
    _xray_ver=$(xray version 2>/dev/null | head -1 | awk '{print $2}' || echo "not found")

    local _xray_status
    if [[ -n "$XRAY_PID" ]]; then
        _xray_status="${C_GREEN}running${C_RESET} (PID ${XRAY_PID})"
    else
        _xray_status="${C_RED}stopped${C_RESET}"
    fi

    echo -e "  ${C_BOLD}Server:${C_RESET}  ${server_ip}"
    echo -e "  ${C_BOLD}Xray:${C_RESET}    v${_xray_ver}"
    echo -e "  ${C_BOLD}Status:${C_RESET}  ${_xray_status}"
    echo -e "  ${C_BOLD}Config:${C_RESET}  ${XRAY_CONFIG:-not found}"

    # Detect panel
    echo ""
    if service_is_active x-ui 2>/dev/null; then
        local xui_port
        xui_port=$(grep -oE '"port":[0-9]+' /usr/local/x-ui/db/x-ui.db 2>/dev/null | head -1 | grep -oE '[0-9]+' || echo "2053")
        echo -e "  ${C_GREEN}${C_BOLD}3X-UI Panel detected${C_RESET}"
        echo -e "  ${C_BOLD}URL:${C_RESET}     http://${server_ip}:${xui_port}"
        echo -e "  ${C_DIM}Change credentials: x-ui setting -username <user> -password <pass>${C_RESET}"
    elif [[ -d /opt/marzban ]]; then
        local mz_port
        mz_port=$(grep -E '^UVICORN_PORT' /opt/marzban/.env 2>/dev/null | cut -d= -f2 || echo "8000")
        echo -e "  ${C_GREEN}${C_BOLD}Marzban Panel detected${C_RESET}"
        echo -e "  ${C_BOLD}URL:${C_RESET}     http://${server_ip}:${mz_port}/dashboard"
    elif [[ -d /opt/hiddify-manager ]]; then
        echo -e "  ${C_GREEN}${C_BOLD}Hiddify Panel detected${C_RESET}"
    else
        echo -e "  ${C_DIM}No panel detected (standalone Xray-core)${C_RESET}"
    fi

    # Show listening ports from config
    echo ""
    echo -e "  ${C_BOLD}Inbound Ports:${C_RESET}"
    if has_cmd jq && [[ -f "$XRAY_CONFIG" ]]; then
        jq -r '.inbounds[]? | "    \(.protocol // "unknown") :\(.port // "?")"' "$XRAY_CONFIG" 2>/dev/null || echo "    (could not parse config)"
    fi

    echo ""
    tui_pause
}

_xray_view_routing() {
    msg_header "Current Xray Routing Rules"

    if json_has_jq; then
        echo -e "\n  ${C_DIM}Config: ${XRAY_CONFIG}${C_RESET}\n"
        jq '.routing' "$XRAY_CONFIG" 2>/dev/null | sed 's/^/  /'
    else
        echo -e "\n  ${C_DIM}(install jq for pretty-printed output)${C_RESET}\n"
        grep -A 100 '"routing"' "$XRAY_CONFIG" 2>/dev/null | head -50 | sed 's/^/  /'
    fi
    tui_pause
}

_xray_validate_safety() {
    msg_header "Config Safety Check for Public Sharing"

    local issues=0
    local warnings=0

    echo ""

    if ! _xray_has_rule "geoip:private"; then
        msg_err "Private IPs NOT blocked — internal network exposed"
        issues=$((issues + 1))
    else
        msg_ok "Private IPs blocked"
    fi

    if ! _xray_has_port_blocked "25"; then
        msg_err "SMTP ports NOT blocked — server can be used for spam"
        issues=$((issues + 1))
    else
        msg_ok "SMTP ports blocked"
    fi

    if ! _xray_has_rule "bittorrent"; then
        msg_warn "BitTorrent NOT blocked — DMCA risk"
        warnings=$((warnings + 1))
    else
        msg_ok "BitTorrent blocked"
    fi

    if ! _xray_has_sniffing; then
        msg_warn "Sniffing disabled — protocol blocking may not work"
        warnings=$((warnings + 1))
    else
        msg_ok "Protocol sniffing enabled"
    fi

    if ! _xray_has_port_blocked "3306"; then
        msg_warn "Database ports not blocked"
        warnings=$((warnings + 1))
    else
        msg_ok "Database ports blocked"
    fi

    echo ""
    if [[ $issues -eq 0 && $warnings -eq 0 ]]; then
        tui_alert "success" "Config is SAFE for public sharing" \
            "All critical security rules are in place."
    elif [[ $issues -eq 0 ]]; then
        tui_alert "warn" "Config is mostly safe" \
            "${warnings} warning(s) — consider fixing before sharing publicly."
    else
        tui_alert "error" "Config is NOT safe for public sharing" \
            "${issues} critical issue(s) and ${warnings} warning(s) found."
    fi
    tui_pause
}

_xray_apply_all() {
    if ! tui_confirm "Apply all recommended Xray security rules?"; then
        return
    fi

    backup_before_change "xray" "$XRAY_CONFIG"
    _xray_ensure_routing

    msg_info "Blocking private IPs..."
    _xray_add_geoip_rule "private" "block"

    msg_info "Blocking SMTP ports..."
    _xray_add_port_rule "25,465,587" "block"

    msg_info "Blocking remote access ports..."
    _xray_add_port_rule "22,23,3389" "block"

    msg_info "Blocking database ports..."
    _xray_add_port_rule "1433,3306,5432,6379,9200,9300,27017" "block"

    msg_info "Enabling sniffing..."
    _xray_inject_sniffing

    msg_info "Blocking BitTorrent..."
    _xray_add_protocol_rule "bittorrent" "block"

    msg_info "Blocking ads..."
    _xray_add_geosite_rule "category-ads-all" "block"

    if _xray_restart; then
        msg_ok "All recommended Xray security rules applied!"
    else
        msg_warn "Rules applied but Xray restart failed — check config"
    fi
    tui_pause
}
