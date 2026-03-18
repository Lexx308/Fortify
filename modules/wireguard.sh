#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/wireguard.sh
# WireGuard security hardening, PSK enforcement, peer audit

WG_INTERFACES=()
WG_CONFIG_DIR="/etc/wireguard"

# ── Metadata ────────────────────────────────────────────────

wireguard_name() { echo "WireGuard"; }
wireguard_describe() { echo "PSK enforcement, peer audit, firewall, kill switch"; }

# ── Detection ───────────────────────────────────────────────

wireguard_detect() {
    has_cmd wg || return 1

    # Find active interfaces
    WG_INTERFACES=()
    while IFS= read -r iface; do
        [[ -n "$iface" ]] && WG_INTERFACES+=("$iface")
    done < <(wg show interfaces 2>/dev/null | tr ' ' '\n')

    # Also check for config files even if not active
    if [[ ${#WG_INTERFACES[@]} -eq 0 ]] && [[ -d "$WG_CONFIG_DIR" ]]; then
        for conf in "${WG_CONFIG_DIR}"/*.conf; do
            if [[ -f "$conf" ]]; then
                # Populate interfaces from config filenames
                local iface_name="${conf##*/}"
                iface_name="${iface_name%.conf}"
                WG_INTERFACES+=("$iface_name")
            fi
        done
        [[ ${#WG_INTERFACES[@]} -gt 0 ]] && return 0
        return 1
    fi

    [[ ${#WG_INTERFACES[@]} -gt 0 ]]
}

wireguard_info() {
    local count=${#WG_INTERFACES[@]}
    local peer_count=0
    for iface in "${WG_INTERFACES[@]}"; do
        local peers
        peers=$(wg show "$iface" peers 2>/dev/null | wc -l)
        peer_count=$((peer_count + peers))
    done

    local iface_list
    local IFS=','
    iface_list="${WG_INTERFACES[*]}"
    echo "WireGuard ${iface_list} (${peer_count} peers)"
}

# ── Scoring ─────────────────────────────────────────────────

wireguard_score() {
    local score=100

    for iface in "${WG_INTERFACES[@]}"; do
        # Check PSK on all peers
        local total_peers missing_psk
        total_peers=$(wg show "$iface" peers 2>/dev/null | wc -l)
        missing_psk=$(_wg_count_missing_psk "$iface")

        if [[ $total_peers -gt 0 ]] && [[ $missing_psk -gt 0 ]]; then
            local pct=$((missing_psk * 100 / total_peers))
            score=$((score - pct / 4))  # lose up to 25 points
        fi

        # Check config file permissions
        local conf="${WG_CONFIG_DIR}/${iface}.conf"
        if [[ -f "$conf" ]]; then
            local perms
            perms=$(stat -c '%a' "$conf" 2>/dev/null || stat -f '%Lp' "$conf" 2>/dev/null || echo "777")
            [[ "$perms" != "600" ]] && score=$((score - 15))
        fi
    done

    # Check if WG port is firewalled properly
    local wg_port=""
    [[ ${#WG_INTERFACES[@]} -gt 0 ]] && \
        wg_port=$(wg show "${WG_INTERFACES[0]}" listen-port 2>/dev/null || echo "")
    if [[ -n "$wg_port" ]]; then
        # Port should be open for UDP
        if has_cmd iptables; then
            iptables -C "${FORTIFY_CHAIN}_IN" -p udp --dport "$wg_port" -j ACCEPT 2>/dev/null || score=$((score - 10))
        fi
    fi

    # Check private key file permissions
    for iface in "${WG_INTERFACES[@]}"; do
        local key_file="${WG_CONFIG_DIR}/${iface}-privatekey"
        if [[ -f "$key_file" ]]; then
            local perms
            perms=$(stat -c '%a' "$key_file" 2>/dev/null || stat -f '%Lp' "$key_file" 2>/dev/null || echo "777")
            [[ "$perms" != "600" ]] && score=$((score - 15))
        fi
    done

    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

wireguard_findings() {
    for iface in "${WG_INTERFACES[@]}"; do
        local missing
        missing=$(_wg_count_missing_psk "$iface")
        if [[ $missing -gt 0 ]]; then
            echo "WARN:WireGuard ${iface}: ${missing} peers missing PresharedKey"
        else
            echo "OK:WireGuard ${iface}: all peers have PresharedKey"
        fi

        local conf="${WG_CONFIG_DIR}/${iface}.conf"
        if [[ -f "$conf" ]]; then
            local perms
            perms=$(stat -c '%a' "$conf" 2>/dev/null || stat -f '%Lp' "$conf" 2>/dev/null || echo "777")
            [[ "$perms" != "600" ]] && \
                echo "WARN:${conf} permissions are ${perms} (should be 600)" || \
                echo "OK:${conf} permissions correct (600)"
        fi
    done
}

# ── Menu ────────────────────────────────────────────────────

wireguard_menu() {
    set +e
    while true; do
        local opts=(
            "Peer audit (list all peers + status)"
            "Enforce PresharedKey on all peers"
            "Fix config file permissions"
            "Firewall: allow only WG port"
            "View WireGuard status"
            "Back"
        )
        local descs=(
            "${#WG_INTERFACES[@]} interfaces detected"
            "$(_wg_psk_status)"
            ""
            ""
            "wg show output"
            ""
        )

        if tui_menu "WireGuard Security" opts descs; then
            case $MENU_RESULT in
                0) _wg_peer_audit ;;
                1) _wg_enforce_psk ;;
                2) _wg_fix_permissions ;;
                3) _wg_firewall_config ;;
                4) _wg_show_status ;;
                5) return ;;
            esac
        else
            return
        fi
    done
}

wireguard_backup_paths() {
    for iface in "${WG_INTERFACES[@]}"; do
        local conf="${WG_CONFIG_DIR}/${iface}.conf"
        [[ -f "$conf" ]] && echo "$conf"
    done
}

# ── Internal helpers ────────────────────────────────────────

_wg_count_missing_psk() {
    local iface="$1"
    local conf="${WG_CONFIG_DIR}/${iface}.conf"
    [[ ! -f "$conf" ]] && { echo "0"; return; }

    local total_peers psk_peers
    total_peers=$(grep -c '^\[Peer\]' "$conf" 2>/dev/null)
    [[ "$total_peers" =~ ^[0-9]+$ ]] || total_peers=0
    psk_peers=$(grep -c '^PresharedKey' "$conf" 2>/dev/null)
    [[ "$psk_peers" =~ ^[0-9]+$ ]] || psk_peers=0
    local missing=$((total_peers - psk_peers))
    [[ $missing -lt 0 ]] && missing=0
    echo "$missing"
}

_wg_psk_status() {
    local total_missing=0
    for iface in "${WG_INTERFACES[@]}"; do
        local m
        m=$(_wg_count_missing_psk "$iface")
        total_missing=$((total_missing + m))
    done

    if [[ $total_missing -eq 0 ]]; then
        echo "${C_GREEN}all peers have PSK${C_RESET}"
    else
        echo "${C_YELLOW}${total_missing} peers missing PSK${C_RESET}"
    fi
}

_wg_peer_audit() {
    msg_header "WireGuard Peer Audit"

    for iface in "${WG_INTERFACES[@]}"; do
        echo -e "\n  ${C_BOLD}Interface: ${iface}${C_RESET}"

        local port
        port=$(wg show "$iface" listen-port 2>/dev/null || echo "?")
        echo -e "  Listen port: ${port}"
        echo ""

        local peer_num=0
        while IFS= read -r peer_key; do
            [[ -z "$peer_key" ]] && continue
            peer_num=$((peer_num + 1))

            local endpoint allowed_ips latest_handshake transfer_rx transfer_tx
            endpoint=$({ wg show "$iface" endpoints 2>/dev/null || true; } | awk -v k="$peer_key" '$1==k {print $2}')
            allowed_ips=$({ wg show "$iface" allowed-ips 2>/dev/null || true; } | awk -v k="$peer_key" '$1==k {print $2}')
            latest_handshake=$({ wg show "$iface" latest-handshakes 2>/dev/null || true; } | awk -v k="$peer_key" '$1==k {print $2}')
            transfer_rx=$({ wg show "$iface" transfer 2>/dev/null || true; } | awk -v k="$peer_key" '$1==k {print $2}')
            transfer_tx=$({ wg show "$iface" transfer 2>/dev/null || true; } | awk -v k="$peer_key" '$1==k {print $3}')

            local short_key="${peer_key:0:12}..."

            # Check if peer has PSK
            local conf="${WG_CONFIG_DIR}/${iface}.conf"
            local has_psk="${C_RED}no${C_RESET}"
            if [[ -f "$conf" ]]; then
                # Simple check — look for PresharedKey in the Peer block containing this key
                if grep -A10 "$peer_key" "$conf" 2>/dev/null | grep -q "PresharedKey"; then
                    has_psk="${C_GREEN}yes${C_RESET}"
                fi
            fi

            # Handshake staleness
            local handshake_status="${C_DIM}never${C_RESET}"
            if [[ -n "$latest_handshake" && "$latest_handshake" != "0" ]]; then
                local now
                now=$(date +%s)
                local age=$((now - latest_handshake))
                if [[ $age -lt 180 ]]; then
                    handshake_status="${C_GREEN}${age}s ago${C_RESET}"
                elif [[ $age -lt 600 ]]; then
                    handshake_status="${C_YELLOW}${age}s ago${C_RESET}"
                else
                    handshake_status="${C_RED}${age}s ago (stale)${C_RESET}"
                fi
            fi

            echo -e "  ${C_CYAN}Peer ${peer_num}:${C_RESET} ${short_key}"
            echo -e "    Endpoint:   ${endpoint:-(none)}"
            echo -e "    Allowed:    ${allowed_ips:-(none)}"
            echo -e "    Handshake:  ${handshake_status}"
            echo -e "    PSK:        ${has_psk}"
            echo ""
        done < <(wg show "$iface" peers 2>/dev/null)

        [[ $peer_num -eq 0 ]] && echo -e "  ${C_DIM}No peers configured${C_RESET}"
    done

    tui_pause
}

_wg_reload_interface() {
    local iface="$1"
    # Prefer init system abstraction if the interface is managed as a service
    if service_is_active "wg-quick@${iface}" 2>/dev/null; then
        service_restart "wg-quick@${iface}" 2>/dev/null || true
    else
        wg-quick down "$iface" 2>/dev/null || true
        wg-quick up "$iface" 2>/dev/null || true
    fi
}

_wg_enforce_psk() {
    msg_header "Enforce PresharedKey on All Peers"

    local total_fixed=0
    local -a _wg_tmp_files=()
    # Cleanup temp files on interrupt (preserve global cleanup)
    trap '_tui_cleanup; for _f in "${_wg_tmp_files[@]}"; do rm -f "$_f"; done' EXIT INT TERM HUP PIPE

    for iface in "${WG_INTERFACES[@]}"; do
        local conf="${WG_CONFIG_DIR}/${iface}.conf"
        [[ ! -f "$conf" ]] && continue

        local missing
        missing=$(_wg_count_missing_psk "$iface")
        [[ $missing -eq 0 ]] && { msg_ok "${iface}: all peers already have PSK"; continue; }

        msg_info "${iface}: ${missing} peers need PSK"

        if ! tui_confirm "Generate and add PSK for ${missing} peers on ${iface}?"; then
            continue
        fi

        backup_before_change "wireguard" "$conf"

        # Track generated PSKs for display/save
        local -a psk_peers=()
        local -a psk_values=()
        local current_pubkey=""

        # Process config file: add PresharedKey after each [Peer] that doesn't have one
        local tmp
        tmp=$(umask 077 && mktemp)
        chmod 600 "$tmp"
        _wg_tmp_files+=("$tmp")
        local in_peer=0
        local has_psk=0

        while IFS= read -r line || [[ -n "$line" ]]; do
            if [[ "$line" == "[Peer]" ]]; then
                # If previous peer block lacked PSK, inject one before this block
                if [[ $in_peer -ne 0 ]] && [[ $has_psk -eq 0 ]]; then
                    local psk
                    psk=$(wg genpsk 2>/dev/null)
                    if [[ -n "$psk" && ${#psk} -ge 40 ]]; then
                        echo "PresharedKey = ${psk}" >> "$tmp"
                        psk_peers+=("$current_pubkey")
                        psk_values+=("$psk")
                        total_fixed=$((total_fixed + 1))
                    else
                        msg_warn "Failed to generate PSK for a peer"
                    fi
                fi
                in_peer=1
                has_psk=0
                current_pubkey=""
            elif [[ "$line" =~ ^PublicKey ]]; then
                current_pubkey=$(echo "$line" | sed 's/.*=[[:space:]]*//')
            elif [[ "$line" =~ ^PresharedKey ]]; then
                has_psk=1
            elif [[ "$line" == "[Interface]" ]]; then
                if [[ $in_peer -ne 0 ]] && [[ $has_psk -eq 0 ]]; then
                    local psk
                    psk=$(wg genpsk 2>/dev/null)
                    if [[ -n "$psk" && ${#psk} -ge 40 ]]; then
                        echo "PresharedKey = ${psk}" >> "$tmp"
                        psk_peers+=("$current_pubkey")
                        psk_values+=("$psk")
                        total_fixed=$((total_fixed + 1))
                    fi
                fi
                in_peer=0
                has_psk=0
                current_pubkey=""
            fi
            echo "$line" >> "$tmp"
        done < "$conf"

        # Handle last peer block
        if [[ $in_peer -ne 0 ]] && [[ $has_psk -eq 0 ]]; then
            local psk
            psk=$(wg genpsk 2>/dev/null)
            if [[ -n "$psk" && ${#psk} -ge 40 ]]; then
                echo "PresharedKey = ${psk}" >> "$tmp"
                psk_peers+=("$current_pubkey")
                psk_values+=("$psk")
                total_fixed=$((total_fixed + 1))
            fi
        fi

        mv "$tmp" "$conf"
        chmod 600 "$conf"

        # Save generated PSKs to a secure file for the admin
        if [[ ${#psk_values[@]} -gt 0 ]]; then
            local psk_file="${WG_CONFIG_DIR}/fortify-psks-${iface}-$(date +%Y%m%d_%H%M%S).txt"
            (
                umask 077
                {
                    echo "# Fortify-generated PSKs for ${iface}"
                    echo "# Generated: $(date)"
                    echo "# You MUST configure these PSKs on the corresponding client peers"
                    echo ""
                    for i in "${!psk_peers[@]}"; do
                        echo "Peer: ${psk_peers[$i]}"
                        echo "PresharedKey: ${psk_values[$i]}"
                        echo ""
                    done
                } > "$psk_file"
            )
            msg_info "PSKs saved to: ${psk_file}"

            # Display PSKs to the user
            echo ""
            echo -e "  ${C_BOLD}Generated PSKs (configure these on clients):${C_RESET}"
            for i in "${!psk_peers[@]}"; do
                echo -e "  ${C_CYAN}Peer:${C_RESET} ${psk_peers[$i]:0:20}..."
                echo -e "  ${C_YELLOW}PSK:${C_RESET}  ${psk_values[$i]}"
                echo ""
            done
        fi

        # Reload interface (systemd-aware)
        _wg_reload_interface "$iface"
    done

    # Restore global cleanup trap
    trap _tui_cleanup EXIT INT TERM HUP PIPE

    if [[ $total_fixed -gt 0 ]]; then
        msg_ok "Added PresharedKey to ${total_fixed} peers"
        msg_warn "You must distribute the new PSKs to the affected clients!"
        msg_info "PSK files saved in ${WG_CONFIG_DIR}/ (chmod 600)"
    else
        msg_ok "All peers already have PSK"
    fi
    tui_pause
}

_wg_fix_permissions() {
    local fixed=0
    for iface in "${WG_INTERFACES[@]}"; do
        local conf="${WG_CONFIG_DIR}/${iface}.conf"
        if [[ -f "$conf" ]]; then
            chmod 600 "$conf"
            chown root:root "$conf"
            fixed=$((fixed + 1))
        fi

        # Also fix private key files
        for keyfile in "${WG_CONFIG_DIR}/${iface}-privatekey" "${WG_CONFIG_DIR}/privatekey"; do
            if [[ -f "$keyfile" ]]; then
                chmod 600 "$keyfile"
                chown root:root "$keyfile"
                fixed=$((fixed + 1))
            fi
        done
    done

    msg_ok "Fixed permissions on ${fixed} files (600, root:root)"
    tui_pause
}

_wg_firewall_config() {
    for iface in "${WG_INTERFACES[@]}"; do
        local port
        port=$(wg show "$iface" listen-port 2>/dev/null)
        if [[ -n "$port" ]]; then
            fw_init_chains
            fw_allow_port_in "$port" "udp" "fortify-wireguard-${iface}"
            msg_ok "Allowed UDP port ${port} for ${iface}"
        fi
    done
    fw_save
    tui_pause
}

_wg_show_status() {
    msg_header "WireGuard Status"
    wg show 2>/dev/null | sed 's/^/  /'
    tui_pause
}
