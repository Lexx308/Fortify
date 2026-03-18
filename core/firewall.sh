#!/usr/bin/env bash
set -euo pipefail
# Fortify — core/firewall.sh
# Abstraction layer over iptables / nftables / ufw / firewalld
# Modules call these functions — never iptables/nft directly

# ── Detect firewall backend ─────────────────────────────────
FW_BACKEND=""
FORTIFY_CHAIN="FORTIFY"

fw_detect_backend() {
    # Cache: skip re-detection if already set
    [[ -n "$FW_BACKEND" ]] && return 0

    if has_cmd nft && nft list tables &>/dev/null 2>&1; then
        FW_BACKEND="nft"
    elif has_cmd iptables; then
        FW_BACKEND="iptables"
    elif has_cmd ufw; then
        FW_BACKEND="ufw"
    elif has_cmd firewall-cmd; then
        FW_BACKEND="firewalld"
    else
        FW_BACKEND="none"
    fi
    log_info "Firewall backend: ${FW_BACKEND}"
    export FW_BACKEND
}

# ── DRY helper: run iptables command on both IPv4 and IPv6 ─
# Usage: _ipt_dual <args...>  (runs iptables <args> then ip6tables <args>)
_ipt_dual() {
    iptables "$@" || return $?
    if has_cmd ip6tables; then
        ip6tables "$@" 2>/dev/null || log_warn "ip6tables: failed: $*"
    fi
}

# _ipt_dual_check: check-before-add for both stacks
# Usage: _ipt_dual_check <check_args...> -- <add_args...>
_ipt_dual_check() {
    local check_args=() add_args=() in_add=0
    for arg in "$@"; do
        if [[ "$arg" == "--" ]]; then
            in_add=1; continue
        fi
        if [[ $in_add -eq 0 ]]; then
            check_args+=("$arg")
        else
            add_args+=("$arg")
        fi
    done
    # IPv4
    if ! iptables "${check_args[@]}" 2>/dev/null; then
        iptables "${add_args[@]}" || log_warn "iptables: failed: ${add_args[*]}"
    fi
    # IPv6
    if has_cmd ip6tables; then
        if ! ip6tables "${check_args[@]}" 2>/dev/null; then
            ip6tables "${add_args[@]}" 2>/dev/null || log_warn "ip6tables: failed: ${add_args[*]}"
        fi
    fi
}

# ── Safety: always allow SSH so we never lock ourselves out ─
_fw_ensure_ssh_access() {
    local ssh_port
    ssh_port=$(grep -E "^[[:space:]]*Port[[:space:]]+" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}' | head -1)
    ssh_port="${ssh_port:-22}"

    case "${FW_BACKEND}" in
        iptables)
            _ipt_dual_check -C "${FORTIFY_CHAIN}_IN" -p tcp --dport "$ssh_port" -j ACCEPT -- \
                -I "${FORTIFY_CHAIN}_IN" 2 -p tcp --dport "$ssh_port" -j ACCEPT \
                -m comment --comment "fortify-ssh-safety"
            ;;
        nft)
            if ! nft list chain inet fortify input 2>/dev/null | grep -q '"fortify-ssh-safety"'; then
                nft insert rule inet fortify input tcp dport "$ssh_port" accept \
                    comment "\"fortify-ssh-safety\"" 2>/dev/null || true
            fi
            ;;
    esac
    log_info "SSH safety rule: port ${ssh_port} always allowed"
}

# ── Ensure fortify chains exist ─────────────────────────────
fw_init_chains() {
    dry_run_guard "initialize firewall chains" && return 0

    case "${FW_BACKEND}" in
        iptables)
            # Create FORTIFY chains (dual-stack via _ipt_dual)
            _ipt_dual -N "${FORTIFY_CHAIN}_IN" 2>/dev/null || true
            _ipt_dual -N "${FORTIFY_CHAIN}_OUT" 2>/dev/null || true
            _ipt_dual -N "${FORTIFY_CHAIN}_FWD" 2>/dev/null || true

            # Insert jump rules at top of built-in chains (check-before-add, dual-stack)
            _ipt_dual_check -C INPUT -j "${FORTIFY_CHAIN}_IN" -- \
                -I INPUT 1 -j "${FORTIFY_CHAIN}_IN"
            _ipt_dual_check -C OUTPUT -j "${FORTIFY_CHAIN}_OUT" -- \
                -I OUTPUT 1 -j "${FORTIFY_CHAIN}_OUT"
            _ipt_dual_check -C FORWARD -j "${FORTIFY_CHAIN}_FWD" -- \
                -I FORWARD 1 -j "${FORTIFY_CHAIN}_FWD"

            # Allow ESTABLISHED,RELATED return traffic (dual-stack)
            _ipt_dual_check -C "${FORTIFY_CHAIN}_IN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT -- \
                -I "${FORTIFY_CHAIN}_IN" 1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT \
                -m comment --comment "fortify-established"
            _ipt_dual_check -C "${FORTIFY_CHAIN}_FWD" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT -- \
                -I "${FORTIFY_CHAIN}_FWD" 1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT \
                -m comment --comment "fortify-established"
            ;;
        nft)
            # Create fortify table and chains if they don't exist
            if ! nft list table inet fortify &>/dev/null 2>&1; then
                nft add table inet fortify || { log_error "Failed to create nft table"; return 1; }
                nft add chain inet fortify input "{ type filter hook input priority -10; policy accept; }" || log_warn "Failed to create nft input chain"
                nft add chain inet fortify output "{ type filter hook output priority -10; policy accept; }" || log_warn "Failed to create nft output chain"
                nft add chain inet fortify forward "{ type filter hook forward priority -10; policy accept; }" || log_warn "Failed to create nft forward chain"
            fi
            # Ensure ESTABLISHED,RELATED rules exist (even after flush)
            if ! nft list chain inet fortify input 2>/dev/null | grep -q "\"fortify-established\""; then
                nft insert rule inet fortify input ct state established,related accept comment "\"fortify-established\"" || log_warn "Failed to add nft ESTABLISHED rule"
            fi
            if ! nft list chain inet fortify forward 2>/dev/null | grep -q "\"fortify-established\""; then
                nft insert rule inet fortify forward ct state established,related accept comment "\"fortify-established\"" || log_warn "Failed to add nft ESTABLISHED forward rule"
            fi
            ;;
        ufw)
            # UFW uses its own rule management — we'll use ufw commands
            :
            ;;
        firewalld)
            # Use direct rules or rich rules
            :
            ;;
    esac

    # CRITICAL: Always ensure SSH access is allowed (prevent lockout)
    _fw_ensure_ssh_access

    log_info "Firewall chains initialized"
}

# ── Validate port + protocol (shared by port functions) ────
_fw_validate_port_proto() {
    local caller="$1" port="$2" proto="$3"
    [[ "$port" =~ ^[0-9]+$ ]] && [[ "$port" -ge 1 && "$port" -le 65535 ]] || {
        log_warn "${caller}: invalid port: ${port}"; return 1
    }
    [[ "$proto" == "tcp" || "$proto" == "udp" ]] || {
        log_warn "${caller}: invalid proto: ${proto}"; return 1
    }
}

# ── Core port rule engine (DRY: shared by block_out, block_in, allow_in) ──
# _fw_port_rule <direction> <action> <port> <proto> <comment>
#   direction: in|out   action: DROP|ACCEPT
_fw_port_rule() {
    local direction="$1" action="$2" port="$3" proto="$4" comment="$5"

    local ipt_chain ipt_action nft_chain nft_action ufw_verb ufw_dir
    if [[ "$direction" == "out" ]]; then
        ipt_chain="${FORTIFY_CHAIN}_OUT"
        nft_chain="output"
        ufw_dir="out"
    else
        ipt_chain="${FORTIFY_CHAIN}_IN"
        nft_chain="input"
        ufw_dir="in"
    fi

    if [[ "$action" == "DROP" ]]; then
        nft_action="drop"
        ufw_verb="deny"
    else
        nft_action="accept"
        ufw_verb="allow"
    fi

    case "${FW_BACKEND}" in
        iptables)
            _ipt_dual_check -C "$ipt_chain" -p "$proto" --dport "$port" -j "$action" -- \
                -A "$ipt_chain" -p "$proto" --dport "$port" -j "$action" \
                -m comment --comment "$comment"
            ;;
        nft)
            if ! nft list chain inet fortify "$nft_chain" 2>/dev/null | grep -q "\"$comment\""; then
                nft add rule inet fortify "$nft_chain" "$proto" dport "$port" "$nft_action" comment "\"$comment\"" || {
                    log_warn "nft: failed to add ${nft_action} rule for ${proto}/${port}"
                    return 1
                }
            fi
            ;;
        ufw)
            ufw "$ufw_verb" "$ufw_dir" "$port"/"$proto" comment "$comment" 2>/dev/null || \
                log_warn "ufw: failed to ${ufw_verb} ${proto}/${port}"
            ;;
        firewalld)
            if [[ "$action" == "DROP" ]]; then
                local fd_chain="INPUT"
                [[ "$direction" == "out" ]] && fd_chain="OUTPUT"
                firewall-cmd --permanent --direct --add-rule ipv4 filter "$fd_chain" 0 -p "$proto" --dport "$port" -j DROP 2>/dev/null || \
                    log_warn "firewalld: failed to add DROP rule for ${proto}/${port}"
            else
                firewall-cmd --permanent --add-port="${port}/${proto}" 2>/dev/null || \
                    log_warn "firewalld: failed to add port ${port}/${proto}"
            fi
            firewall-cmd --reload 2>/dev/null || log_warn "firewalld: reload failed"
            ;;
    esac
}

# ── Block outgoing traffic to a port ────────────────────────
fw_block_port_out() {
    local port="$1" proto="${2:-tcp}" comment="${3:-fortify}"
    _fw_validate_port_proto "fw_block_port_out" "$port" "$proto" || return 1
    dry_run_guard "block outgoing ${proto}/${port}" && return 0
    log_security "block_port_out" "firewall" "${proto}/${port}" "$comment"
    _fw_port_rule "out" "DROP" "$port" "$proto" "$comment"
    log_info "Blocked outgoing ${proto}/${port}"
}

# ── Block incoming traffic to a port ────────────────────────
fw_block_port_in() {
    local port="$1" proto="${2:-tcp}" comment="${3:-fortify}"
    _fw_validate_port_proto "fw_block_port_in" "$port" "$proto" || return 1
    dry_run_guard "block incoming ${proto}/${port}" && return 0
    log_security "block_port_in" "firewall" "${proto}/${port}" "$comment"
    _fw_port_rule "in" "DROP" "$port" "$proto" "$comment"
}

# ── Allow incoming traffic to a port ────────────────────────
fw_allow_port_in() {
    local port="$1" proto="${2:-tcp}" comment="${3:-fortify}"
    _fw_validate_port_proto "fw_allow_port_in" "$port" "$proto" || return 1
    dry_run_guard "allow incoming ${proto}/${port}" && return 0
    _fw_port_rule "in" "ACCEPT" "$port" "$proto" "$comment"
}

# ── Rate limit connections per IP ───────────────────────────
fw_rate_limit() {
    local port="$1"
    local proto="${2:-tcp}"
    local rate="${3:-10/minute}"
    local comment="${4:-fortify-ratelimit}"

    _fw_validate_port_proto "fw_rate_limit" "$port" "$proto" || return 1

    case "${FW_BACKEND}" in
        iptables)
            # Use hashlimit for per-IP rate limiting
            if ! iptables -C "${FORTIFY_CHAIN}_IN" -p "$proto" --dport "$port" \
                -m hashlimit --hashlimit-above "$rate" --hashlimit-mode srcip \
                --hashlimit-name "fortify_${port}" -j DROP 2>/dev/null; then
                iptables -A "${FORTIFY_CHAIN}_IN" -p "$proto" --dport "$port" \
                    -m hashlimit --hashlimit-above "$rate" --hashlimit-mode srcip \
                    --hashlimit-name "fortify_${port}" -j DROP \
                    -m comment --comment "$comment"
                log_info "Rate limited ${proto}/${port} to ${rate} per IP"
            fi
            # IPv6 rate limiting
            if has_cmd ip6tables; then
                if ! ip6tables -C "${FORTIFY_CHAIN}_IN" -p "$proto" --dport "$port" \
                    -m hashlimit --hashlimit-above "$rate" --hashlimit-mode srcip \
                    --hashlimit-name "fortify6_${port}" -j DROP 2>/dev/null; then
                    ip6tables -A "${FORTIFY_CHAIN}_IN" -p "$proto" --dport "$port" \
                        -m hashlimit --hashlimit-above "$rate" --hashlimit-mode srcip \
                        --hashlimit-name "fortify6_${port}" -j DROP \
                        -m comment --comment "$comment" 2>/dev/null || \
                        log_warn "ip6tables: rate limit failed for ${proto}/${port}"
                fi
            fi
            ;;
        nft)
            if ! nft list chain inet fortify input 2>/dev/null | grep -q "\"$comment\""; then
                # IPv4 rate limiting
                nft add rule inet fortify input "$proto" dport "$port" \
                    meter "fortify_${port}" "{ ip saddr limit rate over ${rate} }" drop \
                    comment "\"$comment\""
                # IPv6 rate limiting (separate meter)
                nft add rule inet fortify input "$proto" dport "$port" \
                    meter "fortify6_${port}" "{ ip6 saddr limit rate over ${rate} }" drop \
                    comment "\"${comment}-v6\"" 2>/dev/null || true
            fi
            ;;
    esac
}

# ── Limit concurrent connections per IP ─────────────────────
fw_conn_limit() {
    local port="$1"
    local proto="${2:-tcp}"
    local max="${3:-20}"
    local comment="${4:-fortify-connlimit}"

    _fw_validate_port_proto "fw_conn_limit" "$port" "$proto" || return 1

    case "${FW_BACKEND}" in
        iptables)
            if ! iptables -C "${FORTIFY_CHAIN}_IN" -p "$proto" --dport "$port" \
                -m connlimit --connlimit-above "$max" --connlimit-mask 32 -j DROP 2>/dev/null; then
                iptables -A "${FORTIFY_CHAIN}_IN" -p "$proto" --dport "$port" \
                    -m connlimit --connlimit-above "$max" --connlimit-mask 32 -j DROP \
                    -m comment --comment "$comment"
                log_info "Connection limit on ${proto}/${port}: max ${max} per IP"
            fi
            # IPv6 connection limit (mask /128 for single IPv6 addr)
            if has_cmd ip6tables; then
                if ! ip6tables -C "${FORTIFY_CHAIN}_IN" -p "$proto" --dport "$port" \
                    -m connlimit --connlimit-above "$max" --connlimit-mask 128 -j DROP 2>/dev/null; then
                    ip6tables -A "${FORTIFY_CHAIN}_IN" -p "$proto" --dport "$port" \
                        -m connlimit --connlimit-above "$max" --connlimit-mask 128 -j DROP \
                        -m comment --comment "$comment" 2>/dev/null || \
                        log_warn "ip6tables: connlimit failed for ${proto}/${port}"
                fi
            fi
            ;;
        nft)
            if ! nft list chain inet fortify input 2>/dev/null | grep -q "\"$comment\""; then
                nft add rule inet fortify input "$proto" dport "$port" \
                    ct count over "$max" drop comment "\"$comment\""
            fi
            ;;
    esac
}

# ── Block a specific IP ─────────────────────────────────────
fw_block_ip() {
    local ip="$1"
    local comment="${2:-fortify-blocked}"

    # Validate IP/CIDR before injecting into firewall rules
    if ! is_valid_ip "$ip" && ! is_valid_cidr "$ip"; then
        log_warn "fw_block_ip: invalid IP/CIDR: ${ip}"
        return 1
    fi

    dry_run_guard "block IP ${ip}" && return 0
    log_security "block_ip" "firewall" "$ip" "$comment"

    # Detect IPv6 (contains colon)
    local _is_v6=0
    [[ "$ip" == *:* ]] && _is_v6=1

    case "${FW_BACKEND}" in
        iptables)
            if [[ $_is_v6 -eq 1 ]]; then
                if has_cmd ip6tables; then
                    if ! ip6tables -C "${FORTIFY_CHAIN}_IN" -s "$ip" -j DROP 2>/dev/null; then
                        ip6tables -A "${FORTIFY_CHAIN}_IN" -s "$ip" -j DROP \
                            -m comment --comment "$comment" 2>/dev/null || \
                            log_warn "ip6tables: failed to block ${ip}"
                    fi
                fi
            else
                if ! iptables -C "${FORTIFY_CHAIN}_IN" -s "$ip" -j DROP 2>/dev/null; then
                    iptables -A "${FORTIFY_CHAIN}_IN" -s "$ip" -j DROP \
                        -m comment --comment "$comment"
                fi
            fi
            ;;
        nft)
            local _nft_family="ip"
            [[ $_is_v6 -eq 1 ]] && _nft_family="ip6"
            if ! nft list chain inet fortify input 2>/dev/null | grep -q "\"$comment\".*$ip"; then
                nft add rule inet fortify input "$_nft_family" saddr "$ip" drop comment "\"$comment\""
            fi
            ;;
        ufw)
            ufw deny from "$ip" comment "$comment" 2>/dev/null
            ;;
    esac
    log_info "Blocked IP: ${ip}"
}

# ── Whitelist a specific IP ─────────────────────────────────
fw_allow_ip() {
    local ip="$1"
    local comment="${2:-fortify-allowed}"

    # Validate IP/CIDR before injecting into firewall rules
    if ! is_valid_ip "$ip" && ! is_valid_cidr "$ip"; then
        log_warn "fw_allow_ip: invalid IP/CIDR: ${ip}"
        return 1
    fi

    # Detect IPv6 (contains colon)
    local _is_v6=0
    [[ "$ip" == *:* ]] && _is_v6=1

    case "${FW_BACKEND}" in
        iptables)
            if [[ $_is_v6 -eq 1 ]]; then
                if has_cmd ip6tables; then
                    if ! ip6tables -C "${FORTIFY_CHAIN}_IN" -s "$ip" -j ACCEPT 2>/dev/null; then
                        ip6tables -I "${FORTIFY_CHAIN}_IN" 1 -s "$ip" -j ACCEPT \
                            -m comment --comment "$comment" 2>/dev/null || \
                            log_warn "ip6tables: failed to allow ${ip}"
                    fi
                fi
            else
                if ! iptables -C "${FORTIFY_CHAIN}_IN" -s "$ip" -j ACCEPT 2>/dev/null; then
                    iptables -I "${FORTIFY_CHAIN}_IN" 1 -s "$ip" -j ACCEPT \
                        -m comment --comment "$comment"
                fi
            fi
            ;;
        nft)
            local _nft_family="ip"
            [[ $_is_v6 -eq 1 ]] && _nft_family="ip6"
            if ! nft list chain inet fortify input 2>/dev/null | grep -q "\"$comment\".*$ip"; then
                nft insert rule inet fortify input "$_nft_family" saddr "$ip" accept comment "\"$comment\""
            fi
            ;;
        ufw)
            ufw allow from "$ip" comment "$comment" 2>/dev/null
            ;;
    esac
    log_info "Whitelisted IP: ${ip}"
}

# ── SYN flood protection ───────────────────────────────────
fw_syn_flood_protect() {
    dry_run_guard "enable SYN flood protection" && return 0
    log_security "syn_flood_protect" "firewall" "enable"

    case "${FW_BACKEND}" in
        iptables)
            # Enable SYN cookies at kernel level (callers should use _sysctl_persist for persistence)
            sysctl -w net.ipv4.tcp_syncookies=1 &>/dev/null || true

            # Rate limit SYN packets (per-IP to avoid blocking legitimate traffic)
            # LOG before DROP so fail2ban can detect and ban offending IPs
            if ! iptables -C "${FORTIFY_CHAIN}_IN" -p tcp --syn \
                -m hashlimit --hashlimit-above "${FORTIFY_SYN_RATE}" --hashlimit-burst "${FORTIFY_SYN_BURST}" --hashlimit-mode srcip \
                --hashlimit-name "fortify_syn_log" -j LOG 2>/dev/null; then
                iptables -A "${FORTIFY_CHAIN}_IN" -p tcp --syn \
                    -m hashlimit --hashlimit-above "${FORTIFY_SYN_RATE}" --hashlimit-burst "${FORTIFY_SYN_BURST}" --hashlimit-mode srcip \
                    --hashlimit-name "fortify_syn_log" -j LOG \
                    --log-prefix "FORTIFY-FLOOD " --log-level 4 \
                    -m comment --comment "fortify-syn-log"
            fi
            if ! iptables -C "${FORTIFY_CHAIN}_IN" -p tcp --syn \
                -m hashlimit --hashlimit-above "${FORTIFY_SYN_RATE}" --hashlimit-burst "${FORTIFY_SYN_BURST}" --hashlimit-mode srcip \
                --hashlimit-name "fortify_syn" -j DROP 2>/dev/null; then
                iptables -A "${FORTIFY_CHAIN}_IN" -p tcp --syn \
                    -m hashlimit --hashlimit-above "${FORTIFY_SYN_RATE}" --hashlimit-burst "${FORTIFY_SYN_BURST}" --hashlimit-mode srcip \
                    --hashlimit-name "fortify_syn" -j DROP \
                    -m comment --comment "fortify-syn-limit"
            fi
            # IPv6 SYN flood protection
            if has_cmd ip6tables; then
                if ! ip6tables -C "${FORTIFY_CHAIN}_IN" -p tcp --syn \
                    -m hashlimit --hashlimit-above "${FORTIFY_SYN_RATE}" --hashlimit-burst "${FORTIFY_SYN_BURST}" --hashlimit-mode srcip \
                    --hashlimit-name "fortify6_syn" -j DROP 2>/dev/null; then
                    ip6tables -A "${FORTIFY_CHAIN}_IN" -p tcp --syn \
                        -m hashlimit --hashlimit-above "${FORTIFY_SYN_RATE}" --hashlimit-burst "${FORTIFY_SYN_BURST}" --hashlimit-mode srcip \
                        --hashlimit-name "fortify6_syn" -j DROP \
                        -m comment --comment "fortify-syn-limit" 2>/dev/null || \
                        log_warn "ip6tables: SYN flood protection failed"
                fi
            fi
            log_info "SYN flood protection enabled (IPv4+IPv6)"
            ;;
        nft)
            # nft inet table handles both IPv4 and IPv6
            if ! nft list chain inet fortify input 2>/dev/null | grep -q "\"fortify-syn-limit\""; then
                nft add rule inet fortify input tcp flags syn \
                    meter fortify_syn "{ ip saddr limit rate over ${FORTIFY_SYN_RATE} burst ${FORTIFY_SYN_BURST} packets }" drop \
                    comment "\"fortify-syn-limit\""
                # IPv6 SYN meter (separate meter name for ip6 saddr)
                nft add rule inet fortify input tcp flags syn \
                    meter fortify_syn6 "{ ip6 saddr limit rate over ${FORTIFY_SYN_RATE} burst ${FORTIFY_SYN_BURST} packets }" drop \
                    comment "\"fortify-syn6-limit\"" 2>/dev/null || true
            fi
            ;;
    esac
}

# ── Drop packets with invalid TCP flag combinations ───────
fw_drop_bad_flags() {
    dry_run_guard "drop bad TCP flag combinations" && return 0
    log_security "drop_bad_flags" "firewall" "enable"

    # Invalid flag combos: SYN+FIN, SYN+RST, FIN+RST, FIN without ACK,
    # PSH+URG without ACK, all flags set (XMAS), no flags (NULL)
    case "${FW_BACKEND}" in
        iptables)
            local -a _flag_rules=(
                "--tcp-flags SYN,FIN SYN,FIN"
                "--tcp-flags SYN,RST SYN,RST"
                "--tcp-flags FIN,RST FIN,RST"
                "--tcp-flags FIN,ACK FIN"
                "--tcp-flags URG,PSH,ACK URG,PSH"
                "--tcp-flags ALL ALL"
                "--tcp-flags ALL NONE"
            )
            local _fr
            for _fr in "${_flag_rules[@]}"; do
                # Dual-stack: apply to both iptables and ip6tables
                _ipt_dual_check -C "${FORTIFY_CHAIN}_IN" -p tcp $_fr -j DROP -- \
                    -A "${FORTIFY_CHAIN}_IN" -p tcp $_fr -j DROP \
                    -m comment --comment "fortify-bad-flags"
            done
            log_info "TCP flags validation rules added (IPv4+IPv6)"
            ;;
        nft)
            if ! nft list chain inet fortify input 2>/dev/null | grep -q '"fortify-bad-flags"'; then
                # nft combined: drop common invalid flag combos
                nft add rule inet fortify input tcp flags \& "(fin|syn)" == "fin|syn" drop \
                    comment "\"fortify-bad-flags\"" 2>/dev/null || log_warn "nft bad-flags rule failed"
                nft add rule inet fortify input tcp flags \& "(syn|rst)" == "syn|rst" drop \
                    comment "\"fortify-bad-flags-2\"" 2>/dev/null || log_warn "nft bad-flags rule failed"
                nft add rule inet fortify input tcp flags \& "(fin|psh|ack|urg|syn|rst)" == "0x0" drop \
                    comment "\"fortify-bad-flags-null\"" 2>/dev/null || log_warn "nft null-flags rule failed"
            fi
            ;;
    esac
}

# ── Drop invalid packets ───────────────────────────────────
fw_drop_invalid() {
    dry_run_guard "drop invalid packets" && return 0
    log_security "drop_invalid" "firewall" "enable"

    case "${FW_BACKEND}" in
        iptables)
            _ipt_dual_check -C "${FORTIFY_CHAIN}_IN" -m conntrack --ctstate INVALID -j DROP -- \
                -A "${FORTIFY_CHAIN}_IN" -m conntrack --ctstate INVALID -j DROP \
                -m comment --comment "fortify-drop-invalid"
            ;;
        nft)
            if ! nft list chain inet fortify input 2>/dev/null | grep -q "\"fortify-drop-invalid\""; then
                nft add rule inet fortify input ct state invalid drop \
                    comment "\"fortify-drop-invalid\""
            fi
            ;;
    esac
}

# ── ICMP control ────────────────────────────────────────────
fw_icmp_ratelimit() {
    dry_run_guard "rate limit ICMP" && return 0
    log_security "icmp_ratelimit" "firewall" "enable"

    case "${FW_BACKEND}" in
        iptables)
            if ! iptables -C "${FORTIFY_CHAIN}_IN" -p icmp --icmp-type echo-request \
                -m limit --limit 1/s --limit-burst 4 -j ACCEPT 2>/dev/null; then
                iptables -A "${FORTIFY_CHAIN}_IN" -p icmp --icmp-type echo-request \
                    -m limit --limit 1/s --limit-burst 4 -j ACCEPT \
                    -m comment --comment "fortify-icmp-limit"
                iptables -A "${FORTIFY_CHAIN}_IN" -p icmp --icmp-type echo-request -j DROP \
                    -m comment --comment "fortify-icmp-drop"
            fi
            # ICMPv6 rate limiting (echo-request = type 128)
            if has_cmd ip6tables; then
                if ! ip6tables -C "${FORTIFY_CHAIN}_IN" -p icmpv6 --icmpv6-type echo-request \
                    -m limit --limit 1/s --limit-burst 4 -j ACCEPT 2>/dev/null; then
                    ip6tables -A "${FORTIFY_CHAIN}_IN" -p icmpv6 --icmpv6-type echo-request \
                        -m limit --limit 1/s --limit-burst 4 -j ACCEPT \
                        -m comment --comment "fortify-icmp6-limit" 2>/dev/null || true
                    ip6tables -A "${FORTIFY_CHAIN}_IN" -p icmpv6 --icmpv6-type echo-request -j DROP \
                        -m comment --comment "fortify-icmp6-drop" 2>/dev/null || true
                fi
            fi
            ;;
        nft)
            if ! nft list chain inet fortify input 2>/dev/null | grep -q "\"fortify-icmp-limit\""; then
                nft add rule inet fortify input icmp type echo-request \
                    limit rate 1/second burst 4 packets accept \
                    comment "\"fortify-icmp-limit\""
                nft add rule inet fortify input icmp type echo-request drop \
                    comment "\"fortify-icmp-drop\""
                # nft inet table handles both IPv4 ICMP and IPv6 ICMPv6
                nft add rule inet fortify input icmpv6 type echo-request \
                    limit rate 1/second burst 4 packets accept \
                    comment "\"fortify-icmp6-limit\"" 2>/dev/null || true
                nft add rule inet fortify input icmpv6 type echo-request drop \
                    comment "\"fortify-icmp6-drop\"" 2>/dev/null || true
            fi
            ;;
    esac
}

# ── Show fortify-managed rules ──────────────────────────────
fw_status() {
    msg_header "Fortify Firewall Rules"

    case "${FW_BACKEND}" in
        iptables)
            echo -e "  ${C_DIM}Backend: iptables${C_RESET}\n"
            for chain in "${FORTIFY_CHAIN}_IN" "${FORTIFY_CHAIN}_OUT" "${FORTIFY_CHAIN}_FWD"; do
                if iptables -L "$chain" -n --line-numbers 2>/dev/null | grep -q .; then
                    echo -e "  ${C_BOLD}${chain}:${C_RESET}"
                    iptables -L "$chain" -n --line-numbers 2>/dev/null | \
                        sed 's/^/    /'
                    echo ""
                fi
            done
            ;;
        nft)
            echo -e "  ${C_DIM}Backend: nftables${C_RESET}\n"
            nft list table inet fortify 2>/dev/null | sed 's/^/    /'
            ;;
        ufw)
            echo -e "  ${C_DIM}Backend: ufw${C_RESET}\n"
            ufw status numbered 2>/dev/null | sed 's/^/    /'
            ;;
        none)
            msg_warn "No firewall backend detected"
            ;;
    esac
}

# ── Remove rules by comment tag (surgical cleanup) ────────
# Usage: fw_remove_by_comment "fortify-antabuse-smtp"
fw_remove_by_comment() {
    local comment="$1"
    [[ -z "$FW_BACKEND" ]] && fw_detect_backend

    case "${FW_BACKEND}" in
        iptables)
            # Remove matching rules from all FORTIFY chains (reverse order to avoid index shift)
            for chain in "${FORTIFY_CHAIN}_IN" "${FORTIFY_CHAIN}_OUT" "${FORTIFY_CHAIN}_FWD"; do
                local nums
                nums=$(iptables -L "$chain" -n --line-numbers 2>/dev/null | grep "$comment" | awk '{print $1}' | sort -rn)
                for num in $nums; do
                    iptables -D "$chain" "$num" 2>/dev/null || true
                done
                if has_cmd ip6tables; then
                    nums=$(ip6tables -L "$chain" -n --line-numbers 2>/dev/null | grep "$comment" | awk '{print $1}' | sort -rn)
                    for num in $nums; do
                        ip6tables -D "$chain" "$num" 2>/dev/null || true
                    done
                fi
            done
            ;;
        nft)
            # nft: delete rules by handle number matching the comment
            for nft_chain in input output forward; do
                local handles
                handles=$(nft -a list chain inet fortify "$nft_chain" 2>/dev/null | grep "$comment" | grep -oE 'handle [0-9]+' | awk '{print $2}')
                for h in $handles; do
                    nft delete rule inet fortify "$nft_chain" handle "$h" 2>/dev/null || true
                done
            done
            ;;
    esac
    log_info "Removed firewall rules with comment: ${comment}"
}

# ── Flush all fortify-managed rules (safe — doesn't touch user rules) ──
fw_flush_fortify() {
    dry_run_guard "flush all Fortify firewall rules" && return 0
    msg_warn "This will remove all Fortify-managed firewall rules"
    log_security "flush_rules" "firewall" "all"

    case "${FW_BACKEND}" in
        iptables)
            for chain in "${FORTIFY_CHAIN}_IN" "${FORTIFY_CHAIN}_OUT" "${FORTIFY_CHAIN}_FWD"; do
                iptables -F "$chain" 2>/dev/null || true
            done
            if has_cmd ip6tables; then
                for chain in "${FORTIFY_CHAIN}_IN" "${FORTIFY_CHAIN}_OUT" "${FORTIFY_CHAIN}_FWD"; do
                    ip6tables -F "$chain" 2>/dev/null || true
                done
            fi
            ;;
        nft)
            nft flush table inet fortify 2>/dev/null || true
            ;;
    esac

    # CRITICAL: Re-apply SSH safety rule after flush to prevent lockout
    fw_init_chains 2>/dev/null || true

    log_info "Flushed all Fortify firewall rules (SSH safety preserved)"
    msg_ok "All Fortify firewall rules removed (SSH access preserved)"
}

# ── Save rules to persist across reboot ─────────────────────
fw_save() {
    local _save_ok=0

    case "${FW_BACKEND}" in
        iptables)
            if has_cmd netfilter-persistent; then
                if netfilter-persistent save 2>/dev/null; then
                    _save_ok=1
                else
                    log_warn "netfilter-persistent save failed"
                fi
            elif has_cmd iptables-save; then
                mkdir -p /etc/iptables 2>/dev/null || true
                if iptables-save > /etc/iptables/rules.v4 2>/dev/null; then
                    _save_ok=1
                elif iptables-save > /etc/iptables.rules 2>/dev/null; then
                    _save_ok=1
                else
                    log_error "iptables-save failed — rules will not persist across reboot"
                    msg_warn "Failed to save iptables rules"
                fi
                if has_cmd ip6tables-save; then
                    ip6tables-save > /etc/iptables/rules.v6 2>/dev/null || \
                        log_warn "ip6tables-save failed — IPv6 rules may not persist"
                fi
            else
                log_warn "No iptables save mechanism found (install iptables-persistent)"
                msg_warn "Cannot persist firewall rules — install iptables-persistent"
            fi
            ;;
        nft)
            # Save ONLY the fortify table to its own file (non-destructive)
            # This never touches the system's existing nftables.conf or other tables
            local _fortify_nft="/etc/fortify/nftables-fortify.nft"
            mkdir -p /etc/fortify 2>/dev/null || true

            # Export fortify table with a safe reload header (no flush ruleset!)
            {
                echo "#!/usr/sbin/nft -f"
                echo "# Fortify firewall rules — auto-generated, do not edit"
                echo "# Safe: only manages table inet fortify, does not touch other tables"
                echo ""
                echo "# Delete old fortify table if exists, then recreate"
                echo "delete table inet fortify"
                nft list table inet fortify 2>/dev/null
            } > "$_fortify_nft" 2>/dev/null

            if [[ -s "$_fortify_nft" ]]; then
                chmod 600 "$_fortify_nft"
                _save_ok=1

                # Create a systemd service to reload fortify rules on boot
                # This is safer than modifying nftables.conf (no flush ruleset conflict)
                local _svc="/etc/systemd/system/fortify-nft.service"
                if [[ ! -f "$_svc" ]]; then
                    cat > "$_svc" << 'SVCEOF'
[Unit]
Description=Fortify nftables rules
After=network-pre.target nftables.service
Before=network.target

[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f /etc/fortify/nftables-fortify.nft
ExecReload=/usr/sbin/nft -f /etc/fortify/nftables-fortify.nft
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
SVCEOF
                    systemctl daemon-reload 2>/dev/null || true
                    systemctl enable fortify-nft 2>/dev/null || true
                    log_info "Created fortify-nft.service for boot persistence"
                fi
            else
                log_warn "Failed to export nft rules"
                msg_warn "Failed to save nftables rules"
            fi
            ;;
        *)
            log_warn "fw_save: unsupported backend '${FW_BACKEND}'"
            ;;
    esac

    if [[ $_save_ok -eq 1 ]]; then
        log_info "Firewall rules saved"
    fi
    return 0
}
