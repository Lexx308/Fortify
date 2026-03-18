#!/usr/bin/env bash
set -euo pipefail
# Fortify — core/deployer.sh
# Deployment engine: install proxy/VPN backends from scratch

# ── Architecture detection ─────────────────────────────────
_deploy_arch() {
    local arch
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64) echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        armv7*|armhf) echo "armv7" ;;
        i386|i686) echo "386" ;;
        *) echo "$arch" ;;
    esac
}

# ── Download helper (curl with fallback to wget) ──────────
_deploy_download() {
    local url="$1" dest="$2"
    log_info "Downloading: ${url}"
    if has_cmd curl; then
        curl -fsSL --max-time 120 -o "$dest" "$url" || return 1
    elif has_cmd wget; then
        wget -q --timeout=120 -O "$dest" "$url" || return 1
    else
        log_error "Neither curl nor wget available"
        return 1
    fi
}

# ── Ensure dependency installed ────────────────────────────
_deploy_ensure_pkg() {
    local pkg="$1"
    has_cmd "$pkg" && return 0
    msg_info "Installing ${pkg}..."
    ensure_pkg "$pkg" 2>/dev/null || { msg_err "Failed to install ${pkg}"; return 1; }
}

# ── Generic service setup helper ───────────────────────────
_deploy_create_systemd_unit() {
    local name="$1" exec_start="$2" description="${3:-$name}" work_dir="${4:-}"
    local unit_file="/etc/systemd/system/${name}.service"

    cat > "$unit_file" << EOF
[Unit]
Description=${description}
After=network.target

[Service]
Type=simple
ExecStart=${exec_start}
Restart=on-failure
RestartSec=5
LimitNOFILE=65535
${work_dir:+WorkingDirectory=${work_dir}}

[Install]
WantedBy=multi-user.target
EOF

    chmod 644 "$unit_file"
    systemctl daemon-reload
    log_info "Created systemd unit: ${name}"
}

# ── Deploy menu (called when module not detected) ──────────
deploy_offer() {
    local mod="$1"
    if declare -f "${mod}_deploy" &>/dev/null; then
        if tui_confirm "$(${mod}_name) not detected. Deploy it now?"; then
            "${mod}_deploy"
            return $?
        fi
    fi
    return 1
}

# ══════════════════════════════════════════════════════════════
# DEPLOYERS — One function per backend
# ══════════════════════════════════════════════════════════════

# ── Xray + Panel Deploy ───────────────────────────────────
deploy_xray() {
    set +e
    msg_header "Deploy Xray"
    local opts=("Xray Core only" "3X-UI Panel" "Marzban Panel" "Back")
    local descs=(
        "Install Xray-core (manual config)"
        "Install 3X-UI web panel (recommended)"
        "Install Marzban panel (Docker)"
        "Cancel"
    )

    if tui_menu "Xray Deployment" opts descs; then
        case $MENU_RESULT in
            0) _deploy_xray_core ;;
            1) _deploy_3xui ;;
            2) _deploy_marzban ;;
            3) return 1 ;;
        esac
    else
        return 1
    fi
}

_deploy_xray_core() {
    msg_info "Installing Xray-core..."
    _deploy_ensure_pkg curl || return 1
    _deploy_ensure_pkg unzip || return 1

    local tmp
    tmp=$(mktemp)
    if _deploy_download "https://github.com/XTLS/Xray-install/raw/main/install-release.sh" "$tmp"; then
        bash "$tmp" install 2>&1 | while IFS= read -r line; do
            [[ "$line" == *"installed"* ]] && msg_ok "$line"
        done
        rm -f "$tmp"

        # Create config if none exists
        local cfg="/usr/local/etc/xray/config.json"
        if [[ ! -f "$cfg" ]]; then
            echo ""
            msg_header "Xray Configuration"
            local xray_port xray_proto
            xray_port=$(tui_prompt "Listen port" "443")
            [[ "$xray_port" =~ ^[0-9]+$ ]] || xray_port=443

            local proto_opts=("VLESS + TCP" "VLESS + WebSocket" "VMess + WebSocket")
            local proto_descs=("Simple, fast (recommended)" "CDN-compatible" "Legacy compatibility")
            local protocol="vless" network="tcp"
            if tui_menu "Protocol" proto_opts proto_descs; then
                case $MENU_RESULT in
                    0) protocol="vless"; network="tcp" ;;
                    1) protocol="vless"; network="ws" ;;
                    2) protocol="vmess"; network="ws" ;;
                esac
            fi

            local uuid
            uuid=$(cat /proc/sys/kernel/random/uuid 2>/dev/null || uuidgen 2>/dev/null || head -c 16 /dev/urandom | xxd -p 2>/dev/null | sed 's/\(.\{8\}\)\(.\{4\}\)\(.\{4\}\)\(.\{4\}\)/\1-\2-\3-\4-/' || echo "$(head -c 32 /dev/urandom | base64 | tr -d '/+=' | head -c 32)")
            mkdir -p "$(dirname "$cfg")"

            local stream_block='"network": "'"${network}"'"'
            [[ "$network" == "ws" ]] && stream_block='"network": "ws", "wsSettings": {"path": "/ws"}'

            cat > "$cfg" << XEOF
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "port": ${xray_port},
    "protocol": "${protocol}",
    "settings": {
      "clients": [{"id": "${uuid}"}],
      "decryption": "none"
    },
    "streamSettings": {${stream_block}}
  }],
  "outbounds": [
    {"protocol": "freedom", "tag": "direct"},
    {"protocol": "blackhole", "tag": "blocked"}
  ],
  "routing": {"rules": []}
}
XEOF
            chmod 644 "$cfg"

            local server_ip
            server_ip=$(curl -s4 --max-time 5 ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')
            echo ""
            msg_ok "Xray config created"
            msg_info "Protocol:  ${protocol} + ${network}"
            msg_info "Port:      ${xray_port}"
            msg_info "UUID:      ${uuid}"
            msg_info "Server:    ${server_ip}"
            [[ "$network" == "ws" ]] && msg_info "WS Path:   /ws"
            msg_warn "Save the UUID — it's your client connection key"
        fi

        systemctl enable xray 2>/dev/null || true
        systemctl restart xray 2>/dev/null || true
        msg_ok "Xray-core installed and running"
    else
        rm -f "$tmp"
        msg_err "Failed to download Xray installer"
        return 1
    fi
}

_deploy_3xui() {
    msg_info "Installing 3X-UI panel..."
    _deploy_ensure_pkg curl || return 1

    # Collect panel credentials
    echo ""
    msg_header "Panel Credentials"
    local panel_user panel_pass panel_port
    panel_user=$(tui_prompt "Panel username" "admin")
    panel_pass=$(tui_prompt "Panel password (min 8 chars)")
    local _pass_attempts=0
    while [[ ${#panel_pass} -lt 8 ]]; do
        _pass_attempts=$((_pass_attempts + 1))
        [[ $_pass_attempts -ge 5 ]] && { msg_err "Too many attempts"; return 1; }
        msg_warn "Password must be at least 8 characters"
        panel_pass=$(tui_prompt "Panel password (min 8 chars)")
    done
    panel_port=$(tui_prompt "Panel port" "2053")
    [[ "$panel_port" =~ ^[0-9]+$ ]] || panel_port=2053

    local tmp
    tmp=$(mktemp)
    if _deploy_download "https://raw.githubusercontent.com/mhsanaei/3x-ui/master/install.sh" "$tmp"; then
        msg_info "Running 3X-UI installer (this may take a few minutes)..."
        echo "y" | bash "$tmp" 2>&1 | tail -5
        rm -f "$tmp"

        # Configure credentials via 3x-ui CLI
        if has_cmd x-ui; then
            x-ui setting -username "$panel_user" -password "$panel_pass" -port "$panel_port" 2>/dev/null || \
                log_warn "Failed to set panel credentials via CLI"
            systemctl restart x-ui 2>/dev/null || true
        fi

        local server_ip
        server_ip=$(curl -s4 --max-time 5 ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')
        echo ""
        msg_ok "3X-UI panel installed"
        msg_info "Panel URL:  http://${server_ip}:${panel_port}"
        msg_info "Username:   ${panel_user}"
        msg_info "Password:   ${panel_pass}"
        msg_warn "Save these credentials — they won't be shown again"
    else
        rm -f "$tmp"
        msg_err "Failed to download 3X-UI installer"
        return 1
    fi
}

_deploy_marzban() {
    msg_info "Installing Marzban panel..."
    _deploy_ensure_pkg curl || return 1
    _deploy_ensure_pkg docker.io || _deploy_ensure_pkg docker || {
        msg_err "Docker is required for Marzban"
        return 1
    }

    # Collect panel credentials
    echo ""
    msg_header "Panel Credentials"
    local panel_user panel_pass panel_port
    panel_user=$(tui_prompt "Admin username" "admin")
    panel_pass=$(tui_prompt "Admin password (min 8 chars)")
    local _pass_attempts=0
    while [[ ${#panel_pass} -lt 8 ]]; do
        _pass_attempts=$((_pass_attempts + 1))
        [[ $_pass_attempts -ge 5 ]] && { msg_err "Too many attempts"; return 1; }
        msg_warn "Password must be at least 8 characters"
        panel_pass=$(tui_prompt "Admin password (min 8 chars)")
    done
    panel_port=$(tui_prompt "Panel port" "8000")
    [[ "$panel_port" =~ ^[0-9]+$ ]] || panel_port=8000

    local tmp
    tmp=$(mktemp)
    if _deploy_download "https://raw.githubusercontent.com/Gozargah/Marzban-scripts/master/marzban.sh" "$tmp"; then
        bash "$tmp" install 2>&1 | tail -5
        rm -f "$tmp"

        # Set credentials in Marzban env file
        local env_file="/opt/marzban/.env"
        if [[ -f "$env_file" ]]; then
            # Update admin credentials
            if grep -q "^SUDO_USERNAME=" "$env_file" 2>/dev/null; then
                sed -i "s/^SUDO_USERNAME=.*/SUDO_USERNAME=${panel_user}/" "$env_file"
            else
                echo "SUDO_USERNAME=${panel_user}" >> "$env_file"
            fi
            if grep -q "^SUDO_PASSWORD=" "$env_file" 2>/dev/null; then
                sed -i "s/^SUDO_PASSWORD=.*/SUDO_PASSWORD=${panel_pass}/" "$env_file"
            else
                echo "SUDO_PASSWORD=${panel_pass}" >> "$env_file"
            fi
            if grep -q "^UVICORN_PORT=" "$env_file" 2>/dev/null; then
                sed -i "s/^UVICORN_PORT=.*/UVICORN_PORT=${panel_port}/" "$env_file"
            else
                echo "UVICORN_PORT=${panel_port}" >> "$env_file"
            fi
            chmod 600 "$env_file"
        fi

        # Start Marzban
        if has_cmd marzban; then
            marzban restart 2>/dev/null || marzban up 2>/dev/null || true
        fi

        local server_ip
        server_ip=$(curl -s4 --max-time 5 ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')
        echo ""
        msg_ok "Marzban installed"
        msg_info "Panel URL:  http://${server_ip}:${panel_port}/dashboard"
        msg_info "Username:   ${panel_user}"
        msg_info "Password:   ${panel_pass}"
        msg_warn "Save these credentials — they won't be shown again"
    else
        rm -f "$tmp"
        msg_err "Failed to download Marzban installer"
        return 1
    fi
}

# ── WireGuard Deploy ──────────────────────────────────────
deploy_wireguard() {
    set +e
    msg_header "Deploy WireGuard"

    _deploy_ensure_pkg wireguard || return 1
    _deploy_ensure_pkg wireguard-tools || return 1

    # Generate server keys
    local priv pub
    priv=$(wg genkey)
    pub=$(echo "$priv" | wg pubkey)

    # Get server port
    local port
    port=$(tui_prompt "WireGuard listen port" "51820")
    [[ "$port" =~ ^[0-9]+$ ]] || port=51820

    # Get tunnel subnet
    local subnet
    subnet=$(tui_prompt "Tunnel subnet" "10.66.66.1/24")

    # Create config
    cat > /etc/wireguard/wg0.conf << WGEOF
[Interface]
PrivateKey = ${priv}
Address = ${subnet}
ListenPort = ${port}
SaveConfig = false
WGEOF

    chmod 600 /etc/wireguard/wg0.conf

    # Enable IP forwarding
    _sysctl_persist "net.ipv4.ip_forward" "1"

    # Start WireGuard
    wg-quick up wg0 2>/dev/null || { msg_err "Failed to bring up wg0"; return 1; }
    systemctl enable wg-quick@wg0 2>/dev/null || true

    msg_ok "WireGuard deployed on port ${port}"
    msg_info "Server public key: ${pub}"
    msg_info "Add peers via the WireGuard module menu"
    tui_pause
}

# ── DNSTT / DNS Tunnel Deploy ──────────────────────────────
deploy_dnstt() {
    set +e
    msg_header "Deploy DNS Tunnel (DNSTT)"
    echo ""
    echo -e "  ${C_BOLD}DNS tunneling${C_RESET} routes traffic through DNS queries,"
    echo -e "  bypassing most firewalls and DPI systems."
    echo ""
    echo -e "  ${C_CYAN}Recommended:${C_RESET} Use ${C_BOLD}dnstm-setup${C_RESET} for full deployment"
    echo -e "  ${C_DIM}by SamNet Technologies — github.com/SamNet-dev/dnstm-setup${C_RESET}"
    echo ""

    local opts=("Auto-install dnstm-setup" "Show manual install command" "Back")
    local descs=(
        "Clone and run the interactive wizard"
        "Copy the install command to run yourself"
        "Cancel"
    )

    if tui_menu "DNS Tunnel Deployment" opts descs; then
        case $MENU_RESULT in
            0) _deploy_dnstm_full ;;
            1) _deploy_dnstt_manual_info ;;
            2) return 1 ;;
        esac
    else
        return 1
    fi
}

_deploy_dnstt_manual_info() {
    echo ""
    msg_header "Manual DNSTT Installation"
    echo ""
    echo -e "  Run this command to install dnstm-setup:"
    echo ""
    echo -e "  ${C_CYAN}${C_BOLD}bash <(curl -sL https://raw.githubusercontent.com/SamNet-dev/dnstm-setup/main/dnstm-setup.sh)${C_RESET}"
    echo ""
    echo -e "  Or clone the full repo:"
    echo ""
    echo -e "  ${C_CYAN}git clone https://github.com/SamNet-dev/dnstm-setup.git${C_RESET}"
    echo -e "  ${C_CYAN}cd dnstm-setup && bash dnstm-setup.sh${C_RESET}"
    echo ""
    tui_pause
}

_deploy_dnstm_full() {
    msg_info "Deploying via dnstm-setup wizard..."
    _deploy_ensure_pkg curl || return 1
    _deploy_ensure_pkg git || return 1

    local install_dir="/opt/dnstm-setup"
    if [[ -d "$install_dir" ]]; then
        msg_info "Updating existing dnstm-setup..."
        git -C "$install_dir" pull --ff-only 2>/dev/null || true
    else
        git clone --depth 1 https://github.com/SamNet-dev/dnstm-setup.git "$install_dir" 2>/dev/null || {
            msg_err "Failed to clone dnstm-setup"
            return 1
        }
    fi

    chmod +x "${install_dir}/dnstm-setup.sh" 2>/dev/null || true
    msg_ok "dnstm-setup installed at ${install_dir}"
    msg_info "Running setup wizard..."
    bash "${install_dir}/dnstm-setup.sh"
}

_deploy_dnstt_server() {
    msg_info "Installing dnstt-server..."
    _deploy_ensure_pkg curl || return 1

    local arch
    arch=$(_deploy_arch)
    local bin_url="https://github.com/anonvector/noizdns-deploy/releases/latest/download/dnstt-server-linux-${arch}"
    local bin_path="/usr/local/bin/dnstt-server"

    if _deploy_download "$bin_url" "$bin_path"; then
        chmod +x "$bin_path"
        msg_ok "dnstt-server installed at ${bin_path}"
    else
        msg_err "Failed to download dnstt-server for ${arch}"
        return 1
    fi

    # Get domain
    local domain
    domain=$(tui_prompt "DNS tunnel domain (e.g., t.example.com)")
    [[ -z "$domain" ]] && { msg_err "Domain required"; return 1; }

    # Generate key
    local keyfile="/etc/dnstt/server.key"
    mkdir -p /etc/dnstt
    if [[ ! -f "$keyfile" ]]; then
        "${bin_path}" -gen-key -privkey-file "$keyfile" 2>/dev/null || {
            # Fallback: generate random key
            head -c 32 /dev/urandom | base64 > "$keyfile"
        }
        chmod 600 "$keyfile"
        msg_ok "Server key generated"
    fi

    # Get upstream port
    local upstream
    upstream=$(tui_prompt "Upstream SOCKS/HTTP address" "127.0.0.1:1080")

    # Create systemd unit
    _deploy_create_systemd_unit "dnstt" \
        "${bin_path} -udp :53 -privkey-file ${keyfile} ${domain} ${upstream}" \
        "DNSTT DNS Tunnel Server"

    systemctl enable dnstt 2>/dev/null || true
    systemctl start dnstt 2>/dev/null || true
    msg_ok "DNSTT server deployed for domain ${domain}"
    tui_pause
}

# ── Sing-box Deploy ────────────────────────────────────────
deploy_singbox() {
    set +e
    msg_header "Deploy sing-box"
    _deploy_ensure_pkg curl || return 1

    local arch
    arch=$(_deploy_arch)
    local version
    version=$(curl -fsSL "https://api.github.com/repos/SagerNet/sing-box/releases/latest" 2>/dev/null | \
        jq -r '.tag_name // empty' 2>/dev/null | sed 's/^v//')

    if [[ -z "$version" ]]; then
        version=$(tui_prompt "sing-box version (e.g., 1.11.0)" "1.11.0")
    fi

    msg_info "Installing sing-box v${version}..."

    local tmp_dir
    tmp_dir=$(mktemp -d)
    local pkg="sing-box-${version}-linux-${arch}"
    local url="https://github.com/SagerNet/sing-box/releases/download/v${version}/${pkg}.tar.gz"

    if _deploy_download "$url" "${tmp_dir}/singbox.tar.gz"; then
        tar -xzf "${tmp_dir}/singbox.tar.gz" -C "$tmp_dir" 2>/dev/null || { msg_err "Extract failed"; rm -rf "$tmp_dir"; return 1; }
        install -m 755 "${tmp_dir}/${pkg}/sing-box" /usr/local/bin/sing-box
        rm -rf "$tmp_dir"
    else
        rm -rf "$tmp_dir"
        msg_err "Failed to download sing-box"
        return 1
    fi

    # Create config directory and minimal config
    mkdir -p /etc/sing-box
    if [[ ! -f /etc/sing-box/config.json ]]; then
        cat > /etc/sing-box/config.json << 'SBEOF'
{
  "log": {"level": "warn"},
  "inbounds": [],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}
SBEOF
        msg_info "Edit /etc/sing-box/config.json to add inbounds"
    fi

    # Create systemd service
    _deploy_create_systemd_unit "sing-box" \
        "/usr/local/bin/sing-box run -c /etc/sing-box/config.json" \
        "sing-box proxy server" \
        "/etc/sing-box"

    systemctl enable sing-box 2>/dev/null || true
    msg_ok "sing-box v${version} installed"
    msg_info "Configure inbounds in /etc/sing-box/config.json then: systemctl start sing-box"
    tui_pause
}

# ── Hysteria Deploy ────────────────────────────────────────
deploy_hysteria() {
    set +e
    msg_header "Deploy Hysteria 2"
    _deploy_ensure_pkg curl || return 1

    msg_info "Installing Hysteria 2..."
    if has_cmd curl; then
        curl -fsSL https://get.hy2.sh/ | bash 2>&1 | tail -3
    elif has_cmd wget; then
        wget -qO- https://get.hy2.sh/ | bash 2>&1 | tail -3
    else
        msg_err "curl or wget required"
        return 1
    fi
    has_cmd hysteria || { msg_err "Hysteria installation failed"; return 1; }

    # Create config if not exists
    local cfg="/etc/hysteria/config.yaml"
    mkdir -p /etc/hysteria
    if [[ ! -f "$cfg" ]]; then
        local port
        port=$(tui_prompt "Hysteria listen port" "443")
        [[ "$port" =~ ^[0-9]+$ ]] || port=443

        local password
        local default_pass
        default_pass=$(head -c 16 /dev/urandom | base64 | tr -d '/+=' | head -c 16)
        password=$(tui_prompt "Auth password" "$default_pass")
        [[ -z "$password" ]] && password="$default_pass"

        cat > "$cfg" << HYEOF
listen: :${port}

tls:
  cert: /etc/hysteria/cert.pem
  key: /etc/hysteria/key.pem

auth:
  type: password
  password: ${password}

masquerade:
  type: proxy
  proxy:
    url: https://www.bing.com
    rewriteHost: true
HYEOF
        chmod 600 "$cfg"

        local server_ip
        server_ip=$(curl -s4 --max-time 5 ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')
        echo ""
        msg_ok "Hysteria 2 config created"
        msg_info "Server:    ${server_ip}"
        msg_info "Port:      ${port}"
        msg_info "Password:  ${password}"
        msg_warn "You need TLS certs at /etc/hysteria/cert.pem and key.pem"
        msg_info "Use: certbot certonly --standalone -d your-domain.com"
        msg_warn "Save the password — it's your client auth key"
    fi

    systemctl enable hysteria-server 2>/dev/null || true
    msg_ok "Hysteria 2 installed"
    msg_info "Start with: systemctl start hysteria-server"
    tui_pause
}

# ── OpenVPN Deploy ─────────────────────────────────────────
deploy_openvpn() {
    set +e
    msg_header "Deploy OpenVPN"
    _deploy_ensure_pkg curl || return 1

    msg_info "Installing OpenVPN via angristan/openvpn-install..."
    local tmp
    tmp=$(mktemp)
    if _deploy_download "https://raw.githubusercontent.com/angristan/openvpn-install/master/openvpn-install.sh" "$tmp"; then
        chmod +x "$tmp"
        msg_info "Running OpenVPN installer (interactive)..."
        bash "$tmp"
        rm -f "$tmp"
        msg_ok "OpenVPN deployment complete"
    else
        rm -f "$tmp"
        msg_err "Failed to download OpenVPN installer"
        return 1
    fi
    tui_pause
}
