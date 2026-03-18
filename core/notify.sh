#!/usr/bin/env bash
set -euo pipefail
# Fortify — core/notify.sh
# Telegram, Discord, and generic webhook notification engine

readonly NOTIFY_CONFIG="/etc/fortify/notify.conf"

# ── Notification config structure ───────────────────────────
# /etc/fortify/notify.conf:
#   TELEGRAM_BOT_TOKEN=123456:ABC...
#   TELEGRAM_CHAT_ID=-100123456
#   DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
#   CUSTOM_WEBHOOK_URL=https://example.com/webhook
#   NOTIFY_ENABLED=yes
#   NOTIFY_ON_BLOCK=yes
#   NOTIFY_ON_ABUSE=yes
#   NOTIFY_ON_SCORE_DROP=yes

# ── Load config ─────────────────────────────────────────────

_notify_conf_loaded=0
TELEGRAM_BOT_TOKEN=""
TELEGRAM_CHAT_ID=""
DISCORD_WEBHOOK_URL=""
CUSTOM_WEBHOOK_URL=""
NOTIFY_ENABLED="no"

notify_load_config() {
    [[ $_notify_conf_loaded -eq 1 ]] && return 0
    if [[ -f "$NOTIFY_CONFIG" ]]; then
        # Parse key=value safely without sourcing (avoids arbitrary code execution)
        while IFS='=' read -r key value || [[ -n "$key" ]]; do
            # Skip comments and empty lines
            [[ "$key" =~ ^[[:space:]]*# ]] && continue
            [[ -z "$key" ]] && continue
            key="${key//[[:space:]]/}"
            # Trim leading/trailing whitespace (no fork)
            value="${value#"${value%%[! ]*}"}"
            value="${value%"${value##*[! ]}"}"
            case "$key" in
                TELEGRAM_BOT_TOKEN)   TELEGRAM_BOT_TOKEN="$value" ;;
                TELEGRAM_CHAT_ID)     TELEGRAM_CHAT_ID="$value" ;;
                DISCORD_WEBHOOK_URL)  DISCORD_WEBHOOK_URL="$value" ;;
                CUSTOM_WEBHOOK_URL)   CUSTOM_WEBHOOK_URL="$value" ;;
                NOTIFY_ENABLED)       NOTIFY_ENABLED="$value" ;;
            esac
        done < "$NOTIFY_CONFIG"
        _notify_conf_loaded=1

        # Enforce restrictive permissions on credential file
        local _perms
        _perms=$(stat -c '%a' "$NOTIFY_CONFIG" 2>/dev/null || stat -f '%Lp' "$NOTIFY_CONFIG" 2>/dev/null || echo "")
        if [[ -n "$_perms" && "$_perms" != "600" ]]; then
            chmod 600 "$NOTIFY_CONFIG" 2>/dev/null || log_warn "Could not restrict permissions on ${NOTIFY_CONFIG}"
        fi
    fi
}

# ── Check if notifications are configured ───────────────────

notify_is_configured() {
    notify_load_config
    [[ "$NOTIFY_ENABLED" == "yes" ]] && {
        [[ -n "$TELEGRAM_BOT_TOKEN" && -n "$TELEGRAM_CHAT_ID" ]] || \
        [[ -n "$DISCORD_WEBHOOK_URL" ]] || \
        [[ -n "$CUSTOM_WEBHOOK_URL" ]]
    }
}

# ── Send notification to all configured channels ────────────

notify_send() {
    local title="$1"
    local message="$2"
    local severity="${3:-info}"  # info, warn, critical

    notify_load_config
    [[ "$NOTIFY_ENABLED" != "yes" ]] && return

    local emoji
    case "$severity" in
        critical) emoji="🚨" ;;
        warn)     emoji="⚠️" ;;
        success)  emoji="✅" ;;
        *)        emoji="ℹ️" ;;
    esac

    # Cache hostname and timestamp (avoid repeated forks)
    local _host _ts
    _host=$(hostname)
    _ts=$(date '+%Y-%m-%d %H:%M:%S')
    local full_msg="${emoji} *Fortify — ${title}*\n${message}\n\n_Server: ${_host}_\n_Time: ${_ts}_"

    # Send to all configured channels (in background with retry, don't block)
    if [[ -n "$TELEGRAM_BOT_TOKEN" && -n "$TELEGRAM_CHAT_ID" ]]; then
        _notify_with_retry _notify_telegram "$full_msg" &
    fi

    if [[ -n "$DISCORD_WEBHOOK_URL" ]]; then
        _notify_with_retry _notify_discord "$title" "$message" "$severity" "$_host" "$_ts" &
    fi

    if [[ -n "$CUSTOM_WEBHOOK_URL" ]]; then
        _notify_with_retry _notify_webhook "$title" "$message" "$severity" "$_host" "$_ts" &
    fi

    log_info "Notification sent: [${severity}] ${title}"
}

# ── Retry wrapper ──────────────────────────────────────────
_notify_with_retry() {
    local func="$1"; shift
    local attempt _delay="${FORTIFY_NOTIFY_RETRY_DELAY:-2}"
    for (( attempt=1; attempt<=FORTIFY_NOTIFY_RETRIES; attempt++ )); do
        if "$func" "$@"; then
            return 0
        fi
        if [[ $attempt -lt $FORTIFY_NOTIFY_RETRIES ]]; then
            sleep "$_delay"
            _delay=$((_delay * 2))  # Exponential backoff
        fi
    done
    log_warn "Notification failed after ${FORTIFY_NOTIFY_RETRIES} attempts: ${func}"
    return 1
}

# ── Telegram ────────────────────────────────────────────────

_notify_telegram() {
    local text="$1"
    # Use curl config file to avoid exposing bot token in /proc/*/cmdline
    local curl_cfg
    curl_cfg=$(umask 077 && mktemp)
    chmod 600 "$curl_cfg"
    printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$TELEGRAM_BOT_TOKEN" > "$curl_cfg"

    local payload
    if json_has_jq; then
        payload=$(jq -nc --arg chat "$TELEGRAM_CHAT_ID" --arg text "$text" \
            '{"chat_id": $chat, "text": $text, "parse_mode": "Markdown"}')
    else
        payload=$(printf '{"chat_id":"%s","text":"%s","parse_mode":"Markdown"}' \
            "$TELEGRAM_CHAT_ID" \
            "$(printf '%s' "$text" | sed 's/\\/\\\\/g; s/"/\\"/g' | sed ':a;N;$!ba;s/\n/\\n/g')")
    fi

    curl -s -X POST -K "$curl_cfg" \
        -H "Content-Type: application/json" \
        -d "$payload" \
        --max-time "${FORTIFY_CURL_TIMEOUT}" \
        &>/dev/null || log_warn "Telegram notification failed"
    rm -f "$curl_cfg"
}

# Test telegram connection
notify_test_telegram() {
    # Use curl config file to avoid exposing bot token in /proc/*/cmdline
    local curl_cfg
    curl_cfg=$(umask 077 && mktemp)
    chmod 600 "$curl_cfg"
    printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$TELEGRAM_BOT_TOKEN" > "$curl_cfg"
    local response
    response=$(curl -s -X POST -K "$curl_cfg" \
        -d "chat_id=${TELEGRAM_CHAT_ID}" \
        -d "text=$(printf '%s' "🛡 *Fortify v${FORTIFY_VERSION}* — Connected!

Your server is now linked to Fortify notifications.

*Available alerts:*
  • Security score changes
  • Profile applications
  • Self-update status
  • Geo-database updates

*Commands:*
  \`fortify --scan\`     Quick security scan
  \`fortify --status\`   One-line monitoring
  \`fortify --json\`     JSON report
  \`fortify --profile\`  Apply hardening

*Server:* $(hostname)
*Score:* $(fortify --status 2>/dev/null | grep -oE 'score=[0-9]+' || echo 'N/A')

_by Sam — SamNet Technologies_")" \
        -d "parse_mode=Markdown" \
        --max-time "${FORTIFY_CURL_TIMEOUT}" 2>&1)
    rm -f "$curl_cfg"

    if echo "$response" | grep -q '"ok":true'; then
        return 0
    else
        log_error "Telegram test failed: ${response}"
        return 1
    fi
}

# ── Discord ─────────────────────────────────────────────────

_notify_discord() {
    local title="$1"
    local message="$2"
    local severity="$3"
    local _host="${4:-$(hostname)}"
    local _ts="${5:-$(date '+%Y-%m-%d %H:%M:%S')}"

    local color
    case "$severity" in
        critical) color=15158332 ;;  # red
        warn)     color=15844367 ;;  # orange
        success)  color=3066993 ;;   # green
        *)        color=3447003 ;;   # blue
    esac

    local payload
    if has_cmd jq; then
        payload=$(jq -cn \
            --arg title "Fortify — ${title}" \
            --arg desc "$message" \
            --argjson color "$color" \
            --arg footer "${_host} | ${_ts}" \
            '{embeds: [{title: $title, description: $desc, color: $color, footer: {text: $footer}}]}')
    else
        # Fallback: escape backslashes, quotes, and newlines for valid JSON
        local safe_title safe_msg safe_hostname
        safe_title="${title//\\/\\\\}"; safe_title="${safe_title//\"/\\\"}"; safe_title="${safe_title//$'\n'/\\n}"
        safe_msg="${message//\\/\\\\}"; safe_msg="${safe_msg//\"/\\\"}"; safe_msg="${safe_msg//$'\n'/\\n}"
        safe_hostname="${_host//\\/\\\\}"; safe_hostname="${safe_hostname//\"/\\\"}"
        payload="{\"embeds\":[{\"title\":\"Fortify \u2014 ${safe_title}\",\"description\":\"${safe_msg}\",\"color\":${color},\"footer\":{\"text\":\"${safe_hostname} | ${_ts}\"}}]}"
    fi

    curl -s -X POST "$DISCORD_WEBHOOK_URL" \
        -H "Content-Type: application/json" \
        -d "$payload" \
        --max-time "${FORTIFY_CURL_TIMEOUT}" \
        &>/dev/null || log_warn "Discord notification failed"
}

# ── Generic webhook ─────────────────────────────────────────

_notify_webhook() {
    local title="$1"
    local message="$2"
    local severity="$3"
    local _host="${4:-$(hostname)}"
    local _ts="${5:-$(_iso_timestamp)}"

    local payload
    if has_cmd jq; then
        payload=$(jq -cn \
            --arg title "$title" \
            --arg message "$message" \
            --arg severity "$severity" \
            --arg hostname "$_host" \
            --arg ts "$_ts" \
            '{source: "fortify", hostname: $hostname, title: $title, message: $message, severity: $severity, timestamp: $ts}')
    else
        local safe_title safe_msg safe_hostname
        safe_title="${title//\\/\\\\}"; safe_title="${safe_title//\"/\\\"}"; safe_title="${safe_title//$'\n'/\\n}"
        safe_msg="${message//\\/\\\\}"; safe_msg="${safe_msg//\"/\\\"}"; safe_msg="${safe_msg//$'\n'/\\n}"
        safe_hostname="${_host//\\/\\\\}"; safe_hostname="${safe_hostname//\"/\\\"}"
        payload="{\"source\":\"fortify\",\"hostname\":\"${safe_hostname}\",\"title\":\"${safe_title}\",\"message\":\"${safe_msg}\",\"severity\":\"${severity}\",\"timestamp\":\"${_ts}\"}"
    fi

    curl -s -X POST "$CUSTOM_WEBHOOK_URL" \
        -H "Content-Type: application/json" \
        -d "$payload" \
        --max-time "${FORTIFY_CURL_TIMEOUT}" \
        &>/dev/null || log_warn "Webhook notification failed"
}

# ── Interactive setup ───────────────────────────────────────

notify_setup_menu() {
    while true; do
        local opts=(
            "Setup Telegram notifications"
            "Setup Discord notifications"
            "Setup custom webhook"
            "Test notifications"
            "Disable all notifications"
            "View current config"
            "Back"
        )
        local descs=(
            "$(_notify_tg_status)"
            "$(_notify_dc_status)"
            "$(_notify_wh_status)"
            ""
            ""
            ""
            ""
        )

        if tui_menu "Notification Settings" opts descs; then
            case $MENU_RESULT in
                0) _notify_setup_telegram ;;
                1) _notify_setup_discord ;;
                2) _notify_setup_webhook ;;
                3) _notify_test_all ;;
                4) _notify_disable ;;
                5) _notify_view_config ;;
                6) return ;;
            esac
        else
            return
        fi
    done
}

_notify_tg_status() {
    notify_load_config
    [[ -n "$TELEGRAM_BOT_TOKEN" ]] && echo "${C_GREEN}configured${C_RESET}" || echo "${C_DIM}not set${C_RESET}"
}

_notify_dc_status() {
    notify_load_config
    [[ -n "$DISCORD_WEBHOOK_URL" ]] && echo "${C_GREEN}configured${C_RESET}" || echo "${C_DIM}not set${C_RESET}"
}

_notify_wh_status() {
    notify_load_config
    [[ -n "$CUSTOM_WEBHOOK_URL" ]] && echo "${C_GREEN}configured${C_RESET}" || echo "${C_DIM}not set${C_RESET}"
}

_notify_save_config() {
    mkdir -p "$(dirname "$NOTIFY_CONFIG")" || { log_error "Failed to create config directory"; return 1; }
    # Write to temp file with secure permissions, then mv atomically
    local tmp_conf
    tmp_conf=$(umask 077 && mktemp "$(dirname "$NOTIFY_CONFIG")/notify.conf.XXXXXX")
    (
        umask 077
        cat > "$tmp_conf" <<EOF
# Fortify notification config
NOTIFY_ENABLED=${NOTIFY_ENABLED}
TELEGRAM_BOT_TOKEN=${TELEGRAM_BOT_TOKEN}
TELEGRAM_CHAT_ID=${TELEGRAM_CHAT_ID}
DISCORD_WEBHOOK_URL=${DISCORD_WEBHOOK_URL}
CUSTOM_WEBHOOK_URL=${CUSTOM_WEBHOOK_URL}
NOTIFY_ON_BLOCK=yes
NOTIFY_ON_ABUSE=yes
NOTIFY_ON_SCORE_DROP=yes
EOF
    )
    chmod 600 "$tmp_conf"
    mv "$tmp_conf" "$NOTIFY_CONFIG"
    msg_ok "Config saved to ${NOTIFY_CONFIG}"
}

_notify_setup_telegram() {
    msg_header "Telegram Setup"
    echo ""
    echo -e "  ${C_DIM}1. Message @BotFather on Telegram${C_RESET}"
    echo -e "  ${C_DIM}2. Create a bot, copy the token${C_RESET}"
    echo -e "  ${C_DIM}3. Add the bot to a group, get the chat ID${C_RESET}"
    echo ""

    TELEGRAM_BOT_TOKEN=$(tui_prompt "Bot token" "$TELEGRAM_BOT_TOKEN")
    TELEGRAM_CHAT_ID=$(tui_prompt "Chat ID" "$TELEGRAM_CHAT_ID")
    NOTIFY_ENABLED="yes"

    if [[ -n "$TELEGRAM_BOT_TOKEN" && -n "$TELEGRAM_CHAT_ID" ]]; then
        _notify_save_config
        msg_info "Testing connection..."
        if notify_test_telegram; then
            msg_ok "Telegram connected! Test message sent."
        else
            msg_err "Connection failed. Check token and chat ID."
        fi
    fi
    tui_pause
}

_notify_setup_discord() {
    msg_header "Discord Setup"
    echo ""
    echo -e "  ${C_DIM}1. Go to Discord server settings > Integrations > Webhooks${C_RESET}"
    echo -e "  ${C_DIM}2. Create a webhook, copy the URL${C_RESET}"
    echo ""

    DISCORD_WEBHOOK_URL=$(tui_prompt "Webhook URL" "$DISCORD_WEBHOOK_URL")
    NOTIFY_ENABLED="yes"

    if [[ -n "$DISCORD_WEBHOOK_URL" ]]; then
        if [[ "$DISCORD_WEBHOOK_URL" != https://* ]]; then
            msg_warn "Webhook URL does not use HTTPS — credentials may be sent in plaintext"
        fi
        _notify_save_config
    fi
    tui_pause
}

_notify_setup_webhook() {
    msg_header "Custom Webhook Setup"
    echo ""
    echo -e "  ${C_DIM}POST requests with JSON body will be sent to your URL${C_RESET}"
    echo ""

    CUSTOM_WEBHOOK_URL=$(tui_prompt "Webhook URL" "$CUSTOM_WEBHOOK_URL")
    NOTIFY_ENABLED="yes"

    if [[ -n "$CUSTOM_WEBHOOK_URL" ]]; then
        if [[ "$CUSTOM_WEBHOOK_URL" != https://* ]]; then
            msg_warn "Webhook URL does not use HTTPS — data may be sent in plaintext"
        fi
        _notify_save_config
    fi
    tui_pause
}

_notify_test_all() {
    notify_send "Test Notification" "This is a test from Fortify. If you see this, notifications are working!" "success"
    msg_ok "Test notification sent to all configured channels"
    tui_pause
}

_notify_disable() {
    NOTIFY_ENABLED="no"
    _notify_save_config
    msg_ok "All notifications disabled"
    tui_pause
}

_notify_view_config() {
    msg_header "Notification Config"
    if [[ -f "$NOTIFY_CONFIG" ]]; then
        # Mask tokens
        sed 's/\(TOKEN=\).*/\1********/' "$NOTIFY_CONFIG" | sed 's/^/  /'
    else
        msg_info "No notification config found"
    fi
    tui_pause
}
