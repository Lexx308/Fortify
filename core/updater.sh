#!/usr/bin/env bash
set -euo pipefail
# Fortify — core/updater.sh
# Self-update mechanism + geo-database auto-updater

readonly GEODAT_DIR_CANDIDATES=(
    "/usr/local/share/xray"
    "/usr/share/xray"
    "/usr/local/etc/xray"
    "/etc/xray"
    "/var/lib/marzban/xray-core"
    "/opt/sing-box"
)

readonly GEODAT_RELEASE_URL="https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download"
readonly FORTIFY_REPO="https://github.com/samnet/fortify"

# ── Find geo-database directory ─────────────────────────────

_updater_find_geodat_dir() {
    for dir in "${GEODAT_DIR_CANDIDATES[@]}"; do
        if [[ -f "${dir}/geoip.dat" ]] || [[ -f "${dir}/geosite.dat" ]]; then
            echo "$dir"
            return
        fi
    done
    # Not found — try to find via xray binary
    local xray_bin
    xray_bin=$(which xray 2>/dev/null || echo "")
    if [[ -n "$xray_bin" ]]; then
        local xray_dir
        xray_dir=$(dirname "$xray_bin")
        [[ -f "${xray_dir}/geoip.dat" ]] && { echo "$xray_dir"; return; }
    fi
    echo ""
}

# ── Update geo-databases ───────────────────────────────────

updater_update_geodat() {
    # Prevent concurrent updates
    local lock_file="/var/run/fortify-update.lock"
    if has_cmd flock; then
        exec 9>"$lock_file"
        flock -n 9 || { msg_err "Another update is already running"; return 1; }
        trap 'exec 9>&-' RETURN
    fi

    local geodat_dir
    geodat_dir=$(_updater_find_geodat_dir)

    if [[ -z "$geodat_dir" ]]; then
        msg_err "Cannot find geo-database directory"
        msg_info "Checked: ${GEODAT_DIR_CANDIDATES[*]}"
        return 1
    fi

    if ! has_cmd curl; then
        msg_err "curl is required for downloading geo-databases"
        return 1
    fi

    msg_header "Updating Geo-Databases"
    echo -e "  ${C_DIM}Directory: ${geodat_dir}${C_RESET}\n"

    local updated=0

    # Update geoip.dat
    msg_info "Downloading geoip.dat..."
    local tmp_geoip
    tmp_geoip=$(mktemp)
    if curl -sfL "${GEODAT_RELEASE_URL}/geoip.dat" -o "$tmp_geoip" --max-time 60; then
        # Verify it's valid (should be > 1MB)
        local size
        size=$(stat -c%s "$tmp_geoip" 2>/dev/null || stat -f%z "$tmp_geoip" 2>/dev/null || echo "0")
        if [[ $size -gt ${FORTIFY_GEODAT_MIN_SIZE} ]]; then
            # Check if different from current
            if [[ -f "${geodat_dir}/geoip.dat" ]]; then
                if ! diff -q "$tmp_geoip" "${geodat_dir}/geoip.dat" &>/dev/null; then
                    # Backup old
                    cp "${geodat_dir}/geoip.dat" "${geodat_dir}/geoip.dat.bak" 2>/dev/null
                    chmod 644 "$tmp_geoip"
                    mv "$tmp_geoip" "${geodat_dir}/geoip.dat"
                    msg_ok "geoip.dat updated ($(_human_bytes "$size"))"
                    updated=1
                else
                    msg_ok "geoip.dat already up to date"
                fi
            else
                chmod 644 "$tmp_geoip"
                mv "$tmp_geoip" "${geodat_dir}/geoip.dat"
                msg_ok "geoip.dat installed"
                updated=1
            fi
        else
            msg_err "Downloaded geoip.dat is too small (${size} bytes) — likely corrupt"
        fi
    else
        msg_err "Failed to download geoip.dat"
    fi
    rm -f "$tmp_geoip"

    # Update geosite.dat
    msg_info "Downloading geosite.dat..."
    local tmp_geosite
    tmp_geosite=$(mktemp)
    if curl -sfL "${GEODAT_RELEASE_URL}/geosite.dat" -o "$tmp_geosite" --max-time 60; then
        local size
        size=$(stat -c%s "$tmp_geosite" 2>/dev/null || stat -f%z "$tmp_geosite" 2>/dev/null || echo "0")
        if [[ $size -gt ${FORTIFY_GEODAT_MIN_SIZE} ]]; then
            if [[ -f "${geodat_dir}/geosite.dat" ]]; then
                if ! diff -q "$tmp_geosite" "${geodat_dir}/geosite.dat" &>/dev/null; then
                    cp "${geodat_dir}/geosite.dat" "${geodat_dir}/geosite.dat.bak" 2>/dev/null
                    chmod 644 "$tmp_geosite"
                    mv "$tmp_geosite" "${geodat_dir}/geosite.dat"
                    msg_ok "geosite.dat updated ($(_human_bytes "$size"))"
                    updated=1
                else
                    msg_ok "geosite.dat already up to date"
                fi
            else
                chmod 644 "$tmp_geosite"
                mv "$tmp_geosite" "${geodat_dir}/geosite.dat"
                msg_ok "geosite.dat installed"
                updated=1
            fi
        else
            msg_err "Downloaded geosite.dat is too small — likely corrupt"
        fi
    else
        msg_err "Failed to download geosite.dat"
    fi
    rm -f "$tmp_geosite"

    # Restart xray if updated
    if [[ $updated -ne 0 ]]; then
        msg_info "Restarting Xray to apply new databases..."
        service_restart xray 2>/dev/null || service_restart x-ui 2>/dev/null || true
        log_info "Geo-databases updated in ${geodat_dir}"

        # Notify if configured
        if notify_is_configured 2>/dev/null; then
            notify_send "Geo-Database Updated" "geoip.dat and geosite.dat updated from Loyalsoldier/v2ray-rules-dat" "info"
        fi
    fi

    return 0
}

# ── Setup cron for auto-update ──────────────────────────────

updater_setup_cron() {
    local schedule="${1:-weekly}"  # daily, weekly, monthly
    local cron_expr

    case "$schedule" in
        daily)   cron_expr="0 4 * * *" ;;
        weekly)  cron_expr="0 4 * * 0" ;;
        monthly) cron_expr="0 4 1 * *" ;;
        *)       cron_expr="0 4 * * 0" ;;
    esac

    local cron_cmd="${FORTIFY_DIR}/fortify.sh --update-geodat"
    local cron_line="${cron_expr} root ${cron_cmd} >> /var/log/fortify.log 2>&1"
    local cron_file="/etc/cron.d/fortify-geodat"

    # Write cron file
    cat > "$cron_file" <<EOF
# Fortify geo-database auto-update (${schedule})
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
${cron_line}
EOF

    chmod 644 "$cron_file"
    msg_ok "Auto-update scheduled: ${schedule} (${cron_expr})"
    log_info "Geo-database cron set: ${schedule}"
}

updater_remove_cron() {
    rm -f /etc/cron.d/fortify-geodat
    msg_ok "Auto-update cron removed"
}

updater_cron_status() {
    if [[ -f /etc/cron.d/fortify-geodat ]]; then
        local schedule
        schedule=$(grep -oE 'auto-update \([^)]+\)' /etc/cron.d/fortify-geodat 2>/dev/null | sed 's/auto-update (//;s/)//' || echo "custom")
        echo "${C_GREEN}${schedule}${C_RESET}"
    else
        echo "${C_DIM}not scheduled${C_RESET}"
    fi
}

# ── Self-update ─────────────────────────────────────────────

updater_self_update() {
    msg_header "Updating Fortify"

    if ! has_cmd git; then
        msg_err "git is required for self-update"
        return 1
    fi

    # If installed from git
    if [[ -d "${FORTIFY_DIR}/.git" ]]; then
        msg_info "Pulling latest from git..."
        local old_commit
        old_commit=$(git -C "$FORTIFY_DIR" rev-parse --short HEAD 2>/dev/null || echo "unknown")

        if run_with_timeout 120 git -C "$FORTIFY_DIR" pull --ff-only 2>/dev/null; then
            local new_commit
            new_commit=$(git -C "$FORTIFY_DIR" rev-parse --short HEAD 2>/dev/null || echo "unknown")
            if [[ "$old_commit" == "$new_commit" ]]; then
                msg_ok "Already up to date (${old_commit})"
            else
                msg_ok "Updated: ${old_commit} → ${new_commit}"
                notify_send "Self-Update Complete" "Fortify updated: ${old_commit} → ${new_commit}" "success" 2>/dev/null || true
            fi
        else
            msg_err "Git pull failed — may have local changes"
            msg_info "Try: cd ${FORTIFY_DIR} && git stash && git pull"
            notify_send "Self-Update Failed" "Git pull failed on $(hostname)" "critical" 2>/dev/null || true
            return 1
        fi
    else
        # Download and replace
        msg_info "Downloading latest release..."
        local tmp_dir
        tmp_dir=$(mktemp -d)
        local clone_dir="${tmp_dir}/fortify"

        if has_cmd git; then
            run_with_timeout 60 git clone --depth 1 "${FORTIFY_REPO}.git" "$clone_dir" 2>/dev/null || {
                msg_err "Failed to clone repository"
                rm -rf "$tmp_dir"
                return 1
            }
        else
            msg_err "git required for update"
            rm -rf "$tmp_dir"
            return 1
        fi

        # Backup current directories for rollback
        local backup_dir
        backup_dir=$(mktemp -d)
        cp -r "${FORTIFY_DIR}/core" "${FORTIFY_DIR}/modules" "${FORTIFY_DIR}/fortify.sh" "$backup_dir/" 2>/dev/null || true
        if [[ -d "${FORTIFY_DIR}/data" ]]; then
            cp -r "${FORTIFY_DIR}/data" "$backup_dir/" 2>/dev/null || true
        fi

        # Replace files (preserve config)
        if cp -r "${clone_dir}/core" "${FORTIFY_DIR}/" && \
           cp -r "${clone_dir}/modules" "${FORTIFY_DIR}/" && \
           { [[ ! -d "${clone_dir}/data" ]] || cp -r "${clone_dir}/data" "${FORTIFY_DIR}/"; } && \
           cp "${clone_dir}/fortify.sh" "${FORTIFY_DIR}/"; then
            chmod +x "${FORTIFY_DIR}/fortify.sh"
            rm -rf "$tmp_dir" "$backup_dir"
            msg_ok "Fortify updated! Restart to use new version."
            notify_send "Self-Update Complete" "Fortify updated to latest version" "success" 2>/dev/null || true
        else
            msg_err "Update failed — rolling back"
            cp -r "$backup_dir"/* "${FORTIFY_DIR}/" 2>/dev/null || true
            rm -rf "$tmp_dir" "$backup_dir"
            notify_send "Self-Update Failed" "Fortify update failed, rolled back on $(hostname)" "critical" 2>/dev/null || true
            return 1
        fi
    fi
}

# ── Update menu ─────────────────────────────────────────────

updater_menu() {
    while true; do
        local geodat_dir
        geodat_dir=$(_updater_find_geodat_dir)

        local opts=(
            "Update geo-databases now"
            "Schedule auto-updates"
            "Remove auto-update schedule"
            "Update Fortify itself"
            "Back"
        )
        local descs=(
            "${geodat_dir:-(not found)}"
            "$(updater_cron_status)"
            ""
            "v${FORTIFY_VERSION}"
            ""
        )

        if tui_menu "Updates" opts descs; then
            case $MENU_RESULT in
                0)
                    updater_update_geodat
                    tui_pause
                    ;;
                1)
                    local sched_opts=("Daily (4 AM)" "Weekly (Sunday 4 AM)" "Monthly (1st, 4 AM)" "Back")
                    local sched_descs=("" "" "" "")
                    if tui_menu "Auto-Update Schedule" sched_opts sched_descs; then
                        case $MENU_RESULT in
                            0) updater_setup_cron "daily" ;;
                            1) updater_setup_cron "weekly" ;;
                            2) updater_setup_cron "monthly" ;;
                        esac
                    fi
                    tui_pause
                    ;;
                2)
                    updater_remove_cron
                    tui_pause
                    ;;
                3)
                    updater_self_update
                    tui_pause
                    ;;
                4) return ;;
            esac
        else
            return
        fi
    done
}
