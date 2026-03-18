#!/usr/bin/env bash
set -euo pipefail
# Fortify — Module Template
# ──────────────────────────────────────────────────────────
# To create a new module:
#   1. Copy this file:  cp _template.sh myproto.sh
#   2. Replace all "template" with your module name (must match filename)
#   3. Implement all REQUIRED functions
#   4. Optionally implement OPTIONAL functions
#   5. Drop the file in modules/ — Fortify auto-discovers it
#
# NAMING CONVENTION: All functions MUST be prefixed with the filename
#   e.g., for wireguard.sh → wireguard_name(), wireguard_detect(), etc.
# ──────────────────────────────────────────────────────────

# ── REQUIRED: Module metadata ───────────────────────────────

template_name() {
    # Return human-readable name (shown in TUI)
    echo "Template"
}

template_describe() {
    # Return one-line description (shown in menu)
    echo "Template module — copy me to create a new module"
}

# ── REQUIRED: Detection ─────────────────────────────────────

template_detect() {
    # Return 0 if this service/protocol is found on the system
    # Return 1 if not found
    # This should be fast — called during startup scan
    return 1
}

template_info() {
    # Print status info for the dashboard (version, config path, etc.)
    # Use tui_status_line or tui_tree_item from core/tui.sh
    tui_status_line "Template" "not configured" "neutral"
}

# ── REQUIRED: Security scoring ──────────────────────────────

template_score() {
    # Echo an integer 0-100 representing security posture
    # 100 = fully hardened, 0 = completely exposed
    local score=100

    # Example checks:
    # [[ some_check_fails ]] && ((score -= 20))

    echo "$score"
}

template_findings() {
    # Print findings, one per line, prefixed with severity:
    #   CRITICAL: <message>   — red, major vulnerability
    #   WARN: <message>       — yellow, should fix
    #   OK: <message>         — green, good practice confirmed
    #
    # These are aggregated by the scorer for the dashboard

    echo "OK:Template module is loaded"
}

# ── REQUIRED: Interactive menu ──────────────────────────────

template_menu() {
    # Display the interactive submenu for this module
    # Use tui_menu, tui_confirm, tui_prompt from core/tui.sh
    # Use fw_* functions from core/firewall.sh for firewall changes
    # Use backup_before_change from core/backup.sh before modifying configs

    local opts=("Option 1" "Option 2" "Back")
    local descs=("Does something" "Does something else" "Return to main menu")

    while true; do
        if tui_menu "Template Security" opts descs; then
            case $MENU_RESULT in
                0) msg_info "Option 1 selected" ; tui_pause ;;
                1) msg_info "Option 2 selected" ; tui_pause ;;
                2) return ;;
            esac
        else
            return
        fi
    done
}

# ── OPTIONAL: Profile support ───────────────────────────────

template_apply_profile() {
    # Apply settings from a profile file
    # $1 = path to profile .conf file
    # Parse the [template] section and apply settings
    local profile_file="$1"

    # Example: read settings from profile
    # local setting=$(sed -n '/^\[template\]/,/^\[/p' "$profile_file" | grep '^some_key=' | cut -d= -f2-)
    :
}

# ── OPTIONAL: Scoring weight ──────────────────────────────

template_weight() {
    # Return an integer 1-100 representing this module's importance
    # in the overall score calculation. Higher = more weight.
    # If not defined, the scorer uses a built-in default (typically 10).
    echo "10"
}

# ── OPTIONAL: Deployment ───────────────────────────────────

template_deploy() {
    # Deploy this service from scratch
    # Called when detect() returns false and user selects "Deploy"
    # Use helpers from core/deployer.sh: _deploy_download, _deploy_ensure_pkg,
    # _deploy_create_systemd_unit, _deploy_arch
    msg_info "Template deploy — not implemented"
    return 1
}

# ── OPTIONAL: Backup integration ───────────────────────────

template_backup_paths() {
    # Echo list of file paths this module manages
    # These will be included in backups
    # echo "/etc/some/config.json"
    :
}
