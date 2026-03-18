#!/usr/bin/env bash
set -euo pipefail
# Fortify — core/backup.sh
# Timestamped backup/restore engine for all managed configs

# ── Create a backup snapshot ────────────────────────────────
# backup_create <tag> <file1> [file2] [file3] ...
# Returns: backup directory path
backup_create() {
    local tag="$1"; shift
    local files=("$@")

    if [[ ${#files[@]} -eq 0 ]]; then
        msg_warn "No files to backup"
        return 1
    fi

    local timestamp
    timestamp=$(date '+%Y%m%d_%H%M%S')
    local backup_dir="${FORTIFY_BACKUP_DIR}/${timestamp}_${tag}"

    if ! mkdir -p -m 700 "$backup_dir"; then
        log_error "Failed to create backup directory: ${backup_dir}"
        msg_err "Cannot create backup directory"
        return 1
    fi

    local count=0
    local errors=0
    for file in "${files[@]}"; do
        if [[ -f "$file" ]]; then
            # Preserve directory structure in backup
            local rel_path="${file#/}"
            local dest_dir="${backup_dir}/$(dirname "$rel_path")"
            mkdir -p "$dest_dir" || { log_error "Failed to create dir: ${dest_dir}"; errors=$((errors + 1)); continue; }
            if cp -p "$file" "${backup_dir}/${rel_path}"; then
                count=$((count + 1))
                log_info "Backed up: ${file}"
            else
                log_error "Failed to copy: ${file}"
                msg_warn "Failed to backup: ${file}"
                errors=$((errors + 1))
            fi
        else
            log_warn "Backup target not found: ${file}"
        fi
    done

    if [[ $errors -gt 0 ]]; then
        msg_warn "Backup completed with ${errors} error(s)"
    fi

    if [[ $count -eq 0 ]]; then
        msg_err "No files were backed up — removing empty backup"
        rm -rf "$backup_dir"
        return 1
    fi

    # Compute SHA256 checksums for integrity verification
    if has_cmd sha256sum; then
        if ! (cd "$backup_dir" && find . -type f ! -name '.fortify_backup' ! -name 'SHA256SUMS' -print0 | \
            xargs -0 sha256sum > SHA256SUMS 2>/dev/null); then
            log_warn "Failed to generate SHA256 checksums for backup"
            msg_warn "Checksums could not be generated — backup integrity checks unavailable"
        fi
    else
        log_info "sha256sum not available — skipping backup checksums"
    fi

    # Write metadata
    # Use pipe-delimiter for files list so grep can read the full list from one line
    local files_joined
    files_joined=$(printf '%s|' "${files[@]}")
    files_joined="${files_joined%|}"  # trim trailing pipe
    if ! cat > "${backup_dir}/.fortify_backup" <<EOF
tag=${tag}
timestamp=${timestamp}
date=$(date '+%Y-%m-%d %H:%M:%S')
files=${files_joined}
count=${count}
fortify_version=${FORTIFY_VERSION}
EOF
    then
        log_error "Failed to write backup metadata: ${backup_dir}/.fortify_backup"
        msg_err "Backup metadata write failed — backup may be incomplete"
        return 1
    fi

    log_info "Backup created: ${backup_dir} (${count} files)"
    log_security "backup_create" "backup" "$backup_dir" "${count} files"
    msg_ok "Backup created: ${C_DIM}${backup_dir}${C_RESET} (${count} files)"

    # Auto-rotate: keep only FORTIFY_MAX_BACKUPS
    backup_cleanup 2>/dev/null || true

    echo "$backup_dir"
}

# ── List all backups ────────────────────────────────────────
backup_list() {
    if [[ ! -d "${FORTIFY_BACKUP_DIR}" ]]; then
        msg_info "No backups found"
        return
    fi

    local found=0
    msg_header "Available Backups"

    for meta in "${FORTIFY_BACKUP_DIR}"/*/.fortify_backup; do
        [[ ! -f "$meta" ]] && continue
        found=$((found + 1))

        local dir tag bdate count
        dir="${meta%/*}"
        # Read metadata keys in one pass (no grep forks per key)
        tag="" bdate="" count=""
        while IFS='=' read -r _k _v; do
            case "$_k" in
                tag) tag="$_v" ;;
                date) bdate="$_v" ;;
                count) count="$_v" ;;
            esac
        done < "$meta"

        local dirname="${dir##*/}"

        echo -e "  ${C_CYAN}${found})${C_RESET} ${C_BOLD}${dirname}${C_RESET}"
        echo -e "     ${C_DIM}Tag: ${tag} | Date: ${bdate} | Files: ${count}${C_RESET}"
    done

    if [[ $found -eq 0 ]]; then
        msg_info "No backups found"
    fi
}

# ── Restore from a backup ──────────────────────────────────
# backup_restore <backup_dir_name>
backup_restore() {
    local backup_name="$1"

    # Validate backup_name has no path traversal — MUST be before any path use
    if [[ "$backup_name" == *"/"* ]] || [[ "$backup_name" == *".."* ]]; then
        msg_err "Invalid backup name: ${backup_name}"
        return 1
    fi

    local backup_dir="${FORTIFY_BACKUP_DIR}/${backup_name}"

    if [[ ! -d "$backup_dir" ]]; then
        msg_err "Backup not found: ${backup_name}"
        return 1
    fi

    local meta="${backup_dir}/.fortify_backup"
    if [[ ! -f "$meta" ]]; then
        msg_err "Invalid backup: missing metadata"
        return 1
    fi

    local files_str
    files_str=$({ grep '^files=' "$meta" || true; } | cut -d= -f2-)
    if [[ -z "$files_str" ]]; then
        msg_err "Backup metadata is missing file list"
        return 1
    fi
    local files_arr
    IFS='|' read -r -a files_arr <<< "$files_str"

    msg_header "Restoring backup: ${backup_name}"

    # Verify checksums if SHA256SUMS exists
    if [[ -f "${backup_dir}/SHA256SUMS" ]] && has_cmd sha256sum; then
        if (cd "$backup_dir" && sha256sum --quiet -c SHA256SUMS &>/dev/null); then
            msg_ok "Checksum verification passed"
        else
            msg_err "Checksum verification FAILED — backup may be corrupted"
            if ! confirm "Continue restore despite checksum failure?" "n"; then
                msg_info "Restore cancelled"
                return 1
            fi
        fi
    fi

    log_security "backup_restore" "backup" "$backup_name"

    local count=0
    for file in "${files_arr[@]}"; do
        [[ -z "$file" ]] && continue

        # Path traversal protection
        if [[ "$file" == *".."* ]]; then
            log_error "Refusing to restore path with '..': ${file}"
            msg_err "Skipping dangerous path: ${file}"
            continue
        fi
        # Reject symlinks at the destination
        if [[ -L "$file" ]]; then
            log_error "Refusing to restore over symlink: ${file}"
            msg_err "Skipping symlink target: ${file}"
            continue
        fi
        # Only allow restoring under known safe prefixes
        local _safe=0
        for _prefix in /etc /opt/fortify /var/lib/fortify /usr/local; do
            if [[ "$file" == "${_prefix}"/* ]]; then
                _safe=1; break
            fi
        done
        if [[ $_safe -eq 0 ]]; then
            log_error "Refusing to restore to untrusted path: ${file}"
            msg_err "Skipping untrusted path: ${file}"
            continue
        fi

        local backup_file="${backup_dir}/${file#/}"
        if [[ -f "$backup_file" ]]; then
            # Show diff if target exists
            if [[ -f "$file" ]]; then
                if diff -q "$backup_file" "$file" &>/dev/null; then
                    msg_info "${file} (unchanged, skipping)"
                    continue
                fi
                msg_warn "${file} will be overwritten"
            fi

            # Restore
            local dest_dir
            dest_dir=$(dirname "$file")
            if ! mkdir -p "$dest_dir" 2>/dev/null; then
                msg_err "Failed to create directory: ${dest_dir}"
                continue
            fi
            if cp -p "$backup_file" "$file"; then
                count=$((count + 1))
                msg_ok "Restored: ${file}"
                log_info "Restored from backup: ${file}"
            else
                msg_err "Failed to restore: ${file} (permission denied or disk full)"
                log_error "Restore failed for: ${file}"
            fi
        fi
    done

    msg_ok "Restore complete: ${count} files restored"
    log_info "Restore complete from ${backup_name}: ${count} files"
}

# ── Diff a backup against current state ─────────────────────
backup_diff() {
    local backup_name="$1"

    if [[ "$backup_name" == *"/"* ]] || [[ "$backup_name" == *".."* ]]; then
        msg_err "Invalid backup name: ${backup_name}"
        return 1
    fi

    local backup_dir="${FORTIFY_BACKUP_DIR}/${backup_name}"

    if [[ ! -d "$backup_dir" ]]; then
        msg_err "Backup not found: ${backup_name}"
        return 1
    fi

    local meta="${backup_dir}/.fortify_backup"
    if [[ ! -f "$meta" ]]; then
        msg_err "Invalid backup: missing metadata"
        return 1
    fi
    local files_str
    files_str=$({ grep '^files=' "$meta" || true; } | cut -d= -f2-)
    [[ -z "$files_str" ]] && { msg_err "Backup metadata is missing file list"; return 1; }
    local files_arr
    IFS='|' read -r -a files_arr <<< "$files_str"

    msg_header "Diff: ${backup_name} vs current"

    for file in "${files_arr[@]}"; do
        local backup_file="${backup_dir}/${file#/}"
        if [[ -f "$backup_file" ]] && [[ -f "$file" ]]; then
            if ! diff -q "$backup_file" "$file" &>/dev/null; then
                echo -e "\n${C_BOLD}--- ${file} ---${C_RESET}"
                diff --color=auto "$backup_file" "$file" || true
            fi
        elif [[ -f "$backup_file" ]] && [[ ! -f "$file" ]]; then
            msg_warn "${file} was deleted since backup"
        fi
    done
}

# ── Delete old backups (keep last N) ────────────────────────
backup_cleanup() {
    local keep="${1:-${FORTIFY_MAX_BACKUPS}}"

    local dirs=()
    for d in "${FORTIFY_BACKUP_DIR}"/*/; do
        [[ -f "${d}.fortify_backup" ]] && dirs+=("$d")
    done

    local total=${#dirs[@]}
    if [[ $total -le $keep ]]; then
        msg_info "Only ${total} backups exist (keeping ${keep}), nothing to clean"
        return
    fi

    # Sort by name (which includes timestamp) and remove oldest
    local to_remove=$((total - keep))
    local removed=0
    while IFS= read -r d; do
        [[ -z "$d" ]] && continue
        rm -rf "$d"
        removed=$((removed + 1))
        log_info "Removed old backup: ${d}"
    done < <(printf '%s\n' "${dirs[@]}" | sort | head -n "$to_remove")

    msg_ok "Cleaned up ${removed} old backups (keeping ${keep})"
}

# ── Quick backup before a module makes changes ──────────────
# Used by modules: backup_before_change "xray" "/path/to/config.json"
backup_before_change() {
    local module_tag="$1"; shift
    local files=("$@")
    backup_create "${module_tag}_auto" "${files[@]}" >/dev/null
}
