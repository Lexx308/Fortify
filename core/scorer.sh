#!/usr/bin/env bash
set -euo pipefail
# Fortify — core/scorer.sh
# Security score aggregation, grade calculation, findings report

# ── Default score weights per module category ──────────────
# Modules can override via an optional weight() function
declare -A SCORE_WEIGHTS=(
    [xray]=25
    [singbox]=25
    [firewall_mod]=20
    [ssh]=15
    [antabuse]=15
    [wireguard]=10
    [dnstt]=10
    [hysteria]=10
    [openvpn]=10
)

# ── Resolve weight for a module (auto-discover from module, fallback to defaults) ──
_get_module_weight() {
    local mod="$1"
    # If the module defines a weight() function, use it
    if declare -f "${mod}_weight" &>/dev/null; then
        local w
        w=$("${mod}_weight" 2>/dev/null)
        if [[ "$w" =~ ^[0-9]+$ ]] && [[ "$w" -ge 1 && "$w" -le 100 ]]; then
            echo "$w"
            return
        fi
    fi
    # Fallback to hardcoded defaults
    echo "${SCORE_WEIGHTS[$mod]:-10}"
}

# ── Calculate weighted overall score ────────────────────────
calculate_overall_score() {
    if [[ ${#ACTIVE_MODULES[@]} -eq 0 ]]; then
        echo "0"
        return
    fi

    local total_weight=0
    local weighted_sum=0

    for mod in "${ACTIVE_MODULES[@]}"; do
        local weight
        weight=$(_get_module_weight "$mod")
        local score=${MODULE_SCORES[$mod]:-0}
        weighted_sum=$((weighted_sum + (score * weight)))
        total_weight=$((total_weight + weight))
    done

    if [[ $total_weight -gt 0 ]]; then
        echo $(( (weighted_sum * 10 / total_weight + 5) / 10 ))
    else
        echo "0"
    fi
}

# ── Generate security grade ─────────────────────────────────
get_grade() {
    local score="$1"
    if [[ $score -ge 90 ]]; then echo "A+"
    elif [[ $score -ge 80 ]]; then echo "A"
    elif [[ $score -ge 70 ]]; then echo "B"
    elif [[ $score -ge 60 ]]; then echo "C"
    elif [[ $score -ge 40 ]]; then echo "D"
    else echo "F"
    fi
}

get_grade_color() {
    local score="$1"
    if [[ $score -ge 90 ]]; then echo "${C_BGREEN}"
    elif [[ $score -ge 80 ]]; then echo "${C_GREEN}"
    elif [[ $score -ge 70 ]]; then echo "${C_YELLOW}"
    elif [[ $score -ge 60 ]]; then echo "${C_BYELLOW}"
    elif [[ $score -ge 40 ]]; then echo "${C_RED}"
    else echo "${C_BRED}"
    fi
}

# ── Print score dashboard ──────────────────────────────────
print_score_dashboard() {
    local overall
    overall=$(calculate_overall_score)
    local grade
    grade=$(get_grade "$overall")
    local grade_color
    grade_color=$(get_grade_color "$overall")

    echo -e "  ${C_BOLD}Security Score:${C_RESET} $(tui_progress_bar "$overall" 100 20)  ${grade_color}[${grade}]${C_RESET}"
}

# ── Print detailed score breakdown ──────────────────────────
print_score_breakdown() {
    msg_header "Score Breakdown"

    for mod in "${ACTIVE_MODULES[@]}"; do
        local name score weight
        name=$("${mod}_name")
        score=${MODULE_SCORES[$mod]:-0}
        weight=$(_get_module_weight "$mod")
        local grade_color
        grade_color=$(get_grade_color "$score")

        printf "  %-25s ${grade_color}%3d/100${C_RESET}  (weight: %d)\n" "$name" "$score" "$weight"
    done

    echo ""
    local overall
    overall=$(calculate_overall_score)
    local grade_color
    grade_color=$(get_grade_color "$overall")
    echo -e "  ${C_BOLD}Overall: ${grade_color}${overall}/100 [$(get_grade "$overall")]${C_RESET}"
}

# ── Print findings summary ──────────────────────────────────
print_findings_summary() {
    local findings=()
    local line

    while IFS= read -r line; do
        [[ -n "$line" ]] && findings+=("$line")
    done < <(get_all_findings)

    if [[ ${#findings[@]} -eq 0 ]]; then
        return
    fi

    # Separate critical, warnings, and ok
    local criticals=() warnings=() goods=()
    for f in "${findings[@]}"; do
        case "$f" in
            CRITICAL:*) criticals+=("${f#CRITICAL:}") ;;
            WARN:*)     warnings+=("${f#WARN:}") ;;
            OK:*)       goods+=("${f#OK:}") ;;
        esac
    done

    # Show top findings in a compact box
    local w
    w=$(get_term_width)
    [[ $w -gt 66 ]] && w=66
    [[ $w -lt 20 ]] && w=20
    local inner=$((w - 6))

    tui_thin_box_top "$inner"

    # Show criticals first (max 5)
    local shown=0
    for f in "${criticals[@]}"; do
        [[ $shown -ge 5 ]] && break
        local display="${f:0:$((inner - 4))}"
        tui_thin_box_line "$inner" "${C_RED}${SYM_CROSS}${C_RESET} ${display}"
        shown=$((shown + 1))
    done

    # Then warnings (fill up to 5 total)
    for f in "${warnings[@]}"; do
        [[ $shown -ge 5 ]] && break
        local display="${f:0:$((inner - 4))}"
        tui_thin_box_line "$inner" "${C_YELLOW}${SYM_WARN}${C_RESET} ${display}"
        shown=$((shown + 1))
    done

    # Show a few goods if room
    for f in "${goods[@]}"; do
        [[ $shown -ge 7 ]] && break
        local display="${f:0:$((inner - 4))}"
        tui_thin_box_line "$inner" "${C_GREEN}${SYM_CHECK}${C_RESET} ${display}"
        shown=$((shown + 1))
    done

    tui_thin_box_bottom "$inner"
}

# ── Generate JSON report ────────────────────────────────────
generate_json_report() {
    local overall
    overall=$(calculate_overall_score)

    if has_cmd jq; then
        # Use jq for safe JSON generation (no injection risk)
        local modules_json="{}"
        for mod in "${ACTIVE_MODULES[@]}"; do
            local name score
            name=$("${mod}_name")
            score=${MODULE_SCORES[$mod]:-0}
            modules_json=$(echo "$modules_json" | jq -c \
                --arg mod "$mod" --arg name "$name" --argjson score "$score" \
                '. + {($mod): {name: $name, score: $score}}')
        done

        jq -n \
            --arg version "${FORTIFY_VERSION}" \
            --arg ts "$(_iso_timestamp)" \
            --arg os "${OS_ID} ${OS_VERSION}" \
            --argjson score "$overall" \
            --arg grade "$(get_grade "$overall")" \
            --argjson modules "$modules_json" \
            '{fortify_version: $version, timestamp: $ts, os: $os, overall_score: $score, grade: $grade, modules: $modules}'
    else
        # Fallback: escape strings to prevent JSON injection
        local safe_os safe_version
        safe_os="${OS_ID} ${OS_VERSION}"
        safe_os="${safe_os//\\/\\\\}"; safe_os="${safe_os//\"/\\\"}"; safe_os="${safe_os//$'\n'/\\n}"
        safe_version="${FORTIFY_VERSION//\\/\\\\}"; safe_version="${safe_version//\"/\\\"}"; safe_version="${safe_version//$'\n'/\\n}"

        echo "{"
        echo "  \"fortify_version\": \"${safe_version}\","
        echo "  \"timestamp\": \"$(_iso_timestamp)\","
        echo "  \"os\": \"${safe_os}\","
        echo "  \"overall_score\": ${overall},"
        echo "  \"grade\": \"$(get_grade "$overall")\","
        echo "  \"modules\": {"

        local first=1
        for mod in "${ACTIVE_MODULES[@]}"; do
            local name score safe_name
            name=$("${mod}_name")
            safe_name="${name//\\/\\\\}"; safe_name="${safe_name//\"/\\\"}"; safe_name="${safe_name//$'\n'/\\n}"
            score=${MODULE_SCORES[$mod]:-0}
            [[ $first -eq 0 ]] && echo ","
            echo -n "    \"${mod}\": {\"name\": \"${safe_name}\", \"score\": ${score}}"
            first=0
        done

        echo ""
        echo "  }"
        echo "}"
    fi
}
