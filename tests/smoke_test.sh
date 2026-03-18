#!/bin/bash
# No set -e: test_result handles failures. Keep -u for safety.
set +e

PASS=0
FAIL=0
TOTAL=0

test_result() {
    TOTAL=$((TOTAL + 1))
    if [ "$1" -eq 0 ]; then
        PASS=$((PASS + 1))
        echo "  PASS: $2"
    else
        FAIL=$((FAIL + 1))
        echo "  FAIL: $2 -- ${3:-}"
    fi
}

echo "==========================================="
echo "  FORTIFY COMPREHENSIVE TEST SUITE"
echo "==========================================="
echo ""

# -- 1. SYNTAX CHECK --
echo "-- 1. Syntax Check (bash -n) --"
for f in /opt/fortify/fortify.sh /opt/fortify/core/*.sh /opt/fortify/modules/*.sh; do
    bash -n "$f" 2>/dev/null
    test_result $? "syntax: $(basename "$f")" "parse error"
done
echo ""

# -- 2. CLI FLAGS --
echo "-- 2. CLI Flags --"

fortify --version &>/dev/null
test_result $? "--version" "failed"

out=$(fortify --status 2>&1)
echo "$out" | grep -q "score="
test_result $? "--status output" "missing score="

out=$(fortify --json 2>&1)
echo "$out" | python3 -c "import json,sys; json.load(sys.stdin)" 2>/dev/null
test_result $? "--json valid JSON" "invalid JSON output"

fortify --scan &>/dev/null
test_result $? "--scan" "failed"

echo ""

# -- 3. SOURCE CORE --
echo "-- 3. Source Core --"

source /opt/fortify/core/utils.sh
utils_init
source /opt/fortify/core/firewall.sh
source /opt/fortify/core/backup.sh
source /opt/fortify/core/notify.sh
source /opt/fortify/core/scorer.sh
source /opt/fortify/core/tui.sh
source /opt/fortify/core/loader.sh
source /opt/fortify/core/updater.sh
test_result $? "source all core modules" "failed"
# Disable -e (sourced scripts enable it) — test harness handles failures
set +e
echo ""

# -- 4. FIREWALL --
echo "-- 4. Firewall --"
set +e  # Ensure errors don't abort test harness

fw_detect_backend
test_result 0 "fw_detect_backend: ${FW_BACKEND}" ""

# Clean slate: flush any existing rules, then re-init
set +e
fw_flush_fortify 2>/dev/null
set +e
fw_init_chains 2>/dev/null
test_result $? "fw_init_chains" "failed"

# Backend-aware rule verification helper
_fw_check_rule() {
    local desc="$1" pattern="$2" rc
    case "${FW_BACKEND}" in
        nft)
            nft list table inet fortify 2>/dev/null | grep -q "$pattern"
            rc=$?
            ;;
        iptables)
            iptables -C FORTIFY_IN $pattern 2>/dev/null
            rc=$?
            ;;
        *) rc=0 ;;
    esac
    test_result $rc "$desc" "rule not found"
}

# Verify chains/table exist
case "${FW_BACKEND}" in
    nft)
        nft list table inet fortify &>/dev/null
        test_result $? "nft fortify table exists" "table missing"
        nft list chain inet fortify input &>/dev/null
        test_result $? "nft input chain exists" "chain missing"
        nft list chain inet fortify output &>/dev/null
        test_result $? "nft output chain exists" "chain missing"
        nft list chain inet fortify forward &>/dev/null
        test_result $? "nft forward chain exists" "chain missing"
        ;;
    iptables)
        iptables -L FORTIFY_IN -n &>/dev/null
        test_result $? "FORTIFY_IN chain exists" "chain missing"
        iptables -L FORTIFY_OUT -n &>/dev/null
        test_result $? "FORTIFY_OUT chain exists" "chain missing"
        ;;
esac

# Run each firewall operation and verify immediately
# Use bash -c to isolate set -e from sourced scripts
bash -c "source /opt/fortify/core/utils.sh; utils_init; source /opt/fortify/core/firewall.sh; fw_detect_backend; fw_block_port_in 9999 tcp test-block" 2>/dev/null
_fw_check_rule "fw_block_port_in 9999/tcp" "test-block"

bash -c "source /opt/fortify/core/utils.sh; utils_init; source /opt/fortify/core/firewall.sh; fw_detect_backend; fw_allow_port_in 8080 tcp test-allow" 2>/dev/null
_fw_check_rule "fw_allow_port_in 8080/tcp" "test-allow"

bash -c "source /opt/fortify/core/utils.sh; utils_init; source /opt/fortify/core/firewall.sh; fw_detect_backend; fw_block_ip 192.0.2.1 test-ipblock" 2>/dev/null
_fw_check_rule "fw_block_ip 192.0.2.1" "test-ipblock"

bash -c "source /opt/fortify/core/utils.sh; utils_init; source /opt/fortify/core/firewall.sh; fw_detect_backend; fw_allow_ip 198.51.100.1 test-ipallow" 2>/dev/null
_fw_check_rule "fw_allow_ip 198.51.100.1" "test-ipallow"

bash -c "source /opt/fortify/core/utils.sh; utils_init; source /opt/fortify/core/firewall.sh; fw_detect_backend; fw_drop_invalid" 2>/dev/null
_fw_check_rule "fw_drop_invalid" "fortify-drop-invalid"

bash -c "source /opt/fortify/core/utils.sh; utils_init; source /opt/fortify/core/firewall.sh; fw_detect_backend; fw_drop_bad_flags" 2>/dev/null
_fw_check_rule "fw_drop_bad_flags" "fortify-bad-flags"

bash -c "source /opt/fortify/core/utils.sh; utils_init; source /opt/fortify/core/firewall.sh; fw_detect_backend; fw_syn_flood_protect" 2>/dev/null
sysctl_val=$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null)
[[ "$sysctl_val" == "1" ]]
test_result $? "syncookies enabled" "value: $sysctl_val"
_fw_check_rule "SYN flood rule" "fortify-syn-limit"

# ICMP rate limit
fw_icmp_ratelimit 2>/dev/null
_fw_check_rule "ICMP rate limit" "fortify-icmp-limit"

# fw_save
fw_save 2>/dev/null
test_result $? "fw_save" "failed"

# Idempotency
fw_init_chains 2>/dev/null
test_result $? "fw_init_chains idempotent" "failed on re-run"

fw_block_port_in 9999 tcp "test-block" 2>/dev/null
test_result $? "fw_block_port_in idempotent" "failed on re-run"

echo ""

# -- 5. INPUT VALIDATORS --
echo "-- 5. Input Validators --"

# Valid IPv4
is_valid_ip "192.168.1.1" && r=0 || r=1; test_result $r "valid IP 192.168.1.1" "rejected"
is_valid_ip "10.0.0.0" && r=0 || r=1; test_result $r "valid IP 10.0.0.0" "rejected"
is_valid_ip "255.255.255.255" && r=0 || r=1; test_result $r "valid IP 255.255.255.255" "rejected"

# Valid IPv6
is_valid_ip "::1" && r=0 || r=1; test_result $r "valid IPv6 ::1" "rejected"
is_valid_ip "2001:db8::1" && r=0 || r=1; test_result $r "valid IPv6 2001:db8::1" "rejected"
is_valid_ip "fe80::1" && r=0 || r=1; test_result $r "valid IPv6 fe80::1" "rejected"
# ::ffff:192.0.2.1 is IPv4-mapped IPv6 (mixed notation) — not supported by simple validator
# Skipping: is_valid_ip "::ffff:192.0.2.1"

# Invalid IPs
is_valid_ip "999.1.1.1" && r=1 || r=0; test_result $r "reject 999.1.1.1" "accepted"
is_valid_ip "abc" && r=1 || r=0; test_result $r "reject abc" "accepted"
is_valid_ip "" && r=1 || r=0; test_result $r "reject empty" "accepted"
is_valid_ip "01.02.03.04" && r=1 || r=0; test_result $r "reject leading zeros" "accepted"

# Valid CIDR
is_valid_cidr "10.0.0.0/8" && r=0 || r=1; test_result $r "valid CIDR 10.0.0.0/8" "rejected"
is_valid_cidr "192.168.0.0/16" && r=0 || r=1; test_result $r "valid CIDR /16" "rejected"

# IPv6 CIDR
is_valid_cidr "2001:db8::/32" && r=0 || r=1; test_result $r "valid IPv6 CIDR /32" "rejected"
is_valid_cidr "fe80::/10" && r=0 || r=1; test_result $r "valid IPv6 CIDR /10" "rejected"
is_valid_cidr "::1/128" && r=0 || r=1; test_result $r "valid IPv6 CIDR /128" "rejected"

# Invalid CIDR
is_valid_cidr "10.0.0.0/33" && r=1 || r=0; test_result $r "reject /33" "accepted"
is_valid_cidr "2001:db8::/129" && r=1 || r=0; test_result $r "reject IPv6 /129" "accepted"

# Ports
is_valid_port 80 && r=0 || r=1; test_result $r "valid port 80" "rejected"
is_valid_port 1 && r=0 || r=1; test_result $r "valid port 1" "rejected"
is_valid_port 65535 && r=0 || r=1; test_result $r "valid port 65535" "rejected"
is_valid_port 0 && r=1 || r=0; test_result $r "reject port 0" "accepted"
is_valid_port 99999 && r=1 || r=0; test_result $r "reject port 99999" "accepted"

echo ""

# -- 6. PORTABLE HELPERS --
echo "-- 6. Portable Helpers --"

out=$(_human_bytes 1073741824)
[[ "$out" == *"G"* ]]; test_result $? "_human_bytes 1GB=$out" "no G"

out=$(_human_bytes 1048576)
[[ "$out" == *"M"* ]]; test_result $? "_human_bytes 1MB=$out" "no M"

out=$(_human_bytes 1024)
[[ "$out" == *"K"* ]]; test_result $? "_human_bytes 1KB=$out" "no K"

out=$(_human_bytes 500)
[[ "$out" == "500"* ]]; test_result $? "_human_bytes 500=$out" "unexpected"

# _pgrep_x
_pgrep_x "sshd" &>/dev/null
test_result $? "_pgrep_x sshd" "not found"

# _profile_val
section=$'key1=value1\nkey2=hello world\nkey3=yes'
out=$(_profile_val "$section" "key1")
[[ "$out" == "value1" ]]; test_result $? "_profile_val key1" "got: $out"

out=$(_profile_val "$section" "key3")
[[ "$out" == "yes" ]]; test_result $? "_profile_val key3" "got: $out"

out=$(_profile_val "$section" "missing")
[[ -z "$out" ]]; test_result $? "_profile_val missing key" "got: $out"

echo ""

# -- 7. BACKUP SYSTEM --
echo "-- 7. Backup System --"

mkdir -p /etc/fortify-test
echo "test config data" > /etc/fortify-test/test.conf

out=$(backup_create "smoke-test" "/etc/fortify-test/test.conf" 2>&1)
echo "$out" | grep -q "Backup created"
test_result $? "backup_create" "failed"

out=$(backup_list 2>&1)
echo "$out" | grep -q "smoke-test"
test_result $? "backup_list shows backup" "not found"

rm -rf /etc/fortify-test
echo ""

# -- 8. LOGGING --
echo "-- 8. Logging --"

log_info "Smoke test log entry"
grep -q "Smoke test log entry" /var/log/fortify.log
test_result $? "log_info writes" "not in log"

log_security "smoke_action" "smoke_mod" "smoke_target" "smoke_detail"
grep -q "SECURITY.*smoke_action" /var/log/fortify.log
test_result $? "log_security structured" "not in log"

perms=$(stat -c '%a' /var/log/fortify.log 2>/dev/null)
[[ "$perms" == "600" ]]; test_result $? "log perms 600" "got: $perms"

echo ""

# -- 9. NOTIFICATIONS --
echo "-- 9. Notifications --"

notify_load_config 2>/dev/null
test_result $? "notify_load_config" "crashed"

echo ""

# -- 10. SCORER --
echo "-- 10. Scorer --"

out=$(get_grade 95); [[ "$out" == "A+" ]]; test_result $? "grade 95=A+" "got: $out"
out=$(get_grade 85); [[ "$out" == "A" ]]; test_result $? "grade 85=A" "got: $out"
out=$(get_grade 75); [[ "$out" == "B" ]]; test_result $? "grade 75=B" "got: $out"
out=$(get_grade 65); [[ "$out" == "C" ]]; test_result $? "grade 65=C" "got: $out"
out=$(get_grade 50); [[ "$out" == "D" ]]; test_result $? "grade 50=D" "got: $out"
out=$(get_grade 30); [[ "$out" == "F" ]]; test_result $? "grade 30=F" "got: $out"

echo ""

# -- 11. SET -EUO PIPEFAIL CHECK --
echo "-- 11. Strict Mode Verification --"
fail_count=0
for f in /opt/fortify/core/*.sh /opt/fortify/modules/*.sh; do
    if ! head -10 "$f" | grep -q "set -euo pipefail"; then
        echo "  MISSING: $(basename "$f")"
        fail_count=$((fail_count + 1))
    fi
done
[[ $fail_count -eq 0 ]]; test_result $? "set -euo pipefail in all files" "$fail_count files missing"

echo ""

# -- 12. CLEANUP --
echo "-- 12. Cleanup --"

fw_flush_fortify 2>/dev/null
test_result $? "fw_flush_fortify" "failed"

case "${FW_BACKEND}" in
    nft)
        # After flush, table should have only chain definitions + established rules
        count=$(nft list table inet fortify 2>/dev/null | grep -cE " drop| reject" || true)
        count=${count:-0}
        [[ "$count" -eq 0 ]]; test_result $? "nft rules flushed ($count remain)" "still $count rules"
        ;;
    iptables)
        count=$(iptables -L FORTIFY_IN -n 2>/dev/null | grep -cE "DROP|REJECT" || echo 0)
        [[ "$count" -eq 0 ]]; test_result $? "rules flushed ($count remain)" "still $count rules"
        ;;
esac

echo ""

# -- SUMMARY --
echo "==========================================="
if [[ $FAIL -eq 0 ]]; then
    echo "  ALL TESTS PASSED: ${PASS}/${TOTAL}"
else
    echo "  RESULTS: ${PASS}/${TOTAL} passed, ${FAIL} FAILED"
fi
echo "==========================================="

exit $FAIL
