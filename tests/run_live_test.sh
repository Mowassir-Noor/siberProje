#!/usr/bin/env bash
# Live end-to-end self-test of arp-ids. Run as root from the project directory:
#
#     cargo build --release && sudo bash tests/run_live_test.sh [attack|benign]
#
# 1. creates a private veth pair arpids0 <-> arpids1 (traffic never leaves this machine)
# 2. starts arp-ids in LIVE mode on arpids0
# 3. injects the fake-address test frames on arpids1 (tests/inject_live.py)
# 4. stops arp-ids with SIGINT (same as Ctrl-C) and checks output + log file
#
# Results are written to test-results/live_<scenario>_output.txt and
# test-results/live_<scenario>_alerts.log.
set -u
cd "$(dirname "$0")/.."

SCENARIO="${1:-attack}"
OUT="test-results/live_${SCENARIO}_output.txt"
LOG="test-results/live_${SCENARIO}_alerts.log"
mkdir -p test-results
rm -f "$OUT" "$LOG"

python3 tests/mk_test_iface.py add || { echo "could not create veth pair"; exit 2; }
trap 'python3 tests/mk_test_iface.py del' EXIT

./target/release/arp-ids -c tests/live_test.toml --log-file "$LOG" > "$OUT" 2>&1 &
IDS_PID=$!
sleep 1
if ! kill -0 "$IDS_PID" 2>/dev/null; then
    echo "FAIL: arp-ids did not start:"; cat "$OUT"; exit 1
fi

python3 tests/inject_live.py --iface arpids1 --scenario "$SCENARIO" --speed 10
sleep 1
kill -INT "$IDS_PID"
wait "$IDS_PID"
IDS_EXIT=$?

echo "----- arp-ids terminal output ($OUT) -----"
cat "$OUT"
echo "----- checks -----"
FAILED=0
check() {  # check <description> <command...>
    local what="$1"; shift
    if "$@" > /dev/null 2>&1; then echo "PASS: $what"; else echo "FAIL: $what"; FAILED=1; fi
}
absent() { ! grep -q "$1" "$2"; }

check "arp-ids exited cleanly after SIGINT (exit code $IDS_EXIT)" test "$IDS_EXIT" -eq 0
check "summary printed on shutdown" grep -q "arp-ids summary" "$OUT"
check "final ARP table printed" grep -q "final ARP table" "$OUT"
if [ "$SCENARIO" = attack ]; then
    check "all 154 injected frames captured, each exactly once" grep -q "ARP packets: *154 " "$OUT"
    for pattern in "CRITICAL\] R1-IP-MAC-CHANGE" "HIGH\] R1-IP-MAC-CHANGE" "HIGH\] R2-MAC-MANY-IPS" \
                   "MEDIUM\] R3-UNSOLICITED-REPLY" "HIGH\] R4-REPLY-RATE" "MEDIUM\] R6-ETH-ARP-MISMATCH"; do
        check "terminal output has [$pattern" grep -q "\[$pattern" "$OUT"
        check "log file has        [$pattern" grep -q "\[$pattern" "$LOG"
    done
else
    check "all 124 injected frames captured, each exactly once" grep -q "ARP packets: *124 " "$OUT"
    for severity in MEDIUM HIGH CRITICAL; do
        check "no $severity alert in terminal output" absent "\[$severity\]" "$OUT"
        check "no $severity alert in log file" absent "\[$severity\]" "$LOG"
    done
fi
ALERTS_OUT=$(grep -c '^\[20' "$OUT")
ALERTS_LOG=$(grep -c '^\[20' "$LOG" 2>/dev/null || true)
check "log file has the same $ALERTS_OUT alert lines as the terminal (log: ${ALERTS_LOG:-0})" \
    test "$ALERTS_OUT" -eq "${ALERTS_LOG:-0}"

if [ "$FAILED" -eq 0 ]; then echo "LIVE TEST ($SCENARIO): PASSED"; else echo "LIVE TEST ($SCENARIO): FAILED"; fi
exit "$FAILED"
