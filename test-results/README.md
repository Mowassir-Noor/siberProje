# Captured test evidence

Real outputs captured in the development container (Linux, root, no libpcap).
Regenerate with the commands shown.

| File | Command |
|------|---------|
| `cargo_build_release.txt` | `cargo build --release` (after `touch src/*.rs`) |
| `cargo_clippy.txt` | `cargo clippy --all-targets -- -D warnings` |
| `cargo_test.txt` | `cargo test` |
| `pcap_benign_output.txt`, `pcap_benign_alerts.log` | `arp-ids --pcap tests/data/benign.pcap --gateway-ip 192.168.56.1 --log-file ...` |
| `pcap_attack_output.txt`, `pcap_attack_alerts.log` | same with `attack.pcap` |
| `pcap_attack_pinned_output.txt`, `pcap_attack_pinned_alerts.log` | same plus `--gateway-mac 52:54:00:aa:00:01` |
| `live_attack_test_run.txt` | `bash tests/run_live_test.sh attack` (script output incl. PASS/FAIL checks) |
| `live_attack_output.txt`, `live_attack_alerts.log` | terminal output and log file of `arp-ids` during that live run |
| `live_benign_*` | `bash tests/run_live_test.sh benign` |

Timestamps in the pcap runs come from the capture files (2026-01-01); those in
the live runs are the wall-clock time of the run.
