# arp-ids

A small, **defensive** network intrusion detection system that watches ARP
traffic on a LAN and raises alerts when it sees the patterns of an
**ARP-spoofing man-in-the-middle attack**. Written in Rust as a university
course project. It is a prototype for learning and lab demonstrations, not a
production security product. It only *listens*; it never sends packets and
does not block anything.

- Live capture on Linux through an AF_PACKET socket (`pnet` crate). No libpcap
  or other system library is needed, only libc.
- Offline mode: replay a `.pcap` file through the same detection engine.
- Coloured, timestamped alerts on the terminal, also appended to a log file.

## Build (Parrot OS / Debian)

```sh
# 1. C linker + curl, then the Rust toolchain via rustup (stable)
sudo apt update
sudo apt install -y build-essential curl git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"

# 2. build and test
cd arp-ids
cargo build --release
cargo test
```

The binary is `target/release/arp-ids`. Use rustup rather than `apt install
cargo`: the dependencies need a recent stable compiler (developed with Rust
1.97) and a distribution package may be too old.

## Run

Capturing needs root or the `CAP_NET_RAW` capability.

```sh
# which interfaces are there?
./target/release/arp-ids --list-interfaces

# find your gateway IP and its MAC (do this BEFORE any attack is running)
ip route | grep default
ip neigh show

# live, as root
sudo ./target/release/arp-ids -i eth0 --gateway-ip 192.168.56.1

# live, with the gateway MAC pinned (strongest setting)
sudo ./target/release/arp-ids -i eth0 --gateway-ip 192.168.56.1 \
     --gateway-mac 52:54:00:aa:00:01

# with a config file (flags still override it)
cp config.example.toml config.toml      # then edit
sudo ./target/release/arp-ids -c config.toml

# alternative to sudo: give the binary the capability once, then run as a normal user
sudo setcap cap_net_raw+ep ./target/release/arp-ids
./target/release/arp-ids -i eth0 --gateway-ip 192.168.56.1
```

(`setcap` has to be repeated after every rebuild, and does not work on
filesystems mounted `nosuid`, e.g. some shared folders.)

Stop with **Ctrl-C**: the program prints a summary (frames seen, alerts per
severity and per rule, final IP→MAC table) and exits.

Offline replay of a capture (no root needed); packet timestamps from the file
are used, so the result is reproducible:

```sh
./target/release/arp-ids --pcap tests/data/attack.pcap --gateway-ip 192.168.56.1
./target/release/arp-ids --pcap tests/data/benign.pcap --gateway-ip 192.168.56.1
```

Example output:

```
[2026-01-01 10:01:32.000 +0000] [CRITICAL] R1-IP-MAC-CHANGE: GATEWAY 192.168.56.1 changed MAC: was 52:54:00:aa:00:01, now claimed by 08:00:27:de:ad:66 (possible ARP spoofing / MITM)
[2026-01-01 10:01:32.009 +0000] [HIGH] R2-MAC-MANY-IPS: 08:00:27:de:ad:66 claims 3 IP addresses: 192.168.56.1, 192.168.56.66, 192.168.56.101 (threshold 3)
[2026-01-01 10:01:34.009 +0000] [HIGH] R4-REPLY-RATE: ARP reply flood: 08:00:27:de:ad:66 sent 6 replies in the last 10s (threshold 5)
```

### Command-line flags

| Flag | Meaning |
|------|---------|
| `-c, --config <FILE>` | TOML config file |
| `-i, --interface <NAME>` | interface for live capture |
| `--pcap <FILE>` | offline mode: replay a classic `.pcap` file |
| `--list-interfaces` | list interfaces and exit |
| `--gateway-ip <IP>` | gateway IP (changes for it are CRITICAL) |
| `--gateway-mac <MAC>` | pin the gateway to this MAC (needs `--gateway-ip`) |
| `--learning-seconds <SECS>` | learning phase length |
| `--mac-ip-threshold <N>` | rule 2 threshold |
| `--reply-rate-threshold <N>` | rule 4 threshold |
| `--reply-rate-window <SECS>` | rule 4 window |
| `--cooldown-seconds <SECS>` | alert de-duplication time (0 = show everything) |
| `--log-file <FILE>` / `--no-log` | where to append alerts / no log file |
| `--no-color` | plain output (colour is also off automatically when output is piped) |
| `--web <ADDR>` | serve the web dashboard, e.g. `--web 8080` (= `127.0.0.1:8080`) |
| `--replay-speed <X>` | with `--pcap`: replay at X times the original timing (default: as fast as possible) |

### Web dashboard

![arp-ids web dashboard during a replayed ARP-spoofing attack](docs/dashboard.png)

Add `--web 8080` and open <http://127.0.0.1:8080/> in a browser. The page
updates every second and shows:

- a status banner: *learning the network* (with a countdown), *all clear*, or
  *ARP spoofing detected* with the latest serious alert
- counters per severity, ARP packets seen and repeats suppressed
- the live alert feed (filter: all / medium+ / high+)
- the ARP table; rows turn red when an IP's MAC changed recently or one MAC
  is claimed by several IPs
- ARP packets per second over the last two minutes, coloured where alerts fired
- how often each rule has fired

```sh
# live, with the dashboard
sudo ./target/release/arp-ids -i eth0 --gateway-ip 192.168.56.1 --web 8080

# no network needed: replay the recorded attack in real time (x4 faster)
./target/release/arp-ids --pcap tests/data/attack.pcap --gateway-ip 192.168.56.1 \
     --replay-speed 4 --web 8080
```

The terminal output and log file work exactly as before. After a pcap replay
the dashboard stays up until Ctrl-C. The dashboard is **read-only and has no
login**, so it listens on localhost by default; binding it to another address
(e.g. `--web 0.0.0.0:8080`) prints a warning, and should only be done on a
trusted lab network. It uses only the Rust standard library (plus `serde_json`)
and loads nothing from the Internet, so it also works offline.

## Configuration reference

All keys are optional. Order of precedence: built-in default < config file <
command-line flag. See `config.example.toml`.

| Key | Default | Meaning |
|-----|---------|---------|
| `interface` | none | interface to capture on |
| `log_file` | `arp-ids-alerts.log` | alerts are appended here, one per line |
| `gateway_ip` | none | IP of the default gateway |
| `gateway_mac` | none | if set, the gateway binding is pinned (rule 5) |
| `learning_seconds` | 60 | learning phase: table is built, rule 1 and the INFO/LOW notices are silent |
| `mac_ip_threshold` | 3 | rule 2: one MAC claiming at least this many IPs ... |
| `mac_ip_window_seconds` | 300 | ... within this time |
| `reply_rate_threshold` | 5 | rule 4: more than this many replies from one MAC ... |
| `reply_rate_window_seconds` | 10 | ... within this sliding window |
| `request_match_seconds` | 5 | rule 3: a reply is solicited if its request is at most this old |
| `cooldown_seconds` | 30 | the same alert is shown at most once per this time |

## Detection rules

| ID | Severity | Rule |
|----|----------|------|
| R1 `IP-MAC-CHANGE` | CRITICAL (gateway) / HIGH | An IP address already in the table is suddenly claimed by a different MAC. This is the core symptom of ARP cache poisoning. Silent during the learning phase. |
| R2 `MAC-MANY-IPS` | HIGH | One MAC address claims `mac_ip_threshold` or more IP addresses within the window. A spoofer impersonating the gateway and the victim (plus its own address) shows up here. |
| R3 `UNSOLICITED-REPLY` | MEDIUM | An ARP reply arrives although the receiver did not ask (no matching request in the last `request_match_seconds`; each request allows one reply). Spoofing tools push replies nobody requested. |
| R4 `REPLY-RATE` | HIGH | One network card sends more than `reply_rate_threshold` ARP replies inside the sliding window. Spoofing tools repeat their forged replies every second or two to keep the caches poisoned. |
| R5 `PINNED-GATEWAY` | CRITICAL | `gateway_mac` is configured and some other MAC claims `gateway_ip`. Works from the first packet, also during learning; the pinned table entry is never overwritten. |
| R6 `ETH-ARP-MISMATCH` | MEDIUM | The Ethernet source address of the frame differs from the sender MAC written inside the ARP packet. Honest hosts do not do this. |
| `GRATUITOUS-ARP` | LOW | A host announces its own address (sender IP = target IP). Normal at boot, failover or after DHCP, so it is only a notice and is *not* counted as an unsolicited reply. If the announcement changes an existing binding, R1/R5 fire as well. |
| `NEW-HOST` | INFO | An IP address is seen for the first time after the learning phase. |

Details worth knowing:

- Requests are checked too: an ARP *request* also carries a sender IP/MAC pair
  and poisons caches just like a reply, so R1, R2, R5 and R6 look at both.
- ARP probes with sender IP `0.0.0.0` claim nothing and are not learned.
- After an R1 alert the table takes the new MAC, so a later change *back* (the
  real owner answering, or the attacker "restoring" the caches) is reported too.
- **False-positive reduction:** the learning phase; the optional pinned
  gateway; gratuitous ARP treated as a notice; time windows on R2/R4.
- **De-duplication:** an alert with the same rule and the same hosts is shown
  once per `cooldown_seconds`. Repeats are counted, and the next time the alert
  is shown it ends with `[N repeats suppressed]`. The summary shows the total.

## Code layout

```
src/arp.rs      parse Ethernet+ARP frame -> ArpEvent            (pure)
src/engine.rs   detection rules: process(event, time) -> alerts (pure, no I/O, unit tests)
src/config.rs   TOML config + defaults + validation
src/output.rs   terminal/log output and the summary
src/pcap.rs     minimal classic-pcap reader (offline mode)
src/capture.rs  live capture with pnet (AF_PACKET)
src/web.rs      optional web dashboard: shared state, JSON API, tiny HTTP server
src/dashboard.html  the dashboard page (embedded into the binary)
src/main.rs     command line, wiring, Ctrl-C handling
```

## Tests

```sh
cargo test                              # unit tests + pcap integration tests
python3 tests/gen_pcaps.py              # regenerate tests/data/{benign,attack}.pcap
sudo bash tests/run_live_test.sh attack # live end-to-end self-test (see below)
sudo bash tests/run_live_test.sh benign
```

The live self-test creates a private veth pair (`arpids0` ↔ `arpids1`, a
virtual cable inside the machine), runs `arp-ids` live on one end, and replays
the frames of the pcap scenarios into the other end 10× faster than real time
with `tests/inject_live.py`. That script is a **test-traffic generator, not an
attack tool**: all addresses are fake and fixed, and it refuses to send on
anything but `lo` or the `arpids*` test pair. Captured outputs of all tests are
in `test-results/`.

## Limitations

- **Detection only.** It does not block the attack or repair ARP caches.
- **It sees only what its interface sees.** On a switched network a normal host
  receives broadcasts and frames addressed to itself. Running on the victim it
  sees the forged replies sent to the victim, but not those sent to the
  gateway, so R2 may stay below its threshold. For the full picture run it on a
  mirror/SPAN port or on a VM whose virtual NIC is in promiscuous mode.
- **No protection during the learning phase** unless the gateway MAC is pinned.
  If the attack is already running at start-up, the forged binding is learned
  as "normal" (R2, R3, R4 and R6 can still fire).
- **Legitimate changes look like attacks:** DHCP handing an address to another
  machine, a replaced network card, failover protocols (VRRP/HSRP/CARP), proxy
  ARP or a host with several addresses can trigger R1/R2. A busy gateway that
  answers many requests can trigger R4; raise the threshold if so.
- R3 depends on seeing the request. If the request is missed (packet loss,
  capture started in between) a legitimate reply is flagged as MEDIUM. A second
  honest reply to the same request is flagged too.
- IPv4 ARP on Ethernet only. No IPv6 neighbour discovery, no Wi-Fi monitor
  mode; at most one VLAN tag is skipped. pcapng files are not supported (convert
  with `editcap -F pcap in.pcapng out.pcap`).
- No kernel packet filter: in live mode every frame on the interface is copied
  to the program and non-ARP frames are discarded there. Fine for a lab, wasteful
  on a busy link.
- State lives in memory only and grows with the number of hosts seen; nothing is
  saved between runs. Do not capture on `lo` (the kernel shows every loopback
  frame twice, which causes false alerts).
- An attacker who knows the thresholds can stay under R4, and one that answers
  real requests faster than the real host avoids R3. R1/R5 remain.

## Responsible use

This is a defensive tool. Reproduce the attack it detects only in an isolated
lab network that you own, as described in [docs/LAB_DEMO.md](docs/LAB_DEMO.md).
