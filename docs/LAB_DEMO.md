# Lab demonstration: detecting ARP spoofing with arp-ids

> ## ⚠ Isolated lab only
>
> ARP spoofing intercepts other people's traffic. Doing it on a network you do
> not own, or without written permission, is illegal in most countries and
> against university rules.
>
> **Carry out every step below only inside a closed virtual network on your
> own computer**: VirtualBox *Internal Network* or *Host-only* adapter, or a
> VMware *LAN segment* / *Host-only* network. The VMs must have **no bridged
> adapter** and must not be attached to the campus, home or any other shared
> network while the attack tool runs. Metasploitable 2 is deliberately
> vulnerable: never connect it to a real network.

Status of this document: the detection behaviour was verified with replayed
and injected test traffic (see `test-results/`). The steps with real VMs and
`arpspoof`/`bettercap` below are the intended procedure and were **not** run by
the author of the tool's test suite; check each step in your own lab and note
any differences in your report.

## 1. Lab layout

Three VMs on one isolated network, e.g. VirtualBox Internal Network `arplab`
with static addresses (no DHCP needed):

| Role | VM | IP | Notes |
|------|----|----|-------|
| "Gateway" / server | any small Linux VM | 10.10.10.1 | the machine the victim talks to |
| Victim | Metasploitable 2 or a Linux VM | 10.10.10.101 | |
| Attacker | Parrot OS | 10.10.10.66 | has `arpspoof` (package `dsniff`) and `bettercap` |
| IDS | Parrot/Debian VM | see below | runs `arp-ids` |

Where to run the IDS (pick one):

- **A. On a monitor VM (recommended, sees everything).** A fourth VM (or the
  gateway VM) on the same network. In VirtualBox: *Settings → Network →
  Advanced → Promiscuous Mode: Allow All* for this VM's adapter. In VMware the
  equivalent is allowing promiscuous mode for the virtual network.
- **B. On the victim**, if the victim is a modern Linux VM. Metasploitable 2 is
  too old to run the binary, so with Metasploitable use option A. From the
  victim the IDS sees only the forged replies sent *to the victim*.

Give each Linux VM its address (repeat with the right address per VM; the
interface may be `eth0`, `enp0s3`, ... — check with `ip link`):

```sh
sudo ip addr add 10.10.10.66/24 dev eth0
sudo ip link set eth0 up
```

On Metasploitable 2 (login `msfadmin` / `msfadmin`):

```sh
sudo ifconfig eth0 10.10.10.101 netmask 255.255.255.0 up
```

Confirm isolation before going on: from the attacker VM `ping -c 2 8.8.8.8`
must **fail**, and `ping -c 2 10.10.10.101` must work.

## 2. Build arp-ids on the IDS VM

The isolated network has no Internet. Build first while the VM still has a NAT
adapter (see README), then **remove or disconnect the NAT adapter** and attach
only the lab network. Or build on another machine and copy
`target/release/arp-ids` over.

## 3. Baseline: ARP tables before the attack

Make the machines talk so the caches are filled, then record the real MACs.

Victim:

```sh
ping -c 2 10.10.10.1
ip neigh show            # Metasploitable 2:  arp -n
```

Gateway VM:

```sh
ping -c 2 10.10.10.101
ip neigh show
```

Write down the MAC of 10.10.10.1 (gateway) and of 10.10.10.101 (victim); take a
screenshot for the report. Each VM's own MAC: `ip link show eth0`.

## 4. Start the IDS

On the IDS VM, with the gateway MAC you just recorded (example value shown):

```sh
sudo ./target/release/arp-ids -i eth0 \
     --gateway-ip 10.10.10.1 --gateway-mac 08:00:27:11:22:33 \
     --learning-seconds 30 --log-file demo-alerts.log
```

To demonstrate the learning phase and rule 1 instead of the pinned-gateway
rule, leave out `--gateway-mac`. During the learning phase, generate some normal
traffic (repeat the pings from step 3, and ping the attacker VM once from the
victim so that its real address is learned). Wait until the learning phase is
over. No HIGH/CRITICAL alert should appear in normal operation.

## 5. Run the attack (attacker VM, isolated lab only)

Let the attacker forward packets so that the victim's connection keeps working
(that is what makes it a man-in-the-middle and not a denial of service):

```sh
sudo sysctl -w net.ipv4.ip_forward=1
```

**Option 1: arpspoof** (from the `dsniff` package; `-r` poisons both directions):

```sh
sudo arpspoof -i eth0 -t 10.10.10.101 -r 10.10.10.1
```

**Option 2: bettercap:**

```sh
sudo bettercap -iface eth0
# then, at the bettercap prompt:
set arp.spoof.targets 10.10.10.101
set arp.spoof.fullduplex true
arp.spoof on
```

Let it run for about a minute.

## 6. Observe

Victim, ARP table during the attack:

```sh
ip neigh show            # Metasploitable 2:  arp -n
```

The entry for 10.10.10.1 now shows the **attacker's** MAC (compare with step 3).
On the gateway VM the entry for 10.10.10.101 shows the attacker's MAC as well.

Alerts to expect on the IDS terminal and in `demo-alerts.log`:

| Alert | IDS on monitor VM (A) | IDS on victim (B) |
|-------|-----------------------|-------------------|
| `[CRITICAL] R5-PINNED-GATEWAY` (gateway MAC pinned) or `[CRITICAL] R1-IP-MAC-CHANGE: GATEWAY ...` (not pinned) | yes | yes |
| `[HIGH] R1-IP-MAC-CHANGE` for the victim's IP | yes | no (that forged reply goes to the gateway) |
| `[MEDIUM] R3-UNSOLICITED-REPLY` | yes, both directions | yes, one direction |
| `[HIGH] R2-MAC-MANY-IPS` (attacker MAC claims gateway IP + victim IP + its own) | yes, if the attacker's own IP was seen | usually not: only 2 IPs visible; use `--mac-ip-threshold 2` |
| `[HIGH] R4-REPLY-RATE` | when more than 5 forged replies arrive within 10 s | depends on how often the tool repeats; use `--reply-rate-threshold 2` if it stays silent |

Because of the cooldown, each alert is printed once per 30 s while the attack
continues, with a `[N repeats suppressed]` note; it is not printed for every
packet.

When `arpspoof` is stopped it re-sends the correct bindings a few times. Expect
another round of `R1-IP-MAC-CHANGE` ("was <attacker>, now claimed by <real
MAC>") and possibly `R6-ETH-ARP-MISMATCH`, depending on which source address
the tool uses for these clean-up frames.

Evidence for the report: screenshots of the ARP table before/during/after, the
IDS terminal, `demo-alerts.log`, and the summary printed by Ctrl-C. A capture
for offline replay can be recorded on the IDS VM with:

```sh
sudo tcpdump -i eth0 -w demo.pcap arp     # classic pcap format
./target/release/arp-ids --pcap demo.pcap --gateway-ip 10.10.10.1
```

## 7. Clean up

Attacker VM:

```sh
# arpspoof: press Ctrl-C and wait for it to finish re-ARPing the targets
# bettercap:  arp.spoof off   then   quit
sudo sysctl -w net.ipv4.ip_forward=0
```

Victim and gateway VM: clear the poisoned entries and check that the real MACs
from step 3 are back:

```sh
sudo ip neigh flush all       # Metasploitable 2:  sudo arp -d 10.10.10.1
ping -c 2 10.10.10.1
ip neigh show
```

IDS VM: press Ctrl-C and save the summary. Power off the VMs; keep
Metasploitable 2 on the isolated network only.

## 8. Reproducing without VMs

The repository contains a recorded-style scenario with fake addresses that
shows the same alerts without any live attack:

```sh
./target/release/arp-ids --pcap tests/data/benign.pcap --gateway-ip 192.168.56.1
./target/release/arp-ids --pcap tests/data/attack.pcap --gateway-ip 192.168.56.1
./target/release/arp-ids --pcap tests/data/attack.pcap --gateway-ip 192.168.56.1 \
     --gateway-mac 52:54:00:aa:00:01
sudo bash tests/run_live_test.sh attack     # live capture path, private veth pair
```
