# Lab demonstration on phones: detecting ARP spoofing without VMs

> ## ⚠ Your own private hotspot only
>
> ARP spoofing poisons **every** device on the local network, not just the
> victim. Run this only on a Wi-Fi network that nothing but **your own**
> devices join: one phone's hotspot, or a travel router you control.
>
> **Never** run it on the class, hostel, campus, café or home Wi-Fi, or any
> network with devices that are not yours. That is illegal in most countries
> and against university rules. If a device you do not own is on the network,
> stop.

This is the phone version of [LAB_DEMO.md](LAB_DEMO.md). The detection rules and
the `arp-ids` binary are exactly the same; only the lab hardware changes. Instead
of three virtual machines you use real devices you already own, joined to one
phone's hotspot. The detector still runs on a computer, because phones and the
tablet cannot run the binary.

Status: the VM version was run end to end on 4 December (see `lab-results/`). The
phone steps below are the intended procedure for the class demo; check each one in
your own setup and note any differences, especially the Wi-Fi caveat in section 7.

## 1. The gear and the roles

| Role | Device | Example IP | Notes |
|------|--------|-----------|-------|
| Gateway | Phone 1, sharing its Wi-Fi (hotspot) | 192.168.43.1 | The address every other device uses as its default gateway. Its MAC is the one you pin. |
| Victim | Tablet (or Phone 2) | 192.168.43.50 | You will watch its ARP table change. |
| Attacker **and** detector | Laptop, CachyOS | 192.168.43.100 | Joins the hotspot. Runs `arpspoof`/`bettercap` and `arp-ids` on the Wi-Fi interface. |
| Benign hosts | Phones 2, 3, 4 | 192.168.43.51–.53 | Just connected and browsing, so the detector learns a realistic table first. |

The example subnet is `192.168.43.0/24`, which is what many Android hotspots use.
Yours may differ (some use `192.168.137.x` or another range). Do not assume it:
read the real values in section 3.

Why the laptop does two jobs: the phones and the tablet cannot run the Rust
binary, so the only machine that can run the detector is the laptop, and that is
also the only machine that can run `arpspoof`. This is fine for a classroom demo.
It has one honest limitation on Wi-Fi, explained in section 7.

## 2. Build `arp-ids` on the CachyOS laptop

CachyOS is Arch-based, so use `pacman` and an AUR helper, not `apt`.

```sh
# Rust toolchain (rustup gives a current stable compiler; developed with 1.97)
sudo pacman -S --needed rustup git base-devel
rustup default stable

# build and test
cd arp-ids
cargo build --release
cargo test            # 38 tests should pass
```

The attack tool. Two options; pick one:

```sh
# Option A: bettercap — in the official repo, one command
sudo pacman -S bettercap

# Option B: arpspoof (dsniff) — in the AUR, via CachyOS's helper paru (or yay)
paru -S dsniff
```

The binary is `target/release/arp-ids`. Capturing needs root or the
`CAP_NET_RAW` capability (see the main README for `setcap`).

## 3. Join the hotspot and record the real addresses

Turn on Phone 1's hotspot. Join the tablet, the laptop and the spare phones to it.
Give them a minute and let each one load a web page so the ARP caches fill.

On the laptop, find the Wi-Fi interface name and the gateway:

```sh
ip link                       # the Wi-Fi interface, often wlan0 or wlp2s0
ip route | grep default       # the gateway IP (Phone 1's hotspot address)
ip neigh show                 # every device's IP -> MAC that the laptop has seen
```

`ip neigh show` is your source of truth for every device's MAC. Write down:

- the **gateway** IP and MAC (Phone 1), for pinning,
- the **victim** IP (the tablet),
- the **attacker** IP and MAC (the laptop itself: `ip link show wlan0`).

Finding a MAC on each device directly, if `ip neigh` has not seen it yet:

- **Android:** Settings → About phone → Status → Wi-Fi MAC address.
- **iPhone / iPad:** Settings → Wi-Fi → ⓘ on the network → Wi-Fi Address.

> **MAC randomization.** Modern Android and iOS invent a random MAC per Wi-Fi
> network. That is fine here: the random MAC is stable for as long as the device
> stays on this hotspot, so just read and pin whatever MAC it shows for *this*
> network. If a device is set to rotate its MAC periodically, turn that off for
> this network (Android: the network's Privacy setting → "Use device MAC";
> iOS: turn off "Private Wi-Fi Address" for this network) so the addresses do
> not drift mid-demo.

Confirm isolation before going further: from the laptop, `ping 192.168.43.50`
(the tablet) must work, and you must be certain no device on the hotspot belongs
to anyone else.

## 4. Start the detector (laptop)

Use the gateway IP and MAC you just recorded. Pinning the gateway MAC is the
strongest setting and avoids the "learned the attacker during the learning phase"
problem from the VM run:

```sh
sudo ./target/release/arp-ids -i wlan0 \
     --gateway-ip 192.168.43.1 --gateway-mac <Phone 1 MAC> \
     --learning-seconds 30 --log-file demo-phones.log
```

Let the learning phase finish with normal traffic flowing (browse on the phones).
No HIGH or CRITICAL alert should appear yet.

## 5. Run the attack (laptop, your own hotspot only)

Let the laptop forward packets so the victim's connection keeps working (that is
what makes it a man-in-the-middle and not just a cut-off):

```sh
sudo sysctl -w net.ipv4.ip_forward=1
```

**Option A, arpspoof** (`-r` poisons both directions):

```sh
sudo arpspoof -i wlan0 -t 192.168.43.50 -r 192.168.43.1
```

**Option B, bettercap:**

```sh
sudo bettercap -iface wlan0
# then at the prompt:
set arp.spoof.targets 192.168.43.50
set arp.spoof.fullduplex true
arp.spoof on
```

Let it run for about a minute, then stop it (Ctrl-C for arpspoof; `arp.spoof off`
then `quit` for bettercap) and set `net.ipv4.ip_forward=0` again.

## 6. Observe

On the **victim** tablet, look at its ARP/neighbour table during the attack (an
app such as "Network Analyzer", or Termux `ip neigh`). The entry for
192.168.43.1 now shows the **laptop's** MAC instead of Phone 1's.

On the **detector**, with the gateway MAC pinned, expect, in the terminal and in
`demo-phones.log`:

| Alert | When |
|-------|------|
| `[CRITICAL] R5-PINNED-GATEWAY` | the first forged reply that claims the gateway IP, even during learning |
| `[HIGH] R2-MAC-MANY-IPS` | the laptop's MAC claims the gateway IP + the victim IP + its own = 3 |
| `[MEDIUM] R3-UNSOLICITED-REPLY` | the forged replies nobody asked for |
| `[HIGH] R4-REPLY-RATE` | after more than 5 forged replies in 10 s |
| `[MEDIUM] R6-ETH-ARP-MISMATCH` | if the Ethernet and ARP sender addresses disagree |

Without `--gateway-mac`, you instead get `[CRITICAL] R1-IP-MAC-CHANGE: GATEWAY …`
once the gateway's binding changes — but only if the detector saw the real
binding before the attack, so pin the MAC to be safe.

Evidence for the report: screenshots of the victim's ARP table before/during, the
detector terminal, `demo-phones.log`, and the Ctrl-C summary.

### No alerts? Try this, in order

The detector runs on the same laptop as the attack, so it should see the forged
frames even on Wi-Fi. If nothing fires, work down this list:

1. **Is the attack actually reaching the victim?** On the victim, check its ARP
   table (`ip neigh`, or a network app). If 192.168.43.1 still shows Phone 1's
   real MAC, the forged replies are not getting through — almost always **client
   isolation** on the hotspot. A plain phone hotspot usually has it off; a travel
   router often has it on. Use the phone's own hotspot, or turn isolation off in
   the router. Nothing the detector can do about this; the attack itself is blocked.
2. **Right interface?** `arp-ids` must be on the Wi-Fi interface, not a leftover
   `eth0`. Confirm with `ip link`, and that the banner at start-up says
   `live capture on wlan0` (or your real name, e.g. `wlp2s0`).
3. **Running as root?** Capturing needs `sudo` or the `CAP_NET_RAW` capability, or
   the detector sees no packets at all.
4. **Still in the learning phase?** For the first `--learning-seconds` (30 here),
   R1 is muted. R5 (pinned gateway) still fires during learning, so pin the MAC —
   this is also the fix for "it learned the attacker as the gateway."
5. **IP forwarding on?** Without `sudo sysctl -w net.ipv4.ip_forward=1` the victim
   loses its connection, which can make the attack obvious but short-lived. Turn it
   on so the man-in-the-middle is stable while you show the alerts.
6. **MAC drifting?** If a device rotates its MAC mid-demo, the addresses you pinned
   go stale. Turn off per-network MAC randomization on the gateway phone (section 3).

## 7. Wi-Fi is not the same as the wired VM lab

Two differences are worth a sentence in the report, and one of them belongs on the
slide:

1. **The detector sees less.** In the VM lab the detector sat on the virtual
   switch and saw every frame in both directions. On Wi-Fi it runs on the
   attacking laptop, and a Wi-Fi station normally only receives frames addressed
   to it or broadcast. So the detector mainly sees (a) the forged replies the
   laptop itself transmits, and (b) the broadcast ARP requests from every device
   during learning. That is enough to trigger R2–R6 and the pinned-gateway rule,
   but the detector is largely watching its own attack. A real sensor would need
   the Wi-Fi card in **monitor mode**, or a **mirror/SPAN port** on a wired
   switch, to see the private unicast traffic between two other devices.

2. **Client isolation can block the attack entirely.** Some hotspots and most
   travel routers have "AP isolation / client isolation" on, which stops devices
   from talking to each other at all. If `arpspoof` seems to do nothing and the
   victim's table never changes, isolation is almost certainly on — a plain phone
   hotspot usually has it off. This is a property of the access point, not a bug
   in the detector.

## 8. Clean up

Stop the attack, set `net.ipv4.ip_forward=0`, and on the victim clear the poisoned
entry (reconnect its Wi-Fi, or flush the cache) and confirm 192.168.43.1 is back to
Phone 1's real MAC. Turn the hotspot off when done.
