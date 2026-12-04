#!/usr/bin/env python3
"""Generate the two test captures for arp-ids (Python standard library only).

    python3 tests/gen_pcaps.py [output_dir]      (default: tests/data)

Writes:
  benign.pcap  normal ARP traffic among a few hosts, nothing malicious
  attack.pcap  normal traffic, then an "attacker" MAC poisons the victim about
               the gateway and the gateway about the victim with repeated
               unsolicited replies (the pattern produced by arpspoof -r)

All MAC and IP addresses are made up. The files are only *descriptions* of
traffic for offline replay (arp-ids --pcap); nothing is sent on any network.
The same frame lists are reused by tests/inject_live.py for the lab self-test.
"""
import os
import socket
import struct
import sys

# ---- the fake lab network -------------------------------------------------
GATEWAY = ("192.168.56.1", "52:54:00:aa:00:01")
VICTIM = ("192.168.56.101", "08:00:27:aa:00:65")
HOST_B = ("192.168.56.102", "08:00:27:aa:00:66")
HOST_C = ("192.168.56.103", "08:00:27:aa:00:67")
NEW_HOST = ("192.168.56.104", "08:00:27:aa:00:68")
ATTACKER = ("192.168.56.66", "08:00:27:de:ad:66")

BROADCAST = "ff:ff:ff:ff:ff:ff"
ZERO_MAC = "00:00:00:00:00:00"

# Timestamp of the first packet (2026-01-01 10:00:00 UTC), fixed so the
# generated files are byte-for-byte reproducible.
BASE_TIME = 1767261600

REQUEST, REPLY = 1, 2


def mac_bytes(mac):
    return bytes(int(part, 16) for part in mac.split(":"))


def arp_frame(op, eth_src, eth_dst, sender_mac, sender_ip, target_mac, target_ip):
    """Build one Ethernet frame carrying an ARP packet (42 bytes)."""
    ethernet = mac_bytes(eth_dst) + mac_bytes(eth_src) + struct.pack("!H", 0x0806)
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op)  # Ethernet, IPv4, sizes, opcode
    arp += mac_bytes(sender_mac) + socket.inet_aton(sender_ip)
    arp += mac_bytes(target_mac) + socket.inet_aton(target_ip)
    return ethernet + arp


def request(asker, target_ip):
    """Broadcast: who has target_ip? tell asker."""
    return arp_frame(REQUEST, asker[1], BROADCAST, asker[1], asker[0], ZERO_MAC, target_ip)


def reply(answerer, asker):
    """Unicast, truthful: answerer's IP is at answerer's MAC."""
    return arp_frame(REPLY, answerer[1], asker[1], answerer[1], answerer[0], asker[1], asker[0])


def exchange(t, asker, answerer):
    """A normal request at time t and its reply 1 ms later."""
    return [(t, request(asker, answerer[0])), (t + 0.001, reply(answerer, asker))]


def normal_traffic(hosts, start, end, step):
    """Each host refreshes its gateway entry (and the gateway theirs) now and then."""
    frames = []
    t = start
    i = 0
    while t < end:
        host = hosts[i % len(hosts)]
        frames += exchange(t, host, GATEWAY)
        frames += exchange(t + 2.0, GATEWAY, host)
        other = hosts[(i + 1) % len(hosts)]
        frames += exchange(t + 4.0, host, other)
        t += step
        i += 1
    return frames


def scenario_benign():
    """About 3 minutes of ordinary LAN life. Returns [(seconds_offset, frame)]."""
    hosts = [VICTIM, HOST_B, HOST_C]
    frames = normal_traffic(hosts, 0.0, 180.0, 9.0)

    # t=100: a new machine boots (like after DHCP): one ARP probe with sender
    # IP 0.0.0.0, then a gratuitous ARP announcing itself, then it finds the gateway.
    frames.append((100.0, arp_frame(REQUEST, NEW_HOST[1], BROADCAST,
                                    NEW_HOST[1], "0.0.0.0", ZERO_MAC, NEW_HOST[0])))
    frames.append((101.0, arp_frame(REQUEST, NEW_HOST[1], BROADCAST,
                                    NEW_HOST[1], NEW_HOST[0], ZERO_MAC, NEW_HOST[0])))
    frames += exchange(102.0, NEW_HOST, GATEWAY)
    return sorted(frames, key=lambda item: item[0])


def scenario_attack():
    """Normal traffic, then 30 s of bidirectional ARP poisoning, then 'restore'."""
    hosts = [VICTIM, HOST_B, ATTACKER]  # the attacker box behaves normally at first
    frames = normal_traffic(hosts, 0.0, 88.0, 9.0)

    # t=90: like arpspoof, the attacker first looks up the real MACs of its targets.
    frames += exchange(90.0, ATTACKER, VICTIM)
    frames += exchange(90.5, ATTACKER, GATEWAY)

    # t=92..121: one forged reply per second in each direction, nobody asked.
    for i in range(30):
        t = 92.0 + i
        # to the victim: "the gateway's IP is at <attacker MAC>"
        frames.append((t, arp_frame(REPLY, ATTACKER[1], VICTIM[1],
                                    ATTACKER[1], GATEWAY[0], VICTIM[1], VICTIM[0])))
        # to the gateway: "the victim's IP is at <attacker MAC>"
        frames.append((t + 0.01, arp_frame(REPLY, ATTACKER[1], GATEWAY[1],
                                           ATTACKER[1], VICTIM[0], GATEWAY[1], GATEWAY[0])))

    # t=100.5: meanwhile the victim re-asks for the gateway and the real gateway answers.
    frames += exchange(100.5, VICTIM, GATEWAY)

    # t=122..126: the tool stops and "re-ARPs" its targets with the true MACs,
    # but the frames still leave from the attacker's own network card.
    for i in range(5):
        t = 122.0 + i
        frames.append((t, arp_frame(REPLY, ATTACKER[1], VICTIM[1],
                                    GATEWAY[1], GATEWAY[0], VICTIM[1], VICTIM[0])))
        frames.append((t + 0.01, arp_frame(REPLY, ATTACKER[1], GATEWAY[1],
                                           VICTIM[1], VICTIM[0], GATEWAY[1], GATEWAY[0])))

    # Life goes on.
    frames += normal_traffic([VICTIM, HOST_B], 130.0, 150.0, 9.0)
    return sorted(frames, key=lambda item: item[0])


SCENARIOS = {"benign": scenario_benign, "attack": scenario_attack}


def write_pcap(path, frames):
    """Write a classic little-endian, microsecond-resolution pcap file."""
    with open(path, "wb") as out:
        # magic, version 2.4, timezone 0, sigfigs 0, snaplen 65535, linktype 1 (Ethernet)
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for offset, frame in frames:
            micros = round(offset * 1_000_000)
            seconds = BASE_TIME + micros // 1_000_000
            out.write(struct.pack("<IIII", seconds, micros % 1_000_000, len(frame), len(frame)))
            out.write(frame)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "data")
    os.makedirs(out_dir, exist_ok=True)
    for name, build in SCENARIOS.items():
        frames = build()
        path = os.path.join(out_dir, name + ".pcap")
        write_pcap(path, frames)
        print(f"wrote {path}: {len(frames)} frames, {frames[-1][0]:.1f} s")


if __name__ == "__main__":
    main()
