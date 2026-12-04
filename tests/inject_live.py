#!/usr/bin/env python3
"""LAB TEST-TRAFFIC GENERATOR for the arp-ids live self-test. Not an attack tool.

    sudo python3 tests/inject_live.py --iface arpids1 --scenario attack --speed 10

Replays the *same pre-built frames* that tests/gen_pcaps.py writes to
attack.pcap / benign.pcap onto a network interface through an AF_PACKET raw
socket, so that a running `arp-ids -i <iface>` can be checked end to end.

- Every MAC and IP address in the frames is fake (see gen_pcaps.py). The script
  cannot target real hosts: there is no option to choose addresses.
- It refuses to send on anything except the loopback interface or the private
  veth pair arpids0/arpids1 created by tests/mk_test_iface.py, so the frames
  never reach a real network.
- Standard library only. Needs root (raw socket).

For the real demonstration against a real ARP cache use the standard tools in
an isolated lab network, as described in docs/LAB_DEMO.md.
"""
import argparse
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_pcaps  # noqa: E402  (the scenarios live there)

TEST_PREFIX = "arpids"


def is_safe_interface(name):
    """Only loopback, or the private veth pair made by mk_test_iface.py."""
    if name == "lo":
        return True
    # Must be a purely virtual device (no hardware) with our test name.
    return name.startswith(TEST_PREFIX) and os.path.isdir(f"/sys/devices/virtual/net/{name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--iface", required=True, help="interface to send on: arpids1 (veth test pair) or lo")
    parser.add_argument("--scenario", choices=sorted(gen_pcaps.SCENARIOS), default="attack")
    parser.add_argument("--speed", type=float, default=10.0,
                        help="time compression factor (10 = ten times faster than the pcap)")
    args = parser.parse_args()

    if not is_safe_interface(args.iface):
        sys.exit(f"refusing to send on '{args.iface}': only 'lo' or the arpids0/arpids1 "
                 "test pair (tests/mk_test_iface.py add) is allowed")

    frames = gen_pcaps.SCENARIOS[args.scenario]()
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((args.iface, 0))

    print(f"[inject] {len(frames)} fake ARP frames ({args.scenario}) on {args.iface}, "
          f"{frames[-1][0] / args.speed:.1f} s at speed x{args.speed:g}", flush=True)
    start = time.monotonic()
    for offset, frame in frames:
        delay = start + offset / args.speed - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        sock.send(frame)
    sock.close()
    print("[inject] done", flush=True)


if __name__ == "__main__":
    main()
