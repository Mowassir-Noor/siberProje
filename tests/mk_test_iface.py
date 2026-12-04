#!/usr/bin/env python3
"""Create or delete a private veth pair for the arp-ids live self-test.

    sudo python3 tests/mk_test_iface.py add     # creates arpids0 <-> arpids1, both up
    sudo python3 tests/mk_test_iface.py del

A veth pair is a virtual cable with two ends that exist only inside this
machine: a frame sent on arpids1 is received on arpids0 and goes nowhere else.
The IDS listens on arpids0 and tests/inject_live.py sends on arpids1, so no
real network ever sees the test traffic.

Standard library only (talks rtnetlink directly), for machines without the
`ip` command. Where `ip` exists this is the same as:
    ip link add arpids0 type veth peer name arpids1
    ip link set arpids0 up && ip link set arpids1 up
"""
import fcntl
import socket
import struct
import sys

RTM_NEWLINK, RTM_DELLINK = 16, 17
NLM_F_REQUEST, NLM_F_ACK, NLM_F_EXCL, NLM_F_CREATE = 0x1, 0x4, 0x200, 0x400
IFLA_IFNAME, IFLA_LINKINFO, IFLA_INFO_KIND, IFLA_INFO_DATA, VETH_INFO_PEER = 3, 18, 1, 2, 1
IFINFOMSG = struct.pack("BxHiII", socket.AF_UNSPEC, 0, 0, 0, 0)
NAMES = ("arpids0", "arpids1")
NLMSG_ERROR = 2
SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1


def attribute(kind, payload):
    length = 4 + len(payload)
    return struct.pack("HH", length, kind) + payload + b"\0" * (-length % 4)


def netlink_request(msg_type, flags, attributes):
    body = IFINFOMSG + attributes
    header = struct.pack("IHHII", 16 + len(body), msg_type, flags | NLM_F_REQUEST | NLM_F_ACK, 1, 0)
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as nl:
        nl.bind((0, 0))
        nl.send(header + body)
        answer = nl.recv(4096)
    msg_len, answer_type = struct.unpack_from("IH", answer)
    if answer_type == NLMSG_ERROR:
        errno = -struct.unpack_from("i", answer, 16)[0]
        if errno:
            raise OSError(errno, "netlink request failed")


def set_up(name):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        request = struct.pack("16sH14x", name.encode(), 0)
        flags = struct.unpack("16sH14x", fcntl.ioctl(s, SIOCGIFFLAGS, request))[1]
        fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sH14x", name.encode(), flags | IFF_UP))


def name_attribute(name):
    return attribute(IFLA_IFNAME, name.encode() + b"\0")


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("add", "del"):
        sys.exit(__doc__)
    if sys.argv[1] == "add":
        peer = attribute(VETH_INFO_PEER, IFINFOMSG + name_attribute(NAMES[1]))
        link_info = attribute(IFLA_LINKINFO,
                              attribute(IFLA_INFO_KIND, b"veth") + attribute(IFLA_INFO_DATA, peer))
        netlink_request(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, name_attribute(NAMES[0]) + link_info)
        for name in NAMES:
            set_up(name)
        print(f"created veth pair {NAMES[0]} <-> {NAMES[1]} (both up)")
    else:
        netlink_request(RTM_DELLINK, 0, name_attribute(NAMES[0]))  # the peer goes with it
        print(f"deleted veth pair {NAMES[0]} <-> {NAMES[1]}")


if __name__ == "__main__":
    main()
