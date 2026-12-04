//! Parsing of Ethernet + ARP frames. No I/O here.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_VLAN: u16 = 0x8100;

/// A 6-byte Ethernet (MAC) address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

impl FromStr for Mac {
    type Err = String;

    /// Accepts "aa:bb:cc:dd:ee:ff" or "aa-bb-cc-dd-ee-ff".
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s.trim().split([':', '-']).collect();
        if parts.len() != 6 {
            return Err(format!("invalid MAC address '{s}'"));
        }
        let mut bytes = [0u8; 6];
        for (i, part) in parts.iter().enumerate() {
            bytes[i] =
                u8::from_str_radix(part, 16).map_err(|_| format!("invalid MAC address '{s}'"))?;
        }
        Ok(Mac(bytes))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArpOp {
    Request,
    Reply,
}

/// Everything the detection engine needs to know about one ARP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpEvent {
    pub op: ArpOp,
    /// Source MAC in the Ethernet header.
    pub eth_src: Mac,
    /// Destination MAC in the Ethernet header.
    pub eth_dst: Mac,
    /// "Sender hardware address" inside the ARP payload.
    pub sender_mac: Mac,
    /// "Sender protocol address" inside the ARP payload.
    pub sender_ip: Ipv4Addr,
    pub target_mac: Mac,
    pub target_ip: Ipv4Addr,
}

impl ArpEvent {
    /// Gratuitous ARP: a host announces its own address (sender IP == target IP).
    pub fn is_gratuitous(&self) -> bool {
        self.sender_ip == self.target_ip && !self.sender_ip.is_unspecified()
    }
}

fn mac_at(data: &[u8], offset: usize) -> Mac {
    let mut m = [0u8; 6];
    m.copy_from_slice(&data[offset..offset + 6]);
    Mac(m)
}

fn ip_at(data: &[u8], offset: usize) -> Ipv4Addr {
    Ipv4Addr::new(
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    )
}

/// Parse a raw Ethernet frame. Returns `None` if it is not an
/// IPv4-over-Ethernet ARP request/reply (or if it is truncated).
pub fn parse_frame(frame: &[u8]) -> Option<ArpEvent> {
    if frame.len() < 14 {
        return None;
    }
    let eth_dst = mac_at(frame, 0);
    let eth_src = mac_at(frame, 6);
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut payload_start = 14;

    // Skip one 802.1Q VLAN tag if present.
    if ethertype == ETHERTYPE_VLAN {
        if frame.len() < 18 {
            return None;
        }
        ethertype = u16::from_be_bytes([frame[16], frame[17]]);
        payload_start = 18;
    }
    if ethertype != ETHERTYPE_ARP {
        return None;
    }

    // ARP payload for Ethernet/IPv4 is 28 bytes.
    let arp = frame.get(payload_start..payload_start + 28)?;
    let hardware_type = u16::from_be_bytes([arp[0], arp[1]]);
    let protocol_type = u16::from_be_bytes([arp[2], arp[3]]);
    let (hlen, plen) = (arp[4], arp[5]);
    if hardware_type != 1 || protocol_type != 0x0800 || hlen != 6 || plen != 4 {
        return None;
    }
    let op = match u16::from_be_bytes([arp[6], arp[7]]) {
        1 => ArpOp::Request,
        2 => ArpOp::Reply,
        _ => return None,
    };

    Some(ArpEvent {
        op,
        eth_src,
        eth_dst,
        sender_mac: mac_at(arp, 8),
        sender_ip: ip_at(arp, 14),
        target_mac: mac_at(arp, 18),
        target_ip: ip_at(arp, 24),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_reply() -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0x08, 0x00, 0x27, 0, 0, 0x65]); // eth dst
        f.extend_from_slice(&[0x52, 0x54, 0x00, 0, 0, 0x01]); // eth src
        f.extend_from_slice(&[0x08, 0x06]); // ARP
        f.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]); // eth/ipv4, reply
        f.extend_from_slice(&[0x52, 0x54, 0x00, 0, 0, 0x01]); // sender mac
        f.extend_from_slice(&[192, 168, 56, 1]); // sender ip
        f.extend_from_slice(&[0x08, 0x00, 0x27, 0, 0, 0x65]); // target mac
        f.extend_from_slice(&[192, 168, 56, 101]); // target ip
        f
    }

    #[test]
    fn parses_arp_reply() {
        let ev = parse_frame(&sample_reply()).expect("should parse");
        assert_eq!(ev.op, ArpOp::Reply);
        assert_eq!(ev.sender_ip, Ipv4Addr::new(192, 168, 56, 1));
        assert_eq!(ev.target_ip, Ipv4Addr::new(192, 168, 56, 101));
        assert_eq!(ev.sender_mac.to_string(), "52:54:00:00:00:01");
        assert_eq!(ev.eth_src, ev.sender_mac);
    }

    #[test]
    fn parses_vlan_tagged_arp() {
        let plain = sample_reply();
        let mut tagged = plain[..12].to_vec();
        tagged.extend_from_slice(&[0x81, 0x00, 0x00, 0x0a]); // VLAN 10
        tagged.extend_from_slice(&plain[12..]);
        assert_eq!(parse_frame(&tagged), parse_frame(&plain));
    }

    #[test]
    fn rejects_non_arp_and_truncated() {
        let mut ipv4 = sample_reply();
        ipv4[12] = 0x08;
        ipv4[13] = 0x00;
        assert!(parse_frame(&ipv4).is_none());
        assert!(parse_frame(&sample_reply()[..30]).is_none());
        assert!(parse_frame(&[]).is_none());
    }

    #[test]
    fn mac_parse_and_display_round_trip() {
        let mac: Mac = "08:00:27:AB:cd:01".parse().unwrap();
        assert_eq!(mac.to_string(), "08:00:27:ab:cd:01");
        assert!("08:00:27".parse::<Mac>().is_err());
        assert!("zz:00:27:ab:cd:01".parse::<Mac>().is_err());
    }
}
