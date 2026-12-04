//! A minimal reader for classic libpcap (.pcap) files.
//!
//! Supports both byte orders, microsecond and nanosecond timestamps, and
//! only Ethernet captures (link type 1). pcapng files are NOT supported
//! (convert with: `editcap -F pcap in.pcapng out.pcap`).

use std::fs::File;
use std::io::{BufReader, ErrorKind, Read};
use std::path::Path;

const LINKTYPE_ETHERNET: u32 = 1;
/// Refuse absurd record sizes instead of trying to allocate them.
const MAX_PACKET_BYTES: u32 = 262_144;

pub struct PcapPacket {
    /// Capture time in seconds since the Unix epoch.
    pub timestamp: f64,
    /// The captured bytes, starting at the Ethernet header.
    pub data: Vec<u8>,
}

pub struct PcapReader<R: Read> {
    input: R,
    big_endian: bool,
    /// How many timestamp "fraction" units make one second (1e6 or 1e9).
    fraction_per_second: f64,
}

impl PcapReader<BufReader<File>> {
    pub fn open(path: &Path) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        PcapReader::new(BufReader::new(file)).map_err(|e| format!("{}: {e}", path.display()))
    }
}

impl<R: Read> PcapReader<R> {
    /// Read and check the 24-byte global header.
    pub fn new(mut input: R) -> Result<Self, String> {
        let mut header = [0u8; 24];
        input
            .read_exact(&mut header)
            .map_err(|_| "file too short to be a pcap file".to_string())?;

        let magic = [header[0], header[1], header[2], header[3]];
        let (big_endian, fraction_per_second) = match magic {
            [0xd4, 0xc3, 0xb2, 0xa1] => (false, 1e6),
            [0xa1, 0xb2, 0xc3, 0xd4] => (true, 1e6),
            [0x4d, 0x3c, 0xb2, 0xa1] => (false, 1e9),
            [0xa1, 0xb2, 0x3c, 0x4d] => (true, 1e9),
            [0x0a, 0x0d, 0x0d, 0x0a] => {
                return Err("this is a pcapng file; only classic .pcap is supported".to_string())
            }
            _ => return Err("not a pcap file (bad magic number)".to_string()),
        };

        let reader = PcapReader {
            input,
            big_endian,
            fraction_per_second,
        };
        let link_type = reader.u32_at(&header, 20);
        if link_type != LINKTYPE_ETHERNET {
            return Err(format!(
                "unsupported link type {link_type} (only Ethernet = 1)"
            ));
        }
        Ok(reader)
    }

    fn u32_at(&self, bytes: &[u8], offset: usize) -> u32 {
        let b = [
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ];
        if self.big_endian {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    }

    /// Read the next packet. `Ok(None)` means clean end of file.
    pub fn next_packet(&mut self) -> Result<Option<PcapPacket>, String> {
        // 16-byte record header: ts_sec, ts_frac, captured length, original length.
        let mut header = [0u8; 16];
        match self.input.read_exact(&mut header) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(format!("read error: {e}")),
        }
        let seconds = self.u32_at(&header, 0);
        let fraction = self.u32_at(&header, 4);
        let captured_len = self.u32_at(&header, 8);
        if captured_len > MAX_PACKET_BYTES {
            return Err(format!("corrupt pcap record (length {captured_len})"));
        }

        let mut data = vec![0u8; captured_len as usize];
        self.input
            .read_exact(&mut data)
            .map_err(|_| "truncated pcap file (packet cut off)".to_string())?;

        let timestamp = seconds as f64 + fraction as f64 / self.fraction_per_second;
        Ok(Some(PcapPacket { timestamp, data }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn global_header(magic: [u8; 4], link_type: u32, big_endian: bool) -> Vec<u8> {
        let mut h = magic.to_vec();
        h.extend_from_slice(&[0u8; 16]); // version, zone, sigfigs, snaplen: not used by us
        if big_endian {
            h.extend_from_slice(&link_type.to_be_bytes());
        } else {
            h.extend_from_slice(&link_type.to_le_bytes());
        }
        h
    }

    #[test]
    fn reads_little_endian_microsecond_file() {
        let mut bytes = global_header([0xd4, 0xc3, 0xb2, 0xa1], 1, false);
        for (sec, usec, payload) in [(10u32, 500_000u32, &b"abc"[..]), (11, 0, &b"hello"[..])] {
            bytes.extend_from_slice(&sec.to_le_bytes());
            bytes.extend_from_slice(&usec.to_le_bytes());
            bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            bytes.extend_from_slice(payload);
        }
        let mut reader = PcapReader::new(&bytes[..]).unwrap();
        let first = reader.next_packet().unwrap().unwrap();
        assert_eq!(first.timestamp, 10.5);
        assert_eq!(first.data, b"abc");
        let second = reader.next_packet().unwrap().unwrap();
        assert_eq!(second.data, b"hello");
        assert!(reader.next_packet().unwrap().is_none());
    }

    #[test]
    fn reads_big_endian_nanosecond_file() {
        let mut bytes = global_header([0xa1, 0xb2, 0x3c, 0x4d], 1, true);
        bytes.extend_from_slice(&7u32.to_be_bytes());
        bytes.extend_from_slice(&250_000_000u32.to_be_bytes());
        bytes.extend_from_slice(&2u32.to_be_bytes());
        bytes.extend_from_slice(&2u32.to_be_bytes());
        bytes.extend_from_slice(b"xy");
        let mut reader = PcapReader::new(&bytes[..]).unwrap();
        let packet = reader.next_packet().unwrap().unwrap();
        assert_eq!(packet.timestamp, 7.25);
        assert_eq!(packet.data, b"xy");
    }

    #[test]
    fn rejects_bad_files() {
        assert!(PcapReader::new(&b"short"[..]).is_err());
        assert!(PcapReader::new(&[0u8; 24][..]).is_err());
        let pcapng = global_header([0x0a, 0x0d, 0x0d, 0x0a], 1, false);
        assert!(PcapReader::new(&pcapng[..]).is_err());
        let wifi = global_header([0xd4, 0xc3, 0xb2, 0xa1], 105, false);
        assert!(PcapReader::new(&wifi[..]).is_err());

        // Record claims 10 bytes but only 2 follow.
        let mut truncated = global_header([0xd4, 0xc3, 0xb2, 0xa1], 1, false);
        truncated.extend_from_slice(&[0u8; 8]);
        truncated.extend_from_slice(&10u32.to_le_bytes());
        truncated.extend_from_slice(&10u32.to_le_bytes());
        truncated.extend_from_slice(b"xy");
        let mut reader = PcapReader::new(&truncated[..]).unwrap();
        assert!(reader.next_packet().is_err());
    }
}
