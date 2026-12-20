//! arp-ids: a small, defensive ARP-spoofing detector (university course prototype).
//!
//! Module layout:
//! - `arp`     : parse raw Ethernet frames into `ArpEvent`s (pure)
//! - `engine`  : detection rules; takes an event + timestamp, returns alerts (pure, no I/O)
//! - `config`  : TOML config file + defaults
//! - `output`  : print alerts to the terminal and append them to a log file
//! - `pcap`    : minimal reader for classic .pcap files (offline replay)
//! - `capture` : live capture with pnet (AF_PACKET), needs root / CAP_NET_RAW
//! - `web`     : optional read-only web dashboard (`--web`)

pub mod arp;
pub mod capture;
pub mod config;
pub mod engine;
pub mod output;
pub mod pcap;
pub mod web;
