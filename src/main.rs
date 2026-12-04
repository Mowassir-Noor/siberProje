//! arp-ids command-line program. See README.md.

use std::io::IsTerminal;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use clap::Parser;

use arp_ids::arp::{parse_frame, Mac};
use arp_ids::capture;
use arp_ids::config::{parse_ip, parse_mac, FileConfig, Settings};
use arp_ids::engine::Engine;
use arp_ids::output::{format_summary, Reporter};
use arp_ids::pcap::PcapReader;

/// Lightweight ARP-spoofing (man-in-the-middle) detector.
///
/// Live mode needs root or CAP_NET_RAW. Command-line flags override the config file.
#[derive(Parser, Debug)]
#[command(version, about)]
struct Cli {
    /// TOML config file (see config.example.toml)
    #[arg(short, long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Network interface to capture on (live mode)
    #[arg(short, long, value_name = "NAME")]
    interface: Option<String>,

    /// Offline mode: replay a classic .pcap file instead of capturing live
    #[arg(long, value_name = "FILE")]
    pcap: Option<PathBuf>,

    /// List network interfaces and exit
    #[arg(long)]
    list_interfaces: bool,

    /// Gateway IP address (a MAC change for it is CRITICAL)
    #[arg(long, value_name = "IP", value_parser = parse_ip)]
    gateway_ip: Option<Ipv4Addr>,

    /// Pin the gateway to this MAC address (needs --gateway-ip)
    #[arg(long, value_name = "MAC", value_parser = parse_mac)]
    gateway_mac: Option<Mac>,

    /// Learning phase length in seconds
    #[arg(long, value_name = "SECS")]
    learning_seconds: Option<f64>,

    /// Rule 2: alert when one MAC claims at least this many IPs
    #[arg(long, value_name = "N")]
    mac_ip_threshold: Option<usize>,

    /// Rule 4: alert when one MAC sends more than this many replies per window
    #[arg(long, value_name = "N")]
    reply_rate_threshold: Option<usize>,

    /// Rule 4: sliding window length in seconds
    #[arg(long, value_name = "SECS")]
    reply_rate_window: Option<f64>,

    /// Do not repeat the same alert within this many seconds (0 = show all)
    #[arg(long, value_name = "SECS")]
    cooldown_seconds: Option<f64>,

    /// Append alerts to this file
    #[arg(long, value_name = "FILE")]
    log_file: Option<String>,

    /// Do not write a log file
    #[arg(long)]
    no_log: bool,

    /// Disable colored output
    #[arg(long)]
    no_color: bool,
}

/// Defaults, then the config file, then the command line.
fn build_settings(cli: &Cli) -> Result<Settings, String> {
    let mut settings = Settings::default();
    if let Some(path) = &cli.config {
        settings.apply_file(FileConfig::load(path)?)?;
    }

    if let Some(v) = &cli.interface {
        settings.interface = Some(v.clone());
    }
    if let Some(v) = &cli.log_file {
        settings.log_file = v.clone();
    }
    if let Some(v) = cli.gateway_ip {
        settings.engine.gateway_ip = Some(v);
    }
    if let Some(v) = cli.gateway_mac {
        settings.engine.gateway_mac = Some(v);
    }
    if let Some(v) = cli.learning_seconds {
        settings.engine.learning_seconds = v;
    }
    if let Some(v) = cli.mac_ip_threshold {
        settings.engine.mac_ip_threshold = v;
    }
    if let Some(v) = cli.reply_rate_threshold {
        settings.engine.reply_rate_threshold = v;
    }
    if let Some(v) = cli.reply_rate_window {
        settings.engine.reply_rate_window_seconds = v;
    }
    if let Some(v) = cli.cooldown_seconds {
        settings.engine.cooldown_seconds = v;
    }

    settings.validate()?;
    Ok(settings)
}

fn print_banner(settings: &Settings, source: &str, log_file: Option<&str>) {
    let e = &settings.engine;
    let gateway = match (e.gateway_ip, e.gateway_mac) {
        (Some(ip), Some(mac)) => format!("{ip} pinned to {mac}"),
        (Some(ip), None) => format!("{ip} (MAC not pinned)"),
        _ => "not configured".to_string(),
    };
    println!(
        "arp-ids {} - ARP spoofing detector",
        env!("CARGO_PKG_VERSION")
    );
    println!("  source:         {source}");
    println!("  gateway:        {gateway}");
    println!("  learning phase: {}s", e.learning_seconds);
    println!(
        "  thresholds:     >= {} IPs per MAC in {}s, > {} replies per MAC in {}s",
        e.mac_ip_threshold,
        e.mac_ip_window_seconds,
        e.reply_rate_threshold,
        e.reply_rate_window_seconds
    );
    println!("  cooldown:       {}s", e.cooldown_seconds);
    println!("  log file:       {}", log_file.unwrap_or("(disabled)"));
    println!();
}

/// Offline mode: feed every packet of a pcap file through the engine,
/// using the timestamps stored in the file. Returns the number of frames read.
fn replay_pcap(path: &Path, engine: &mut Engine, reporter: &mut Reporter) -> Result<u64, String> {
    let mut reader = PcapReader::open(path)?;
    let mut frames_seen = 0u64;
    while let Some(packet) = reader.next_packet()? {
        frames_seen += 1;
        if let Some(event) = parse_frame(&packet.data) {
            let alerts = engine.process(&event, packet.timestamp);
            reporter.report_all(&alerts);
        }
    }
    Ok(frames_seen)
}

fn run(cli: Cli) -> Result<(), String> {
    if cli.list_interfaces {
        capture::list_interfaces();
        return Ok(());
    }

    let settings = build_settings(&cli)?;
    let log_file = if cli.no_log {
        None
    } else {
        Some(settings.log_file.as_str())
    };
    let use_color = !cli.no_color && std::io::stdout().is_terminal();
    let mut reporter = Reporter::new(use_color, log_file)?;
    let mut engine = Engine::new(settings.engine.clone());

    let frames_seen = if let Some(path) = &cli.pcap {
        print_banner(
            &settings,
            &format!("pcap file {}", path.display()),
            log_file,
        );
        replay_pcap(path, &mut engine, &mut reporter)?
    } else {
        let interface = settings.interface.as_deref().ok_or(
            "no interface given: use -i <name>, set 'interface' in the config file, \
             or use --pcap <file> (see --list-interfaces)",
        )?;

        // Ctrl-C (and SIGTERM) only flips a flag; the capture loop then stops cleanly.
        let keep_running = Arc::new(AtomicBool::new(true));
        let flag = keep_running.clone();
        ctrlc::set_handler(move || flag.store(false, Ordering::SeqCst))
            .map_err(|e| format!("cannot install Ctrl-C handler: {e}"))?;

        print_banner(&settings, &format!("live capture on {interface}"), log_file);
        println!("Capturing... press Ctrl-C to stop and print the summary.\n");
        capture::run_live(interface, &mut engine, &mut reporter, &keep_running)?
    };

    print!("{}", format_summary(&engine, frames_seen));
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}
