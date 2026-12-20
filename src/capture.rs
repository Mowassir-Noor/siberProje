//! Live capture using pnet's datalink layer (an AF_PACKET socket on Linux).
//! Needs root or the CAP_NET_RAW capability.

use std::io::ErrorKind;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pnet::datalink::{self, Channel, Config};

use crate::arp::parse_frame;
use crate::engine::Engine;
use crate::output::Reporter;
use crate::web::Dashboard;

/// Current time as seconds since the Unix epoch.
pub fn now_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Print all network interfaces (for `--list-interfaces`).
pub fn list_interfaces() {
    println!("{:<12} {:<18} {:<5} ADDRESSES", "NAME", "MAC", "STATE");
    for iface in datalink::interfaces() {
        let mac = iface
            .mac
            .map(|m| m.to_string())
            .unwrap_or_else(|| "-".to_string());
        let state = if iface.is_up() { "up" } else { "down" };
        let ips: Vec<String> = iface.ips.iter().map(|ip| ip.to_string()).collect();
        println!(
            "{:<12} {:<18} {:<5} {}",
            iface.name,
            mac,
            state,
            ips.join(", ")
        );
    }
}

/// Capture on `interface_name` until `keep_running` becomes false (Ctrl-C).
/// If a web dashboard is given, its state is updated as packets arrive.
/// Returns the number of frames seen (all protocols).
pub fn run_live(
    interface_name: &str,
    engine: &mut Engine,
    reporter: &mut Reporter,
    keep_running: &AtomicBool,
    dashboard: Option<&Dashboard>,
) -> Result<u64, String> {
    let interface = datalink::interfaces()
        .into_iter()
        .find(|iface| iface.name == interface_name)
        .ok_or_else(|| format!("interface '{interface_name}' not found (try --list-interfaces)"))?;

    if interface.is_loopback() {
        eprintln!(
            "warning: {interface_name} is a loopback interface: it carries no real ARP traffic and \
             the kernel shows every frame twice, which causes false alerts"
        );
    }

    // The read timeout lets the loop notice Ctrl-C even when the network is quiet.
    let config = Config {
        read_timeout: Some(Duration::from_millis(250)),
        promiscuous: true,
        ..Config::default()
    };
    let mut rx = match datalink::channel(&interface, config) {
        Ok(Channel::Ethernet(_tx, rx)) => rx,
        Ok(_) => return Err("unsupported channel type".to_string()),
        Err(e) => {
            return Err(format!(
                "cannot open capture on {interface_name}: {e} \
                 (run with sudo, or: sudo setcap cap_net_raw+ep <path-to-arp-ids>)"
            ))
        }
    };

    engine.set_start_time(now_seconds());
    let mut frames_seen = 0u64;
    // Last time the dashboard was refreshed without an ARP packet (idle tick).
    let mut last_tick = 0.0f64;

    while keep_running.load(Ordering::SeqCst) {
        match rx.next() {
            Ok(frame) => {
                frames_seen += 1;
                if let Some(event) = parse_frame(frame) {
                    let now = now_seconds();
                    let alerts = engine.process(&event, now);
                    reporter.report_all(&alerts);
                    if let Some(dash) = dashboard {
                        dash.update(engine, frames_seen, now, true, &alerts);
                    }
                }
            }
            // Timeout or interrupted by a signal: just check `keep_running` again.
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(format!("capture error on {interface_name}: {e}")),
        }
        // Keep the dashboard's clock and frame counter moving on a quiet network.
        if let Some(dash) = dashboard {
            let now = now_seconds();
            if now - last_tick >= 0.5 {
                last_tick = now;
                dash.update(engine, frames_seen, now, false, &[]);
            }
        }
    }
    Ok(frames_seen)
}
