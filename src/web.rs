//! Optional web dashboard (`--web 127.0.0.1:8080`).
//!
//! The capture loop pushes the engine's state into a shared [`Dashboard`]
//! after every ARP packet; a tiny HTTP server (standard library only, one
//! thread per connection) serves a single HTML page and a JSON snapshot at
//! `/api/state`, which the page polls once per second.
//!
//! The dashboard is read-only and has no login, so it binds to localhost by
//! default. It never changes what the IDS detects: it only displays it.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde::Serialize;

use crate::engine::{Alert, Engine, Severity};
use crate::output::format_timestamp;

const PAGE: &str = include_str!("dashboard.html");
/// Alerts kept for the feed (the log file keeps all of them).
const MAX_ALERTS: usize = 300;
/// Length of the activity timeline in seconds.
const TIMELINE_SECONDS: i64 = 120;

/// Static facts shown in the dashboard header.
#[derive(Debug, Clone, Serialize)]
pub struct RunInfo {
    pub version: &'static str,
    pub source: String,
    pub gateway_ip: Option<String>,
    pub gateway_mac: Option<String>,
    pub learning_seconds: f64,
    pub cooldown_seconds: f64,
}

#[derive(Debug, Clone, Serialize)]
struct AlertRow {
    id: u64,
    time: f64,
    time_text: String,
    severity: &'static str,
    rule: &'static str,
    message: String,
}

#[derive(Debug, Clone, Serialize)]
struct TableRow {
    ip: String,
    mac: String,
    first_seen: f64,
    last_seen: f64,
    pinned: bool,
    gateway: bool,
}

#[derive(Debug, Clone, Copy, Serialize)]
struct Second {
    /// Whole seconds since the epoch.
    t: i64,
    arp: u32,
    alerts: u32,
    /// Highest severity raised in this second ("" if none).
    worst: &'static str,
}

#[derive(Debug, Clone, Copy, Serialize)]
struct Count {
    name: &'static str,
    count: u64,
}

#[derive(Debug, Clone, Serialize)]
struct Snapshot {
    info: RunInfo,
    /// Time of the latest packet (live: wall clock; replay: packet time).
    now: f64,
    learning_ends_at: Option<f64>,
    /// True once a pcap replay has reached the end of the file.
    finished: bool,
    frames_seen: u64,
    arp_packets: u64,
    requests: u64,
    replies: u64,
    suppressed: u64,
    alerts_total: u64,
    by_severity: Vec<Count>,
    by_rule: Vec<Count>,
    table: Vec<TableRow>,
    /// Newest first.
    alerts: Vec<AlertRow>,
    timeline: Vec<Second>,
}

struct State {
    snap: Snapshot,
    alerts: VecDeque<AlertRow>,
    timeline: VecDeque<Second>,
    next_id: u64,
}

/// Shared between the capture loop (writer) and the HTTP threads (readers).
pub struct Dashboard {
    state: Mutex<State>,
}

impl Dashboard {
    pub fn new(info: RunInfo) -> Arc<Dashboard> {
        let snap = Snapshot {
            info,
            now: 0.0,
            learning_ends_at: None,
            finished: false,
            frames_seen: 0,
            arp_packets: 0,
            requests: 0,
            replies: 0,
            suppressed: 0,
            alerts_total: 0,
            by_severity: Vec::new(),
            by_rule: Vec::new(),
            table: Vec::new(),
            alerts: Vec::new(),
            timeline: Vec::new(),
        };
        Arc::new(Dashboard {
            state: Mutex::new(State {
                snap,
                alerts: VecDeque::new(),
                timeline: VecDeque::new(),
                next_id: 1,
            }),
        })
    }

    /// Copy the engine's current state in. `arp_packet` says whether the frame
    /// that triggered this update was an ARP packet (for the timeline); call it
    /// with `false` on idle ticks so the clock and frame counter keep moving.
    pub fn update(
        &self,
        engine: &Engine,
        frames_seen: u64,
        now: f64,
        arp_packet: bool,
        new_alerts: &[Alert],
    ) {
        let mut st = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        for alert in new_alerts {
            let id = st.next_id;
            st.next_id += 1;
            st.alerts.push_front(AlertRow {
                id,
                time: alert.timestamp,
                time_text: format_timestamp(alert.timestamp),
                severity: alert.severity.as_str(),
                rule: alert.rule.as_str(),
                message: alert.message.clone(),
            });
        }
        st.alerts.truncate(MAX_ALERTS);

        // Timeline: one bucket per second, the last TIMELINE_SECONDS only.
        let sec = now.floor() as i64;
        let need_new = st.timeline.back().is_none_or(|b| b.t < sec);
        if need_new {
            st.timeline.push_back(Second {
                t: sec,
                arp: 0,
                alerts: 0,
                worst: "",
            });
        }
        if let Some(bucket) = st.timeline.back_mut() {
            if bucket.t == sec {
                if arp_packet {
                    bucket.arp += 1;
                }
                for alert in new_alerts {
                    bucket.alerts += 1;
                    if severity_rank(alert.severity.as_str()) > severity_rank(bucket.worst) {
                        bucket.worst = alert.severity.as_str();
                    }
                }
            }
        }
        while st
            .timeline
            .front()
            .is_some_and(|b| b.t <= sec - TIMELINE_SECONDS)
        {
            st.timeline.pop_front();
        }

        let stats = engine.stats();
        let gateway = engine.config().gateway_ip;
        let table = engine
            .table()
            .iter()
            .map(|(ip, e)| TableRow {
                ip: ip.to_string(),
                mac: e.mac.to_string(),
                first_seen: e.first_seen,
                last_seen: e.last_seen,
                pinned: e.pinned,
                gateway: gateway == Some(*ip),
            })
            .collect();

        let alerts: Vec<AlertRow> = st.alerts.iter().cloned().collect();
        let timeline: Vec<Second> = st.timeline.iter().copied().collect();
        let snap = &mut st.snap;
        snap.now = now;
        snap.learning_ends_at = engine.learning_ends_at();
        snap.frames_seen = frames_seen;
        snap.arp_packets = stats.arp_packets;
        snap.requests = stats.requests;
        snap.replies = stats.replies;
        snap.suppressed = stats.suppressed_alerts;
        snap.alerts_total = stats.alerts_by_severity.values().sum();
        snap.by_severity = Severity::ALL
            .iter()
            .rev()
            .map(|s| Count {
                name: s.as_str(),
                count: stats.alerts_by_severity.get(s).copied().unwrap_or(0),
            })
            .collect();
        snap.by_rule = stats
            .alerts_by_rule
            .iter()
            .map(|(r, c)| Count {
                name: r.as_str(),
                count: *c,
            })
            .collect();
        snap.table = table;
        snap.alerts = alerts;
        snap.timeline = timeline;
    }

    /// Mark a pcap replay as finished.
    pub fn set_finished(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.snap.finished = true;
        }
    }

    fn json(&self) -> String {
        let st = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        serde_json::to_string(&st.snap).unwrap_or_else(|_| "{}".to_string())
    }
}

fn severity_rank(name: &str) -> u8 {
    match name {
        "INFO" => 1,
        "LOW" => 2,
        "MEDIUM" => 3,
        "HIGH" => 4,
        "CRITICAL" => 5,
        _ => 0,
    }
}

/// Parse `--web` values: "8080" means 127.0.0.1:8080, otherwise "ADDR:PORT".
pub fn parse_web_addr(text: &str) -> Result<SocketAddr, String> {
    let text = text.trim();
    if let Ok(port) = text.parse::<u16>() {
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    text.parse()
        .map_err(|_| format!("invalid --web address '{text}' (use e.g. 8080 or 127.0.0.1:8080)"))
}

/// Bind the HTTP server and serve in a background thread. Returns the bound
/// address (useful when port 0 was requested).
pub fn serve(addr: SocketAddr, dashboard: Arc<Dashboard>) -> Result<SocketAddr, String> {
    let listener = TcpListener::bind(addr)
        .map_err(|e| format!("cannot start web dashboard on {addr}: {e}"))?;
    let bound = listener.local_addr().map_err(|e| e.to_string())?;
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let dash = dashboard.clone();
            thread::spawn(move || {
                let _ = handle(stream, &dash);
            });
        }
    });
    Ok(bound)
}

fn handle(mut stream: TcpStream, dash: &Dashboard) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;

    // Read only the request head; this server ignores request bodies.
    let mut buf = [0u8; 4096];
    let mut len = 0;
    while len < buf.len() {
        let n = stream.read(&mut buf[len..])?;
        if n == 0 {
            break;
        }
        len += n;
        if buf[..len].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf[..len]);
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("").split('?').next().unwrap_or("");

    let (status, ctype, body) = match (method, path) {
        ("GET" | "HEAD", "/" | "/index.html") => {
            ("200 OK", "text/html; charset=utf-8", PAGE.to_string())
        }
        ("GET" | "HEAD", "/api/state") => ("200 OK", "application/json", dash.json()),
        ("GET" | "HEAD", _) => (
            "404 Not Found",
            "text/plain; charset=utf-8",
            "not found\n".to_string(),
        ),
        _ => (
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            "method not allowed\n".to_string(),
        ),
    };
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; \
         style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    if method != "HEAD" {
        stream.write_all(body.as_bytes())?;
    }
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arp::{ArpEvent, ArpOp, Mac};
    use crate::engine::EngineConfig;
    use std::net::Ipv4Addr;

    fn info() -> RunInfo {
        RunInfo {
            version: "test",
            source: "unit test".into(),
            gateway_ip: Some("10.0.0.1".into()),
            gateway_mac: None,
            learning_seconds: 0.0,
            cooldown_seconds: 30.0,
        }
    }

    fn reply(ip: [u8; 4], mac: u8, now: f64, engine: &mut Engine) -> Vec<Alert> {
        let m = Mac([2, 0, 0, 0, 0, mac]);
        let ev = ArpEvent {
            op: ArpOp::Reply,
            eth_src: m,
            eth_dst: Mac([2, 0, 0, 0, 0, 0xaa]),
            sender_mac: m,
            sender_ip: Ipv4Addr::from(ip),
            target_mac: Mac([2, 0, 0, 0, 0, 0xaa]),
            target_ip: Ipv4Addr::new(10, 0, 0, 50),
        };
        engine.process(&ev, now)
    }

    #[test]
    fn web_addr_accepts_port_or_socket_address() {
        assert_eq!(
            parse_web_addr("8080").unwrap(),
            "127.0.0.1:8080".parse().unwrap()
        );
        assert_eq!(
            parse_web_addr("0.0.0.0:9000").unwrap(),
            "0.0.0.0:9000".parse().unwrap()
        );
        assert!(parse_web_addr("not-an-address").is_err());
    }

    #[test]
    fn snapshot_reflects_engine_and_alerts() {
        let cfg = EngineConfig {
            gateway_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            learning_seconds: 0.0,
            ..EngineConfig::default()
        };
        let mut engine = Engine::new(cfg);
        let dash = Dashboard::new(info());
        let a = reply([10, 0, 0, 1], 1, 1000.0, &mut engine);
        dash.update(&engine, 1, 1000.0, true, &a);
        let b = reply([10, 0, 0, 1], 0x66, 1001.5, &mut engine); // gateway takeover
        dash.update(&engine, 2, 1001.5, true, &b);

        let v: serde_json::Value = serde_json::from_str(&dash.json()).unwrap();
        assert_eq!(v["arp_packets"], 2);
        assert_eq!(v["table"][0]["ip"], "10.0.0.1");
        assert_eq!(v["table"][0]["gateway"], true);
        assert_eq!(v["table"][0]["mac"], "02:00:00:00:00:66");
        let alerts = v["alerts"].as_array().unwrap();
        assert!(alerts
            .iter()
            .any(|a| a["severity"] == "CRITICAL" && a["rule"] == "R1-IP-MAC-CHANGE"));
        // newest first, ids increase
        assert!(alerts[0]["id"].as_u64() >= alerts[alerts.len() - 1]["id"].as_u64());
        let tl = v["timeline"].as_array().unwrap();
        assert_eq!(tl.len(), 2);
        assert_eq!(tl[1]["worst"], "CRITICAL");
    }

    #[test]
    fn server_serves_page_and_json() {
        let dash = Dashboard::new(info());
        let addr = serve("127.0.0.1:0".parse().unwrap(), dash).unwrap();
        let get = |path: &str| {
            let mut s = TcpStream::connect(addr).unwrap();
            write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };
        let page = get("/");
        assert!(page.starts_with("HTTP/1.1 200"), "{page}");
        assert!(page.contains("arp-ids"));
        let api = get("/api/state");
        assert!(
            api.contains("application/json") && api.contains("\"frames_seen\":0"),
            "{api}"
        );
        assert!(get("/nope").starts_with("HTTP/1.1 404"));
    }
}
