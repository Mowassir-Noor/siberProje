//! Showing alerts: colored on the terminal, plain text appended to a log file.

use std::fs::{File, OpenOptions};
use std::io::Write;

use chrono::{DateTime, Local};

use crate::engine::{Alert, Engine, Severity};

/// Format seconds-since-epoch as local time, e.g. "2026-03-01 14:05:09.123 +0100".
pub fn format_timestamp(timestamp: f64) -> String {
    let secs = timestamp.floor();
    let nanos = ((timestamp - secs) * 1e9) as u32;
    match DateTime::from_timestamp(secs as i64, nanos.min(999_999_999)) {
        Some(utc) => utc
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M:%S%.3f %z")
            .to_string(),
        None => format!("{timestamp:.3}"),
    }
}

/// One alert as a single line of plain text (this is what goes into the log file).
pub fn format_alert(alert: &Alert) -> String {
    format!(
        "[{}] [{}] {}: {}",
        format_timestamp(alert.timestamp),
        alert.severity,
        alert.rule,
        alert.message
    )
}

/// ANSI color escape code for a severity.
fn color_code(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "\x1b[36m",          // cyan
        Severity::Low => "\x1b[32m",           // green
        Severity::Medium => "\x1b[33m",        // yellow
        Severity::High => "\x1b[31m",          // red
        Severity::Critical => "\x1b[1;97;41m", // bold white on red
    }
}

pub struct Reporter {
    use_color: bool,
    log: Option<File>,
}

impl Reporter {
    /// `log_path = None` disables the log file.
    pub fn new(use_color: bool, log_path: Option<&str>) -> Result<Reporter, String> {
        let log = match log_path {
            Some(path) => Some(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|e| format!("cannot open log file {path}: {e}"))?,
            ),
            None => None,
        };
        Ok(Reporter { use_color, log })
    }

    /// Print one alert and append it to the log file.
    pub fn report(&mut self, alert: &Alert) {
        let line = format_alert(alert);
        if self.use_color {
            println!("{}{}\x1b[0m", color_code(alert.severity), line);
        } else {
            println!("{line}");
        }
        if let Some(log) = &mut self.log {
            if let Err(e) = writeln!(log, "{line}") {
                eprintln!("warning: cannot write to log file: {e}");
            }
        }
    }

    pub fn report_all(&mut self, alerts: &[Alert]) {
        for alert in alerts {
            self.report(alert);
        }
    }
}

/// The end-of-run summary: counters, alerts per severity/rule and the ARP table.
pub fn format_summary(engine: &Engine, frames_seen: u64) -> String {
    let stats = engine.stats();
    let mut out = String::new();
    out.push_str("\n===== arp-ids summary =====\n");
    out.push_str(&format!("frames seen:        {frames_seen}\n"));
    out.push_str(&format!(
        "ARP packets:        {} ({} requests, {} replies)\n",
        stats.arp_packets, stats.requests, stats.replies
    ));

    let total: u64 = stats.alerts_by_severity.values().sum();
    out.push_str(&format!(
        "alerts shown:       {total} ({} repeats suppressed by cooldown)\n",
        stats.suppressed_alerts
    ));
    out.push_str("alerts by severity:\n");
    for severity in Severity::ALL.iter().rev() {
        let count = stats.alerts_by_severity.get(severity).copied().unwrap_or(0);
        out.push_str(&format!("  {:<9} {count}\n", severity.as_str()));
    }
    if !stats.alerts_by_rule.is_empty() {
        out.push_str("alerts by rule:\n");
        for (rule, count) in &stats.alerts_by_rule {
            out.push_str(&format!("  {:<21} {count}\n", rule.as_str()));
        }
    }

    out.push_str(&format!(
        "final ARP table ({} entries):\n",
        engine.table().len()
    ));
    for (ip, entry) in engine.table() {
        let mut notes = Vec::new();
        if entry.pinned {
            notes.push("pinned");
        }
        if engine.config().gateway_ip == Some(*ip) {
            notes.push("gateway");
        }
        let notes = if notes.is_empty() {
            String::new()
        } else {
            format!("  ({})", notes.join(", "))
        };
        out.push_str(&format!(
            "  {:<15} -> {}{}\n",
            ip.to_string(),
            entry.mac,
            notes
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Rule;

    #[test]
    fn alert_line_contains_severity_rule_and_message() {
        let alert = Alert {
            timestamp: 1_700_000_000.25,
            severity: Severity::Critical,
            rule: Rule::IpMacChange,
            message: "test message".to_string(),
        };
        let line = format_alert(&alert);
        assert!(
            line.contains("[CRITICAL] R1-IP-MAC-CHANGE: test message"),
            "{line}"
        );
        assert!(line.starts_with("[20"), "{line}");
    }
}
