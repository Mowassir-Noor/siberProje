//! Integration tests: replay the generated captures in `tests/data/`
//! (made by `python3 tests/gen_pcaps.py`) through the real pcap reader,
//! parser and detection engine, and through the compiled binary.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use arp_ids::arp::parse_frame;
use arp_ids::engine::{Alert, Engine, EngineConfig, Rule, Severity};
use arp_ids::pcap::PcapReader;

const GATEWAY_IP: &str = "192.168.56.1";
const GATEWAY_MAC: &str = "52:54:00:aa:00:01";
const ATTACKER_MAC: &str = "08:00:27:de:ad:66";

fn data_file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

fn config() -> EngineConfig {
    // Everything else stays at the shipped defaults (60 s learning etc.).
    EngineConfig {
        gateway_ip: Some(GATEWAY_IP.parse().unwrap()),
        ..EngineConfig::default()
    }
}

fn replay(name: &str, config: EngineConfig) -> Vec<Alert> {
    let mut reader = PcapReader::open(&data_file(name)).expect("open pcap");
    let mut engine = Engine::new(config);
    let mut alerts = Vec::new();
    let mut frames = 0;
    while let Some(packet) = reader.next_packet().expect("read pcap") {
        frames += 1;
        let event = parse_frame(&packet.data).expect("test captures contain only ARP");
        alerts.extend(engine.process(&event, packet.timestamp));
    }
    assert!(frames > 100, "{name} looks too small ({frames} frames)");
    alerts
}

fn count_by_rule(alerts: &[Alert]) -> BTreeMap<Rule, usize> {
    let mut counts = BTreeMap::new();
    for alert in alerts {
        *counts.entry(alert.rule).or_insert(0) += 1;
    }
    counts
}

#[test]
fn benign_capture_has_no_serious_alerts() {
    let alerts = replay("benign.pcap", config());
    let serious: Vec<&Alert> = alerts
        .iter()
        .filter(|a| a.severity >= Severity::Medium)
        .collect();
    assert!(serious.is_empty(), "benign traffic raised: {serious:#?}");
    // The only events are a new machine joining after the learning phase.
    let counts = count_by_rule(&alerts);
    assert_eq!(counts.get(&Rule::NewHost), Some(&1));
    assert_eq!(counts.get(&Rule::GratuitousArp), Some(&1));
    assert_eq!(alerts.len(), 2);
}

#[test]
fn attack_capture_triggers_rules_1_to_4() {
    let alerts = replay("attack.pcap", config());
    let counts = count_by_rule(&alerts);
    for rule in [
        Rule::IpMacChange,
        Rule::MacManyIps,
        Rule::UnsolicitedReply,
        Rule::ReplyRate,
    ] {
        assert!(
            counts.get(&rule).copied().unwrap_or(0) >= 1,
            "{rule} did not fire: {counts:?}"
        );
    }
    // Rule 6 fires on the "restore" frames at the end of the attack.
    assert!(counts.contains_key(&Rule::EthArpMismatch));

    // Gateway poisoning is CRITICAL and names the attacker; victim poisoning is HIGH.
    let first_change = alerts.iter().find(|a| a.rule == Rule::IpMacChange).unwrap();
    assert_eq!(first_change.severity, Severity::Critical);
    assert!(
        first_change.message.contains(GATEWAY_IP) && first_change.message.contains(ATTACKER_MAC)
    );
    assert!(alerts
        .iter()
        .any(|a| a.rule == Rule::IpMacChange && a.severity == Severity::High));

    // Nothing fires before the attack starts at t = 90 s.
    let first_packet_time = 1_767_261_600.0;
    assert!(alerts
        .iter()
        .all(|a| a.timestamp >= first_packet_time + 90.0));

    // Cooldown: 60 forged replies must not become 60+ alerts.
    assert!(alerts.len() < 25, "too many alerts: {}", alerts.len());
}

#[test]
fn attack_capture_with_pinned_gateway_triggers_rule_5() {
    let pinned = EngineConfig {
        gateway_mac: Some(GATEWAY_MAC.parse().unwrap()),
        ..config()
    };
    let alerts = replay("attack.pcap", pinned);
    let pinned_alert = alerts
        .iter()
        .find(|a| a.rule == Rule::PinnedGateway)
        .expect("rule 5 should fire");
    assert_eq!(pinned_alert.severity, Severity::Critical);
    assert!(pinned_alert.message.contains(ATTACKER_MAC));
    // The gateway never "changes MAC" when pinned; only the victim's entry does.
    assert!(alerts
        .iter()
        .filter(|a| a.rule == Rule::IpMacChange)
        .all(|a| a.severity == Severity::High));
}

#[test]
fn attack_is_still_detected_with_zero_learning_and_no_gateway_configured() {
    let bare = EngineConfig {
        learning_seconds: 0.0,
        ..EngineConfig::default()
    };
    let counts = count_by_rule(&replay("attack.pcap", bare));
    for rule in [
        Rule::IpMacChange,
        Rule::MacManyIps,
        Rule::UnsolicitedReply,
        Rule::ReplyRate,
    ] {
        assert!(
            counts.contains_key(&rule),
            "{rule} did not fire: {counts:?}"
        );
    }
}

/// Run the compiled program in --pcap mode and return (stdout, log file contents).
fn run_binary(pcap: &str, test_name: &str) -> (String, String) {
    let log_path =
        std::env::temp_dir().join(format!("arp-ids-{test_name}-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&log_path);
    let output = Command::new(env!("CARGO_BIN_EXE_arp-ids"))
        .arg("--pcap")
        .arg(data_file(pcap))
        .args(["--gateway-ip", GATEWAY_IP, "--log-file"])
        .arg(&log_path)
        .output()
        .expect("run arp-ids");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let log = std::fs::read_to_string(&log_path).unwrap_or_default();
    let _ = std::fs::remove_file(&log_path);
    (String::from_utf8(output.stdout).unwrap(), log)
}

#[test]
fn binary_replays_attack_capture_and_writes_log() {
    let (stdout, log) = run_binary("attack.pcap", "attack");
    for needle in [
        "[CRITICAL] R1-IP-MAC-CHANGE",
        "[HIGH] R2-MAC-MANY-IPS",
        "[MEDIUM] R3-UNSOLICITED-REPLY",
        "[HIGH] R4-REPLY-RATE",
        "arp-ids summary",
        "final ARP table",
    ] {
        assert!(
            stdout.contains(needle),
            "stdout lacks '{needle}':\n{stdout}"
        );
        if needle.starts_with('[') {
            assert!(log.contains(needle), "log lacks '{needle}':\n{log}");
        }
    }
    // Output is piped here, so there must be no color escape codes.
    assert!(!stdout.contains('\x1b'));
    // Every alert line on stdout is also in the log.
    let alert_lines = stdout.lines().filter(|l| l.starts_with("[20")).count();
    assert_eq!(alert_lines, log.lines().count());
}

#[test]
fn binary_replays_benign_capture_without_serious_alerts() {
    let (stdout, log) = run_binary("benign.pcap", "benign");
    for bad in ["[MEDIUM]", "[HIGH]", "[CRITICAL]"] {
        assert!(
            !stdout.contains(bad) && !log.contains(bad),
            "unexpected {bad}:\n{stdout}"
        );
    }
    assert!(stdout.contains("CRITICAL  0"));
    assert!(stdout.contains("HIGH      0"));
}

#[test]
fn binary_rejects_bad_input() {
    let missing = Command::new(env!("CARGO_BIN_EXE_arp-ids"))
        .args(["--pcap", "/nonexistent/file.pcap", "--no-log"])
        .output()
        .unwrap();
    assert!(!missing.status.success());

    let no_source = Command::new(env!("CARGO_BIN_EXE_arp-ids"))
        .arg("--no-log")
        .output()
        .unwrap();
    assert!(!no_source.status.success());
    assert!(String::from_utf8_lossy(&no_source.stderr).contains("no interface given"));
}
