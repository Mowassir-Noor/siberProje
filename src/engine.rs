//! The detection engine.
//!
//! This module is *pure*: it does no I/O and never looks at the system clock.
//! The caller hands it one parsed ARP packet plus the time that packet was
//! seen, and gets back a (possibly empty) list of alerts. That makes it easy
//! to unit-test and lets live capture and pcap replay share the same logic.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::net::Ipv4Addr;

use crate::arp::{ArpEvent, ArpOp, Mac};

/// Alert severity, lowest to highest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 5] = [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which rule produced an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rule {
    /// Informational: an IP address was seen for the first time (after learning).
    NewHost,
    /// Informational: a host announced its own address (gratuitous ARP).
    GratuitousArp,
    /// Rule 1: a known IP address is now claimed by a different MAC.
    IpMacChange,
    /// Rule 2: one MAC claims many IP addresses.
    MacManyIps,
    /// Rule 3: an ARP reply that nobody asked for.
    UnsolicitedReply,
    /// Rule 4: too many ARP replies from one MAC in a short time.
    ReplyRate,
    /// Rule 5: someone other than the pinned gateway MAC claims the gateway IP.
    PinnedGateway,
    /// Rule 6: Ethernet source MAC differs from the ARP sender MAC.
    EthArpMismatch,
}

impl Rule {
    pub fn as_str(self) -> &'static str {
        match self {
            Rule::NewHost => "NEW-HOST",
            Rule::GratuitousArp => "GRATUITOUS-ARP",
            Rule::IpMacChange => "R1-IP-MAC-CHANGE",
            Rule::MacManyIps => "R2-MAC-MANY-IPS",
            Rule::UnsolicitedReply => "R3-UNSOLICITED-REPLY",
            Rule::ReplyRate => "R4-REPLY-RATE",
            Rule::PinnedGateway => "R5-PINNED-GATEWAY",
            Rule::EthArpMismatch => "R6-ETH-ARP-MISMATCH",
        }
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Alert {
    /// Seconds since the Unix epoch (time of the packet that caused the alert).
    pub timestamp: f64,
    pub severity: Severity,
    pub rule: Rule,
    pub message: String,
}

/// Tunable settings of the engine (see `config.example.toml`).
#[derive(Debug, Clone, PartialEq)]
pub struct EngineConfig {
    pub gateway_ip: Option<Ipv4Addr>,
    /// If set together with `gateway_ip`, the gateway binding is "pinned".
    pub gateway_mac: Option<Mac>,
    /// Length of the learning phase, counted from the first timestamp seen.
    pub learning_seconds: f64,
    /// Rule 2 fires when one MAC claims at least this many IPs...
    pub mac_ip_threshold: usize,
    /// ...within this many seconds.
    pub mac_ip_window_seconds: f64,
    /// Rule 4 fires when one MAC sends more than this many replies...
    pub reply_rate_threshold: usize,
    /// ...within this many seconds.
    pub reply_rate_window_seconds: f64,
    /// A reply counts as "solicited" if a matching request was seen this recently.
    pub request_match_seconds: f64,
    /// The same alert (same rule, same hosts) is shown at most once per this many seconds.
    pub cooldown_seconds: f64,
}

impl Default for EngineConfig {
    fn default() -> Self {
        EngineConfig {
            gateway_ip: None,
            gateway_mac: None,
            learning_seconds: 60.0,
            mac_ip_threshold: 3,
            mac_ip_window_seconds: 300.0,
            reply_rate_threshold: 5,
            reply_rate_window_seconds: 10.0,
            request_match_seconds: 5.0,
            cooldown_seconds: 30.0,
        }
    }
}

/// One row of the IP -> MAC table.
#[derive(Debug, Clone, PartialEq)]
pub struct TableEntry {
    pub mac: Mac,
    pub first_seen: f64,
    pub last_seen: f64,
    /// True for the gateway entry taken from the config file.
    pub pinned: bool,
}

/// Counters for the end-of-run summary.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Stats {
    pub arp_packets: u64,
    pub requests: u64,
    pub replies: u64,
    pub alerts_by_severity: BTreeMap<Severity, u64>,
    pub alerts_by_rule: BTreeMap<Rule, u64>,
    /// Alerts not shown because an identical one was shown recently.
    pub suppressed_alerts: u64,
}

/// Remembers when an alert was last shown, for de-duplication.
struct CooldownEntry {
    last_emitted: f64,
    suppressed: u64,
}

pub struct Engine {
    config: EngineConfig,
    /// Time of the first packet (or the time given to `set_start_time`).
    start_time: Option<f64>,
    /// The IP -> MAC table. BTreeMap so the summary prints sorted.
    table: BTreeMap<Ipv4Addr, TableEntry>,
    /// For rule 2: for each MAC, the IPs it has claimed and when it last did so.
    claims: HashMap<Mac, BTreeMap<Ipv4Addr, f64>>,
    /// For rule 3: (asker IP, asked-for IP) -> time of the request.
    pending_requests: HashMap<(Ipv4Addr, Ipv4Addr), f64>,
    /// For rule 4: times of recent replies per transmitting MAC (Ethernet source).
    reply_times: HashMap<Mac, VecDeque<f64>>,
    cooldowns: HashMap<(Rule, String), CooldownEntry>,
    stats: Stats,
}

impl Engine {
    pub fn new(config: EngineConfig) -> Self {
        let mut table = BTreeMap::new();
        if let (Some(ip), Some(mac)) = (config.gateway_ip, config.gateway_mac) {
            table.insert(
                ip,
                TableEntry {
                    mac,
                    first_seen: 0.0,
                    last_seen: 0.0,
                    pinned: true,
                },
            );
        }
        Engine {
            config,
            start_time: None,
            table,
            claims: HashMap::new(),
            pending_requests: HashMap::new(),
            reply_times: HashMap::new(),
            cooldowns: HashMap::new(),
            stats: Stats::default(),
        }
    }

    /// Start the learning-phase clock now instead of at the first packet.
    /// (Used in live mode so that a quiet network does not extend learning.)
    pub fn set_start_time(&mut self, now: f64) {
        self.start_time = Some(now);
    }

    pub fn table(&self) -> &BTreeMap<Ipv4Addr, TableEntry> {
        &self.table
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// When the learning phase ends (seconds since the epoch), or `None`
    /// before the clock has started.
    pub fn learning_ends_at(&self) -> Option<f64> {
        self.start_time.map(|s| s + self.config.learning_seconds)
    }

    /// Feed one ARP packet into the engine. `now` is the packet's timestamp
    /// in seconds since the Unix epoch. Returns the alerts it caused.
    pub fn process(&mut self, event: &ArpEvent, now: f64) -> Vec<Alert> {
        let start = *self.start_time.get_or_insert(now);
        let learning = now - start < self.config.learning_seconds;
        let mut alerts = Vec::new();

        self.stats.arp_packets += 1;

        // Rule 6: the Ethernet header and the ARP payload disagree about who sent this.
        if event.eth_src != event.sender_mac {
            self.emit(
                &mut alerts,
                now,
                Severity::Medium,
                Rule::EthArpMismatch,
                format!("{}/{}", event.eth_src, event.sender_mac),
                format!(
                    "Ethernet source {} differs from ARP sender MAC {} (claiming {})",
                    event.eth_src, event.sender_mac, event.sender_ip
                ),
            );
        }

        match event.op {
            ArpOp::Request => {
                self.stats.requests += 1;
                if !event.is_gratuitous() {
                    self.remember_request(event, now);
                }
            }
            ArpOp::Reply => {
                self.stats.replies += 1;
                self.check_reply_rate(event, now, &mut alerts);
                if !event.is_gratuitous() {
                    self.check_unsolicited(event, now, &mut alerts);
                }
            }
        }

        // Gratuitous ARP (request or reply form) is legal and common (boot, failover,
        // DHCP), so on its own it is only LOW. If it *changes* a binding, rule 1 or 5
        // below raises the serious alert.
        if event.is_gratuitous() && !learning {
            self.emit(
                &mut alerts,
                now,
                Severity::Low,
                Rule::GratuitousArp,
                format!("{}/{}", event.sender_ip, event.sender_mac),
                format!(
                    "gratuitous ARP: {} announces itself at {}",
                    event.sender_ip, event.sender_mac
                ),
            );
        }

        // ARP probes use sender IP 0.0.0.0 and claim nothing: nothing to learn.
        if !event.sender_ip.is_unspecified() {
            self.check_binding(event, now, learning, &mut alerts);
            self.check_mac_claims(event, now, &mut alerts);
        }

        alerts
    }

    /// Rule 3 bookkeeping: remember "asker wants to know who has target".
    fn remember_request(&mut self, event: &ArpEvent, now: f64) {
        let max_age = self.config.request_match_seconds;
        if self.pending_requests.len() > 4096 {
            self.pending_requests
                .retain(|_, time| now - *time <= max_age);
        }
        self.pending_requests
            .insert((event.sender_ip, event.target_ip), now);
    }

    /// Rule 3: a reply "X is at M" sent to Y is solicited only if Y recently asked for X.
    fn check_unsolicited(&mut self, event: &ArpEvent, now: f64, alerts: &mut Vec<Alert>) {
        // Each request "pays for" one reply, so we remove it when it is answered.
        let request_time = self
            .pending_requests
            .remove(&(event.target_ip, event.sender_ip));
        let solicited = match request_time {
            Some(time) => now - time <= self.config.request_match_seconds,
            None => false,
        };
        if !solicited {
            self.emit(
                alerts,
                now,
                Severity::Medium,
                Rule::UnsolicitedReply,
                format!("{}/{}/{}", event.sender_mac, event.sender_ip, event.target_ip),
                format!(
                    "unsolicited ARP reply: {} tells {} that {} is at {} (no matching request seen)",
                    event.eth_src, event.target_ip, event.sender_ip, event.sender_mac
                ),
            );
        }
    }

    /// Rule 4: count replies sent by this network card inside the sliding window.
    /// We key on the Ethernet source (who really transmitted the frame), not on
    /// the ARP sender MAC, which a spoofer can fill in freely.
    fn check_reply_rate(&mut self, event: &ArpEvent, now: f64, alerts: &mut Vec<Alert>) {
        let window = self.config.reply_rate_window_seconds;
        let times = self.reply_times.entry(event.eth_src).or_default();
        times.push_back(now);
        while times.front().is_some_and(|oldest| now - *oldest > window) {
            times.pop_front();
        }
        let count = times.len();
        if count > self.config.reply_rate_threshold {
            self.emit(
                alerts,
                now,
                Severity::High,
                Rule::ReplyRate,
                event.eth_src.to_string(),
                format!(
                    "ARP reply flood: {} sent {} replies in the last {:.0}s (threshold {})",
                    event.eth_src, count, window, self.config.reply_rate_threshold
                ),
            );
        }
    }

    /// Rules 1 and 5 plus maintenance of the IP -> MAC table.
    fn check_binding(
        &mut self,
        event: &ArpEvent,
        now: f64,
        learning: bool,
        alerts: &mut Vec<Alert>,
    ) {
        let ip = event.sender_ip;
        let mac = event.sender_mac;
        let is_gateway = self.config.gateway_ip == Some(ip);

        // Rule 5: pinned gateway. Active even during learning, and the pinned
        // entry is never overwritten.
        if let (true, Some(pinned_mac)) = (is_gateway, self.config.gateway_mac) {
            if mac == pinned_mac {
                if let Some(entry) = self.table.get_mut(&ip) {
                    entry.last_seen = now;
                }
            } else {
                self.emit(
                    alerts,
                    now,
                    Severity::Critical,
                    Rule::PinnedGateway,
                    format!("{ip}/{mac}"),
                    format!(
                        "gateway {ip} is pinned to {pinned_mac} but {mac} claims it \
                         (possible ARP spoofing / MITM)"
                    ),
                );
            }
            return;
        }

        let old_mac = match self.table.get_mut(&ip) {
            None => {
                self.table.insert(
                    ip,
                    TableEntry {
                        mac,
                        first_seen: now,
                        last_seen: now,
                        pinned: false,
                    },
                );
                if !learning {
                    self.emit(
                        alerts,
                        now,
                        Severity::Info,
                        Rule::NewHost,
                        ip.to_string(),
                        format!("new host: {ip} is at {mac}"),
                    );
                }
                return;
            }
            Some(entry) if entry.mac == mac => {
                entry.last_seen = now;
                return;
            }
            Some(entry) => {
                // The binding changed. We accept the new MAC (so a later change
                // *back* is reported too) and alert unless we are still learning.
                let old_mac = entry.mac;
                entry.mac = mac;
                entry.last_seen = now;
                old_mac
            }
        };

        if !learning {
            // Rule 1.
            let (severity, what) = if is_gateway {
                (Severity::Critical, "GATEWAY ")
            } else {
                (Severity::High, "")
            };
            self.emit(
                alerts,
                now,
                severity,
                Rule::IpMacChange,
                format!("{ip}/{mac}"),
                format!(
                    "{what}{ip} changed MAC: was {old_mac}, now claimed by {mac} \
                     (possible ARP spoofing / MITM)"
                ),
            );
        }
    }

    /// Rule 2: how many different IPs has this MAC claimed recently?
    fn check_mac_claims(&mut self, event: &ArpEvent, now: f64, alerts: &mut Vec<Alert>) {
        let window = self.config.mac_ip_window_seconds;
        let claimed = self.claims.entry(event.sender_mac).or_default();
        claimed.insert(event.sender_ip, now);
        claimed.retain(|_, last_claim| now - *last_claim <= window);

        if claimed.len() >= self.config.mac_ip_threshold {
            let ips: Vec<String> = claimed.keys().map(|ip| ip.to_string()).collect();
            self.emit(
                alerts,
                now,
                Severity::High,
                Rule::MacManyIps,
                event.sender_mac.to_string(),
                format!(
                    "{} claims {} IP addresses: {} (threshold {})",
                    event.sender_mac,
                    ips.len(),
                    ips.join(", "),
                    self.config.mac_ip_threshold
                ),
            );
        }
    }

    /// Add an alert to `alerts` unless the same alert (same rule + key) was
    /// already shown within the cooldown time. Suppressed repeats are counted
    /// and mentioned the next time the alert is shown.
    fn emit(
        &mut self,
        alerts: &mut Vec<Alert>,
        now: f64,
        severity: Severity,
        rule: Rule,
        key: String,
        mut message: String,
    ) {
        let cooldown = self.config.cooldown_seconds;
        match self.cooldowns.get_mut(&(rule, key.clone())) {
            Some(entry) if now - entry.last_emitted < cooldown => {
                entry.suppressed += 1;
                self.stats.suppressed_alerts += 1;
                return;
            }
            Some(entry) => {
                if entry.suppressed > 0 {
                    message.push_str(&format!(" [{} repeats suppressed]", entry.suppressed));
                }
                entry.last_emitted = now;
                entry.suppressed = 0;
            }
            None => {
                self.cooldowns.insert(
                    (rule, key),
                    CooldownEntry {
                        last_emitted: now,
                        suppressed: 0,
                    },
                );
            }
        }
        *self.stats.alerts_by_severity.entry(severity).or_insert(0) += 1;
        *self.stats.alerts_by_rule.entry(rule).or_insert(0) += 1;
        alerts.push(Alert {
            timestamp: now,
            severity,
            rule,
            message,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GATEWAY: (&str, &str) = ("192.168.56.1", "52:54:00:aa:00:01");
    const VICTIM: (&str, &str) = ("192.168.56.101", "08:00:27:aa:00:65");
    const HOST_B: (&str, &str) = ("192.168.56.102", "08:00:27:aa:00:66");
    const ATTACKER: (&str, &str) = ("192.168.56.66", "08:00:27:de:ad:66");
    const BROADCAST: &str = "ff:ff:ff:ff:ff:ff";
    const ZERO: &str = "00:00:00:00:00:00";

    fn mac(s: &str) -> Mac {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    /// Broadcast "who has `target_ip`? tell `from`".
    fn request(from: (&str, &str), target_ip: &str) -> ArpEvent {
        ArpEvent {
            op: ArpOp::Request,
            eth_src: mac(from.1),
            eth_dst: mac(BROADCAST),
            sender_mac: mac(from.1),
            sender_ip: ip(from.0),
            target_mac: mac(ZERO),
            target_ip: ip(target_ip),
        }
    }

    /// Unicast "`claimed_ip` is at `sender_mac`" sent to `to`.
    fn reply(sender_mac: &str, claimed_ip: &str, to: (&str, &str)) -> ArpEvent {
        ArpEvent {
            op: ArpOp::Reply,
            eth_src: mac(sender_mac),
            eth_dst: mac(to.1),
            sender_mac: mac(sender_mac),
            sender_ip: ip(claimed_ip),
            target_mac: mac(to.1),
            target_ip: ip(to.0),
        }
    }

    fn gratuitous(from: (&str, &str)) -> ArpEvent {
        ArpEvent {
            target_ip: ip(from.0),
            ..request(from, from.0)
        }
    }

    fn config() -> EngineConfig {
        EngineConfig {
            gateway_ip: Some(ip(GATEWAY.0)),
            learning_seconds: 10.0,
            ..EngineConfig::default()
        }
    }

    /// A normal request + reply exchange between two hosts at time `t`.
    fn exchange(
        engine: &mut Engine,
        asker: (&str, &str),
        answerer: (&str, &str),
        t: f64,
    ) -> Vec<Alert> {
        let mut alerts = engine.process(&request(asker, answerer.0), t);
        alerts.extend(engine.process(&reply(answerer.1, answerer.0, asker), t + 0.001));
        alerts
    }

    /// Everybody talks to everybody during the learning phase (t = 0..3).
    fn learn_network(engine: &mut Engine) {
        assert!(exchange(engine, VICTIM, GATEWAY, 0.0).is_empty());
        assert!(exchange(engine, HOST_B, GATEWAY, 1.0).is_empty());
        assert!(exchange(engine, ATTACKER, GATEWAY, 2.0).is_empty());
        assert!(exchange(engine, GATEWAY, VICTIM, 3.0).is_empty());
    }

    fn rules(alerts: &[Alert]) -> Vec<Rule> {
        alerts.iter().map(|a| a.rule).collect()
    }

    fn find(alerts: &[Alert], rule: Rule) -> Option<&Alert> {
        alerts.iter().find(|a| a.rule == rule)
    }

    #[test]
    fn benign_traffic_produces_no_alerts() {
        let mut engine = Engine::new(config());
        learn_network(&mut engine);
        // Long after learning: the same hosts keep refreshing their caches.
        let mut all = Vec::new();
        for i in 0..50 {
            let t = 20.0 + i as f64 * 7.0;
            all.extend(exchange(&mut engine, VICTIM, GATEWAY, t));
            all.extend(exchange(&mut engine, GATEWAY, HOST_B, t + 1.0));
            all.extend(exchange(&mut engine, HOST_B, VICTIM, t + 2.0));
        }
        assert!(all.is_empty(), "unexpected alerts: {all:?}");
        assert_eq!(engine.table().len(), 4);
        assert_eq!(engine.table()[&ip(GATEWAY.0)].mac, mac(GATEWAY.1));
        assert_eq!(engine.stats().arp_packets, 8 + 300);
    }

    #[test]
    fn rule1_ip_changes_mac_is_high() {
        let mut engine = Engine::new(config());
        learn_network(&mut engine);
        // Attacker answers a real request for the victim's IP with its own MAC.
        engine.process(&request(HOST_B, VICTIM.0), 20.0);
        let alerts = engine.process(&reply(ATTACKER.1, VICTIM.0, HOST_B), 20.01);
        let alert = find(&alerts, Rule::IpMacChange).expect("rule 1 should fire");
        assert_eq!(alert.severity, Severity::High);
        assert!(alert.message.contains(VICTIM.1) && alert.message.contains(ATTACKER.1));
        assert_eq!(engine.table()[&ip(VICTIM.0)].mac, mac(ATTACKER.1));
    }

    #[test]
    fn rule1_gateway_change_is_critical() {
        let mut engine = Engine::new(config());
        learn_network(&mut engine);
        let alerts = engine.process(&reply(ATTACKER.1, GATEWAY.0, VICTIM), 20.0);
        let alert = find(&alerts, Rule::IpMacChange).expect("rule 1 should fire");
        assert_eq!(alert.severity, Severity::Critical);
        assert!(alert.message.contains("GATEWAY"));
    }

    #[test]
    fn rule1_also_fires_on_spoofed_request() {
        // Requests carry a sender IP/MAC too and poison caches just like replies.
        let mut engine = Engine::new(config());
        learn_network(&mut engine);
        let spoofed = ArpEvent {
            sender_ip: ip(GATEWAY.0),
            ..request(ATTACKER, VICTIM.0)
        };
        let alerts = engine.process(&spoofed, 20.0);
        assert_eq!(
            find(&alerts, Rule::IpMacChange).unwrap().severity,
            Severity::Critical
        );
    }

    #[test]
    fn learning_phase_suppresses_rule1_and_new_host() {
        let mut engine = Engine::new(config());
        assert!(exchange(&mut engine, VICTIM, GATEWAY, 0.0).is_empty());
        // Binding changes at t=5, still inside the 10 s learning phase.
        engine.process(&request(VICTIM, GATEWAY.0), 5.0);
        let alerts = engine.process(&reply(ATTACKER.1, GATEWAY.0, VICTIM), 5.01);
        assert!(
            alerts.is_empty(),
            "no alerts expected while learning: {alerts:?}"
        );
        // The table was still updated.
        assert_eq!(engine.table()[&ip(GATEWAY.0)].mac, mac(ATTACKER.1));

        // After learning the same kind of change does alert.
        engine.process(&request(VICTIM, GATEWAY.0), 11.0);
        let alerts = engine.process(&reply(GATEWAY.1, GATEWAY.0, VICTIM), 11.01);
        assert_eq!(rules(&alerts), vec![Rule::IpMacChange]);
    }

    #[test]
    fn learning_clock_can_be_started_explicitly() {
        let mut engine = Engine::new(config());
        engine.set_start_time(0.0);
        // First packet arrives long after the learning phase is over.
        let alerts = engine.process(&request(VICTIM, GATEWAY.0), 100.0);
        assert_eq!(rules(&alerts), vec![Rule::NewHost]);
        assert_eq!(alerts[0].severity, Severity::Info);
    }

    #[test]
    fn rule2_one_mac_claims_many_ips() {
        let mut engine = Engine::new(config());
        learn_network(&mut engine); // attacker MAC already owns its own IP
        let first = engine.process(&reply(ATTACKER.1, GATEWAY.0, VICTIM), 20.0);
        assert!(
            find(&first, Rule::MacManyIps).is_none(),
            "2 IPs is below the threshold of 3"
        );
        let second = engine.process(&reply(ATTACKER.1, VICTIM.0, GATEWAY), 20.1);
        let alert = find(&second, Rule::MacManyIps).expect("rule 2 should fire at 3 IPs");
        assert_eq!(alert.severity, Severity::High);
        assert!(alert.message.contains("claims 3 IP addresses"));
    }

    #[test]
    fn rule2_old_claims_expire() {
        let mut engine = Engine::new(EngineConfig {
            mac_ip_window_seconds: 60.0,
            ..config()
        });
        learn_network(&mut engine);
        engine.process(&reply(ATTACKER.1, GATEWAY.0, VICTIM), 20.0);
        // Much later the same MAC claims one other IP: only 1 recent claim remains.
        let alerts = engine.process(&reply(ATTACKER.1, VICTIM.0, GATEWAY), 500.0);
        assert!(find(&alerts, Rule::MacManyIps).is_none());
    }

    #[test]
    fn rule3_unsolicited_reply() {
        let mut engine = Engine::new(config());
        learn_network(&mut engine);
        // A truthful reply, but nobody asked for it.
        let alerts = engine.process(&reply(GATEWAY.1, GATEWAY.0, VICTIM), 20.0);
        assert_eq!(rules(&alerts), vec![Rule::UnsolicitedReply]);
        assert_eq!(alerts[0].severity, Severity::Medium);
    }

    #[test]
    fn rule3_solicited_reply_is_fine_but_only_once_and_only_in_time() {
        let mut engine = Engine::new(EngineConfig {
            cooldown_seconds: 0.0,
            ..config()
        });
        learn_network(&mut engine);

        engine.process(&request(VICTIM, GATEWAY.0), 20.0);
        assert!(engine
            .process(&reply(GATEWAY.1, GATEWAY.0, VICTIM), 20.1)
            .is_empty());
        // A second reply to the same request is unsolicited.
        let second = engine.process(&reply(GATEWAY.1, GATEWAY.0, VICTIM), 20.2);
        assert_eq!(rules(&second), vec![Rule::UnsolicitedReply]);

        // A reply that arrives after request_match_seconds (5 s) is unsolicited.
        engine.process(&request(VICTIM, GATEWAY.0), 40.0);
        let late = engine.process(&reply(GATEWAY.1, GATEWAY.0, VICTIM), 46.0);
        assert_eq!(rules(&late), vec![Rule::UnsolicitedReply]);
    }

    #[test]
    fn gratuitous_arp_is_low_not_unsolicited() {
        let mut engine = Engine::new(config());
        learn_network(&mut engine);
        // Request-style gratuitous ARP.
        let alerts = engine.process(&gratuitous(HOST_B), 20.0);
        assert_eq!(rules(&alerts), vec![Rule::GratuitousArp]);
        assert_eq!(alerts[0].severity, Severity::Low);
        // Reply-style gratuitous ARP from another host: also LOW, not rule 3.
        let reply_style = ArpEvent {
            op: ArpOp::Reply,
            ..gratuitous(VICTIM)
        };
        let alerts = engine.process(&reply_style, 21.0);
        assert_eq!(rules(&alerts), vec![Rule::GratuitousArp]);
    }

    #[test]
    fn gratuitous_arp_that_changes_a_binding_triggers_rule1() {
        let mut engine = Engine::new(config());
        learn_network(&mut engine);
        let spoofed = gratuitous((GATEWAY.0, ATTACKER.1));
        let alerts = engine.process(&spoofed, 20.0);
        assert_eq!(
            find(&alerts, Rule::IpMacChange).unwrap().severity,
            Severity::Critical
        );
    }

    #[test]
    fn arp_probe_with_zero_sender_ip_is_ignored() {
        let mut engine = Engine::new(config());
        learn_network(&mut engine);
        let probe = ArpEvent {
            sender_ip: ip("0.0.0.0"),
            ..request(HOST_B, "192.168.56.200")
        };
        assert!(engine.process(&probe, 20.0).is_empty());
        assert!(!engine.table().contains_key(&ip("0.0.0.0")));
    }

    #[test]
    fn rule4_reply_rate() {
        let mut engine = Engine::new(config());
        learn_network(&mut engine);
        // Solicited replies so that only rule 4 can fire: 5 in 10 s is allowed...
        let mut alerts = Vec::new();
        for i in 0..5 {
            alerts.extend(exchange(&mut engine, VICTIM, HOST_B, 20.0 + i as f64));
        }
        assert!(alerts.is_empty(), "{alerts:?}");
        // ...the 6th inside the window is too many.
        let alerts = exchange(&mut engine, VICTIM, HOST_B, 25.0);
        assert_eq!(rules(&alerts), vec![Rule::ReplyRate]);
        assert_eq!(alerts[0].severity, Severity::High);
    }

    #[test]
    fn rule4_slow_replies_do_not_trigger() {
        let mut engine = Engine::new(config());
        learn_network(&mut engine);
        let mut alerts = Vec::new();
        for i in 0..30 {
            // One reply every 3 s = at most 4 per 10 s window.
            alerts.extend(exchange(&mut engine, VICTIM, HOST_B, 20.0 + 3.0 * i as f64));
        }
        assert!(alerts.is_empty(), "{alerts:?}");
    }

    #[test]
    fn rule5_pinned_gateway() {
        let mut engine = Engine::new(EngineConfig {
            gateway_mac: Some(mac(GATEWAY.1)),
            ..config()
        });
        // Pinned entry is in the table from the start.
        assert!(engine.table()[&ip(GATEWAY.0)].pinned);

        // Fires even during learning, even if the reply was solicited.
        engine.process(&request(VICTIM, GATEWAY.0), 1.0);
        let alerts = engine.process(&reply(ATTACKER.1, GATEWAY.0, VICTIM), 1.01);
        let alert = find(&alerts, Rule::PinnedGateway).expect("rule 5 should fire");
        assert_eq!(alert.severity, Severity::Critical);
        assert!(find(&alerts, Rule::IpMacChange).is_none());
        // The pinned entry is never overwritten.
        assert_eq!(engine.table()[&ip(GATEWAY.0)].mac, mac(GATEWAY.1));

        // The real gateway does not alert.
        assert!(exchange(&mut engine, VICTIM, GATEWAY, 2.0).is_empty());
    }

    #[test]
    fn rule6_ethernet_source_differs_from_arp_sender() {
        let mut engine = Engine::new(config());
        learn_network(&mut engine);
        engine.process(&request(VICTIM, GATEWAY.0), 20.0);
        // Correct binding in the ARP payload, but the frame came from another NIC.
        let forged = ArpEvent {
            eth_src: mac(ATTACKER.1),
            ..reply(GATEWAY.1, GATEWAY.0, VICTIM)
        };
        let alerts = engine.process(&forged, 20.01);
        assert_eq!(rules(&alerts), vec![Rule::EthArpMismatch]);
        assert_eq!(alerts[0].severity, Severity::Medium);
    }

    #[test]
    fn cooldown_deduplicates_a_continuous_spoof() {
        let mut engine = Engine::new(config()); // cooldown 30 s
        learn_network(&mut engine);

        // arpspoof-style: one forged reply per second for 60 s.
        let mut alerts = Vec::new();
        for i in 0..60 {
            alerts.extend(engine.process(&reply(ATTACKER.1, GATEWAY.0, VICTIM), 20.0 + i as f64));
        }
        let unsolicited: Vec<&Alert> = alerts
            .iter()
            .filter(|a| a.rule == Rule::UnsolicitedReply)
            .collect();
        // Shown at t=20 and again at t=50, not 60 times.
        assert_eq!(unsolicited.len(), 2);
        assert!(unsolicited[1].message.contains("[29 repeats suppressed]"));
        // Rule 1 fires once: the binding changed once.
        assert_eq!(
            alerts
                .iter()
                .filter(|a| a.rule == Rule::IpMacChange)
                .count(),
            1
        );
        assert!(engine.stats().suppressed_alerts >= 58);

        // Different hosts are a different alert and are not suppressed.
        let other = engine.process(&reply(ATTACKER.1, GATEWAY.0, HOST_B), 80.5);
        assert!(find(&other, Rule::UnsolicitedReply).is_some());
    }

    #[test]
    fn cooldown_bounds_alerts_when_binding_flip_flops() {
        // Attacker and real gateway both keep answering: the table flips back
        // and forth, but each direction is reported only once per cooldown.
        let mut engine = Engine::new(config());
        learn_network(&mut engine);
        let mut alerts = Vec::new();
        for i in 0..10 {
            let t = 20.0 + i as f64;
            alerts.extend(engine.process(&reply(ATTACKER.1, GATEWAY.0, VICTIM), t));
            alerts.extend(exchange(&mut engine, VICTIM, GATEWAY, t + 0.5));
        }
        let changes: Vec<&Alert> = alerts
            .iter()
            .filter(|a| a.rule == Rule::IpMacChange)
            .collect();
        assert_eq!(changes.len(), 2, "{changes:?}");
        assert!(changes.iter().all(|a| a.severity == Severity::Critical));
    }

    #[test]
    fn stats_count_alerts_by_severity_and_rule() {
        let mut engine = Engine::new(config());
        learn_network(&mut engine);
        engine.process(&reply(ATTACKER.1, GATEWAY.0, VICTIM), 20.0);
        let stats = engine.stats();
        assert_eq!(stats.alerts_by_severity[&Severity::Critical], 1);
        assert_eq!(stats.alerts_by_severity[&Severity::Medium], 1);
        assert_eq!(stats.alerts_by_rule[&Rule::IpMacChange], 1);
        assert_eq!(stats.alerts_by_rule[&Rule::UnsolicitedReply], 1);
        assert_eq!(stats.requests, 4);
        assert_eq!(stats.replies, 5);
    }
}
