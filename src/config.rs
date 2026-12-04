//! Settings: defaults < TOML config file < command-line flags.
//! (The command-line part lives in `main.rs`.)

use std::net::Ipv4Addr;
use std::path::Path;

use serde::Deserialize;

use crate::arp::Mac;
use crate::engine::EngineConfig;

/// The contents of the TOML config file. Every key is optional.
#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub interface: Option<String>,
    pub log_file: Option<String>,
    pub gateway_ip: Option<String>,
    pub gateway_mac: Option<String>,
    pub learning_seconds: Option<f64>,
    pub mac_ip_threshold: Option<usize>,
    pub mac_ip_window_seconds: Option<f64>,
    pub reply_rate_threshold: Option<usize>,
    pub reply_rate_window_seconds: Option<f64>,
    pub request_match_seconds: Option<f64>,
    pub cooldown_seconds: Option<f64>,
}

impl FileConfig {
    pub fn load(path: &Path) -> Result<FileConfig, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read config file {}: {e}", path.display()))?;
        FileConfig::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> Result<FileConfig, String> {
        toml::from_str(text).map_err(|e| format!("invalid config: {e}"))
    }
}

/// The final settings the program runs with.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub interface: Option<String>,
    pub log_file: String,
    pub engine: EngineConfig,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            interface: None,
            log_file: "arp-ids-alerts.log".to_string(),
            engine: EngineConfig::default(),
        }
    }
}

pub fn parse_ip(text: &str) -> Result<Ipv4Addr, String> {
    text.trim()
        .parse()
        .map_err(|_| format!("invalid IPv4 address '{text}'"))
}

pub fn parse_mac(text: &str) -> Result<Mac, String> {
    text.parse()
}

impl Settings {
    /// Overwrite settings with every key that is present in the config file.
    pub fn apply_file(&mut self, file: FileConfig) -> Result<(), String> {
        if let Some(v) = file.interface {
            self.interface = Some(v);
        }
        if let Some(v) = file.log_file {
            self.log_file = v;
        }
        if let Some(v) = file.gateway_ip {
            self.engine.gateway_ip = Some(parse_ip(&v)?);
        }
        if let Some(v) = file.gateway_mac {
            self.engine.gateway_mac = Some(parse_mac(&v)?);
        }
        if let Some(v) = file.learning_seconds {
            self.engine.learning_seconds = v;
        }
        if let Some(v) = file.mac_ip_threshold {
            self.engine.mac_ip_threshold = v;
        }
        if let Some(v) = file.mac_ip_window_seconds {
            self.engine.mac_ip_window_seconds = v;
        }
        if let Some(v) = file.reply_rate_threshold {
            self.engine.reply_rate_threshold = v;
        }
        if let Some(v) = file.reply_rate_window_seconds {
            self.engine.reply_rate_window_seconds = v;
        }
        if let Some(v) = file.request_match_seconds {
            self.engine.request_match_seconds = v;
        }
        if let Some(v) = file.cooldown_seconds {
            self.engine.cooldown_seconds = v;
        }
        Ok(())
    }

    /// Sanity checks after file + command line have been merged.
    pub fn validate(&self) -> Result<(), String> {
        let e = &self.engine;
        if e.gateway_mac.is_some() && e.gateway_ip.is_none() {
            return Err("gateway_mac is set but gateway_ip is missing".to_string());
        }
        if e.mac_ip_threshold < 2 {
            return Err("mac_ip_threshold must be at least 2".to_string());
        }
        if e.reply_rate_threshold == 0 {
            return Err("reply_rate_threshold must be at least 1".to_string());
        }
        let times = [
            ("learning_seconds", e.learning_seconds),
            ("mac_ip_window_seconds", e.mac_ip_window_seconds),
            ("reply_rate_window_seconds", e.reply_rate_window_seconds),
            ("request_match_seconds", e.request_match_seconds),
            ("cooldown_seconds", e.cooldown_seconds),
        ];
        for (name, value) in times {
            if !value.is_finite() || value < 0.0 {
                return Err(format!("{name} must be a number >= 0"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses_and_applies() {
        let text = include_str!("../config.example.toml");
        let file = FileConfig::parse(text).expect("example config must be valid");
        let mut settings = Settings::default();
        settings.apply_file(file).unwrap();
        settings.validate().unwrap();
        assert_eq!(settings.interface.as_deref(), Some("eth0"));
        assert_eq!(
            settings.engine.gateway_ip,
            Some(Ipv4Addr::new(192, 168, 56, 1))
        );
        assert_eq!(settings.engine.learning_seconds, 60.0);
    }

    #[test]
    fn partial_config_keeps_defaults() {
        let file = FileConfig::parse("reply_rate_threshold = 9\n").unwrap();
        let mut settings = Settings::default();
        settings.apply_file(file).unwrap();
        assert_eq!(settings.engine.reply_rate_threshold, 9);
        assert_eq!(
            settings.engine.mac_ip_threshold,
            EngineConfig::default().mac_ip_threshold
        );
    }

    #[test]
    fn bad_config_is_rejected() {
        assert!(FileConfig::parse("no_such_key = 1\n").is_err());
        let mut settings = Settings::default();
        let file = FileConfig::parse("gateway_mac = \"not-a-mac\"\n").unwrap();
        assert!(settings.apply_file(file).is_err());

        let mut settings = Settings::default();
        settings.engine.gateway_mac = Some(Mac([1, 2, 3, 4, 5, 6]));
        assert!(
            settings.validate().is_err(),
            "gateway_mac without gateway_ip"
        );
    }
}
