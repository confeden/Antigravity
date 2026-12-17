//! Direct-bypass rules for the local PAID proxy.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, OnceLock};

const LOOPBACK_ERR: &str =
    "Локальные адреса loopback (127.0.0.1, ::1, localhost) и так не проксируются.";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Ip(IpAddr),
    CidrV4 { network: u32, mask: u32, prefix: u8 },
    CidrV6 { network: u128, mask: u128, prefix: u8 },
    Domain { suffix: String, wildcard: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    target: Target,
    port: Option<u16>,
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.target, self.port) {
            (Target::Ip(IpAddr::V4(ip)), Some(port)) => write!(f, "{ip}:{port}"),
            (Target::Ip(IpAddr::V4(ip)), None) => write!(f, "{ip}"),
            (Target::Ip(IpAddr::V6(ip)), Some(port)) => write!(f, "[{ip}]:{port}"),
            (Target::Ip(IpAddr::V6(ip)), None) => write!(f, "{ip}"),
            (Target::CidrV4 { network, prefix, .. }, Some(port)) => {
                write!(f, "{}/{prefix}:{port}", Ipv4Addr::from(*network))
            }
            (Target::CidrV4 { network, prefix, .. }, None) => {
                write!(f, "{}/{prefix}", Ipv4Addr::from(*network))
            }
            (Target::CidrV6 { network, prefix, .. }, Some(port)) => {
                write!(f, "[{}/{prefix}]:{port}", Ipv6Addr::from(*network))
            }
            (Target::CidrV6 { network, prefix, .. }, None) => {
                write!(f, "{}/{prefix}", Ipv6Addr::from(*network))
            }
            (Target::Domain { suffix, wildcard }, Some(port)) => {
                if *wildcard {
                    write!(f, "*.{suffix}:{port}")
                } else {
                    write!(f, "{suffix}:{port}")
                }
            }
            (Target::Domain { suffix, wildcard }, None) => {
                if *wildcard {
                    write!(f, "*.{suffix}")
                } else {
                    write!(f, "{suffix}")
                }
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BypassList {
    rules: Vec<Rule>,
}

impl BypassList {
    pub fn matches(&self, host: &str, port: u16) -> bool {
        if self.rules.is_empty() {
            return false;
        }
        let normalized = normalize_query_host(host);
        if normalized.is_empty() {
            return false;
        }
        let ip = normalized.parse::<IpAddr>().ok();
        self.rules.iter().any(|rule| {
            if let Some(rule_port) = rule.port {
                if rule_port != port {
                    return false;
                }
            }
            match (&rule.target, ip) {
                (Target::Ip(expected), Some(actual)) => *expected == actual,
                (Target::CidrV4 { network, mask, .. }, Some(IpAddr::V4(actual))) => {
                    (u32::from(actual) & *mask) == *network
                }
                (Target::CidrV6 { network, mask, .. }, Some(IpAddr::V6(actual))) => {
                    (u128::from(actual) & *mask) == *network
                }
                (Target::Domain { suffix, .. }, None) => {
                    normalized == *suffix
                        || (normalized.len() > suffix.len()
                            && normalized.ends_with(suffix.as_str())
                            && normalized.as_bytes()[normalized.len() - suffix.len() - 1] == b'.')
                }
                _ => false,
            }
        })
    }

    pub fn format_canonical(&self) -> String {
        self.rules
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    }
}

fn normalize_query_host(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.trim_end_matches('.').to_ascii_lowercase()
}

fn parse_port(raw: &str, token: &str) -> Result<u16, String> {
    if raw.is_empty() {
        return Err(format!("Пустой порт в правиле «{token}»."));
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| format!("Некорректный порт в правиле «{token}» (допустимо 1–65535)."))?;
    if port == 0 {
        return Err(format!("Порт 0 недопустим в правиле «{token}»."));
    }
    Ok(port)
}

fn ipv4_mask(prefix: u8) -> u32 {
    debug_assert!((1..=32).contains(&prefix));
    u32::MAX << (32 - prefix)
}

fn ipv6_mask(prefix: u8) -> u128 {
    debug_assert!((1..=128).contains(&prefix));
    u128::MAX << (128 - prefix)
}

fn parse_cidr(addr_part: &str, prefix_part: &str, token: &str) -> Result<Target, String> {
    let prefix: u8 = prefix_part
        .parse()
        .map_err(|_| format!("Некорректная маска подсети в правиле «{token}»."))?;
    let ip: IpAddr = addr_part
        .parse()
        .map_err(|_| format!("Некорректный IP-адрес подсети в правиле «{token}»."))?;
    match ip {
        IpAddr::V4(v4) => {
            if !(1..=32).contains(&prefix) {
                return Err(format!(
                    "Некорректная маска /{prefix} для IPv4 в правиле «{token}» (допустимо /1–/32)."
                ));
            }
            if v4.is_loopback() {
                return Err(LOOPBACK_ERR.into());
            }
            let mask = ipv4_mask(prefix);
            let network = u32::from(v4) & mask;
            Ok(Target::CidrV4 {
                network,
                mask,
                prefix,
            })
        }
        IpAddr::V6(v6) => {
            if !(1..=128).contains(&prefix) {
                return Err(format!(
                    "Некорректная маска /{prefix} для IPv6 в правиле «{token}» (допустимо /1–/128)."
                ));
            }
            if v6.is_loopback() {
                return Err(LOOPBACK_ERR.into());
            }
            let mask = ipv6_mask(prefix);
            let network = u128::from(v6) & mask;
            Ok(Target::CidrV6 {
                network,
                mask,
                prefix,
            })
        }
    }
}

fn parse_domain(raw: &str, token: &str) -> Result<Target, String> {
    let lowered = raw.to_ascii_lowercase();
    let (wildcard, stripped) = if let Some(rest) = lowered.strip_prefix("*.") {
        (true, rest)
    } else if let Some(rest) = lowered.strip_prefix('.') {
        (true, rest)
    } else {
        (false, lowered.as_str())
    };
    let suffix = stripped.trim_end_matches('.');
    if suffix.is_empty() || suffix == "*" || suffix.contains('*') {
        return Err(format!("Некорректное правило «{token}»."));
    }
    if suffix == "localhost" || suffix.ends_with(".localhost") {
        return Err(LOOPBACK_ERR.into());
    }
    if suffix.len() > 253 {
        return Err(format!("Слишком длинный домен в правиле «{token}»."));
    }
    let labels: Vec<&str> = suffix.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Err(format!("Некорректный адрес или домен в правиле «{token}»."));
    }
    if labels
        .last()
        .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!("Некорректный адрес или домен в правиле «{token}»."));
    }
    Ok(Target::Domain {
        suffix: suffix.to_string(),
        wildcard,
    })
}

fn parse_rule(token: &str) -> Result<Rule, String> {
    if let Some(after_open) = token.strip_prefix('[') {
        let Some((inside, after_close)) = after_open.split_once(']') else {
            return Err(format!("Незакрытая скобка '[' в правиле «{token}»."));
        };
        let port = if after_close.is_empty() {
            None
        } else if let Some(port_raw) = after_close.strip_prefix(':') {
            Some(parse_port(port_raw, token)?)
        } else {
            return Err(format!("Некорректный формат правила «{token}»."));
        };
        let target = if let Some((addr, prefix)) = inside.split_once('/') {
            let parsed = parse_cidr(addr, prefix, token)?;
            if !matches!(parsed, Target::CidrV6 { .. }) {
                return Err(format!("В квадратных скобках ожидался IPv6 в правиле «{token}»."));
            }
            parsed
        } else {
            let v6: Ipv6Addr = inside
                .parse()
                .map_err(|_| format!("Некорректный IPv6-адрес в правиле «{token}»."))?;
            if v6.is_loopback() {
                return Err(LOOPBACK_ERR.into());
            }
            Target::Ip(IpAddr::V6(v6))
        };
        return Ok(Rule { target, port });
    }

    if token.contains(']') {
        return Err(format!("Некорректная скобка ']' в правиле «{token}»."));
    }

    if let Some((before_slash, after_slash)) = token.split_once('/') {
        let (prefix_str, port) = if let Some((prefix_part, port_part)) = after_slash.split_once(':')
        {
            if before_slash.contains(':') {
                return Err(format!(
                    "Для IPv6-подсети с портом используйте квадратные скобки, например [fd00::/8]:443 — в правиле «{token}»."
                ));
            }
            (prefix_part, Some(parse_port(port_part, token)?))
        } else {
            (after_slash, None)
        };
        let target = parse_cidr(before_slash, prefix_str, token)?;
        return Ok(Rule { target, port });
    }

    if let Ok(ip) = token.parse::<IpAddr>() {
        if ip.is_loopback() {
            return Err(LOOPBACK_ERR.into());
        }
        return Ok(Rule {
            target: Target::Ip(ip),
            port: None,
        });
    }

    let (host_part, port) = if let Some((host, port_raw)) = token.rsplit_once(':') {
        if host.contains(':') {
            return Err(format!(
                "Для IPv6 с портом используйте квадратные скобки, например [2001:db8::1]:22 — в правиле «{token}»."
            ));
        }
        (host, Some(parse_port(port_raw, token)?))
    } else {
        (token, None)
    };

    if let Ok(ip) = host_part.parse::<IpAddr>() {
        if ip.is_loopback() {
            return Err(LOOPBACK_ERR.into());
        }
        return Ok(Rule {
            target: Target::Ip(ip),
            port,
        });
    }

    let target = parse_domain(host_part, token)?;
    Ok(Rule { target, port })
}

pub fn parse_rules(raw: &str) -> Result<BypassList, String> {
    let mut rules = Vec::new();
    for token in raw
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .filter(|s| !s.is_empty())
    {
        rules.push(parse_rule(token)?);
    }
    Ok(BypassList { rules })
}

pub fn normalize(raw: &str) -> Result<String, String> {
    Ok(parse_rules(raw)?.format_canonical())
}

static CACHED_BYPASS: OnceLock<Mutex<(String, Arc<BypassList>)>> = OnceLock::new();

pub fn matches_configured(host: &str, port: u16) -> bool {
    let raw = crate::settings::paid_direct_bypass();
    if raw.trim().is_empty() {
        return false;
    }
    let cache = CACHED_BYPASS.get_or_init(|| Mutex::new((String::new(), Arc::default())));
    let compiled = {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if guard.0 != raw {
            let parsed = Arc::new(parse_rules(&raw).unwrap_or_default());
            guard.0 = raw;
            guard.1 = parsed;
        }
        Arc::clone(&guard.1)
    };
    compiled.matches(host, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_input_yields_empty_list() {
        let list = parse_rules("  , ; \n\t ").unwrap();
        assert!(!list.matches("example.com", 443));
        assert_eq!(normalize("  , ; ").unwrap(), "");
    }

    #[test]
    fn parses_and_matches_ipv4_ipv6_cidr_domain_and_ports() {
        let raw = "203.0.113.10:22, 10.20.0.5/16; [2001:db8::1]:2222 \n fd00::/8 *.corp.example.com:443 .internal.lan gitlab";
        let list = parse_rules(raw).unwrap();
        assert!(list.matches("203.0.113.10", 22));
        assert!(!list.matches("203.0.113.10", 443));

        assert!(list.matches("10.20.99.1", 22));
        assert!(!list.matches("10.21.0.1", 22));

        assert!(list.matches("2001:db8::1", 2222));
        assert!(list.matches("[2001:db8::1]", 2222));
        assert!(!list.matches("2001:db8::1", 22));

        assert!(list.matches("fd12:3456::1", 80));
        assert!(!list.matches("fe80::1", 80));

        assert!(list.matches("api.corp.example.com", 443));
        assert!(list.matches("corp.example.com.", 443));
        assert!(!list.matches("api.corp.example.com", 8443));
        assert!(!list.matches("notcorp.example.com", 443));

        assert!(list.matches("db.internal.lan", 5432));
        assert!(list.matches("gitlab", 22));
        assert!(list.matches("runner.gitlab", 22));
    }

    #[test]
    fn cidr_boundary_masks_and_canonical_formatting_work() {
        let exact_slash32 = parse_rules("198.51.100.4/32").unwrap();
        assert!(exact_slash32.matches("198.51.100.4", 80));
        assert!(!exact_slash32.matches("198.51.100.5", 80));

        let list = parse_rules("10.20.1.99/16 198.51.100.4/32 128.0.0.0/1 [fd00::1/64]:443").unwrap();
        assert!(list.matches("10.20.255.255", 80));
        assert!(list.matches("200.1.1.1", 80));
        assert!(!list.matches("64.1.1.1", 80));
        assert!(list.matches("fd00::dead:beef", 443));
        assert!(!list.matches("fd00::dead:beef", 80));

        assert_eq!(
            list.format_canonical(),
            "10.20.0.0/16 198.51.100.4/32 128.0.0.0/1 [fd00::/64]:443"
        );
    }

    #[test]
    fn rejects_invalid_rules_and_loopback() {
        for bad in [
            "127.0.0.1",
            "127.0.0.0/8",
            "::1",
            "[::1]:22",
            "localhost",
            "sub.localhost:8080",
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/33",
            "fd00::/129",
            "203.0.113.10:0",
            "203.0.113.10:70000",
            "999.1.1.1",
            "-bad.example.com",
            "bad-.example.com",
            "*",
            "foo.*.example.com",
            "[2001:db8::1",
            "2001:db8::1]:22",
            "2001:db8:1::/64:22",
        ] {
            assert!(parse_rules(bad).is_err(), "expected error for {bad}");
        }
    }
}
