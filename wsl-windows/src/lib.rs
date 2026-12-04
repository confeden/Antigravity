//! Decode and combine completed Windows WSL registration queries.
//!
//! The caller owns process custody and admits each query result before decoding it.

#[cfg(windows)]
mod native_discovery;
#[cfg(windows)]
mod native_path;
#[cfg(windows)]
pub use native_discovery::observe_registered_distributions;

use std::sync::atomic::{AtomicBool, Ordering};

type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub name: String,
    pub running: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryObservation {
    pub registrations: Vec<Registration>,
    pub error: Option<String>,
}

/// Decodes names from successful query stdout in their reported order.
pub fn names(bytes: &[u8]) -> Result<Vec<String>> {
    let text = if bytes.contains(&0) {
        if bytes.len() % 2 != 0 {
            return Err("WSL registration output has truncated UTF-16".into());
        }
        let units: Vec<_> = bytes.chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
        String::from_utf16(&units).map_err(|_| "WSL registration output has invalid UTF-16")?
    } else {
        String::from_utf8(bytes.to_vec()).map_err(|_| "WSL registration output has invalid UTF-8")?
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut result = Vec::new();
    for line in text.lines() {
        if line.is_empty() { continue; }
        if line.chars().any(char::is_control) || result.iter().any(|old| old == line) {
            return Err("WSL registration output has invalid or ambiguous names".into());
        }
        result.push(line.to_owned());
    }
    Ok(result)
}

/// Receives the registered list first, then the running list. A secondary
/// failure leaves the registered names available with unknown running state.
/// The callback owns the initial cancellation check and each native query.
pub fn observe_queries<F>(cancelled: &AtomicBool, mut query_names: F) -> Result<DiscoveryObservation>
where F: FnMut(bool) -> Result<Vec<String>> {
    let registered = query_names(false)?;
    if cancelled.load(Ordering::SeqCst) { return Err("WSL discovery cancelled".into()); }
    let running = query_names(true);
    if cancelled.load(Ordering::SeqCst) { return Err("WSL discovery cancelled".into()); }
    let running = running.and_then(|running| {
        if running.iter().any(|name| !registered.contains(name)) {
            Err("WSL registrations changed during discovery; refresh the list".into())
        } else { Ok(running) }
    });
    let (running, error) = match running {
        Ok(running) => (Some(running), None),
        Err(error) => (None, Some(error)),
    };
    Ok(DiscoveryObservation {
        registrations: registered.into_iter().map(|name| Registration {
            running: running.as_ref().map(|running| running.contains(&name)), name,
        }).collect(),
        error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_unicode_registration_names_and_empty_list() {
        let text = "\u{feff}Ubuntu\r\nДистрибутив с пробелом\r\n";
        let utf16: Vec<_> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(names(&utf16).unwrap(), ["Ubuntu", "Дистрибутив с пробелом"]);
        assert_eq!(names(b"Ubuntu\r\n").unwrap(), ["Ubuntu"]);
        assert!(names(b"").unwrap().is_empty());
        assert!(names(b"Ubuntu\nUbuntu\n").is_err());
        assert!(names(&[0, 0, 1]).is_err());
        assert_eq!(names(&[0xff]).unwrap_err(), "WSL registration output has invalid UTF-8");
    }

    #[test]
    fn secondary_failure_preserves_registered_names_and_unknown_running_state() {
        let cancelled = AtomicBool::new(false);
        let primary: Vec<_> = "Ubuntu\r\nДистрибутив с пробелом\r\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let observation = observe_queries(&cancelled, |running| {
            if running {
                Err("synthetic secondary failure".into())
            } else {
                names(&primary)
            }
        })
        .unwrap();
        assert_eq!(observation.error.as_deref(), Some("synthetic secondary failure"));
        assert_eq!(
            observation.registrations,
            [
                Registration { name: "Ubuntu".into(), running: None },
                Registration { name: "Дистрибутив с пробелом".into(), running: None },
            ]
        );
    }

    #[test]
    fn running_names_confirm_membership_or_report_changed_registration() {
        let cancelled = AtomicBool::new(false);
        let observe_running = |name: &str| {
            observe_queries(&cancelled, |running| {
                if running {
                    Ok(vec![name.into()])
                } else {
                    Ok(vec!["Ubuntu".into(), "Debian".into()])
                }
            })
            .unwrap()
        };

        let consistent = observe_running("Debian");
        assert_eq!(consistent.error, None);
        assert_eq!(
            consistent.registrations,
            [
                Registration { name: "Ubuntu".into(), running: Some(false) },
                Registration { name: "Debian".into(), running: Some(true) },
            ]
        );

        let changed = observe_running("Unregistered");
        assert_eq!(
            changed.error.as_deref(),
            Some("WSL registrations changed during discovery; refresh the list")
        );
        assert_eq!(
            changed.registrations,
            [
                Registration { name: "Ubuntu".into(), running: None },
                Registration { name: "Debian".into(), running: None },
            ]
        );
    }

    #[test]
    fn primary_error_and_cancellation_remain_errors() {
        let cancelled = AtomicBool::new(false);
        let mut calls = 0;
        let result = observe_queries(&cancelled, |_| { calls += 1; Err("primary failure".into()) });
        assert_eq!(result.unwrap_err(), "primary failure");
        assert_eq!(calls, 1);

        let mut queried = Vec::new();
        let result = observe_queries(&cancelled, |running| {
            queried.push(running);
            cancelled.store(true, Ordering::SeqCst);
            Ok(vec!["Ubuntu".into()])
        });
        assert_eq!(result.unwrap_err(), "WSL discovery cancelled");
        assert_eq!(queried, [false]);

        cancelled.store(false, Ordering::SeqCst);
        let result = observe_queries(&cancelled, |running| {
            if running { cancelled.store(true, Ordering::SeqCst); Err("cancelled secondary".into()) }
            else { Ok(vec!["Ubuntu".into()]) }
        });
        assert_eq!(result.unwrap_err(), "WSL discovery cancelled");
    }
}
