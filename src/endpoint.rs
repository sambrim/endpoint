//! What the user can add to the sidebar, and how it is saved between runs.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::{fs, io};

use hickory_resolver::proto::rr::Name;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Something the user wants to inspect. New kinds become new variants here;
/// the `type` tag keeps files saved by older versions readable.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Endpoint {
    Domain { name: String },
    Ip { address: IpAddr },
}

impl Endpoint {
    /// Accepts a domain, an IP address or a pasted URL, and normalises it.
    pub fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        if let Ok(address) = input.parse() {
            return Ok(Self::ip(address));
        }
        if let Some((start, length)) = input.split_once('/')
            && start.parse::<IpAddr>().is_ok()
            && !length.is_empty()
            && length.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("Enter a single IP address, not a range".into());
        }
        let rest = input.split_once("://").map_or(input, |(_, rest)| rest);
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let host = host.rsplit('@').next().unwrap_or_default();
        // IPv6 addresses in URLs are written as [2001:db8::1]:443.
        if let Some(address) =
            host.strip_prefix('[').and_then(|h| h.split_once(']')).and_then(|(ip, _)| ip.parse().ok())
        {
            return Ok(Self::ip(address));
        }
        let host = match host.rsplit_once(':') {
            Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
            _ => host,
        };
        let host = host.trim_end_matches('.');

        if host.is_empty() {
            return Err("Enter a domain or an IP address".into());
        }
        if let Ok(address) = host.parse() {
            return Ok(Self::ip(address));
        }
        let invalid = || format!("“{host}” is not a valid domain or IP address");

        // Converts international names to the ASCII form used in DNS.
        let name = Name::from_utf8(host)
            .map_err(|_| invalid())?
            .to_ascii()
            .trim_end_matches('.')
            .to_lowercase();
        let labels: Vec<&str> = name.split('.').collect();
        let valid = labels.iter().all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
        if !valid {
            return Err(invalid());
        }
        if labels.len() < 2 {
            return Err(format!("“{host}” needs an ending, such as .com"));
        }
        if labels[labels.len() - 1].bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("“{host}” is not a complete IP address"));
        }
        Ok(Self::Domain { name })
    }

    fn ip(address: IpAddr) -> Self {
        // Writes ::ffff:1.2.3.4 as the IPv4 address it stands for.
        Self::Ip { address: address.to_canonical() }
    }

    pub fn name(&self) -> String {
        match self {
            Self::Domain { name } => name.clone(),
            Self::Ip { address } => address.to_string(),
        }
    }
}

/// Loads the saved list. A missing file is an empty list.
pub fn load(path: &Path) -> io::Result<Vec<Endpoint>> {
    load_json(path)
}

pub fn save(path: &Path, endpoints: &[Endpoint]) -> io::Result<()> {
    save_json(path, endpoints)
}

pub fn load_json<T: DeserializeOwned + Default>(path: &Path) -> io::Result<T> {
    match fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e),
    }
}

/// Writes to a temporary file first, so a crash cannot leave a half-written file.
pub fn save_json<T: Serialize + ?Sized>(path: &Path, value: &T) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let temp: PathBuf = path.with_extension("json.tmp");
    fs::write(&temp, serde_json::to_vec_pretty(value)?)?;
    fs::rename(&temp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(input: &str) -> String {
        Endpoint::parse(input).unwrap().name()
    }

    #[test]
    fn normalises_input() {
        assert_eq!(parsed("  Example.COM. "), "example.com");
        assert_eq!(parsed("https://user@www.example.com:8443/a?b#c"), "www.example.com");
        assert_eq!(parsed("example.com?x=1"), "example.com");
        assert_eq!(parsed("bücher.de"), "xn--bcher-kva.de");
        assert_eq!(parsed("_dmarc.example.com"), "_dmarc.example.com");
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            "", "https://", "localhost", "a..com", "-a.com", "a b.com", "192.168.0",
            "192.168.0.256", "10.0.0.0/8", "2001:db8::/32", "[::1", "fe80::1%eth0", "a\\.b.com",
        ] {
            assert!(Endpoint::parse(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn accepts_ip_addresses() {
        for (input, expected) in [
            (" 192.168.0.1 ", "192.168.0.1"),
            ("2001:DB8:0::1", "2001:db8::1"),
            ("::ffff:1.2.3.4", "1.2.3.4"),
            ("https://1.2.3.4:8443/x", "1.2.3.4"),
            ("1.2.3.4:80", "1.2.3.4"),
            ("https://[2001:db8::1]:443/", "2001:db8::1"),
        ] {
            let endpoint = Endpoint::parse(input).unwrap();
            assert!(matches!(endpoint, Endpoint::Ip { .. }), "{input}");
            assert_eq!(endpoint.name(), expected);
        }
    }

    #[test]
    fn saves_and_loads() {
        let dir = std::env::temp_dir().join(format!("endpoint-test-{}", std::process::id()));
        let path = dir.join("nested/endpoints.json");
        assert_eq!(load(&path).unwrap(), []);
        let list = ["example.com", "1.2.3.4", "::1"].map(|e| Endpoint::parse(e).unwrap()).to_vec();
        save(&path, &list).unwrap();
        assert_eq!(load(&path).unwrap(), list);
        // Written by the first version.
        fs::write(&path, r#"[{"type":"domain","name":"a.com"}]"#).unwrap();
        assert_eq!(load(&path).unwrap()[0].name(), "a.com");
        fs::write(&path, "broken").unwrap();
        assert!(load(&path).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
