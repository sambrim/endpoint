//! Facts about IP addresses that need no network access, and the format of the
//! DNS service that tells which network announces an address.

use std::net::{IpAddr, Ipv4Addr};

/// Addresses that no public registry assigns to an owner.
pub struct Special {
    pub name: &'static str,
    /// A device could answer at this address.
    pub reachable: bool,
}

pub fn special(ip: IpAddr) -> Option<Special> {
    let (name, reachable) = match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            if ip.is_loopback() {
                ("Loopback address: this computer itself", true)
            } else if ip.is_private() {
                ("Private address, used inside homes and offices", true)
            } else if ip.is_link_local() {
                ("Link-local address, valid only on one local network", true)
            } else if a == 100 && (64..128).contains(&b) {
                ("Shared address, used inside internet providers and VPNs", true)
            } else if ip.is_documentation() {
                ("Reserved for examples in documentation", false)
            } else if a == 0 {
                ("Not a usable address", false)
            } else if ip.is_multicast() {
                ("Multicast address, for groups of devices", false)
            } else if a >= 240 {
                ("Reserved address", false)
            } else {
                return None;
            }
        }
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            if ip.is_loopback() {
                ("Loopback address: this computer itself", true)
            } else if ip.is_unspecified() {
                ("Not a usable address", false)
            } else if first & 0xfe00 == 0xfc00 {
                ("Private address, used inside homes and offices", true)
            } else if first & 0xffc0 == 0xfe80 {
                ("Link-local address, valid only on one local network", false)
            } else if first & 0xff00 == 0xff00 {
                ("Multicast address, for groups of devices", false)
            } else if first == 0x2001 && ip.segments()[1] == 0xdb8 {
                ("Reserved for examples in documentation", false)
            } else {
                return None;
            }
        }
    };
    Some(Special { name, reachable })
}

/// Whether `network`, such as `1.0.0.0/8`, contains `ip`, and its length.
pub fn prefix_match(network: &str, ip: IpAddr) -> Option<u32> {
    let (base, length) = network.split_once('/')?;
    let length: u32 = length.parse().ok()?;
    let (base, ip, bits) = match (base.parse().ok()?, ip) {
        (IpAddr::V4(base), IpAddr::V4(ip)) => {
            (u128::from(base.to_bits()), u128::from(ip.to_bits()), 32)
        }
        (IpAddr::V6(base), IpAddr::V6(ip)) => (base.to_bits(), ip.to_bits(), 128),
        _ => return None,
    };
    let ignored = bits - Some(length).filter(|l| *l <= bits)?;
    // Shifting by the full width is not defined, so handle /0 separately.
    let same = base.checked_shr(ignored).unwrap_or(0) == ip.checked_shr(ignored).unwrap_or(0);
    same.then_some(length)
}

/// The network that announces an address on the internet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub number: u32,
    pub prefix: String,
}

/// Team Cymru's public service answers this name with a TXT record.
pub fn origin_query(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, d]: [u8; 4] = Ipv4Addr::octets(&ip);
            format!("{d}.{c}.{b}.{a}.origin.asn.cymru.com.")
        }
        IpAddr::V6(ip) => {
            let digits = format!("{:032x}", ip.to_bits());
            let reversed: Vec<String> = digits.chars().rev().map(String::from).collect();
            format!("{}.origin6.asn.cymru.com.", reversed.join("."))
        }
    }
}

/// Reads answers such as `13335 209242 | 104.20.16.0/20 | US | arin | 2014-03-28`,
/// keeping the smallest block, which is the one that counts for routing.
pub fn origins(answers: &[String]) -> Vec<Origin> {
    let length = |prefix: &str| {
        prefix.split_once('/').and_then(|(_, length)| length.parse::<u32>().ok()).unwrap_or(0)
    };
    let parsed: Vec<(Vec<u32>, &str)> = answers
        .iter()
        .filter_map(|answer| {
            let mut parts = answer.split('|').map(str::trim);
            let numbers = parts.next()?.split(' ').filter_map(|n| n.parse().ok()).collect();
            Some((numbers, parts.next()?))
        })
        .collect();
    let Some(best) = parsed.iter().map(|(_, prefix)| length(prefix)).max() else {
        return Vec::new();
    };
    let mut found: Vec<Origin> = Vec::new();
    for (numbers, prefix) in parsed.iter().filter(|(_, prefix)| length(prefix) == best) {
        for &number in numbers {
            if !found.iter().any(|origin| origin.number == number) {
                found.push(Origin { number, prefix: (*prefix).to_owned() });
            }
        }
    }
    found
}

/// Reads `13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US`.
pub fn network_name(answer: &str) -> Option<String> {
    let name = answer.splitn(5, '|').nth(4)?.trim();
    let name = match name.rsplit_once(", ") {
        Some((name, country)) if country.len() == 2 => name,
        _ => name,
    };
    let name = name.split_once(" - ").map_or(name, |(_, full)| full);
    (!name.is_empty()).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn knows_special_addresses() {
        for text in [
            "127.0.0.1", "10.1.2.3", "172.31.0.1", "192.168.0.1", "169.254.1.1", "100.64.0.1",
            "0.0.0.0", "224.0.0.1", "255.255.255.255", "192.0.2.1", "::", "::1", "fd00::1",
            "fe80::1", "ff02::1", "2001:db8::1",
        ] {
            assert!(special(ip(text)).is_some(), "{text}");
        }
        for text in ["1.1.1.1", "172.32.0.1", "100.128.0.1", "192.169.0.1", "2606:4700::1111"] {
            assert!(special(ip(text)).is_none(), "{text}");
        }
    }

    #[test]
    fn matches_prefixes() {
        assert_eq!(prefix_match("104.16.0.0/12", ip("104.20.23.154")), Some(12));
        assert_eq!(prefix_match("104.16.0.0/12", ip("104.32.0.1")), None);
        assert_eq!(prefix_match("2606:4700::/32", ip("2606:4700:10::1")), Some(32));
        assert_eq!(prefix_match("::/0", ip("2606::1")), Some(0));
        assert_eq!(prefix_match("0.0.0.0/0", ip("2606::1")), None);
        assert_eq!(prefix_match("1.0.0.0/33", ip("1.0.0.1")), None);
        assert_eq!(prefix_match("broken", ip("1.0.0.1")), None);
    }

    #[test]
    fn reads_network_answers() {
        assert_eq!(origin_query(ip("1.2.3.4")), "4.3.2.1.origin.asn.cymru.com.");
        let v6 = origin_query(ip("2001:db8::1"));
        assert!(v6.starts_with("1.0.0.0.0.") && v6.contains(".8.b.d.0.1.0.0.2.origin6."), "{v6}");

        let found = origins(&[
            "1 | 104.0.0.0/8 | US | arin | 2014-03-28".into(),
            "13335 209242 | 104.20.16.0/20 | US | arin | 2014-03-28".into(),
        ]);
        let got: Vec<_> = found.iter().map(|o| (o.number, o.prefix.as_str())).collect();
        assert_eq!(got, [(13335, "104.20.16.0/20"), (209242, "104.20.16.0/20")]);
        assert!(origins(&["nonsense".into()]).is_empty());

        let name = |text| network_name(text).unwrap();
        assert_eq!(name("13335 | US | arin | 2010 | CLOUDFLARENET - Cloudflare, Inc., US"), "Cloudflare, Inc.");
        assert_eq!(name("1 | NO | ripencc | 2010 | UNINETT, NO"), "UNINETT");
    }
}
