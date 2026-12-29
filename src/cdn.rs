//! Recognises content delivery networks (CDNs), which stand between visitors
//! and a site's own server.

/// Networks used only, or almost only, for the CDN itself. Providers that also
/// rent out servers from the same network (Amazon, CDN77, Gcore) are left out,
/// and recognised by host name instead.
const NETWORKS: [(u32, &str); 9] = [
    (13335, "Cloudflare"),
    (209242, "Cloudflare"),
    (54113, "Fastly"),
    (16625, "Akamai"),
    (20940, "Akamai"),
    (19551, "Imperva"),
    (30148, "Sucuri"),
    (30081, "CacheFly"),
    (200325, "Bunny"),
];

/// Endings of names that sites are aliased to, or that CDN servers carry.
/// Not cdn77.com, which its owner also uses for ordinary rented servers.
const HOSTS: [(&str, &str); 22] = [
    ("cdn.cloudflare.net", "Cloudflare"),
    ("cloudfront.net", "Amazon CloudFront"),
    ("fastly.net", "Fastly"),
    ("fastlylb.net", "Fastly"),
    ("akamaiedge.net", "Akamai"),
    ("akamaized.net", "Akamai"),
    ("akamai.net", "Akamai"),
    ("edgekey.net", "Akamai"),
    ("edgesuite.net", "Akamai"),
    ("akamaitechnologies.com", "Akamai"),
    ("azureedge.net", "Azure CDN"),
    ("azurefd.net", "Azure Front Door"),
    ("t-msedge.net", "Azure Front Door"),
    ("incapdns.net", "Imperva"),
    ("impervadns.net", "Imperva"),
    ("sucuri.net", "Sucuri"),
    ("b-cdn.net", "Bunny"),
    ("bunnyinfra.net", "Bunny"),
    ("kxcdn.com", "KeyCDN"),
    ("cdn77.org", "CDN77"),
    ("cachefly.net", "CacheFly"),
    ("gcdn.co", "Gcore"),
];

pub fn by_network(number: u32) -> Option<&'static str> {
    NETWORKS.iter().find(|(asn, _)| *asn == number).map(|(_, name)| *name)
}

pub fn by_host(host: &str) -> Option<&'static str> {
    HOSTS.iter().find(|(ending, _)| is_within(host, ending)).map(|(_, name)| *name)
}

/// `host` is `parent` or a name below it.
pub fn is_within(host: &str, parent: &str) -> bool {
    host.strip_suffix(parent).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_cdns() {
        assert_eq!(by_network(13335), Some("Cloudflare"));
        assert_eq!(by_network(16509), None);
        assert_eq!(by_host("d1.cloudfront.net"), Some("Amazon CloudFront"));
        assert_eq!(by_host("bbc.map.fastly.net"), Some("Fastly"));
        // Only whole labels count.
        assert_eq!(by_host("notfastly.net"), None);
        assert_eq!(by_host("unn-sto.cdn77.com"), None);
        assert_eq!(by_host("fastly.net.example.com"), None);
    }
}
