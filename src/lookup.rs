//! Runs every lookup for a domain and streams each section back as it finishes.

use std::net::IpAddr;
use std::sync::OnceLock;

use hickory_resolver::config::ResolveHosts;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use hickory_resolver::{Resolver, TokioResolver};
use tokio::runtime::Runtime;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use crate::doh::{self, DnsError};
use crate::endpoint::Endpoint;
use crate::proxy::Route;
use crate::{cdn, https, ip, rdap, whois};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Addresses,
    Cdn,
    Network,
    Announcer,
    ReverseDns,
    Alias,
    Nameservers,
    Mail,
    Text,
    Dmarc,
    Authority,
    Certificates,
    Https,
    Registration,
}

impl Section {
    /// Display order.
    const DOMAIN: [Self; 11] = [
        Self::Addresses,
        Self::Cdn,
        Self::Alias,
        Self::Nameservers,
        Self::Mail,
        Self::Text,
        Self::Dmarc,
        Self::Authority,
        Self::Certificates,
        Self::Https,
        Self::Registration,
    ];
    const IP: [Self; 5] =
        [Self::Network, Self::Cdn, Self::Announcer, Self::ReverseDns, Self::Https];

    pub fn all_for(endpoint: &Endpoint) -> &'static [Self] {
        match endpoint {
            Endpoint::Domain { .. } => &Self::DOMAIN,
            Endpoint::Ip { .. } => &Self::IP,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::Addresses => "IP addresses",
            Self::Cdn => "Content delivery network (CDN)",
            Self::Network => "Network owner",
            Self::Announcer => "Announced by (ASN)",
            Self::ReverseDns => "Reverse DNS (PTR)",
            Self::Alias => "Alias (CNAME)",
            Self::Nameservers => "Nameservers (NS)",
            Self::Mail => "Mail servers (MX)",
            Self::Text => "Text records (TXT)",
            Self::Dmarc => "Email policy (DMARC)",
            Self::Authority => "Zone authority (SOA)",
            Self::Certificates => "Allowed certificate issuers (CAA)",
            Self::Https => "HTTPS certificate",
            Self::Registration => "Registration",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Row {
    /// Short tag before the value, e.g. "IPv4".
    pub label: String,
    pub value: String,
    /// Secondary information, e.g. reverse DNS and TTL.
    pub note: String,
    /// Something else that can be looked up from here.
    pub link: Option<Endpoint>,
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub rows: Vec<Row>,
    /// Part of the section failed, or there is nothing to show.
    pub message: Option<String>,
    /// Unprocessed server response, if there is one.
    pub raw: Option<String>,
}

impl Report {
    fn message(text: impl Into<String>) -> Self {
        Self { message: Some(text.into()), ..Self::default() }
    }
}

fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| Runtime::new().expect("could not start the network runtime"))
}

/// Starts all lookups. The channel closes once every section has reported.
pub fn start(endpoint: &Endpoint, route: &Route) -> UnboundedReceiver<(Section, Report)> {
    let (sender, receiver) = unbounded_channel();
    // Starting anew each time means a refresh never shows our own cached answers.
    let dns = match route {
        Some(_) => Ok(Dns::Proxied(doh::Client::new(route))),
        None => build_resolver().map(Dns::System),
    };
    for &section in Section::all_for(endpoint) {
        let (sender, dns, endpoint) = (sender.clone(), dns.clone(), endpoint.clone());
        let route = route.clone();
        runtime().spawn(async move {
            let report = match endpoint {
                Endpoint::Domain { name } => domain_section(section, dns, route, name).await,
                Endpoint::Ip { address } => ip_section(section, dns, route, address).await,
            };
            // Fails only if the page was closed meanwhile.
            let _ = sender.send((section, report));
        });
    }
    receiver
}

async fn domain_section(
    section: Section,
    dns: Result<Dns, String>,
    route: Route,
    domain: String,
) -> Report {
    match (section, dns) {
        (Section::Registration, _) => blocking(move || registration(&route, &domain)).await,
        (Section::Https, _) => blocking(move || https::certificate(&route, &domain)).await,
        (Section::Cdn, Ok(dns)) => domain_cdn(&dns, &domain).await,
        (_, Ok(dns)) => dns_section(&dns, section, &domain).await,
        (_, Err(error)) => Report::message(error),
    }
}

async fn ip_section(
    section: Section,
    dns: Result<Dns, String>,
    route: Route,
    ip: IpAddr,
) -> Report {
    if let Some(special) = ip::special(ip) {
        let message = match section {
            Section::Network => Some(special.name),
            Section::Announcer | Section::Cdn => Some("Only public addresses have this"),
            Section::Https if !special.reachable => Some("Nothing can answer at this address"),
            // The proxy would look on its own network, not on the user's.
            Section::Https | Section::ReverseDns if route.is_some() => {
                Some("Not checked, because a proxy cannot reach your local network")
            }
            _ => None,
        };
        if let Some(message) = message {
            return Report::message(message);
        }
    }
    match (section, dns) {
        (Section::Network, _) => {
            blocking(move || {
                rdap::lookup_ip(&route, ip)
                    .unwrap_or_else(|e| Report::message(format!("Lookup failed: {e}")))
            })
            .await
        }
        (Section::Https, _) => {
            blocking(move || https::certificate(&route, &ip.to_string())).await
        }
        (Section::Announcer, Ok(dns)) => announcer(&dns, ip).await,
        (Section::Cdn, Ok(dns)) => {
            let mut report = cdn_report(vec![(ip, cdn_of(&dns, ip).await)], Vec::new());
            if !report.rows.is_empty() {
                report.message = Some(
                    "If a website uses this address, its own server is hidden behind the CDN.".into(),
                );
            }
            report
        }
        (_, Ok(dns)) => reverse_dns(&dns, ip).await,
        (_, Err(error)) => Report::message(error),
    }
}

fn build_resolver() -> Result<TokioResolver, String> {
    // The builder needs the runtime to be entered.
    let _guard = runtime().enter();
    let failed = |e: NetError| format!("Could not read the system DNS settings: {e}");
    let mut builder = Resolver::builder_tokio().map_err(failed)?;
    // Show what DNS says, not local overrides in /etc/hosts.
    builder.options_mut().use_hosts_file = ResolveHosts::Never;
    builder.build().map_err(failed)
}

/// Runs a lookup that waits on the network without holding up the others.
async fn blocking(lookup: impl FnOnce() -> Report + Send + 'static) -> Report {
    tokio::task::spawn_blocking(lookup).await.unwrap_or_else(|e| Report {
        message: Some(format!("Lookup failed: {e}")),
        ..Report::default()
    })
}

/// Prefers RDAP. WHOIS covers registries without it, and RDAP outages.
fn registration(route: &Route, domain: &str) -> Report {
    let rdap_error = match rdap::lookup(route, domain) {
        Ok(Some(report)) => return report,
        Ok(None) => None,
        Err(e) => Some(e),
    };
    let mut report = whois::lookup(route, domain);
    if let (Some(rdap), Some(whois)) = (rdap_error, &report.message) {
        report.message = Some(format!("{}. RDAP also failed: {rdap}", whois.trim_end_matches('.')));
    }
    report
}

struct Answer {
    data: RData,
    ttl: u32,
}

/// Asks the system's DNS servers, or a public one through the proxy.
#[derive(Clone)]
enum Dns {
    System(TokioResolver),
    Proxied(doh::Client),
}

/// The complete answer, including CNAMEs that were followed on the way.
async fn records(dns: &Dns, name: Name, kind: RecordType) -> Result<Vec<Record>, DnsError> {
    match dns {
        Dns::Proxied(client) => client.lookup(name, kind).await,
        Dns::System(resolver) => match resolver.lookup(name, kind).await {
            Ok(lookup) => Ok(lookup.answers().to_vec()),
            Err(e) if e.is_nx_domain() => Err(DnsError::NoSuchDomain),
            Err(e) if e.is_no_records_found() => Ok(Vec::new()),
            Err(e) => Err(DnsError::Failed(e.to_string())),
        },
    }
}

/// Queries one record type. "No such record" is an empty list, not an error.
async fn query(dns: &Dns, name: Name, kind: RecordType) -> Result<Vec<Answer>, DnsError> {
    Ok(records(dns, name, kind)
        .await?
        .into_iter()
        .filter(|record| record.data.record_type() == kind)
        .map(|record| Answer { data: record.data, ttl: record.ttl })
        .collect())
}

async fn dns_section(dns: &Dns, section: Section, domain: &str) -> Report {
    let host = match section {
        Section::Dmarc => format!("_dmarc.{domain}."),
        // The final dot stops the system's search domains from being appended.
        _ => format!("{domain}."),
    };
    let name = match Name::from_ascii(&host) {
        Ok(name) => name,
        Err(e) => return Report { message: Some(e.to_string()), ..Report::default() },
    };

    let kinds: &[RecordType] = match section {
        Section::Addresses => &[RecordType::A, RecordType::AAAA],
        Section::Alias => &[RecordType::CNAME],
        Section::Nameservers => &[RecordType::NS],
        Section::Mail => &[RecordType::MX],
        Section::Text | Section::Dmarc => &[RecordType::TXT],
        Section::Authority => &[RecordType::SOA],
        Section::Certificates => &[RecordType::CAA],
        _ => unreachable!("handled elsewhere"),
    };

    let mut report = Report::default();
    for &kind in kinds {
        match query(dns, name.clone(), kind).await {
            Ok(mut answers) => {
                if kind == RecordType::MX {
                    answers.sort_by_key(|a| match &a.data {
                        RData::MX(mx) => mx.preference,
                        _ => u16::MAX,
                    });
                }
                for answer in answers {
                    report.rows.extend(rows(dns, section, &answer).await);
                }
            }
            // For DMARC the extra name is simply absent on most domains.
            Err(DnsError::NoSuchDomain) if section == Section::Dmarc => {}
            Err(e) => {
                report.message = Some(match e {
                    DnsError::NoSuchDomain => "This domain does not exist in DNS".into(),
                    DnsError::Failed(e) => format!("{kind} lookup failed: {e}"),
                });
            }
        }
    }
    if report.rows.is_empty() && report.message.is_none() {
        report.message = Some("No records".into());
    }
    report
}

async fn rows(dns: &Dns, section: Section, answer: &Answer) -> Vec<Row> {
    let ttl = format!("TTL {}", duration(answer.ttl.into()));
    let row = |label: &str, value: String, note: String| Row { label: label.into(), value, note, ..Row::default() };

    match &answer.data {
        RData::A(ip) => vec![address_row(dns, IpAddr::V4(ip.0), &ttl).await],
        RData::AAAA(ip) => vec![address_row(dns, IpAddr::V6(ip.0), &ttl).await],
        RData::NS(ns) => {
            let ips = addresses(dns, &ns.0).await;
            let note = if ips.is_empty() { ttl } else { format!("{} · {ttl}", ips.join(", ")) };
            vec![row("", host(&ns.0), note)]
        }
        RData::CNAME(target) => vec![row("", host(&target.0), ttl)],
        RData::MX(mx) if mx.exchange.is_root() => {
            vec![row("", "Accepts no email".into(), format!("Null MX · {ttl}"))]
        }
        RData::MX(mx) => vec![row(&mx.preference.to_string(), host(&mx.exchange), ttl)],
        RData::TXT(txt) => {
            let bytes: Vec<u8> = txt.txt_data.iter().flat_map(|part| part.iter().copied()).collect();
            let value = String::from_utf8_lossy(&bytes).into_owned();
            let note = match text_purpose(&value) {
                Some(purpose) if section == Section::Text => format!("{purpose} · {ttl}"),
                _ => ttl,
            };
            vec![row("", value, note)]
        }
        RData::SOA(soa) => {
            let seconds = |s: i32| duration(s.max(0) as u64);
            vec![
                row("Primary server", host(&soa.mname), ttl),
                row("Contact", contact(&soa.rname), String::new()),
                row("Serial", soa.serial.to_string(), String::new()),
                row(
                    "Timers",
                    format!(
                        "refresh {}, retry {}, expire {}, negative cache {}",
                        seconds(soa.refresh),
                        seconds(soa.retry),
                        seconds(soa.expire),
                        duration(soa.minimum.into()),
                    ),
                    String::new(),
                ),
            ]
        }
        RData::CAA(caa) => {
            let value = String::from_utf8_lossy(&caa.value).into_owned();
            let value = if value.trim() == ";" { "Nobody".into() } else { value };
            vec![row(&caa.tag, value, ttl)]
        }
        other => vec![row("", other.to_string(), ttl)],
    }
}

async fn address_row(dns: &Dns, ip: IpAddr, ttl: &str) -> Row {
    let names = pointers(dns, ip).await.unwrap_or_default();
    let reverse = if names.is_empty() { "no reverse DNS".into() } else { names.join(", ") };
    let cdn = match cdn_of(dns, ip).await {
        Ok(Some(found)) => format!("{} CDN · ", found.name),
        _ => String::new(),
    };
    Row {
        label: if ip.is_ipv4() { "IPv4" } else { "IPv6" }.into(),
        value: ip.to_string(),
        note: format!("{cdn}{reverse} · {ttl}"),
        link: Some(Endpoint::Ip { address: ip }),
    }
}

/// The names an address points back to.
async fn pointers(dns: &Dns, ip: IpAddr) -> Result<Vec<String>, DnsError> {
    let answers = match query(dns, Name::from(ip), RecordType::PTR).await {
        Err(DnsError::NoSuchDomain) => Vec::new(),
        answers => answers?,
    };
    let mut names: Vec<String> = answers
        .iter()
        .filter_map(|answer| match &answer.data {
            RData::PTR(name) => Some(host(&name.0)),
            _ => None,
        })
        .collect();
    names.sort();
    names.dedup();
    Ok(names)
}

async fn reverse_dns(dns: &Dns, ip: IpAddr) -> Report {
    let names = match pointers(dns, ip).await {
        Ok(names) if names.is_empty() => return Report::message("No name is set for this address"),
        Ok(names) => names,
        Err(e) => return Report::message(format!("PTR lookup failed: {}", describe(&e))),
    };
    let mut report = Report::default();
    for name in names {
        let confirmed = match Name::from_ascii(format!("{name}.")) {
            Ok(full) => addresses(dns, &full).await.contains(&ip.to_string()),
            Err(_) => false,
        };
        let note = if confirmed {
            "Confirmed: the name points back to this address"
        } else {
            "Not confirmed: the name does not point back to this address"
        };
        report.rows.push(Row {
            label: "Name".into(),
            link: Endpoint::parse(&name).ok(),
            value: name,
            note: note.into(),
        });
    }
    report
}

async fn texts(dns: &Dns, name: &str) -> Result<Vec<String>, DnsError> {
    let name = Name::from_ascii(name).map_err(|e| DnsError::Failed(e.to_string()))?;
    let answers = match query(dns, name, RecordType::TXT).await {
        Err(DnsError::NoSuchDomain) => Vec::new(),
        answers => answers?,
    };
    Ok(answers
        .iter()
        .filter_map(|answer| match &answer.data {
            RData::TXT(txt) => {
                Some(txt.txt_data.iter().map(|part| String::from_utf8_lossy(part)).collect())
            }
            _ => None,
        })
        .collect())
}

async fn origins(dns: &Dns, ip: IpAddr) -> Result<Vec<ip::Origin>, DnsError> {
    Ok(ip::origins(&texts(dns, &ip::origin_query(ip)).await?))
}

async fn announcer(dns: &Dns, ip: IpAddr) -> Report {
    let origins = match origins(dns, ip).await {
        Ok(origins) => origins,
        Err(e) => return Report::message(format!("Lookup failed: {}", describe(&e))),
    };
    if origins.is_empty() {
        return Report::message("No network announces this address, so it is not in use online");
    }
    let mut report = Report::default();
    for origin in origins {
        let answer = texts(dns, &format!("AS{}.asn.cymru.com.", origin.number)).await;
        let name = answer.unwrap_or_default().first().and_then(|text| ip::network_name(text));
        report.rows.push(Row {
            label: format!("AS{}", origin.number),
            value: name.unwrap_or_else(|| "Unknown name".into()),
            note: format!("Announces {}", origin.prefix),
            ..Row::default()
        });
    }
    report
}

struct FoundCdn {
    name: &'static str,
    reason: String,
}

/// Checks the server's own name first, because it is the more specific clue.
async fn cdn_of(dns: &Dns, ip: IpAddr) -> Result<Option<FoundCdn>, DnsError> {
    if ip::special(ip).is_some() {
        return Ok(None);
    }
    for pointer in pointers(dns, ip).await.unwrap_or_default() {
        if let Some(name) = cdn::by_host(&pointer) {
            return Ok(Some(FoundCdn { name, reason: format!("{ip} is named {pointer}") }));
        }
    }
    Ok(origins(dns, ip).await?.iter().find_map(|origin| {
        let number = origin.number;
        let name = cdn::by_network(number)?;
        Some(FoundCdn { name, reason: format!("{ip} is in its network (AS{number})") })
    }))
}

async fn domain_cdn(dns: &Dns, domain: &str) -> Report {
    let name = match Name::from_ascii(format!("{domain}.")) {
        Ok(name) => name,
        Err(e) => return Report::message(e.to_string()),
    };
    let mut aliases = Vec::new();
    let mut checked = Vec::new();
    for kind in [RecordType::A, RecordType::AAAA] {
        let records = match records(dns, name.clone(), kind).await {
            Ok(records) => records,
            Err(e) => return Report::message(format!("Could not check: {}", describe(&e))),
        };
        for record in records {
            let ip = match &record.data {
                RData::A(ip) => IpAddr::V4(ip.0),
                RData::AAAA(ip) => IpAddr::V6(ip.0),
                RData::CNAME(target) => {
                    let target = host(&target.0);
                    if let Some(name) = cdn::by_host(&target) {
                        aliases.push(FoundCdn { name, reason: format!("Alias to {target}") });
                    }
                    continue;
                }
                _ => continue,
            };
            checked.push((ip, cdn_of(dns, ip).await));
        }
    }
    if checked.is_empty() {
        return Report::message("The domain has no IP addresses to check");
    }

    let mut report = cdn_report(checked, aliases);
    if report.rows.is_empty() {
        let servers = query(dns, name, RecordType::NS).await.unwrap_or_default();
        let cloudflare_dns = servers.iter().any(|answer| {
            matches!(&answer.data, RData::NS(ns) if cdn::is_within(&host(&ns.0), "ns.cloudflare.com"))
        });
        if let (true, Some(message)) = (cloudflare_dns, &mut report.message) {
            message.push_str(". Cloudflare runs this domain's DNS, but visitors do not pass through it");
        }
    }
    report
}

/// One row per CDN, with the first clue for each.
fn cdn_report(
    checked: Vec<(IpAddr, Result<Option<FoundCdn>, DnsError>)>,
    aliases: Vec<FoundCdn>,
) -> Report {
    let mut found = aliases;
    let mut other_addresses = false;
    let mut error = None;
    for (_, result) in checked {
        match result {
            Ok(Some(cdn)) => found.push(cdn),
            Ok(None) => other_addresses = true,
            Err(e) => error = Some(e),
        }
    }
    let by_alias = found.iter().any(|cdn| cdn.reason.starts_with("Alias"));

    let mut report = Report::default();
    for cdn in found {
        if !report.rows.iter().any(|row| row.value == cdn.name) {
            report.rows.push(Row {
                label: "Detected".into(),
                value: cdn.name.into(),
                note: cdn.reason,
                ..Row::default()
            });
        }
    }
    report.message = Some(match (report.rows.is_empty(), error) {
        (true, Some(e)) => format!("Could not check: {}", describe(&e)),
        (true, None) => "No known CDN detected".into(),
        (false, _) if other_addresses && !by_alias => {
            "Only some of the addresses were recognised as a CDN's".into()
        }
        (false, _) => "The addresses, network owner and certificate describe the CDN. \
                       The site's own server is not visible from here."
            .into(),
    });
    report
}

fn describe(error: &DnsError) -> String {
    match error {
        DnsError::NoSuchDomain => "this domain does not exist in DNS".into(),
        DnsError::Failed(e) => e.clone(),
    }
}

async fn addresses(dns: &Dns, name: &Name) -> Vec<String> {
    let mut found = Vec::new();
    for kind in [RecordType::A, RecordType::AAAA] {
        for answer in query(dns, name.clone(), kind).await.unwrap_or_default() {
            match answer.data {
                RData::A(ip) => found.push(ip.0.to_string()),
                RData::AAAA(ip) => found.push(ip.0.to_string()),
                _ => {}
            }
        }
    }
    found
}

fn host(name: &Name) -> String {
    let text = name.to_ascii();
    match text.trim_end_matches('.') {
        "" => ".".into(),
        trimmed => trimmed.to_lowercase(),
    }
}

/// SOA stores the contact address with a dot in place of the @.
fn contact(name: &Name) -> String {
    let mut labels = name.iter().map(|label| String::from_utf8_lossy(label).into_owned());
    match labels.next() {
        Some(user) => format!("{user}@{}", labels.collect::<Vec<_>>().join(".")),
        None => ".".into(),
    }
}

fn text_purpose(value: &str) -> Option<&'static str> {
    let value = value.to_ascii_lowercase();
    if value.starts_with("v=spf1") {
        Some("SPF: who may send email")
    } else if value.contains("verification") || value.starts_with("ms=") {
        Some("Ownership verification")
    } else {
        None
    }
}

fn duration(seconds: u64) -> String {
    let units = [(86_400, "d"), (3_600, "h"), (60, "min"), (1, "s")];
    let mut rest = seconds;
    let mut parts = Vec::new();
    for (size, unit) in units {
        if rest >= size {
            parts.push(format!("{} {unit}", rest / size));
            rest %= size;
        }
    }
    parts.truncate(2);
    if parts.is_empty() { "0 s".into() } else { parts.join(" ") }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{Kind, Proxy};

    #[test]
    fn formats_durations() {
        assert_eq!(duration(0), "0 s");
        assert_eq!(duration(300), "5 min");
        assert_eq!(duration(90_061), "1 d 1 h");
    }

    #[test]
    fn formats_soa_contact() {
        let name = Name::from_ascii("john\\.doe.example.com.").unwrap();
        assert_eq!(contact(&name), "john.doe@example.com");
    }

    #[test]
    fn reports_cdns() {
        let ip = IpAddr::from([1, 1, 1, 1]);
        let found = |name| Ok(Some(FoundCdn { name, reason: "clue".into() }));
        let failed = || Err(DnsError::Failed("timeout".into()));

        let report = cdn_report(vec![(ip, found("Fastly")), (ip, found("Fastly"))], Vec::new());
        assert_eq!(report.rows.len(), 1);
        assert!(report.message.unwrap().contains("not visible"));

        let report = cdn_report(vec![(ip, found("Fastly")), (ip, Ok(None))], Vec::new());
        assert!(report.message.unwrap().contains("Only some"));

        // A failed check must not read as "no CDN".
        let report = cdn_report(vec![(ip, Ok(None)), (ip, failed())], Vec::new());
        assert_eq!(report.message.unwrap(), "Could not check: timeout");
        let report = cdn_report(vec![(ip, Ok(None))], Vec::new());
        assert_eq!(report.message.unwrap(), "No known CDN detected");
    }

    /// Needs internet: `cargo test -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_lookups() {
        let domains = std::env::var("DOMAINS").unwrap_or_else(|_| "example.com".into());
        for domain in domains.split_whitespace() {
            println!("\n######## {domain}");
            // For example PROXY="socks5 127.0.0.1 1080 user password"
            let route = std::env::var("PROXY").ok().map(|text| {
                let mut parts = text.split(' ');
                let kind = match parts.next() {
                    Some("socks5") => Kind::Socks5,
                    Some("https") => Kind::Https,
                    Some("http") => Kind::Http,
                    other => panic!("unknown proxy type {other:?}"),
                };
                let mut next = || parts.next().unwrap_or_default();
                Proxy::new(kind, next(), next(), next(), next()).unwrap()
            });
            let endpoint = Endpoint::parse(domain).unwrap();
            let mut receiver = start(&endpoint, &route);
            let mut count = 0;
            while let Some((section, report)) = receiver.blocking_recv() {
                count += 1;
                println!("== {} {:?}", section.title(), report.message);
                for row in &report.rows {
                    println!("   [{}] {}  ({})", row.label, row.value, row.note);
                }
            }
            assert_eq!(count, Section::all_for(&endpoint).len());
        }
    }
}
