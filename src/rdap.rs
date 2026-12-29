//! Domain registration data over RDAP, the HTTPS successor to WHOIS.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Mutex;

use serde_json::Value;

use crate::https::{self, date_text_row};
use crate::ip::prefix_match;
use crate::lookup::{Report, Row};
use crate::proxy::Route;
use crate::whois::candidates;

/// IANA's list of which RDAP server handles which top-level domain.
const DIRECTORY: &str = "https://data.iana.org/rdap/dns.json";
/// The same for blocks of IP addresses.
const IPV4_DIRECTORY: &str = "https://data.iana.org/rdap/ipv4.json";
const IPV6_DIRECTORY: &str = "https://data.iana.org/rdap/ipv6.json";

/// Returns `Ok(None)` if the registry has no RDAP server.
pub fn lookup(route: &Route, domain: &str) -> Result<Option<Report>, String> {
    let tld = domain.rsplit('.').next().unwrap_or(domain);
    let Some(server) = directory(route, DIRECTORY, |list| find_server(list, tld))? else { return Ok(None) };
    let host = server.trim_start_matches("https://").split('/').next().unwrap_or_default();

    // Only registered names are known, so try www.example.com, then example.com.
    for candidate in candidates(domain) {
        let response = https::get(route, &format!("{server}/domain/{candidate}"))?;
        match response.status {
            200 => {
                let data: Value = serde_json::from_slice(&response.body)
                    .map_err(|e| format!("{host} sent an unreadable answer: {e}"))?;
                let mut rows = vec![Row {
                    label: "Domain".into(),
                    value: candidate.into(),
                    note: format!("from {host}"),
                    ..Row::default()
                }];
                rows.extend(summary(&data));
                let raw = serde_json::to_string_pretty(&data).ok();
                return Ok(Some(Report { rows, message: None, raw }));
            }
            // Some registries call a name they cannot register a bad request.
            400 | 404 => {}
            status => return Err(format!("{host} answered with error {status}")),
        }
    }
    Ok(Some(Report {
        message: Some(format!("{host} has no registration for this domain")),
        ..Report::default()
    }))
}

/// Finds who an IP address block is assigned to.
pub fn lookup_ip(route: &Route, ip: IpAddr) -> Result<Report, String> {
    let list = if ip.is_ipv4() { IPV4_DIRECTORY } else { IPV6_DIRECTORY };
    let Some(server) = directory(route, list, |list| find_ip_server(list, ip))? else {
        return Ok(Report {
            message: Some("No registry is listed for this address".into()),
            ..Report::default()
        });
    };
    let response = https::get(route, &format!("{server}/ip/{ip}"))?;
    match response.status {
        200 => {
            let data: Value = serde_json::from_slice(&response.body)
                .map_err(|e| format!("the registry sent an unreadable answer: {e}"))?;
            Ok(Report {
                rows: ip_summary(&data),
                message: None,
                raw: serde_json::to_string_pretty(&data).ok(),
            })
        }
        404 => Ok(Report {
            message: Some("The registry has no owner for this address".into()),
            ..Report::default()
        }),
        status => Err(format!("the registry answered with error {status}")),
    }
}

/// Downloads an IANA list once, then searches it.
fn directory<T>(
    route: &Route,
    url: &'static str,
    search: impl Fn(&Value) -> Option<T>,
) -> Result<Option<T>, String> {
    static CACHE: Mutex<BTreeMap<&str, Value>> = Mutex::new(BTreeMap::new());
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if !cache.contains_key(url) {
        let response = https::get(route, url)?;
        if response.status != 200 {
            return Err(format!("the RDAP directory answered with error {}", response.status));
        }
        let list = serde_json::from_slice(&response.body)
            .map_err(|e| format!("the RDAP directory is unreadable: {e}"))?;
        cache.insert(url, list);
    }
    Ok(cache.get(url).and_then(search))
}

/// Each service is a pair: a list of endings and a list of server addresses.
fn find_server(directory: &Value, tld: &str) -> Option<String> {
    let has = |list: &Value| {
        list.as_array()
            .is_some_and(|l| l.iter().any(|t| t.as_str().is_some_and(|t| t.eq_ignore_ascii_case(tld))))
    };
    let service = directory["services"].as_array()?.iter().find(|service| has(&service[0]))?;
    secure_address(service)
}

/// The most specific block that contains the address decides.
fn find_ip_server(directory: &Value, ip: IpAddr) -> Option<String> {
    let best = |service: &Value| {
        let blocks = service[0].as_array()?;
        blocks.iter().filter_map(Value::as_str).filter_map(|block| prefix_match(block, ip)).max()
    };
    let services = directory["services"].as_array()?;
    let (_, service) = services
        .iter()
        .filter_map(|service| Some((best(service)?, service)))
        .max_by_key(|(length, _)| *length)?;
    secure_address(service)
}

fn secure_address(service: &Value) -> Option<String> {
    service[1]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .find(|url| url.starts_with("https://"))
        .map(|url| url.trim_end_matches('/').to_owned())
}

fn ip_summary(data: &Value) -> Vec<Row> {
    let row = |label: &str, value: String, note: &str| Row {
        label: label.into(),
        value,
        note: note.into(),
        ..Row::default()
    };
    let text = |key: &str| data[key].as_str().filter(|text| !text.is_empty());
    let entities = all_entities(data);
    let has_role = |entity: &Value, role: &str| {
        entity["roles"].as_array().is_some_and(|roles| roles.iter().any(|r| r == role))
    };
    // Some registries also list maintainer accounts as registrants.
    let owner = entities.iter().find(|entity| {
        has_role(entity, "registrant") && contact_field(entity, "kind").is_some_and(|k| k == "org")
    });

    let mut rows = Vec::new();
    if let Some(name) = owner.and_then(|owner| contact_name(owner)) {
        rows.push(row("Owner", name, ""));
    }
    if let Some(name) = text("name") {
        rows.push(row("Network", name.to_owned(), ""));
    }
    if let (Some(start), Some(end)) = (text("startAddress"), text("endAddress")) {
        let blocks: Vec<String> = data["cidr0_cidrs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|block| {
                let start = block["v4prefix"].as_str().or(block["v6prefix"].as_str())?;
                // One registry sends the length as text.
                let length = &block["length"];
                let length = length.as_u64().or_else(|| length.as_str()?.parse().ok())?;
                Some(format!("{start}/{length}"))
            })
            .collect();
        rows.push(row("Range", format!("{start} – {end}"), &blocks.join(", ")));
    }
    let country = text("country").map(str::to_owned).or_else(|| owner.and_then(|o| country(o)));
    if let Some(country) = country {
        rows.push(row("Country", country, "Where the range is registered, not where the server is"));
    }
    let abuse = entities
        .iter()
        .filter(|entity| has_role(entity, "abuse"))
        .find_map(|entity| contact_field(entity, "email"));
    if let Some(email) = abuse {
        rows.push(row("Report abuse", email.to_owned(), ""));
    }
    rows.extend(events(data));
    rows
}

/// Contacts can be nested in others. Outer ones come first.
fn all_entities(data: &Value) -> Vec<&Value> {
    let mut found: Vec<&Value> = Vec::new();
    let mut level: Vec<&Value> = data["entities"].as_array().into_iter().flatten().collect();
    while !level.is_empty() {
        let next = level.iter().flat_map(|e| e["entities"].as_array().into_iter().flatten()).collect();
        found.append(&mut level);
        level = next;
    }
    found
}

/// The last line of the postal address, where registries put the country.
fn country(entity: &Value) -> Option<String> {
    let fields = entity["vcardArray"][1].as_array()?;
    let label = fields.iter().find(|field| field[0] == "adr")?[1]["label"].as_str()?;
    label.lines().last().map(|line| line.trim().to_owned()).filter(|line| !line.is_empty())
}

fn summary(data: &Value) -> Vec<Row> {
    let list = |key: &str| data[key].as_array().map(Vec::as_slice).unwrap_or_default();
    let row = |label: &str, value: String| Row { label: label.into(), value, ..Row::default() };
    let mut rows = Vec::new();

    let registrar = list("entities").iter().find(|entity| {
        entity["roles"].as_array().is_some_and(|roles| roles.iter().any(|r| r == "registrar"))
    });
    if let Some(name) = registrar.and_then(contact_name) {
        rows.push(row("Registrar", name));
    }
    rows.extend(events(data));
    for status in list("status").iter().filter_map(Value::as_str) {
        rows.push(row("Status", status.to_owned()));
    }
    if let Some(signed) = data["secureDNS"]["delegationSigned"].as_bool() {
        rows.push(row("DNSSEC", if signed { "Signed" } else { "Not signed" }.into()));
    }
    rows
}

fn events(data: &Value) -> Vec<Row> {
    let events = data["events"].as_array().map(Vec::as_slice).unwrap_or_default();
    [("registration", "Registered"), ("last changed", "Updated"), ("expiration", "Expires")]
        .into_iter()
        .filter_map(|(action, label)| {
            let event = events.iter().find(|event| event["eventAction"] == action)?;
            Some(date_text_row(label, event["eventDate"].as_str()?))
        })
        .collect()
}

/// Contacts are vCards: `["vcard", [["fn", {}, "text", "Name"], …]]`.
fn contact_field<'a>(entity: &'a Value, name: &str) -> Option<&'a str> {
    let fields = entity["vcardArray"][1].as_array()?;
    fields.iter().find(|field| field[0] == name)?[3].as_str().filter(|text| !text.is_empty())
}

fn contact_name(entity: &Value) -> Option<String> {
    contact_field(entity, "fn").map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn finds_the_server() {
        let directory = json!({"services": [
            [["com", "net"], ["https://a.example/v1/"]],
            [["old"], ["http://b.example/"]],
        ]});
        assert_eq!(find_server(&directory, "net").as_deref(), Some("https://a.example/v1"));
        assert_eq!(find_server(&directory, "old"), None);
        assert_eq!(find_server(&directory, "de"), None);
        assert_eq!(find_server(&json!({}), "com"), None);
    }

    #[test]
    fn finds_the_server_for_an_address() {
        let directory = json!({"services": [
            [["5.0.0.0/8"], ["https://wide.example/"]],
            [["5.9.0.0/16", "9.0.0.0/8"], ["http://narrow.example/", "https://narrow.example/"]],
        ]});
        let find = |ip: &str| find_ip_server(&directory, ip.parse().unwrap());
        assert_eq!(find("5.9.0.1").as_deref(), Some("https://narrow.example"));
        assert_eq!(find("5.8.0.1").as_deref(), Some("https://wide.example"));
        assert_eq!(find("6.0.0.1"), None);
    }

    #[test]
    fn summarises_an_address() {
        let contact = |role: &str, name: &str, kind: &str| json!({
            "roles": [role],
            "vcardArray": ["vcard", [["fn", {}, "text", name], ["kind", {}, "text", kind],
                ["adr", {"label": "Street 1\nCity\nNorway"}, "text", []],
                ["email", {}, "text", "abuse@a.example"]]],
        });
        let mut abuse = contact("abuse", "Desk", "group");
        abuse["entities"] = json!([contact("registrant", "Company AS", "org")]);
        let rows = ip_summary(&json!({
            "name": "NET-1", "startAddress": "1.0.0.0", "endAddress": "1.0.0.255",
            "cidr0_cidrs": [{"v4prefix": "1.0.0.0", "length": "24"}],
            "entities": [contact("registrant", "ACCOUNT-MNT", "individual"), abuse],
        }));
        let got: Vec<_> = rows.iter().map(|r| (r.label.as_str(), r.value.as_str())).collect();
        assert_eq!(got, [
            ("Owner", "Company AS"),
            ("Network", "NET-1"),
            ("Range", "1.0.0.0 – 1.0.0.255"),
            ("Country", "Norway"),
            ("Report abuse", "abuse@a.example"),
        ]);
        assert_eq!(rows[2].note, "1.0.0.0/24");
        assert!(ip_summary(&json!([])).is_empty());
    }

    #[test]
    fn summarises_a_domain() {
        let rows = summary(&json!({
            "entities": [
                {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Someone"]]]},
                {"roles": ["registrar"], "vcardArray": ["vcard", [
                    ["version", {}, "text", "4.0"], ["fn", {}, "text", "Some Registrar"]]]},
            ],
            "events": [
                {"eventAction": "expiration", "eventDate": "2034-12-13T12:00:00.123Z"},
                {"eventAction": "registration", "eventDate": "before 1996"},
            ],
            "status": ["active"],
            "secureDNS": {"delegationSigned": true},
        }));
        let got: Vec<_> = rows.iter().map(|r| (r.label.as_str(), r.value.as_str())).collect();
        assert_eq!(got, [
            ("Registrar", "Some Registrar"),
            ("Registered", "before 1996"),
            ("Expires", "2034-12-13"),
            ("Status", "active"),
            ("DNSSEC", "Signed"),
        ]);
        assert!(summary(&json!([])).is_empty());
    }
}
