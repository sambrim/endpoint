//! Domain registration data over WHOIS (plain text, TCP port 43).

use std::time::{Duration, Instant};

use gtk4::gio::prelude::*;
use gtk4::gio::{Cancellable, IOErrorEnum};
use gtk4::glib;

use crate::https::date_text_row;
use crate::lookup::{Report, Row};
use crate::proxy::{self, Route, TIMEOUT_SECONDS};

const MAX_RESPONSE: usize = 256 * 1024;

pub fn lookup(route: &Route, domain: &str) -> Report {
    let failed = |message: String| Report { message: Some(message), ..Report::default() };

    let tld = domain.rsplit('.').next().unwrap_or(domain);
    let server = match ask(route, "whois.iana.org", tld) {
        Ok(response) => match registry_server(&response) {
            Some(server) => server,
            None => return failed(format!("No public WHOIS server is listed for .{tld}")),
        },
        Err(e) => return failed(format!("Could not reach whois.iana.org: {e}")),
    };

    // WHOIS only knows registered domains, so for www.example.com we drop
    // labels from the left until the registry recognises the name.
    let mut unrecognised = None;
    let mut not_found = None;
    for candidate in candidates(domain) {
        let response = match ask(route, &server, &request(&server, candidate)) {
            Ok(response) => response,
            Err(e) => return failed(format!("Could not reach {server}: {e}")),
        };
        if is_not_found(&response) {
            not_found.get_or_insert(response);
            continue;
        }
        let mut rows = summary(&response);
        if !rows.is_empty() {
            rows.insert(0, Row {
                label: "Domain".into(),
                value: candidate.into(),
                note: format!("from {server}"),
                ..Row::default()
            });
            return Report { rows, message: None, raw: Some(response) };
        }
        unrecognised.get_or_insert(response);
    }
    match (unrecognised, not_found) {
        (Some(raw), _) => Report {
            message: Some(format!("{server} answered in a format that could not be summarised")),
            raw: Some(raw),
            ..Report::default()
        },
        (None, raw) => Report {
            message: Some(format!("{server} has no registration for this domain")),
            raw,
            ..Report::default()
        },
    }
}

fn ask(route: &Route, server: &str, query: &str) -> Result<String, String> {
    let deadline = Instant::now() + Duration::from_secs(u64::from(TIMEOUT_SECONDS));
    let failed = |e: glib::Error| e.to_string();
    let connection = proxy::open(route, server, 43).map_err(failed)?;
    let request = format!("{query}\r\n");
    let (_, error) = connection
        .output_stream()
        .write_all(request.as_bytes(), Cancellable::NONE)
        .map_err(failed)?;
    if let Some(e) = error {
        return Err(failed(e));
    }

    let input = connection.input_stream();
    let mut response = Vec::new();
    let mut buffer = [0; 8192];
    while response.len() < MAX_RESPONSE {
        match input.read(&mut buffer, Cancellable::NONE) {
            Ok(0) => break,
            Ok(count) => response.extend_from_slice(&buffer[..count]),
            // Some servers reset the connection right after answering.
            Err(e) if e.matches(IOErrorEnum::BrokenPipe) && !response.is_empty() => break,
            Err(e) => return Err(failed(e)),
        }
        if Instant::now() > deadline {
            return Err("the answer took too long".into());
        }
    }
    if response.is_empty() {
        return Err("the server sent no answer".into());
    }
    Ok(String::from_utf8_lossy(&response).replace('\r', ""))
}

fn registry_server(iana: &str) -> Option<String> {
    fields(iana)
        .into_iter()
        .find(|(key, value)| key == "whois" && !value.is_empty())
        .map(|(_, value)| value)
}

/// DENIC only gives details when asked with this prefix.
fn request(server: &str, domain: &str) -> String {
    match server {
        "whois.denic.de" => format!("-T dn,ace {domain}"),
        _ => domain.to_owned(),
    }
}

/// The name itself, then each parent that still has at least two labels.
/// Limited to the shortest four, because registries block frequent callers.
pub fn candidates(domain: &str) -> Vec<&str> {
    let mut names = vec![domain];
    let mut rest = domain;
    while let Some((_, parent)) = rest.split_once('.') {
        if !parent.contains('.') {
            break;
        }
        names.push(parent);
        rest = parent;
    }
    names.split_off(names.len().saturating_sub(4))
}

fn is_not_found(response: &str) -> bool {
    response
        .lines()
        .map(|line| line.trim().to_lowercase())
        .filter(|line| !line.is_empty())
        .take(12)
        .any(|line| {
            let line = line.trim_start_matches(['%', '#', '>', ' ']);
            ["no match", "not found", "no entries found", "no data found", "no object found",
             "domain not found", "nothing found", "no information available"]
                .iter()
                .any(|phrase| line.starts_with(phrase))
                || line.contains("no match for")
                || line.ends_with("not found.")
                || line.ends_with(" is free")
                || matches!(
                    line.split_once(':').map(|(k, v)| (k.trim(), v.trim())),
                    Some(("status" | "domain status", "free" | "available" | "no object found"))
                )
        })
}

/// Splits a response into lower-case keys and values. Handles `key: value`
/// lines and the layout where the value is indented below its key.
fn fields(response: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut open_key: Option<String> = None;
    for line in response.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(['%', '#']) {
            open_key = None;
            continue;
        }
        // "https://…" is a value, not a key.
        let pair = trimmed.split_once(':').filter(|(_, value)| !value.starts_with("//"));
        match pair {
            Some((key, value)) => {
                let key = key.trim_end_matches(['.', ' ']).to_lowercase();
                let value = value.trim().to_owned();
                open_key = value.is_empty().then(|| key.clone());
                found.push((key, value));
            }
            None => {
                if let Some(key) = open_key.take() {
                    found.push((key, trimmed.to_owned()));
                }
            }
        }
    }
    found
}

fn summary(response: &str) -> Vec<Row> {
    const WANTED: [(&str, &[&str]); 6] = [
        ("Registrar", &["registrar", "registrar name", "sponsoring registrar"]),
        ("Registered", &["creation date", "created", "registered on", "registered", "created on",
            "domain registration date"]),
        ("Updated", &["updated date", "last updated", "last-update", "changed", "modified",
            "last modified"]),
        ("Expires", &["registry expiry date", "registrar registration expiration date",
            "expiry date", "expiration date", "expires", "expire date", "paid-till"]),
        ("Status", &["domain status", "status", "registration status", "state"]),
        ("DNSSEC", &["dnssec"]),
    ];
    let fields = fields(response);
    let mut rows = Vec::new();
    for (label, keys) in WANTED {
        // Use the first spelling this registry has a value for.
        let values = keys.iter().find_map(|key| {
            let mut values: Vec<&str> = Vec::new();
            for (_, value) in fields.iter().filter(|(k, v)| k == key && !v.is_empty()) {
                if !values.contains(&value.as_str()) {
                    values.push(value);
                }
            }
            (!values.is_empty()).then_some(values)
        });
        let Some(mut values) = values else { continue };
        if label != "Status" {
            values.truncate(1);
        }
        for value in values {
            if matches!(label, "Registered" | "Updated" | "Expires") {
                rows.push(date_text_row(label, value));
                continue;
            }
            // Statuses are followed by a link that explains them.
            let value = match label {
                "Status" => value.split(" http").next().unwrap_or(value),
                _ => value,
            };
            rows.push(Row {
                label: label.into(),
                value: value.trim_end_matches(" (").to_owned(),
                ..Row::default()
            });
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walks_up_to_the_registered_name() {
        assert_eq!(candidates("example.com"), ["example.com"]);
        assert_eq!(candidates("www.bbc.co.uk"), ["www.bbc.co.uk", "bbc.co.uk", "co.uk"]);
        assert_eq!(candidates("a.b.c.d.e.com"), ["b.c.d.e.com", "c.d.e.com", "d.e.com", "e.com"]);
    }

    #[test]
    fn reads_key_value_layout() {
        let rows = summary(
            "   Domain Name: X.COM\n   Registrar: Some Registrar, Inc.\n   \
             Registrar URL: http://a.example\n   Creation Date: 1995-08-14T12:00:00Z\n   \
             Domain Status: clientHold https://icann.org/epp#clientHold\n   \
             Domain Status: clientLock https://icann.org/epp#clientLock\n",
        );
        let got: Vec<_> = rows.iter().map(|r| (r.label.as_str(), r.value.as_str())).collect();
        assert_eq!(got, [
            ("Registrar", "Some Registrar, Inc."),
            ("Registered", "1995-08-14"),
            ("Status", "clientHold"),
            ("Status", "clientLock"),
        ]);
    }

    #[test]
    fn reads_indented_layout() {
        let rows = summary(
            "    Registrar:\n        Example Ltd [Tag = EX]\n        URL: https://a.example\n\n    \
             Relevant dates:\n        Registered on: before Aug-1996\n        \
             Expiry date:  13-Dec-2034\n",
        );
        let got: Vec<_> = rows.iter().map(|r| (r.label.as_str(), r.value.as_str())).collect();
        assert_eq!(got, [
            ("Registrar", "Example Ltd [Tag = EX]"),
            ("Registered", "before Aug-1996"),
            ("Expires", "13-Dec-2034"),
        ]);
    }

    #[test]
    fn detects_unregistered() {
        assert!(is_not_found("No match for \"NOPE.COM\".\n>>> Last update"));
        assert!(is_not_found("Domain: nope.de\nStatus: free\n"));
        assert!(is_not_found("Domain not found.\n"));
        assert!(!is_not_found("Domain Name: X.COM\nRegistrar: Y\n"));
    }
}
