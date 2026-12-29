//! HTTPS through GIO, the networking library GTK already uses. It relies on
//! the system's TLS support and trusted certificates.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use gtk4::gio::prelude::*;
use gtk4::gio::{
    Cancellable, NetworkAddress, TlsCertificate, TlsCertificateFlags,
    TlsClientConnection, TlsError, TlsProtocolVersion,
};
use gtk4::glib;

use crate::lookup::{Report, Row};
use crate::proxy::{self, Route, TIMEOUT_SECONDS};

const MAX_RESPONSE: usize = 4 * 1024 * 1024;
const MAX_REDIRECTS: usize = 4;

/// Opens a TLS connection. With `inspect`, untrusted certificates are accepted
/// so they can be shown; such a connection must not be used to exchange data.
fn connect(
    route: &Route,
    host: &str,
    port: u16,
    inspect: bool,
) -> Result<TlsClientConnection, glib::Error> {
    let stream = proxy::open(route, host, port)?;
    let identity = NetworkAddress::new(host, port);
    let tls = TlsClientConnection::new(&stream, Some(&identity))?
        .downcast::<TlsClientConnection>()
        .expect("GIO returns a client connection");
    if inspect {
        tls.connect_accept_certificate(|_, _, _| true);
    }
    // Message lengths are checked instead; many servers skip the TLS goodbye.
    tls.set_require_close_notify(false);
    tls.handshake(Cancellable::NONE)?;
    Ok(tls)
}

#[derive(Debug, PartialEq)]
pub struct Response {
    pub status: u16,
    location: Option<String>,
    /// The connection cannot be used for another request.
    pub closes: bool,
    pub body: Vec<u8>,
}

/// A trusted HTTPS connection that can carry several requests in turn.
pub struct Connection {
    tls: TlsClientConnection,
    host: String,
}

impl Connection {
    pub fn open(route: &Route, host: &str, port: u16) -> Result<Self, String> {
        let tls = connect(route, host, port, false).map_err(|e| format!("{host}: {e}"))?;
        Ok(Self { tls, host: host.to_owned() })
    }

    fn get(&mut self, path: &str) -> Result<Response, String> {
        let accept = "Accept: application/rdap+json, application/json\r\nConnection: close\r\n";
        self.request("GET", path, accept, &[])
    }

    pub fn post(&mut self, path: &str, kind: &str, body: &[u8]) -> Result<Response, String> {
        let length = body.len();
        let headers =
            format!("Accept: {kind}\r\nContent-Type: {kind}\r\nContent-Length: {length}\r\n");
        self.request("POST", path, &headers, body)
    }

    fn request(
        &mut self,
        method: &str,
        path: &str,
        headers: &str,
        body: &[u8],
    ) -> Result<Response, String> {
        let host = &self.host;
        let failed = |e: glib::Error| format!("{host}: {e}");
        let deadline = Instant::now() + Duration::from_secs(u64::from(TIMEOUT_SECONDS) * 2);
        let mut request =
            format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Endpoint\r\n{headers}\r\n")
                .into_bytes();
        request.extend_from_slice(body);
        let (_, error) = self
            .tls
            .output_stream()
            .write_all(&request, Cancellable::NONE)
            .map_err(failed)?;
        if let Some(e) = error {
            return Err(failed(e));
        }

        let input = self.tls.input_stream();
        let mut data = Vec::new();
        let mut buffer = vec![0; 16 * 1024];
        loop {
            let count = input.read(&mut buffer, Cancellable::NONE).map_err(failed)?;
            data.extend_from_slice(&buffer[..count]);
            if let Some(response) = parse(&data, count == 0).map_err(|e| format!("{host}: {e}"))? {
                return Ok(response);
            }
            if data.len() > MAX_RESPONSE {
                return Err(format!("{host}: the response is too large"));
            }
            if Instant::now() > deadline {
                return Err(format!("{host}: the response took too long"));
            }
        }
    }
}

/// Fetches a URL, following redirects. Only https:// is accepted throughout.
pub fn get(route: &Route, url: &str) -> Result<Response, String> {
    let mut url = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let (host, port, path) = split_url(&url)?;
        let response = Connection::open(route, host, port)?.get(path)?;
        let target = match (response.status, &response.location) {
            (301 | 302 | 303 | 307 | 308, Some(target)) => target.clone(),
            _ => return Ok(response),
        };
        url = if target.starts_with('/') && !target.starts_with("//") {
            format!("https://{host}:{port}{target}")
        } else {
            target
        };
    }
    Err("too many redirects".into())
}

fn split_url(url: &str) -> Result<(&str, u16, &str), String> {
    let invalid = || format!("unsupported address {url}");
    let rest = url.strip_prefix("https://").ok_or_else(invalid)?;
    let (authority, path) = rest.find('/').map_or((rest, "/"), |i| rest.split_at(i));
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, port.parse().map_err(|_| invalid())?),
        None => (authority, 443),
    };
    // Anything unusual here could otherwise smuggle in extra request lines.
    let clean = |text: &str| text.bytes().all(|b| b.is_ascii_graphic());
    if host.is_empty() || host.contains('@') || !clean(host) || !clean(path) {
        return Err(invalid());
    }
    Ok((host, port, path))
}

/// Returns `None` while more data is needed.
fn parse(data: &[u8], ended: bool) -> Result<Option<Response>, &'static str> {
    const CUT_OFF: &str = "the connection closed before the response was complete";
    let incomplete = || if ended { Err(CUT_OFF) } else { Ok(None) };

    let Some(split) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
        return incomplete();
    };
    let head = String::from_utf8_lossy(&data[..split]);
    let rest = &data[split + 4..];
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .filter(|line| line.starts_with("HTTP/1."))
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or("the server did not answer with HTTP")?;
    let header = |name: &str| {
        head.split("\r\n")
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim().to_owned())
    };

    let chunked =
        header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let body = if chunked {
        match unchunk(rest)? {
            Some(body) => body,
            None => return incomplete(),
        }
    } else if let Some(length) = header("content-length") {
        let length: usize = length.parse().map_err(|_| "invalid response length")?;
        match rest.get(..length) {
            Some(body) => body.to_vec(),
            None => return incomplete(),
        }
    } else if ended {
        rest.to_vec()
    } else {
        return Ok(None);
    };
    let closes = ended || header("connection").is_some_and(|v| v.eq_ignore_ascii_case("close"));
    Ok(Some(Response { status, location: header("location"), closes, body }))
}

fn unchunk(mut data: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
    let mut body = Vec::new();
    loop {
        let Some(end) = data.windows(2).position(|w| w == b"\r\n") else { return Ok(None) };
        let size = std::str::from_utf8(&data[..end])
            .ok()
            .and_then(|line| line.split(';').next())
            .and_then(|size| usize::from_str_radix(size.trim(), 16).ok())
            .filter(|size| *size <= MAX_RESPONSE)
            .ok_or("invalid chunk in the response")?;
        if size == 0 {
            return Ok(Some(body));
        }
        let start = end + 2;
        let Some(chunk) = data.get(start..start + size) else { return Ok(None) };
        body.extend_from_slice(chunk);
        let Some(next) = data.get(start + size + 2..) else { return Ok(None) };
        data = next;
    }
}

/// Describes the certificate presented on port 443 of a domain or IP address.
pub fn certificate(route: &Route, host: &str) -> Report {
    let failed = |message: String| Report { message: Some(message), ..Report::default() };
    let tls = match connect(route, host, 443, true) {
        Ok(tls) => tls,
        Err(e) => {
            // Shared servers, such as a CDN's, need to know which site is meant.
            let refused = e.kind::<TlsError>().is_some() && host.parse::<IpAddr>().is_ok();
            let hint = if refused {
                ". Some servers answer only when contacted by domain name"
            } else {
                ""
            };
            return failed(format!("No HTTPS connection on port 443: {e}{hint}"));
        }
    };
    let Some(certificate) = tls.peer_certificate() else {
        return failed("The server sent no certificate".into());
    };
    let report = Report {
        rows: certificate_rows(
            &certificate,
            tls.peer_certificate_errors(),
            host.parse::<IpAddr>().is_ok(),
            tls.protocol_version(),
        ),
        message: None,
        raw: certificate.certificate_pem().map(Into::into),
    };
    let _ = tls.close(Cancellable::NONE);
    report
}

fn certificate_rows(
    certificate: &TlsCertificate,
    errors: TlsCertificateFlags,
    by_ip: bool,
    protocol: TlsProtocolVersion,
) -> Vec<Row> {
    let row = |label: &str, value: String, note: &str| Row {
        label: label.into(),
        value,
        note: note.into(),
        ..Row::default()
    };
    let problems = problems(errors);
    let mut rows = vec![if problems.is_empty() {
        row("Trust", "Valid".into(), "Trusted by this computer")
    } else if by_ip && errors == TlsCertificateFlags::BAD_IDENTITY {
        // Few certificates list IP addresses, so this is not a fault.
        row("Trust", "Valid for the names below".into(), "It does not list this IP address")
    } else {
        row("Trust", format!("Not valid: {}", problems.join(", ")), "Browsers would show a warning")
    }];

    if let Some(name) = certificate.issuer_name() {
        let common = name_part(&name, "CN");
        match name_part(&name, "O") {
            Some(company) => rows.push(row("Issuer", company, &common.unwrap_or_default())),
            None => rows.push(row("Issuer", common.unwrap_or_else(|| name.into()), "")),
        }
    }
    if let Some(company) = certificate.subject_name().and_then(|name| name_part(&name, "O")) {
        rows.push(row("Organisation", company, ""));
    }
    if let Some(date) = certificate.not_valid_before() {
        rows.push(date_row("Issued", &date));
    }
    if let Some(date) = certificate.not_valid_after() {
        rows.push(date_row("Expires", &date));
    }
    let mut names: Vec<String> = certificate
        .dns_names()
        .iter()
        .map(|name| String::from_utf8_lossy(name).trim_end_matches('\0').to_owned())
        .collect();
    names.extend(certificate.ip_addresses().iter().map(|ip| ip.to_str().into()));
    if !names.is_empty() {
        let count = match names.len() {
            1 => "1 name".into(),
            n => format!("{n} names"),
        };
        rows.push(row("Covers", names.join(", "), &count));
    }
    let protocol = match protocol {
        TlsProtocolVersion::Tls13 => "TLS 1.3",
        TlsProtocolVersion::Tls12 => "TLS 1.2",
        TlsProtocolVersion::Tls11 => "TLS 1.1 (outdated)",
        TlsProtocolVersion::Tls10 => "TLS 1.0 (outdated)",
        _ => return rows,
    };
    rows.push(row("Protocol", protocol.into(), "Newest version both sides support"));
    rows
}

fn problems(errors: TlsCertificateFlags) -> Vec<&'static str> {
    [
        (TlsCertificateFlags::EXPIRED, "it has expired"),
        (TlsCertificateFlags::NOT_ACTIVATED, "it is not valid yet"),
        (TlsCertificateFlags::BAD_IDENTITY, "it is for a different domain"),
        (TlsCertificateFlags::UNKNOWN_CA, "the issuer is not trusted"),
        (TlsCertificateFlags::REVOKED, "it was revoked"),
        (TlsCertificateFlags::INSECURE, "it uses insecure cryptography"),
        (TlsCertificateFlags::GENERIC_ERROR, "it could not be verified"),
    ]
    .into_iter()
    .filter(|(flag, _)| errors.contains(*flag))
    .map(|(_, text)| text)
    .collect()
}

/// Finds one part of a name such as `C=US,O=Let's Encrypt,CN=R12`.
fn name_part(name: &str, wanted: &str) -> Option<String> {
    let mut parts = vec![String::new()];
    let mut chars = name.chars();
    while let Some(c) = chars.next() {
        match c {
            // A backslash marks a comma that belongs to the value.
            '\\' => parts.last_mut()?.extend(chars.next()),
            ',' => parts.push(String::new()),
            c => parts.last_mut()?.push(c),
        }
    }
    parts.iter().find_map(|part| {
        let (key, value) = part.split_once('=')?;
        (key.trim() == wanted && !value.is_empty()).then(|| value.to_owned())
    })
}

/// Like `date_row`, for a date as text. Unfamiliar formats are shown as they are.
pub fn date_text_row(label: &str, text: &str) -> Row {
    match glib::DateTime::from_iso8601(text, Some(&glib::TimeZone::utc())) {
        Ok(date) => date_row(label, &date),
        Err(_) => Row { label: label.into(), value: text.into(), ..Row::default() },
    }
}

/// The date in local time, with how far away it is.
fn date_row(label: &str, date: &glib::DateTime) -> Row {
    let value = date
        .to_local()
        .and_then(|date| date.format("%Y-%m-%d"))
        .map(Into::into)
        .unwrap_or_default();
    let note = glib::DateTime::now_utc()
        .map(|now| distance(date.difference(&now).as_seconds()))
        .unwrap_or_default();
    Row { label: label.into(), value, note, ..Row::default() }
}

fn distance(seconds: i64) -> String {
    let days = seconds.abs() / 86_400;
    let (count, unit) = match days {
        0 => return if seconds < 0 { "less than a day ago" } else { "in less than a day" }.into(),
        1..=59 => (days, "day"),
        60..=729 => (days / 30, "month"),
        _ => (days / 365, "year"),
    };
    let plural = if count == 1 { "" } else { "s" };
    if seconds < 0 {
        format!("{count} {unit}{plural} ago")
    } else {
        format!("in {count} {unit}{plural}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(data: &str, ended: bool) -> Result<Option<String>, &'static str> {
        parse(data.as_bytes(), ended)
            .map(|r| r.map(|r| String::from_utf8(r.body).unwrap()))
    }

    #[test]
    fn reads_http_responses() {
        let sized = "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello";
        assert_eq!(body(sized, false), Ok(Some("hello".into())));
        assert_eq!(body(&sized[..sized.len() - 1], false), Ok(None));
        assert!(body(&sized[..sized.len() - 1], true).is_err());

        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                       4\r\nhell\r\n1;x=y\r\no\r\n0\r\n\r\n";
        assert_eq!(body(chunked, false), Ok(Some("hello".into())));
        for cut in 1..=5 {
            // Never return part of a body as if it were complete.
            let part = &chunked[..chunked.len() - cut - 2];
            assert!(!matches!(body(part, true), Ok(Some(b)) if b != "hello"));
        }
        assert!(body("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", false).is_err());
        assert!(body("SSH-2.0-x\r\n\r\n", false).is_err());

        let open = "HTTP/1.0 200 OK\r\n\r\nhello";
        assert_eq!(body(open, false), Ok(None));
        assert_eq!(body(open, true), Ok(Some("hello".into())));
    }

    /// Needs internet. Data must never be fetched over an untrusted connection.
    #[test]
    #[ignore]
    fn live_get_rejects_bad_certificates() {
        assert_eq!(get(&None, "https://badssl.com/").unwrap().status, 200);
        for host in ["expired", "wrong.host", "self-signed", "untrusted-root"] {
            let result = get(&None, &format!("https://{host}.badssl.com/"));
            assert!(result.is_err(), "{host} was accepted");
            println!("{}", result.unwrap_err());
        }
    }

    #[test]
    fn splits_urls() {
        assert_eq!(split_url("https://a.example/b?c"), Ok(("a.example", 443, "/b?c")));
        assert_eq!(split_url("https://a.example:8443"), Ok(("a.example", 8443, "/")));
        for bad in ["http://a.example/", "https:///x", "https://a/b\r\nX: y", "https://u@a/"] {
            assert!(split_url(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn reads_certificate_names() {
        let name = "C=US,O=Example\\, Inc.,CN=R12";
        assert_eq!(name_part(name, "O").as_deref(), Some("Example, Inc."));
        assert_eq!(name_part(name, "CN").as_deref(), Some("R12"));
        assert_eq!(name_part(name, "OU"), None);
    }

    #[test]
    fn describes_distance() {
        assert_eq!(distance(3_600), "in less than a day");
        assert_eq!(distance(-86_400), "1 day ago");
        assert_eq!(distance(86_400 * 90), "in 3 months");
        assert_eq!(distance(-86_400 * 800), "2 years ago");
    }
}
