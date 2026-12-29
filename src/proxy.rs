//! The optional proxy that every lookup goes through, and how it is saved.

use std::io;
use std::path::Path;

use gtk4::gio::prelude::*;
use gtk4::gio::{
    Cancellable, IOErrorEnum, IOStream, NetworkAddress, SimpleProxyResolver, SocketClient,
    TlsClientConnection,
};
use gtk4::glib;
use serde::{Deserialize, Serialize};

use crate::endpoint::{load_json, save_json};

pub const TIMEOUT_SECONDS: u32 = 15;

/// `None` connects directly.
pub type Route = Option<Proxy>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// CONNECT requests over a plain connection to the proxy.
    Http,
    /// CONNECT requests over a TLS connection to the proxy.
    Https,
    Socks5,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proxy {
    pub kind: Kind,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    /// Never written to disk; `has_password` remembers that one is needed.
    #[serde(skip)]
    pub password: String,
    #[serde(default)]
    has_password: bool,
}

impl Proxy {
    pub fn new(
        kind: Kind,
        host: &str,
        port: &str,
        username: &str,
        password: &str,
    ) -> Result<Self, String> {
        let host = host.trim().trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            return Err("Enter the proxy's host name or IP address".into());
        }
        let valid = |b: u8| b.is_ascii_alphanumeric() || b"-._:".contains(&b);
        if !host.bytes().all(valid) || (host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err()) {
            return Err("Enter only the host here, without https:// or a port".into());
        }
        let port = match port.trim().parse() {
            Ok(port) if port > 0 => port,
            _ => return Err("The port must be a number from 1 to 65535".into()),
        };
        let username = username.trim();
        if username.is_empty() && !password.is_empty() {
            return Err("Enter the username that belongs to the password".into());
        }
        if username.contains(':') && kind != Kind::Socks5 {
            return Err("The username cannot contain a colon for this type of proxy".into());
        }
        // SOCKS5 has one byte for each length.
        if username.len() > 255 || password.len() > 255 {
            return Err("The username or password is too long".into());
        }
        Ok(Self {
            kind,
            host: host.to_owned(),
            port,
            username: username.to_owned(),
            password: password.to_owned(),
            has_password: !password.is_empty(),
        })
    }

    pub fn needs_password(&self) -> bool {
        self.has_password && self.password.is_empty()
    }

    /// For display; never includes the password.
    pub fn label(&self) -> String {
        let kind = match self.kind {
            Kind::Http => "HTTP",
            Kind::Https => "HTTPS",
            Kind::Socks5 => "SOCKS5",
        };
        format!("{kind} {}:{}", bracketed(&self.host), self.port)
    }

    fn uri(&self) -> String {
        let scheme = match self.kind {
            Kind::Http => "http",
            Kind::Https => "https",
            Kind::Socks5 => "socks5",
        };
        let escape = |text: &str| glib::Uri::escape_string(text, None, false);
        let login = match (self.username.is_empty(), self.password.is_empty()) {
            (true, _) => String::new(),
            (false, true) => format!("{}@", escape(&self.username)),
            (false, false) => format!("{}:{}@", escape(&self.username), escape(&self.password)),
        };
        format!("{scheme}://{login}{}:{}", bracketed(&self.host), self.port)
    }
}

/// IPv6 addresses need brackets when a port follows.
fn bracketed(host: &str) -> String {
    if host.contains(':') { format!("[{host}]") } else { host.to_owned() }
}

/// Opens a connection. With a proxy, the proxy also resolves `host`, and there
/// is no fallback to a direct connection if the proxy fails.
pub fn open(route: &Route, host: &str, port: u16) -> Result<IOStream, glib::Error> {
    let host = &bracketed(host);
    let client = SocketClient::new();
    client.set_timeout(TIMEOUT_SECONDS);
    match route {
        // Direct means direct, also if the desktop has a proxy configured.
        None => client.set_enable_proxy(false),
        Some(proxy) if proxy.kind == Kind::Https => {
            client.set_enable_proxy(false);
            return open_through_tls(&client, proxy, host, port);
        }
        Some(proxy) => {
            let no_exceptions: [&str; 0] = [];
            let resolver = SimpleProxyResolver::new(Some(&proxy.uri()), no_exceptions);
            client.set_proxy_resolver(Some(&resolver));
        }
    }
    Ok(client.connect_to_host(host, port, Cancellable::NONE)?.upcast())
}

/// GIO can do this too, but it compares the proxy's certificate with the
/// proxy's IP address instead of its name, which rejects most real proxies.
fn open_through_tls(
    client: &SocketClient,
    proxy: &Proxy,
    host: &str,
    port: u16,
) -> Result<IOStream, glib::Error> {
    let failed = |text: String| glib::Error::new(IOErrorEnum::ProxyFailed, &text);
    let stream = client
        .connect_to_host(&bracketed(&proxy.host), proxy.port, Cancellable::NONE)
        .map_err(|e| failed(format!("Could not connect to the proxy: {e}")))?;
    let identity = NetworkAddress::new(&proxy.host, proxy.port);
    let tls = TlsClientConnection::new(&stream, Some(&identity))?;
    // The login is only sent after this has verified the proxy's certificate.
    tls.handshake(Cancellable::NONE)
        .map_err(|e| failed(format!("No trusted connection to the proxy: {e}")))?;

    let mut request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    if !proxy.username.is_empty() {
        let login = format!("{}:{}", proxy.username, proxy.password);
        let login = glib::base64_encode(login.as_bytes());
        request.push_str(&format!("Proxy-Authorization: Basic {login}\r\n"));
    }
    request.push_str("\r\n");
    let (_, error) = tls
        .output_stream()
        .write_all(request.as_bytes(), Cancellable::NONE)?;
    if let Some(e) = error {
        return Err(e);
    }

    // One byte at a time, since anything after the header is not ours to read.
    let input = tls.input_stream();
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 * 1024 || input.read(&mut byte, Cancellable::NONE)? == 0 {
            return Err(failed("The proxy did not answer properly".into()));
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    let status = head.strip_prefix("HTTP/1.").and_then(|rest| rest.split(' ').nth(1));
    match status {
        Some(code) if code.len() == 3 && code.starts_with('2') => Ok(tls.upcast()),
        Some("407") => Err(failed("The proxy rejected the username or password".into())),
        Some(code) => Err(failed(format!("The proxy refused the connection ({code})"))),
        None => Err(failed("The proxy did not answer properly".into())),
    }
}

/// The saved proxy. An unreadable file is an error, not "no proxy".
pub fn load(path: &Path) -> io::Result<Route> {
    load_json(path)
}

pub fn save(path: &Path, route: &Route) -> io::Result<()> {
    save_json(path, route)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_input() {
        let new = |host, port, user, pass| Proxy::new(Kind::Http, host, port, user, pass);
        assert!(new("proxy.example", " 8080 ", "", "").is_ok());
        assert_eq!(new("[::1]", "1", "", "").unwrap().uri(), "http://[::1]:1");
        for (host, port, user, pass) in [
            ("", "1", "", ""),
            ("http://a", "1", "", ""),
            ("a:80", "1", "", ""),
            ("u@a", "1", "", ""),
            ("a", "0", "", ""),
            ("a", "70000", "", ""),
            ("a", "", "", ""),
            ("a", "1", "", "secret"),
            ("a", "1", "a:b", "secret"),
        ] {
            assert!(new(host, port, user, pass).is_err(), "{host} {port} {user} was accepted");
        }
    }

    #[test]
    fn escapes_the_login() {
        let proxy = Proxy::new(Kind::Socks5, "a.example", "1080", "me@x", "p:/@ å").unwrap();
        assert_eq!(proxy.uri(), "socks5://me%40x:p%3A%2F%40%20%C3%A5@a.example:1080");
        assert_eq!(proxy.label(), "SOCKS5 a.example:1080");
    }

    #[test]
    fn never_saves_the_password() {
        let dir = std::env::temp_dir().join(format!("endpoint-proxy-{}", std::process::id()));
        let path = dir.join("proxy.json");
        assert!(load(&path).unwrap().is_none());

        let proxy = Proxy::new(Kind::Https, "a.example", "443", "me", "hunter2").unwrap();
        assert!(!proxy.needs_password());
        save(&path, &Some(proxy)).unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("hunter2"));
        assert!(load(&path).unwrap().unwrap().needs_password());

        save(&path, &None).unwrap();
        assert!(load(&path).unwrap().is_none());
        std::fs::write(&path, "broken").unwrap();
        assert!(load(&path).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
