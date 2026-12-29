# Endpoint

A small desktop program for Linux that shows what is publicly known about a
domain or an IP address, in one window.

![Endpoint showing the results for example.com](docs/screenshot.png)

**Domains**
- IP addresses with reverse DNS, nameservers, mail servers, TXT, SPF, DMARC, CNAME, SOA and CAA
- Registration: registrar, dates and status (RDAP, or WHOIS where a registry has no RDAP)
- HTTPS certificate: issuer, expiry, covered names and problems

**IP addresses**
- Network owner, address range, country and abuse contact
- The network that announces the address (ASN), reverse DNS and HTTPS certificate

Known content delivery networks (CDNs), such as Cloudflare, are pointed out for
both. "No known CDN detected" does not prove that there is none.

## Install

On Ubuntu, Debian and relatives, download the `.deb` file from the
[latest release](https://github.com/sambrim/endpoint/releases/latest) and run
this in the same folder:

    sudo apt install ./endpoint_0.1.0_amd64.deb

If apt reports missing or too old libraries, your system is older than the one
the package was built on. Build from source instead.

## Build from source

You need Rust 1.92 or newer, GTK 4.12 or newer and GLib 2.78 or newer, with
their development files. On Ubuntu and Debian:

    sudo apt install cargo rustc libgtk-4-dev pkg-config glib-networking
    git clone https://github.com/sambrim/endpoint
    cd endpoint
    cargo run --release

## Privacy

Endpoint has no accounts, telemetry or update checks, and looks nothing up
until you add or select an endpoint. Lookups do contact other services, which
can see what you look up:

| Service | Receives | When |
|---|---|---|
| Your DNS servers | The domain or IP address, and related names | Without a proxy |
| Cloudflare (`cloudflare-dns.com`) | The same, as DNS over HTTPS | With a proxy |
| Team Cymru (`asn.cymru.com`), through DNS | IP addresses, also those a domain points to | Always |
| IANA and the responsible registry | The domain or IP address | Always |
| The domain or IP address itself, port 443 | A connection, to read its certificate | Always |

WHOIS, the fallback for some domains, is not encrypted.

Your endpoints are saved in `~/.local/share/endpoint/endpoints.json`. Results
are not saved.

## Proxy

The button in the title bar sets an HTTP, HTTPS or SOCKS5 proxy for every
lookup. If the proxy fails, the lookup fails: nothing falls back to a direct
connection. HTTP proxies often allow only port 443, which blocks WHOIS.

Settings are saved in `~/.config/endpoint/proxy.json`, without the password,
which you enter again after a restart.

## Development

    cargo test
    DOMAINS="example.com 1.1.1.1" cargo test -- --ignored --nocapture   # needs internet

`scripts/package.sh` builds the `.deb`, source archive and checksums in `dist/`.
It needs `dpkg-dev` and `python3`. See [RELEASING.md](RELEASING.md).

See also [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

- `src/endpoint.rs`: what can be looked up, input parsing and saving
- `src/lookup.rs`: runs all lookups and builds the result sections
- `src/rdap.rs`, `src/whois.rs`: domain registration and IP address owners
- `src/https.rs`: HTTPS client and certificate details, using GIO from GTK
- `src/cdn.rs`, `src/ip.rs`: CDN lists, special address ranges and ASN answers
- `src/proxy.rs`, `src/doh.rs`: proxy connections, and DNS over HTTPS when using one
- `src/ui.rs`, `src/proxy_dialog.rs`: the window and the proxy settings

## Licence

[0BSD](LICENSE): do whatever you want with it, no credit needed. It comes
without any warranty. The libraries it uses have their own licences, which the
`.deb` includes in `/usr/share/doc/endpoint/`.
