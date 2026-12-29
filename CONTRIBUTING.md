# Contributing

Bug reports, ideas and pull requests are welcome. For a larger change, open an
issue first, so nobody does work that ends up unused.

- [README.md](README.md) explains how to build, and what each source file does.
- Run `cargo test` before opening a pull request. If you changed a lookup, also
  run the tests that need internet: `cargo test -- --ignored`.
- New connections must go through `proxy::open`, and new DNS queries through
  `query` or `records` in `src/lookup.rs`. Otherwise they bypass the user's proxy.
- CDN rules in `src/cdn.rs` should only match servers that are certainly the
  CDN's. A missed CDN is better than a false claim.
- Avoid new dependencies where GTK or an existing one can do the job.

Contributions are released under the project's licence, [0BSD](LICENSE).
