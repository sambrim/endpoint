mod cdn;
mod doh;
mod endpoint;
mod https;
mod ip;
mod lookup;
mod proxy;
mod proxy_dialog;
mod rdap;
mod ui;
mod whois;

use gtk4::prelude::*;

/// Identifies the app to the desktop. The packaging script reads it from here.
pub const APP_ID: &str = "io.github.sambrim.Endpoint";

fn main() -> gtk4::glib::ExitCode {
    if std::env::args().nth(1).is_some_and(|arg| arg == "--version") {
        println!("Endpoint {}", env!("CARGO_PKG_VERSION"));
        return gtk4::glib::ExitCode::SUCCESS;
    }
    let app = gtk4::Application::builder().application_id(APP_ID).build();
    app.connect_activate(ui::activate);
    app.run()
}
