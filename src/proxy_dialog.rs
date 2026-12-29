//! The proxy settings window.

use gtk4::prelude::*;
use gtk4::{Align, Orientation, glib};

use crate::proxy::{Kind, Proxy, Route};
use crate::ui::set_margins;

const CHOICES: [(&str, Option<Kind>); 4] = [
    ("No proxy", None),
    ("HTTP proxy", Some(Kind::Http)),
    ("HTTPS proxy (encrypted)", Some(Kind::Https)),
    ("SOCKS5 proxy", Some(Kind::Socks5)),
];

/// `save` returns an error message to keep the window open and show it.
pub fn show(
    parent: &gtk4::ApplicationWindow,
    current: Route,
    save: impl Fn(Route) -> Result<(), String> + 'static,
) {
    let choice = gtk4::DropDown::from_strings(&CHOICES.map(|(name, _)| name));
    let host = gtk4::Entry::builder().placeholder_text("proxy.example.com").width_chars(28).build();
    let port = gtk4::Entry::builder().placeholder_text("1080").max_length(5).build();
    let username = gtk4::Entry::builder().placeholder_text("Optional").build();
    let password = gtk4::PasswordEntry::builder().show_peek_icon(true).build();

    if let Some(proxy) = &current {
        let index = CHOICES.iter().position(|(_, kind)| *kind == Some(proxy.kind));
        choice.set_selected(index.unwrap_or_default() as u32);
        host.set_text(&proxy.host);
        port.set_text(&proxy.port.to_string());
        username.set_text(&proxy.username);
        password.set_text(&proxy.password);
    }

    let grid = gtk4::Grid::builder().row_spacing(8).column_spacing(12).build();
    let fields: [(&str, &gtk4::Widget); 5] = [
        ("Type", choice.upcast_ref()),
        ("Host", host.upcast_ref()),
        ("Port", port.upcast_ref()),
        ("Username", username.upcast_ref()),
        ("Password", password.upcast_ref()),
    ];
    for (row, (name, field)) in fields.into_iter().enumerate() {
        let label = gtk4::Label::builder().label(name).xalign(1.0).build();
        label.add_css_class("dim-label");
        field.set_hexpand(true);
        grid.attach(&label, 0, row as i32, 1, 1);
        grid.attach(field, 1, row as i32, 1, 1);
    }

    let hint = gtk4::Label::builder().wrap(true).xalign(0.0).max_width_chars(46).build();
    hint.add_css_class("dim-label");
    let error = gtk4::Label::builder()
        .wrap(true)
        .xalign(0.0)
        .max_width_chars(46)
        .visible(false)
        .build();
    error.add_css_class("error");

    let cancel = gtk4::Button::with_label("Cancel");
    let apply = gtk4::Button::with_label("Save");
    apply.add_css_class("suggested-action");
    let buttons = gtk4::Box::new(Orientation::Horizontal, 8);
    buttons.set_halign(Align::End);
    buttons.append(&cancel);
    buttons.append(&apply);

    let content = gtk4::Box::new(Orientation::Vertical, 14);
    set_margins(&content, 18);
    content.append(&grid);
    content.append(&hint);
    content.append(&error);
    content.append(&buttons);

    let window = gtk4::Window::builder()
        .title("Proxy settings")
        .transient_for(parent)
        .modal(true)
        .resizable(false)
        .child(&content)
        .default_widget(&apply)
        .build();
    for entry in [&host, &port, &username] {
        entry.set_activates_default(true);
    }
    password.set_activates_default(true);

    let inputs: [gtk4::Widget; 4] =
        [host.clone().upcast(), port.clone().upcast(), username.clone().upcast(), password.clone().upcast()];
    let update = move |choice: &gtk4::DropDown| {
        let kind = CHOICES[choice.selected() as usize].1;
        for input in &inputs {
            input.set_sensitive(kind.is_some());
        }
        hint.set_text(match kind {
            None => "Lookups connect directly from this computer.",
            Some(Kind::Http) => {
                "All lookups go through the proxy. Your login is sent to the proxy \
                 unencrypted. The password is kept only until you close Endpoint."
            }
            Some(Kind::Https) => {
                "All lookups go through the proxy, over an encrypted connection. \
                 The password is kept only until you close Endpoint."
            }
            Some(Kind::Socks5) => {
                "All lookups go through the proxy, which also resolves the names. Your login \
                 is sent unencrypted. The password is kept only until you close Endpoint."
            }
        });
    };
    update(&choice);
    choice.connect_selected_notify(update);

    cancel.connect_clicked(glib::clone!(
        #[weak]
        window,
        move |_| window.close()
    ));
    apply.connect_clicked(glib::clone!(
        #[weak]
        window,
        move |_| {
            let route = match CHOICES[choice.selected() as usize].1 {
                None => Ok(None),
                Some(kind) => Proxy::new(
                    kind,
                    &host.text(),
                    &port.text(),
                    &username.text(),
                    &password.text(),
                )
                .map(Some),
            };
            match route.and_then(&save) {
                Ok(()) => window.close(),
                Err(e) => {
                    error.set_text(&e);
                    error.set_visible(true);
                }
            }
        }
    ));
    window.present();
}
