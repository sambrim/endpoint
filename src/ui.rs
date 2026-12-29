//! The window: endpoints on the left, results for the selected one on the right.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fmt::Write;
use std::path::PathBuf;
use std::rc::Rc;

use gtk4::prelude::*;
use gtk4::{Align, Orientation, glib, pango};

use crate::doh;
use crate::endpoint::{self, Endpoint};
use crate::lookup::{self, Report, Section};
use crate::proxy::{self, Route};
use crate::proxy_dialog;

/// The current proxy choice, or why it is unknown. Shared with every page.
type ProxyState = Rc<RefCell<Result<Route, String>>>;

/// What to scan through. Fails rather than falling back to a direct connection.
fn usable_route(state: &ProxyState) -> Result<Route, String> {
    let route = state.borrow().clone()?;
    match &route {
        Some(proxy) if proxy.needs_password() => {
            Err("The proxy password is not saved. Enter it in the proxy settings to scan.".into())
        }
        _ => Ok(route),
    }
}

const CSS: &str = "
.section { padding: 6px 14px; }
.section .row { padding: 8px 0; }
.note { font-size: 0.9em; }
.tag { font-size: 0.9em; font-weight: bold; }
.navigation-sidebar row:selected button { color: @theme_fg_color; }
";

struct Window {
    file: PathBuf,
    endpoints: RefCell<Vec<Endpoint>>,
    pages: RefCell<HashMap<Endpoint, Rc<Page>>>,
    list: gtk4::ListBox,
    stack: gtk4::Stack,
    entry: gtk4::Entry,
    message: gtk4::Label,
    proxy_file: PathBuf,
    proxy: ProxyState,
    proxy_button: gtk4::Button,
}

pub fn activate(app: &gtk4::Application) {
    // Starting the program a second time brings the open window forward.
    if let Some(window) = app.active_window() {
        window.present();
        return;
    }

    let css = gtk4::CssProvider::new();
    css.load_from_string(CSS);
    if let Some(display) = gtk4::gdk::Display::default() {
        gtk4::style_context_add_provider_for_display(
            &display,
            &css,
            gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }

    let entry = gtk4::Entry::builder().placeholder_text("Domain or IP address").hexpand(true).build();
    let add = gtk4::Button::with_label("Add");
    add.add_css_class("suggested-action");
    let form = gtk4::Box::new(Orientation::Horizontal, 6);
    form.append(&entry);
    form.append(&add);

    let message = gtk4::Label::builder().wrap(true).xalign(0.0).visible(false).build();
    message.add_css_class("error");

    let list = gtk4::ListBox::new();
    list.add_css_class("navigation-sidebar");
    let list_scroll = gtk4::ScrolledWindow::builder()
        .child(&list)
        .vexpand(true)
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .build();

    let sidebar = gtk4::Box::new(Orientation::Vertical, 8);
    set_margins(&sidebar, 10);
    sidebar.set_size_request(240, -1);
    sidebar.append(&form);
    sidebar.append(&message);
    sidebar.append(&list_scroll);

    let empty = gtk4::Label::new(Some("Add or select a domain or IP address to look it up"));
    empty.add_css_class("dim-label");
    let stack = gtk4::Stack::new();
    stack.add_named(&empty, Some("empty"));

    let paned = gtk4::Paned::builder()
        .start_child(&sidebar)
        .end_child(&stack)
        .position(270)
        .resize_start_child(false)
        .shrink_start_child(false)
        .shrink_end_child(false)
        .build();

    let window = gtk4::ApplicationWindow::builder()
        .application(app)
        .title("Endpoint")
        .default_width(980)
        .default_height(720)
        .child(&paned)
        .build();
    let proxy_button = gtk4::Button::builder().tooltip_text("Proxy settings").build();
    let header = gtk4::HeaderBar::new();
    header.pack_start(&proxy_button);
    let about = icon_button("help-about-symbolic", "About Endpoint");
    header.pack_end(&about);
    about.connect_clicked(glib::clone!(
        #[weak]
        window,
        move |_| show_about(&window)
    ));
    gtk4::Window::set_default_icon_name(crate::APP_ID);
    window.set_titlebar(Some(&header));

    let this = Rc::new(Window {
        file: glib::user_data_dir().join("endpoint").join("endpoints.json"),
        endpoints: RefCell::default(),
        pages: RefCell::default(),
        list,
        stack,
        entry,
        message,
        proxy_file: glib::user_config_dir().join("endpoint").join("proxy.json"),
        proxy: Rc::new(RefCell::new(Ok(None))),
        proxy_button,
    });

    this.proxy_button.connect_clicked(glib::clone!(
        #[strong]
        this,
        #[weak]
        window,
        move |_| {
            let current = this.proxy.borrow().clone().unwrap_or_default();
            let save = glib::clone!(
                #[strong]
                this,
                move |route| this.set_proxy(route)
            );
            proxy_dialog::show(&window, current, save);
        }
    ));
    add.connect_clicked(glib::clone!(
        #[strong]
        this,
        move |_| this.add_from_entry()
    ));
    this.entry.connect_activate(glib::clone!(
        #[strong]
        this,
        move |_| this.add_from_entry()
    ));
    this.entry.connect_changed(glib::clone!(
        #[strong]
        this,
        move |_| this.message.set_visible(false)
    ));
    this.list.connect_row_selected(glib::clone!(
        #[strong]
        this,
        move |_, row| this.show(row)
    ));

    this.load();
    window.present();
}

fn show_about(parent: &gtk4::ApplicationWindow) {
    gtk4::AboutDialog::builder()
        .transient_for(parent)
        .modal(true)
        .program_name("Endpoint")
        .logo_icon_name(crate::APP_ID)
        .version(env!("CARGO_PKG_VERSION"))
        .comments("Shows what is publicly known about domains and IP addresses.")
        .website(env!("CARGO_PKG_REPOSITORY"))
        .website_label("Project page")
        .copyright("© 2026 The Endpoint contributors")
        .license(include_str!("../LICENSE"))
        .build()
        .present();
}

impl Window {
    fn load(self: &Rc<Self>) {
        let route = proxy::load(&self.proxy_file).map_err(|e| {
            format!("Your proxy settings could not be read ({e}). Choose them again to scan.")
        });
        *self.proxy.borrow_mut() = route;
        self.show_proxy();
        match endpoint::load(&self.file) {
            Ok(endpoints) => {
                for endpoint in endpoints {
                    self.append(endpoint);
                }
                // Nothing is selected yet, because selecting starts a scan and
                // the user may want to change the proxy first.
            }
            Err(e) => {
                // Move the file aside, so that saving does not overwrite it.
                let backup = self.file.with_extension("unreadable.json");
                let kept = match std::fs::rename(&self.file, &backup) {
                    Ok(()) => format!(" It was kept as {}.", backup.display()),
                    Err(_) => String::new(),
                };
                self.error(&format!("Could not read your saved endpoints: {e}.{kept}"));
            }
        }
    }

    fn set_proxy(&self, route: Route) -> Result<(), String> {
        proxy::save(&self.proxy_file, &route)
            .map_err(|e| format!("Could not save the proxy settings: {e}"))?;
        *self.proxy.borrow_mut() = Ok(route);
        self.show_proxy();
        Ok(())
    }

    fn show_proxy(&self) {
        let text = match &*self.proxy.borrow() {
            Ok(None) => "Proxy: Off".into(),
            Ok(Some(proxy)) if proxy.needs_password() => "Proxy: Password needed".into(),
            Ok(Some(proxy)) => format!("Proxy: {}", proxy.label()),
            Err(_) => "Proxy: Not set".into(),
        };
        self.proxy_button.set_label(&text);
    }

    fn save(&self) {
        if let Err(e) = endpoint::save(&self.file, &self.endpoints.borrow()) {
            self.error(&format!("Could not save your endpoints: {e}"));
        }
    }

    fn error(&self, text: &str) {
        self.message.set_text(text);
        self.message.set_visible(true);
    }

    /// Selects an endpoint, which scans it if needed. New ones are added first.
    fn open(self: &Rc<Self>, endpoint: Endpoint) {
        let known = self.endpoints.borrow().iter().position(|e| *e == endpoint);
        let index = known.unwrap_or_else(|| {
            self.append(endpoint);
            self.save();
            self.endpoints.borrow().len() - 1
        });
        self.list.select_row(self.list.row_at_index(index as i32).as_ref());
    }

    fn add_from_entry(self: &Rc<Self>) {
        let endpoint = match Endpoint::parse(&self.entry.text()) {
            Ok(endpoint) => endpoint,
            Err(e) => return self.error(&e),
        };
        self.entry.set_text("");
        self.open(endpoint);
    }

    fn append(self: &Rc<Self>, endpoint: Endpoint) {
        let label = gtk4::Label::builder()
            .label(endpoint.name())
            .tooltip_text(endpoint.name())
            .ellipsize(pango::EllipsizeMode::Middle)
            .xalign(0.0)
            .hexpand(true)
            .build();
        let remove = icon_button("user-trash-symbolic", &format!("Remove {}", endpoint.name()));
        let content = gtk4::Box::new(Orientation::Horizontal, 6);
        content.append(&label);
        content.append(&remove);
        let row = gtk4::ListBoxRow::builder().child(&content).build();
        self.list.append(&row);
        self.endpoints.borrow_mut().push(endpoint);

        remove.connect_clicked(glib::clone!(
            #[weak]
            row,
            #[strong(rename_to = this)]
            self,
            move |_| this.remove(&row)
        ));
    }

    fn remove(&self, row: &gtk4::ListBoxRow) {
        let index = row.index();
        let was_selected = row.is_selected();
        let endpoint = self.endpoints.borrow_mut().remove(index as usize);
        self.list.remove(row);
        if was_selected {
            // Selecting a neighbour could start a scan nobody asked for.
            self.stack.set_visible_child_name("empty");
        }
        let page = self.pages.borrow_mut().remove(&endpoint);
        if let Some(page) = page {
            self.stack.remove(&page.root);
        }
        self.save();
    }

    /// Pages are kept, so going back to an endpoint shows its earlier results.
    fn show(self: &Rc<Self>, row: Option<&gtk4::ListBoxRow>) {
        let Some(row) = row else { return };
        let Some(endpoint) = self.endpoints.borrow().get(row.index() as usize).cloned() else {
            return;
        };
        let existing = self.pages.borrow().get(&endpoint).cloned();
        let page = existing.unwrap_or_else(|| {
            let page = Page::new(
                &endpoint,
                &self.proxy,
                // Weak, because the window owns the page.
                glib::clone!(
                    #[weak(rename_to = this)]
                    self,
                    move |endpoint| this.open(endpoint)
                ),
            );
            self.stack.add_child(&page.root);
            self.pages.borrow_mut().insert(endpoint, page.clone());
            page.refresh();
            page
        });
        self.stack.set_visible_child(&page.root);
    }
}

/// Results for one endpoint.
struct Page {
    endpoint: Endpoint,
    /// Opens another endpoint, from a button beside a result.
    open: Rc<dyn Fn(Endpoint)>,
    proxy: ProxyState,
    /// How the shown results were fetched.
    route: gtk4::Label,
    root: gtk4::ScrolledWindow,
    spinner: gtk4::Spinner,
    refresh: gtk4::Button,
    copy_all: gtk4::Button,
    bodies: Vec<(Section, gtk4::Box)>,
    reports: RefCell<Vec<(Section, Report)>>,
    busy: Cell<bool>,
}

impl Page {
    fn new(
        endpoint: &Endpoint,
        proxy: &ProxyState,
        open: impl Fn(Endpoint) + 'static,
    ) -> Rc<Self> {
        let title = gtk4::Label::builder()
            .label(endpoint.name())
            .xalign(0.0)
            .hexpand(true)
            .ellipsize(pango::EllipsizeMode::Middle)
            .build();
        title.add_css_class("title-2");
        let spinner = gtk4::Spinner::new();
        let copy_all = gtk4::Button::with_label("Copy all");
        let refresh = gtk4::Button::with_label("Refresh");
        let header = gtk4::Box::new(Orientation::Horizontal, 8);
        header.append(&title);
        header.append(&spinner);
        header.append(&copy_all);
        header.append(&refresh);

        let content = gtk4::Box::new(Orientation::Vertical, 6);
        set_margins(&content, 20);
        content.append(&header);
        let route = wrapping_label("");
        route.add_css_class("dim-label");
        content.append(&route);

        let mut bodies = Vec::new();
        for &section in Section::all_for(endpoint) {
            let heading = gtk4::Label::builder()
                .label(section.title())
                .xalign(0.0)
                .margin_top(14)
                .build();
            heading.add_css_class("heading");
            let body = gtk4::Box::new(Orientation::Vertical, 0);
            body.add_css_class("section");
            let frame = gtk4::Frame::builder().child(&body).build();
            content.append(&heading);
            content.append(&frame);
            bodies.push((section, body));
        }

        let root = gtk4::ScrolledWindow::builder()
            .child(&content)
            .hexpand(true)
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .build();
        root.set_size_request(420, -1);

        let page = Rc::new(Self {
            endpoint: endpoint.clone(),
            open: Rc::new(open),
            proxy: proxy.clone(),
            route,
            root,
            spinner,
            refresh,
            copy_all,
            bodies,
            reports: RefCell::default(),
            busy: Cell::new(false),
        });
        // Weak, because the page owns these buttons.
        page.refresh.connect_clicked(glib::clone!(
            #[weak]
            page,
            move |_| page.refresh()
        ));
        page.copy_all.connect_clicked(glib::clone!(
            #[weak]
            page,
            move |button| button.clipboard().set_text(&page.as_text())
        ));
        page
    }

    fn refresh(self: &Rc<Self>) {
        if self.busy.get() {
            return;
        }
        let route = match usable_route(&self.proxy) {
            Ok(route) => route,
            Err(e) => return self.refuse(&e),
        };
        self.route.remove_css_class("error");
        self.route.set_text(&match &route {
            None => "Scanned directly, without a proxy".into(),
            Some(proxy) => format!(
                "Scanned through {}. DNS answers come from {}, over HTTPS.",
                proxy.label(),
                doh::PROVIDER
            ),
        });
        self.set_busy(true);
        self.reports.borrow_mut().clear();
        for (_, body) in &self.bodies {
            clear(body);
            body.append(&dim_label("Looking up…"));
        }

        let mut results = lookup::start(&self.endpoint, &route);
        let page = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            while let Some((section, report)) = results.recv().await {
                // The page is gone if the endpoint was removed meanwhile.
                let Some(page) = page.upgrade() else { return };
                page.fill(section, &report);
                page.reports.borrow_mut().push((section, report));
            }
            if let Some(page) = page.upgrade() {
                page.set_busy(false);
            }
        });
    }

    /// Shows why nothing was scanned.
    fn refuse(&self, reason: &str) {
        self.route.add_css_class("error");
        self.route.set_text(reason);
        self.reports.borrow_mut().clear();
        self.copy_all.set_sensitive(false);
        for (_, body) in &self.bodies {
            clear(body);
            body.append(&dim_label("Not scanned"));
        }
    }

    fn set_busy(&self, busy: bool) {
        self.busy.set(busy);
        self.spinner.set_spinning(busy);
        self.refresh.set_sensitive(!busy);
        self.copy_all.set_sensitive(!busy);
    }

    fn fill(&self, section: Section, report: &Report) {
        let Some((_, body)) = self.bodies.iter().find(|(s, _)| *s == section) else { return };
        clear(body);
        for (i, row) in report.rows.iter().enumerate() {
            if i > 0 {
                body.append(&gtk4::Separator::new(Orientation::Horizontal));
            }
            body.append(&result_row(row, &self.open));
        }
        if let Some(message) = &report.message {
            body.append(&dim_label(message));
        }
        if let Some(raw) = &report.raw {
            let text = gtk4::Label::builder()
                .label(raw.trim())
                .xalign(0.0)
                .wrap(true)
                .wrap_mode(pango::WrapMode::WordChar)
                .selectable(true)
                .build();
            text.add_css_class("monospace");
            let expander = gtk4::Expander::builder()
                .label("Raw data")
                .child(&text)
                .margin_top(6)
                .margin_bottom(6)
                .build();
            body.append(&expander);
        }
    }

    fn as_text(&self) -> String {
        let mut text = format!("{}\n{}\n", self.endpoint.name(), self.route.text());
        let reports = self.reports.borrow();
        for &section in Section::all_for(&self.endpoint) {
            let Some((_, report)) = reports.iter().find(|(s, _)| *s == section) else { continue };
            let _ = writeln!(text, "\n{}", section.title());
            for row in &report.rows {
                text.push_str("  ");
                if !row.label.is_empty() {
                    let _ = write!(text, "{}: ", row.label);
                }
                text.push_str(&row.value);
                if !row.note.is_empty() {
                    let _ = write!(text, "  ({})", row.note);
                }
                text.push('\n');
            }
            if let Some(message) = &report.message {
                let _ = writeln!(text, "  {message}");
            }
        }
        text
    }
}

fn result_row(row: &lookup::Row, open: &Rc<dyn Fn(Endpoint)>) -> gtk4::Box {
    let line = gtk4::Box::new(Orientation::Horizontal, 10);
    line.add_css_class("row");
    if !row.label.is_empty() {
        let tag = gtk4::Label::builder().label(&row.label).xalign(0.0).width_chars(12).build();
        tag.add_css_class("tag");
        tag.add_css_class("dim-label");
        line.append(&tag);
    }

    let texts = gtk4::Box::new(Orientation::Vertical, 2);
    texts.set_hexpand(true);
    texts.set_valign(Align::Center);
    let value = wrapping_label(&row.value);
    texts.append(&value);
    if !row.note.is_empty() {
        let note = wrapping_label(&row.note);
        note.add_css_class("dim-label");
        note.add_css_class("note");
        texts.append(&note);
    }
    line.append(&texts);

    if let Some(endpoint) = row.link.clone() {
        let button = icon_button("go-next-symbolic", &format!("Look up {}", endpoint.name()));
        let open = open.clone();
        button.connect_clicked(move |_| open(endpoint.clone()));
        line.append(&button);
    }
    let copy = icon_button("edit-copy-symbolic", &format!("Copy {}", row.value));
    let text = row.value.clone();
    copy.connect_clicked(move |button| button.clipboard().set_text(&text));
    line.append(&copy);
    line
}

fn wrapping_label(text: &str) -> gtk4::Label {
    gtk4::Label::builder()
        .label(text)
        .xalign(0.0)
        .wrap(true)
        .wrap_mode(pango::WrapMode::WordChar)
        .build()
}

fn dim_label(text: &str) -> gtk4::Label {
    let label = wrapping_label(text);
    label.add_css_class("dim-label");
    label.add_css_class("row");
    label
}

fn icon_button(icon: &str, tooltip: &str) -> gtk4::Button {
    let button = gtk4::Button::builder()
        .icon_name(icon)
        .tooltip_text(tooltip)
        .valign(Align::Center)
        .build();
    button.add_css_class("flat");
    button
}

fn clear(container: &gtk4::Box) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }
}

pub fn set_margins(widget: &impl IsA<gtk4::Widget>, margin: i32) {
    widget.set_margin_top(margin);
    widget.set_margin_bottom(margin);
    widget.set_margin_start(margin);
    widget.set_margin_end(margin);
}
