//! Line icons drawn for Sealstone on a 24-unit grid, 1.6 stroke.
//! Icons that point a direction carry the `flip` class so they mirror in
//! right-to-left layouts.

use leptos::prelude::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icon {
    Folder,
    File,
    Image,
    Text,
    Upload,
    FolderPlus,
    People,
    More,
    Download,
    Pencil,
    Move,
    Trash,
    Close,
    ChevronEnd,
    ChevronDown,
    Restore,
    Seal,
    Alert,
    Gear,
    SignOut,
    Copy,
    Check,
    Lock,
    Plus,
    Menu,
    Search,
    Key,
    Eye,
    EyeOff,
    // Settings and sign-in.
    Laptop,
    Phone,
    Printer,
    Shield,
}

impl Icon {
    fn paths(self) -> &'static [&'static str] {
        match self {
            Icon::Folder => &["M3.5 7.5a2 2 0 0 1 2-2h3.6l2 2h7.4a2 2 0 0 1 2 2v7.5a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"],
            Icon::File => &["M6.5 3.5h7l4 4v11a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2v-13a2 2 0 0 1 2-2z", "M13.5 3.5v4h4"],
            Icon::Image => &[
                "M5.5 4.5h13a2 2 0 0 1 2 2v11a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2v-11a2 2 0 0 1 2-2z",
                "M3.5 16l4.5-4.5 4 4 2.5-2.5 6 6",
                "M15.5 9.5a1.5 1.5 0 1 0 0-.01",
            ],
            Icon::Text => &["M6.5 3.5h7l4 4v11a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2v-13a2 2 0 0 1 2-2z", "M8.5 12h7M8.5 15.5h7M8.5 8.5h3"],
            Icon::Upload => &["M12 15.5V4.5", "M7.5 9L12 4.5 16.5 9", "M4.5 15.5v2a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2v-2"],
            Icon::FolderPlus => &["M3.5 7.5a2 2 0 0 1 2-2h3.6l2 2h7.4a2 2 0 0 1 2 2v7.5a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z", "M12 10.5v5M9.5 13h5"],
            Icon::People => &[
                "M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z",
                "M2.5 19.5c.8-3.2 3.3-5 6.5-5s5.7 1.8 6.5 5",
                "M15.5 4.3a3.5 3.5 0 0 1 0 6.4",
                "M17.5 14.8c2 .6 3.4 2.2 4 4.7",
            ],
            Icon::More => &["M12 6.5h.01M12 12h.01M12 17.5h.01"],
            Icon::Download => &["M12 4.5v11", "M7.5 11L12 15.5 16.5 11", "M4.5 19.5h15"],
            Icon::Pencil => &["M14.5 5.5l4 4L9 19H5v-4z", "M12.5 7.5l4 4"],
            Icon::Move => &["M3.5 7.5a2 2 0 0 1 2-2h3.6l2 2h7.4a2 2 0 0 1 2 2v7.5a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z", "M9 13h6M12.5 10.5L15 13l-2.5 2.5"],
            Icon::Trash => &["M4.5 7h15", "M9.5 7V4.5h5V7", "M6.5 7l.8 11.2a2 2 0 0 0 2 1.8h5.4a2 2 0 0 0 2-1.8L17.5 7"],
            Icon::Close => &["M6.5 6.5l11 11M17.5 6.5l-11 11"],
            Icon::Restore => &["M4.5 12a7.5 7.5 0 1 0 2.2-5.3", "M4.5 4.5v3.5h3.5"],
            Icon::ChevronEnd => &["M10 6.5l5.5 5.5-5.5 5.5"],
            Icon::ChevronDown => &["M6.5 10l5.5 5.5 5.5-5.5"],
            // A wax seal: scalloped rim, an inner ring and a mark.
            Icon::Seal => &[
                "M12 2.8l1.9 1.4 2.3-.3 1 2.1 2.1 1-.3 2.3 1.4 1.9-1.4 1.9.3 2.3-2.1 1-1 2.1-2.3-.3L12 21.2l-1.9-1.4-2.3.3-1-2.1-2.1-1 .3-2.3L3.6 12l1.4-1.9-.3-2.3 2.1-1 1-2.1 2.3.3z",
                "M8.7 12.2l2.2 2.2 4.4-4.6",
            ],
            Icon::Alert => &["M12 4l8.5 15h-17z", "M12 10v4M12 16.8h.01"],
            Icon::Gear => &[
                "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
                "M19.4 13.5l1.6 1.2-2 3.4-1.9-.7a7 7 0 0 1-1.8 1l-.3 2h-4l-.3-2a7 7 0 0 1-1.8-1l-1.9.7-2-3.4 1.6-1.2a7 7 0 0 1 0-3l-1.6-1.2 2-3.4 1.9.7a7 7 0 0 1 1.8-1l.3-2h4l.3 2a7 7 0 0 1 1.8 1l1.9-.7 2 3.4-1.6 1.2a7 7 0 0 1 0 3z",
            ],
            Icon::SignOut => &["M14.5 4.5h3a2 2 0 0 1 2 2v11a2 2 0 0 1-2 2h-3", "M10 8l-4 4 4 4", "M6 12h9"],
            Icon::Copy => &["M8.5 8.5h10v11h-10z", "M15.5 8.5v-4h-10v11h3"],
            Icon::Check => &["M5.5 12.5l4 4 9-9"],
            Icon::Lock => &["M6.5 10.5h11a1 1 0 0 1 1 1v7a1 1 0 0 1-1 1h-11a1 1 0 0 1-1-1v-7a1 1 0 0 1 1-1z", "M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5"],
            Icon::Plus => &["M12 5.5v13M5.5 12h13"],
            Icon::Menu => &["M4.5 7h15M4.5 12h15M4.5 17h15"],
            Icon::Search => &["M11 17.5a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13z", "M15.8 15.8l3.7 3.7"],
            Icon::Key => &["M8 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z", "M11.5 12h8.5M17.5 12v3M20 12v2"],
            Icon::Eye => &["M2.5 12s3.5-6.5 9.5-6.5 9.5 6.5 9.5 6.5-3.5 6.5-9.5 6.5S2.5 12 2.5 12z", "M12 14.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z"],
            Icon::EyeOff => &["M2.5 12s3.5-6.5 9.5-6.5c1.6 0 3 .5 4.2 1.1M21.5 12s-3.5 6.5-9.5 6.5c-1.6 0-3-.5-4.2-1.1", "M4.5 19.5l15-15"],
            Icon::Laptop => &["M5.5 6.5h13a1 1 0 0 1 1 1v8h-15v-8a1 1 0 0 1 1-1z", "M2.5 18.5h19"],
            Icon::Phone => &["M8.5 3.5h7a1.5 1.5 0 0 1 1.5 1.5v14a1.5 1.5 0 0 1-1.5 1.5h-7A1.5 1.5 0 0 1 7 19V5a1.5 1.5 0 0 1 1.5-1.5z", "M11 17.5h2"],
            Icon::Printer => &[
                "M7.5 9V4.5h9V9",
                "M7.5 16.5h-2a1.5 1.5 0 0 1-1.5-1.5v-4.5A1.5 1.5 0 0 1 5.5 9h13a1.5 1.5 0 0 1 1.5 1.5V15a1.5 1.5 0 0 1-1.5 1.5h-2",
                "M7.5 13.5h9v6h-9z",
            ],
            Icon::Shield => &["M12 3.5l7 2.8v5.2c0 4.3-2.9 7.6-7 9-4.1-1.4-7-4.7-7-9V6.3z", "M9 12l2.2 2.2L15.2 10"],
        }
    }

    fn flips(self) -> bool {
        matches!(self, Icon::ChevronEnd | Icon::SignOut | Icon::Move)
    }
}

#[component]
pub fn I(icon: Icon, #[prop(optional)] class: &'static str) -> impl IntoView {
    let cls = format!("icon{}{}{}", if icon.flips() { " flip" } else { "" }, if class.is_empty() { "" } else { " " }, class);
    view! {
        <svg class=cls viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"
             stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
            {icon.paths().iter().map(|d| view! { <path d=*d /> }).collect_view()}
        </svg>
    }
}

pub fn icon_for(name: &str, mime: &str) -> Icon {
    let lower = name.to_ascii_lowercase();
    if mime.starts_with("image/") {
        Icon::Image
    } else if mime.starts_with("text/") || lower.ends_with(".md") || lower.ends_with(".txt") {
        Icon::Text
    } else {
        Icon::File
    }
}
