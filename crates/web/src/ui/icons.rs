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
    Sheet,
    Slides,
    Pdf,
    Video,
    Audio,
    Archive,
    Code,
    Sort,
    ArrowUp,
    ArrowDown,
    Info,
    Open,
    Offline,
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
            Icon::Sheet => {
                &["M6.5 3.5h7l4 4v11a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2v-13a2 2 0 0 1 2-2z", "M13.5 3.5v4h4", "M8.5 11.5h7v6h-7z", "M12 11.5v6M8.5 14.5h7"]
            }
            Icon::Slides => &["M6.5 3.5h7l4 4v11a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2v-13a2 2 0 0 1 2-2z", "M13.5 3.5v4h4", "M8.5 11.5h7v4.5h-7z", "M10.5 18.5h3"],
            Icon::Pdf => &["M6.5 3.5h7l4 4v11a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2v-13a2 2 0 0 1 2-2z", "M13.5 3.5v4h4", "M8.5 12.5h7M8.5 15.5h4.5"],
            Icon::Video => &["M4.5 6.5h15a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1h-15a1 1 0 0 1-1-1v-9a1 1 0 0 1 1-1z", "M10.5 9.5l4 2.5-4 2.5z"],
            Icon::Audio => &["M9 17.5V6.5l10-2v11", "M9 17.5a2 2 0 1 1-4 0 2 2 0 0 1 4 0z", "M19 15.5a2 2 0 1 1-4 0 2 2 0 0 1 4 0z"],
            Icon::Archive => &[
                "M6.5 3.5h7l4 4v11a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2v-13a2 2 0 0 1 2-2z",
                "M13.5 3.5v4h4",
                "M11 6v1.5M12.5 8v1.5M11 10v1.5",
                "M10.5 13.5h3v3.5h-3z",
            ],
            Icon::Code => {
                &["M6.5 3.5h7l4 4v11a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2v-13a2 2 0 0 1 2-2z", "M13.5 3.5v4h4", "M10 12l-2 2.25 2 2.25M14 12l2 2.25-2 2.25"]
            }
            Icon::Sort => &["M8 5v14M5 8l3-3 3 3", "M16 19V5M13 16l3 3 3-3"],
            Icon::ArrowUp => &["M12 18.5v-13M7 10.5l5-5 5 5"],
            Icon::ArrowDown => &["M12 5.5v13M7 13.5l5 5 5-5"],
            Icon::Info => &["M12 20.5a8.5 8.5 0 1 0 0-17 8.5 8.5 0 0 0 0 17z", "M12 11v5M12 7.8h.01"],
            Icon::Open => &["M10 5.5H6.5a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V14", "M13.5 4.5h6v6", "M19.5 4.5L11 13"],
            Icon::Offline => &[
                "M2.5 9a14 14 0 0 1 4.3-2.6M9.8 5.6A14 14 0 0 1 21.5 9",
                "M5.5 12.5a9 9 0 0 1 3-1.9M14 10.7a9 9 0 0 1 4.5 1.8",
                "M9 16a4.5 4.5 0 0 1 6 0",
                "M12 19.5h.01",
                "M3.5 3.5l17 17",
            ],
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
        matches!(self, Icon::ChevronEnd | Icon::SignOut | Icon::Move | Icon::Open)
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
    file_kind(name, mime).0
}

/// The icon for a file and the tint class that goes with it, from its
/// type or, failing that, its name.
pub fn file_kind(name: &str, mime: &str) -> (Icon, &'static str) {
    let lower = name.to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    match (mime, ext) {
        (m, _) if m.starts_with("image/") => (Icon::Image, "k-image"),
        (_, "png" | "jpg" | "jpeg" | "gif" | "webp" | "avif" | "heic" | "svg" | "bmp" | "tif" | "tiff") => (Icon::Image, "k-image"),
        (m, _) if m.starts_with("video/") => (Icon::Video, "k-video"),
        (_, "mp4" | "mov" | "mkv" | "webm" | "avi" | "m4v") => (Icon::Video, "k-video"),
        (m, _) if m.starts_with("audio/") => (Icon::Audio, "k-audio"),
        (_, "mp3" | "wav" | "m4a" | "flac" | "ogg" | "aac" | "opus") => (Icon::Audio, "k-audio"),
        ("application/pdf", _) | (_, "pdf") => (Icon::Pdf, "k-pdf"),
        (_, "xls" | "xlsx" | "ods" | "csv" | "tsv" | "numbers") => (Icon::Sheet, "k-sheet"),
        (_, "ppt" | "pptx" | "odp" | "key") => (Icon::Slides, "k-slides"),
        (_, "doc" | "docx" | "odt" | "rtf" | "pages") => (Icon::Text, "k-doc"),
        (_, "zip" | "tar" | "gz" | "tgz" | "7z" | "rar" | "xz" | "bz2" | "zst") => (Icon::Archive, "k-archive"),
        (_, "rs" | "js" | "ts" | "py" | "go" | "c" | "h" | "cpp" | "java" | "html" | "css" | "json" | "toml" | "yaml" | "yml" | "sh" | "sql" | "xml") => {
            (Icon::Code, "k-code")
        }
        (m, _) if m.starts_with("text/") => (Icon::Text, "k-text"),
        (_, "md" | "txt" | "log") => (Icon::Text, "k-text"),
        _ => (Icon::File, "k-file"),
    }
}

/// A short type name for the details panel ("PDF", "PNG image" is too
/// much: the extension in capitals reads the same in both languages).
pub fn type_label(name: &str) -> Option<String> {
    let (_, ext) = name.rsplit_once('.')?;
    (!ext.is_empty() && ext.len() <= 8 && ext.chars().all(|c| c.is_ascii_alphanumeric())).then(|| ext.to_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kinds_from_names() {
        assert_eq!(file_kind("Budget.XLSX", "").1, "k-sheet");
        assert_eq!(file_kind("a.pdf", "application/octet-stream").1, "k-pdf");
        assert_eq!(file_kind("x", "image/png").1, "k-image");
        assert_eq!(file_kind("noext", "").1, "k-file");
        assert_eq!(type_label("a.tar.gz").as_deref(), Some("GZ"));
        assert_eq!(type_label("noext"), None);
    }
}
