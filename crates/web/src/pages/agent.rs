//! A short, readable label from a browser's user-agent string.

pub fn label(ua: &str) -> String {
    label_for(ua, false)
}

/// As [`label`], with "extension" after the browser for the browser
/// extension build, so its device isn't listed like the website's
/// ("Chrome extension · macOS" beside "Chrome · macOS").
pub fn label_for(ua: &str, extension: bool) -> String {
    let browser = if ua.contains("Edg/") {
        "Edge"
    } else if ua.contains("OPR/") {
        "Opera"
    } else if ua.contains("Firefox/") {
        "Firefox"
    } else if ua.contains("Chrome/") || ua.contains("CriOS/") {
        "Chrome"
    } else if ua.contains("Safari/") {
        "Safari"
    } else {
        ""
    };
    let os = if ua.contains("iPhone") {
        "iPhone"
    } else if ua.contains("iPad") {
        "iPad"
    } else if ua.contains("Android") {
        "Android"
    } else if ua.contains("Mac OS X") || ua.contains("Macintosh") {
        "macOS"
    } else if ua.contains("Windows") {
        "Windows"
    } else if ua.contains("CrOS") {
        "ChromeOS"
    } else if ua.contains("Linux") {
        "Linux"
    } else {
        ""
    };
    let browser = match (browser, extension) {
        ("", true) => "Browser extension".to_string(),
        (b, true) => format!("{b} extension"),
        (b, false) => b.to_string(),
    };
    let browser = browser.as_str();
    match (browser, os) {
        ("", "") => "Browser".into(),
        (b, "") => b.into(),
        ("", o) => o.into(),
        (b, o) => format!("{b} · {o}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{label, label_for};

    #[test]
    fn extension_labels() {
        let mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36";
        assert_eq!(label_for(mac, true), "Chrome extension · macOS");
        assert_eq!(label_for(mac, false), "Chrome · macOS");
        assert_eq!(label_for(&format!("{mac} Edg/143.0"), true), "Edge extension · macOS");
        assert_eq!(label_for("", true), "Browser extension");
    }

    #[test]
    fn common_agents() {
        assert_eq!(
            label("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 Edg/131.0"),
            "Edge · Windows"
        );
        assert_eq!(label("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"), "Firefox · Linux");
        assert_eq!(
            label("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"),
            "Safari · iPhone"
        );
        assert_eq!(label(""), "Browser");
    }
}
