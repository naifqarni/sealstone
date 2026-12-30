//! Trusted Types (SEAL-33). The server's CSP requires Trusted Types for
//! every script sink and allows two policies:
//!
//! * `sealstone` turns exactly one URL, the worker loader, into a script
//!   URL (see `client::worker`).
//! * `default` is what Leptos's template cache goes through: it builds each
//!   view's static markup once with `innerHTML` on a `<template>`. That
//!   markup comes from the compiled program, never from data (dynamic text
//!   and attributes are set through DOM calls, and this app never sets
//!   `inner_html`). The policy still refuses markup that could run code or
//!   change where the page loads from, and refuses every script and script
//!   URL, so a future mistake fails closed instead of becoming XSS.

use js_sys::{Function, Object, Reflect};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;

/// Elements a template may never contain.
const REFUSED_TAGS: &[&str] = &[
    "script",
    "iframe",
    "frame",
    "frameset",
    "object",
    "embed",
    "base",
    "link",
    "meta",
    "style",
    "form",
    "portal",
    "math",
    "foreignobject",
    "use",
    "animate",
    "set",
    "handler",
    "noscript",
    "template",
    "svg:script",
    "xmp",
    "plaintext",
];
/// Attributes that take a URL: only a plain same-site path is allowed.
const URL_ATTRS: &[&str] = &["href", "src", "action", "formaction", "xlink:href", "poster", "data", "srcset", "background", "ping"];
/// Attributes a template may never carry.
const REFUSED_ATTRS: &[&str] = &["srcdoc", "style", "is", "xmlns:xlink"];

/// HTML whitespace: tab, line feed, form feed, carriage return, space.
fn ws(c: u8) -> bool {
    matches!(c, b'\t' | b'\n' | 0x0c | b'\r' | b' ')
}

/// A URL value is safe if, with every control character and space taken
/// out (browsers ignore them in schemes), it is a path on this site.
fn path_only(v: &[u8]) -> bool {
    let v: Vec<u8> = v.iter().copied().filter(|c| *c > b' ').collect();
    if v.is_empty() {
        return true;
    }
    // "/x", "./x", "#x", "?x", but not "//host" or anything with a scheme.
    let first_colon = v.iter().position(|c| *c == b':');
    let first_sep = v.iter().position(|c| matches!(c, b'/' | b'?' | b'#'));
    let no_scheme = match (first_colon, first_sep) {
        (None, _) => true,
        (Some(c), Some(s)) => s < c,
        (Some(_), None) => false,
    };
    no_scheme && !v.starts_with(b"//") && !v.starts_with(b"\\") && !v.starts_with(b"/\\")
}

/// True when `html` is safe static markup for a template. Parses tags and
/// attributes the way a browser tokenizer splits them, and refuses rather
/// than guesses: any character reference inside a tag, script-capable
/// elements, event handlers, and URL attributes that aren't plain paths.
pub fn template_ok(html: &str) -> bool {
    let b = html.as_bytes();
    let n = b.len();
    let mut i = 0;
    while i < n {
        if b[i] != b'<' {
            i += 1;
            continue;
        }
        i += 1;
        if i < n && b[i] == b'!' {
            // Comments (Leptos uses <!> markers). Must be a plain comment.
            let rest = &html[i..];
            if rest.starts_with("!>") {
                i += 2;
                continue;
            }
            if let Some(body) = rest.strip_prefix("!--") {
                // A browser ends a comment at "<!-->", "<!--->", "-->" or
                // "--!>", so only accept a body with no ">" at all, not
                // empty and not "-" (SEAL-37). Leptos uses "<!>" and plain
                // marker comments.
                let Some(e) = body.find("-->") else { return false };
                let inner = &body[..e];
                if inner.is_empty() || inner == "-" || inner.contains('>') || inner.ends_with('-') {
                    return false;
                }
                i += 3 + e + 3;
                continue;
            }
            return false; // doctype, CDATA, bogus comments
        }
        if i < n && (b[i] == b'?') {
            return false;
        }
        let closing = i < n && b[i] == b'/';
        if closing {
            i += 1;
        }
        let ns = i;
        while i < n && !ws(b[i]) && b[i] != b'/' && b[i] != b'>' {
            i += 1;
        }
        let name = html[ns..i].to_ascii_lowercase();
        if name.is_empty() && !closing {
            continue; // a lone "<" in text
        }
        if name.contains('&') || REFUSED_TAGS.contains(&name.as_str()) {
            return false;
        }
        // Attributes, until the end of the tag.
        loop {
            while i < n && (ws(b[i]) || b[i] == b'/') {
                i += 1;
            }
            if i >= n {
                return false; // unterminated tag
            }
            if b[i] == b'>' {
                i += 1;
                break;
            }
            let as_ = i;
            // An attribute name may start with "=" in the tokenizer; refuse that oddity.
            if b[i] == b'=' {
                return false;
            }
            while i < n && !ws(b[i]) && b[i] != b'/' && b[i] != b'>' && b[i] != b'=' {
                i += 1;
            }
            let attr = html[as_..i].to_ascii_lowercase();
            if attr.contains('&') || attr.contains('"') || attr.contains('\'') || attr.contains('<') {
                return false;
            }
            if attr.starts_with("on") || REFUSED_ATTRS.contains(&attr.as_str()) {
                return false;
            }
            while i < n && ws(b[i]) {
                i += 1;
            }
            let mut value: &[u8] = b"";
            if i < n && b[i] == b'=' {
                i += 1;
                while i < n && ws(b[i]) {
                    i += 1;
                }
                if i >= n {
                    return false;
                }
                if b[i] == b'"' || b[i] == b'\'' {
                    let q = b[i];
                    let vs = i + 1;
                    let Some(len) = b[vs..].iter().position(|c| *c == q) else { return false };
                    value = &b[vs..vs + len];
                    i = vs + len + 1;
                } else {
                    let vs = i;
                    while i < n && !ws(b[i]) && b[i] != b'>' {
                        i += 1;
                    }
                    value = &b[vs..i];
                }
            }
            // Character references would be decoded by the browser, so a
            // value with "&" can't be checked as written. Templates never need one.
            if value.contains(&b'&') {
                return false;
            }
            if URL_ATTRS.contains(&attr.as_str()) && !path_only(value) {
                return false;
            }
        }
    }
    true
}

/// Installs the `default` policy. Call before anything renders.
pub fn install() -> Result<(), JsValue> {
    let window = web_sys::window().ok_or("no window")?;
    let tt = Reflect::get(&window, &"trustedTypes".into())?;
    if tt.is_undefined() || tt.is_null() {
        return Ok(());
    }
    let html = Closure::<dyn Fn(String) -> Result<String, JsValue>>::new(|s: String| {
        if template_ok(&s) { Ok(s) } else { Err(js_sys::TypeError::new("markup refused by Sealstone's policy").into()) }
    });
    let refuse = Closure::<dyn Fn(JsValue) -> Result<JsValue, JsValue>>::new(|_| Err(js_sys::TypeError::new("refused by Sealstone's policy").into()));
    let rules = Object::new();
    Reflect::set(&rules, &"createHTML".into(), html.as_ref())?;
    Reflect::set(&rules, &"createScript".into(), refuse.as_ref())?;
    Reflect::set(&rules, &"createScriptURL".into(), refuse.as_ref())?;
    html.forget();
    refuse.forget();
    let create: Function = Reflect::get(&tt, &"createPolicy".into())?.dyn_into()?;
    create.call2(&tt, &"default".into(), &rules)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::template_ok;

    #[test]
    fn templates_pass_and_dangerous_markup_does_not() {
        assert!(template_ok(r#"<div class="row"><button type="button" class="ghost"><!></button><span></span></div>"#));
        assert!(template_ok(r#"<svg viewBox="0 0 24 24" class="icon"><path d="M3 7l9 6 9-6"></path></svg>"#));
        assert!(template_ok(r#"<p class="one">Phone, online</p>"#));
        assert!(!template_ok(r#"<img onerror="x()">"#));
        assert!(!template_ok(r#"<img/onerror = "x()">"#));
        assert!(!template_ok(r#"<SCRIPT>x()</SCRIPT>"#));
        assert!(!template_ok(r#"<a href="javascript:x()">"#));
        assert!(!template_ok(r#"<iframe srcdoc="">"#));
        assert!(template_ok(r#"<section class="card"><a href="/signup">Create</a><img src="/favicon.svg" alt=""></section>"#));
        assert!(!template_ok(r#"<svg><use href="x"></use></svg>"#));
        assert!(!template_ok(r#"<template><b></b></template>"#));
        assert!(template_ok("<div><!><span>text &amp; more</span><!-- marker --></div>"));
    }

    #[test]
    fn normalized_markup_does_not_slip_through() {
        // SEAL-35: entities, control characters and odd separators.
        for bad in [
            "<a href=\"j&#x61;vascript:alert(1)\">x</a>",
            "<a href=\"java&Tab;script:alert(1)\">x</a>",
            "<a href=\"java\tscript:alert(1)\">x</a>",
            "<a href=\"java\nscript:alert(1)\">x</a>",
            "<a href=\" javascript:alert(1)\">x</a>",
            "<a href=javascript:alert(1)>x</a>",
            "<a href=\"//evil.example/\">x</a>",
            "<a href=\"/\\\\evil.example/\">x</a>",
            "<img\x0conerror=\"x()\">",
            "<img\ronerror=\"x()\">",
            "<img src=\"/a\"\nonerror=x()>",
            "<img src=x onerror=x()>",
            "<div ONCLICK=\"x()\">",
            "<div style=\"background:url(javascript:x)\">",
            "<svg><a xlink:href=\"javascript:x()\">x</a></svg>",
            "<script\x0c>x()</script>",
            "<!DOCTYPE html>",
            "<![CDATA[x]]>",
            "<div class=\"a\"",
            "<img src=\"data:image/svg+xml,<svg onload=x()>\">",
            // SEAL-37: comments that end sooner than "-->".
            "<!--><img src=x onerror=alert(1)>-->",
            "<!---><img src=x onerror=alert(1)>-->",
            "<!-- --!><img src=x onerror=alert(1)>-->",
        ] {
            assert!(!template_ok(bad), "{bad:?}");
        }
    }
}
