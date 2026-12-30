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
    "script", "iframe", "frame", "frameset", "object", "embed", "base", "link", "meta", "style", "form", "portal", "math",
    "foreignobject", "use", "animate", "set", "handler", "noscript", "template",
];
/// Text a template may never contain.
const REFUSED: &[&str] = &["javascript:", "data:", "vbscript:", "srcdoc", "formaction", "xlink:href"];

/// True when `html` is safe static markup for a template.
pub fn template_ok(html: &str) -> bool {
    let l = html.to_ascii_lowercase();
    if REFUSED.iter().any(|r| l.contains(r)) {
        return false;
    }
    let b = l.as_bytes();
    for (i, _) in l.match_indices('<') {
        let rest = &l[i + 1..];
        let rest = rest.strip_prefix('/').unwrap_or(rest);
        let name: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == ':').collect();
        if REFUSED_TAGS.contains(&name.as_str()) {
            return false;
        }
    }
    // No event handler attributes: ` on…=` inside a tag.
    let mut in_tag = false;
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'<' => in_tag = true,
            b'>' => in_tag = false,
            b'o' if in_tag && i > 0 && matches!(b[i - 1], b' ' | b'\t' | b'\n' | b'/' | b'"' | b'\'') && b.get(i + 1) == Some(&b'n') => {
                let rest = &b[i + 2..];
                let name_len = rest.iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'-').count();
                let after = rest[name_len..].iter().find(|c| !c.is_ascii_whitespace());
                if name_len > 0 && after == Some(&b'=') {
                    return false;
                }
            }
            _ => {}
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
    }
}
