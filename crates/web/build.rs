//! Bakes the trust policy (log key, witness keys, quorum) into the worker.
//! Set SEALSTONE_TRUST to the file `sealstone-server trust-policy` writes.
//! Without it the build uses trust.dev.conf, which trusts nothing real.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=SEALSTONE_TRUST");
    println!("cargo:rerun-if-env-changed=SEALSTONE_API_ORIGIN");
    if let Ok(o) = std::env::var("SEALSTONE_API_ORIGIN") {
        // The extension build's server: https, or plain http on this machine
        // for tests. scheme://host[:port] only.
        let rest = o.strip_prefix("https://").or_else(|| o.strip_prefix("http://").filter(|r| r.starts_with("127.0.0.1:") || r.starts_with("localhost:")));
        let ok = rest.is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b)));
        if !ok {
            panic!("SEALSTONE_API_ORIGIN must be https://host[:port] (http only for 127.0.0.1 or localhost), got {o:?}");
        }
    }
    let src = match std::env::var("SEALSTONE_TRUST") {
        Ok(p) => PathBuf::from(p),
        // A release build must name the real policy (SEAL-28).
        Err(_) if std::env::var("PROFILE").as_deref() == Ok("release") => {
            panic!("release builds need SEALSTONE_TRUST=<file from `sealstone-server trust-policy`>")
        }
        Err(_) => PathBuf::from("trust.dev.conf"),
    };
    println!("cargo:rerun-if-changed={}", src.display());
    let text = std::fs::read_to_string(&src).unwrap_or_else(|e| panic!("trust policy {}: {e}", src.display()));
    if std::env::var("PROFILE").as_deref() == Ok("release") {
        // SEAL-29: a release build must require an auditing witness.
        let quorum =
            text.lines().filter_map(|l| l.trim().strip_prefix("audit-quorum ")).filter_map(|v| v.trim().parse::<usize>().ok()).next_back().unwrap_or(0);
        let auditors = text.lines().filter(|l| l.trim().starts_with("auditor ")).count();
        if quorum == 0 || auditors < quorum {
            panic!("trust policy {}: release builds need `auditor <witness name>` lines and `audit-quorum n` with n >= 1", src.display());
        }
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("trust.conf");
    std::fs::write(out, text).unwrap();
}
