//! Bakes the trust policy (log key, witness keys, quorum) into the worker.
//! Set SEALSTONE_TRUST to the file `sealstone-server trust-policy` writes.
//! Without it the build uses trust.dev.conf, which trusts nothing real.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=SEALSTONE_TRUST");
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
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("trust.conf");
    std::fs::write(out, text).unwrap();
}
