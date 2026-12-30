//! Bakes the trust policy (log key, witness keys, quorum) into the worker.
//! Set SEALSTONE_TRUST to the file `sealstone-server trust-policy` writes.
//! Without it the build uses trust.dev.conf, which trusts nothing real.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=SEALSTONE_TRUST");
    let src = std::env::var("SEALSTONE_TRUST").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("trust.dev.conf"));
    println!("cargo:rerun-if-changed={}", src.display());
    let text = std::fs::read_to_string(&src).unwrap_or_else(|e| panic!("trust policy {}: {e}", src.display()));
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("trust.conf");
    std::fs::write(out, text).unwrap();
}
