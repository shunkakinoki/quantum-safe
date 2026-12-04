//! Builds the Swift Secure Enclave shim when the `secure-enclave` feature is on.
//!
//! STATUS: DRAFT, NOT YET RUN on macOS. See src/enclave.rs.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=swift/PQEnclave.swift");
    let macos = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos");
    if !macos || std::env::var_os("CARGO_FEATURE_SECURE_ENCLAVE").is_none() {
        return;
    }

    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let status = Command::new("swiftc")
        .args([
            "-emit-library",
            "-static",
            "-parse-as-library",
            "-O",
            "-module-name",
            "PQEnclave",
        ])
        .arg("swift/PQEnclave.swift")
        .arg("-o")
        .arg(out.join("libpqenclave.a"))
        .status()
        .expect("swiftc not found: install the Xcode command line tools");
    assert!(
        status.success(),
        "swiftc failed to build swift/PQEnclave.swift"
    );

    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=pqenclave");
    // The Swift runtime ships with the OS; the SDK holds the link-time stubs.
    println!("cargo:rustc-link-search=native=/usr/lib/swift");
    if let Ok(sdk) = Command::new("xcrun").args(["--show-sdk-path"]).output() {
        let sdk = String::from_utf8_lossy(&sdk.stdout).trim().to_string();
        if !sdk.is_empty() {
            println!("cargo:rustc-link-search=native={sdk}/usr/lib/swift");
        }
    }
    for framework in ["Foundation", "CryptoKit", "Security", "LocalAuthentication"] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
