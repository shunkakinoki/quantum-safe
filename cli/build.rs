//! Builds the Swift Secure Enclave shim when the `secure-enclave` feature is on.
//!
//! Needs Xcode 26 or newer (the macOS 26 SDK). `xcrun` picks Apple's
//! toolchain even when another `swiftc` is first on the PATH.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=swift/PQEnclave.swift");
    let macos = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos");
    if !macos || std::env::var_os("CARGO_FEATURE_SECURE_ENCLAVE").is_none() {
        return;
    }

    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let status = Command::new("xcrun")
        .args([
            "swiftc",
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
        .expect("xcrun not found: install Xcode 26 or its command line tools");
    assert!(
        status.success(),
        "swiftc failed to build swift/PQEnclave.swift (it needs the macOS 26 SDK)"
    );

    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=pqenclave");
    // The Swift runtime ships with the OS. The SDK holds its link-time stubs
    // and the toolchain holds the static compatibility libraries.
    println!("cargo:rustc-link-search=native=/usr/lib/swift");
    if let Some(sdk) = xcrun(&["--show-sdk-path"]) {
        println!("cargo:rustc-link-search=native={sdk}/usr/lib/swift");
    }
    if let Some(swiftc) = xcrun(&["--find", "swiftc"])
        && let Some(toolchain) = PathBuf::from(swiftc).ancestors().nth(2)
    {
        let libs = toolchain.join("lib/swift/macosx");
        println!("cargo:rustc-link-search=native={}", libs.display());
    }
    for framework in ["Foundation", "CryptoKit", "Security", "LocalAuthentication"] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}

fn xcrun(args: &[&str]) -> Option<String> {
    let output = Command::new("xcrun").args(args).output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (output.status.success() && !text.is_empty()).then_some(text)
}
