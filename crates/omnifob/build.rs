//! Gives the binaries on Windows the 8 MiB main-thread stack that Linux and
//! macOS give them. Windows reserves 1 MiB, which a debug build of `fob`
//! outgrows: clap's parser and the command futures need more than that
//! before optimisation.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => println!("cargo:rustc-link-arg-bins=/STACK:8388608"),
        Ok("gnu") => println!("cargo:rustc-link-arg-bins=-Wl,--stack,8388608"),
        _ => {}
    }
}
