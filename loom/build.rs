//! Marks this build as the model-checked one, so `gate.rs` leaves out
//! its ordinary unit tests.

fn main() {
    println!("cargo:rustc-check-cfg=cfg(loom)");
    println!("cargo:rustc-cfg=loom");
}
