// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

fn main() {
    println!("cargo:rustc-check-cfg=cfg(ramflux_release_profile)");
    if std::env::var("PROFILE").as_deref() == Ok("release") {
        println!("cargo:rustc-cfg=ramflux_release_profile");
    }
    println!("cargo:rustc-check-cfg=cfg(ramflux_production)");
    println!("cargo:rerun-if-env-changed=RAMFLUX_PRODUCTION_BUILD");
    if std::env::var("RAMFLUX_PRODUCTION_BUILD").as_deref() == Ok("1") {
        println!("cargo:rustc-cfg=ramflux_production");
    }
}
