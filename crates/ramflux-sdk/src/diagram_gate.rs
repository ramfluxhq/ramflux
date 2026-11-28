// SPDX-License-Identifier: BSD-3-Clause
//! Size-gate root for the card-runtime library. Not a product entry point.

#![allow(unsafe_code)]

/// Linker root that keeps the flowchart and mindmap layouts in the cdylib and staticlib.
///
/// A zero result means the probe failed to lay out. The symbol still references both calls.
///
/// # Safety
///
/// The function takes no pointers and returns a plain integer. `no_mangle` is the
/// linker root that stops LTO from dropping the layout code.
#[unsafe(no_mangle)]
pub extern "C" fn ramflux_diagram_gate_layout_bytes() -> u64 {
    match ramflux_diagram_gate::layout_bytes() {
        Ok(bytes) => bytes,
        Err(error) => {
            let _kept = std::hint::black_box(error);
            0
        }
    }
}
