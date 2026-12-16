// SPDX-License-Identifier: Apache-2.0

// Every entry point wraps its body in catch_unwind so a panic becomes a false or null
// return instead of killing the JVM. Those guards are inert under panic = "abort", and the
// setting lives in one line of Cargo.toml, so fail the build rather than ship them silently
// disabled. This cannot be a test: cargo forces unwind for the test profile regardless of
// what release is set to.
#[cfg(panic = "abort")]
compile_error!("entry points rely on catch_unwind, which is inert under panic=abort");

pub mod bls;
mod g2_add;
mod common;
mod g1_msm;
mod g2_msm;
mod map_fp_to_g1;
mod map_fp2_to_g2;
