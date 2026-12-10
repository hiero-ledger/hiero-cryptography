// SPDX-License-Identifier: Apache-2.0

use crate::{g1_msm, g2_add, g2_msm, map_fp2_to_g2, map_fp_to_g1};

// Java FFM wrappers for native BLS functions.
//
// Rust code isn't a public API and has only minimal constraint checks
// because the code here relies on the Java wrapper method to verify
// the arguments to ensure all the buffers have the correct size.
// Also, it'd be impossible to implement the validations here because
// a pointer to an input or output buffer cannot be used to determine
// the actual size of the buffer. Therefore, this Rust code fully
// trusts the Java FFM bridge to perform all these validations.

const RETURN_CODE_OK: i32 = 0;
const RETURN_CODE_ERROR: i32 = -1;

/// A helper macro to implement an FFM wrapper with all the boilerplate code.
/// Returns 0 on success, a 1-based BlstHalt ordinal on error, or -1 on panic.
macro_rules! ffm_wrapper_impl {
    ($input:ident, $input_len:expr, $output:ident, $output_len:expr, $func_name:expr) => {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let input_slice = unsafe { std::slice::from_raw_parts($input, $input_len) };

            match $func_name(input_slice) {
                Ok(value) => {
                    unsafe { std::slice::from_raw_parts_mut($output, $output_len).copy_from_slice(&value); }
                    RETURN_CODE_OK
                },
                Err(halt) => 1 + halt as i32
            }
        })).unwrap_or_else(|_| RETURN_CODE_ERROR)
    }
}

/// Java FFM wrapper for g2_add.
#[no_mangle]
pub extern "system" fn g2_add(
    input_512: *const u8,
    output_256: *mut u8,
) -> i32 {
    ffm_wrapper_impl!(input_512, 512, output_256, 256, g2_add::g2_add)
}

/// Java FFM wrapper for g1_msm.
#[no_mangle]
pub extern "system" fn g1_msm(
    input_mul_160: *const u8,
    input_len: usize,
    output_128: *mut u8,
) -> i32 {
    ffm_wrapper_impl!(input_mul_160, input_len, output_128, 128, g1_msm::g1_msm)
}

/// Java FFM wrapper for g2_msm.
#[no_mangle]
pub extern "system" fn g2_msm(
    input_mul_288: *const u8,
    input_len: usize,
    output_256: *mut u8,
) -> i32 {
    ffm_wrapper_impl!(input_mul_288, input_len, output_256, 256, g2_msm::g2_msm)
}

/// Java FFM wrapper for map_fp_to_g1.
#[no_mangle]
pub extern "system" fn map_fp_to_g1(
    input_64: *const u8,
    output_128: *mut u8,
) -> i32 {
    ffm_wrapper_impl!(input_64, 64, output_128, 128, map_fp_to_g1::map_fp_to_g1)
}

/// Java FFM wrapper for map_fp2_to_g2.
#[no_mangle]
pub extern "system" fn map_fp2_to_g2(
    input_128: *const u8,
    output_256: *mut u8,
) -> i32 {
    ffm_wrapper_impl!(input_128, 128, output_256, 256, map_fp2_to_g2::map_fp2_to_g2)
}
