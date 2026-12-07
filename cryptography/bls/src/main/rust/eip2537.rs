// SPDX-License-Identifier: Apache-2.0

use std::ffi::CString;

use revm_precompile::bls12_381::g1_add::g1_add;
use revm_precompile::bls12_381::g1_msm::g1_msm;
use revm_precompile::bls12_381::g2_add::g2_add;
use revm_precompile::bls12_381::g2_msm::g2_msm;
use revm_precompile::bls12_381::map_fp2_to_g2::map_fp2_to_g2;
use revm_precompile::bls12_381::map_fp_to_g1::map_fp_to_g1;
use revm_precompile::bls12_381::pairing::pairing;
use revm_precompile::interface::EthPrecompileResult;
use revm_precompile::interface::PrecompileHalt;
use revm_precompile::interface::EthPrecompileOutput;

// These definitions must match the same constants in EIP2537Bridge.java.
const BLS12_G1ADD_OPERATION_SHIM_VALUE: u8 = 1;
const BLS12_G1MULTIEXP_OPERATION_SHIM_VALUE: u8 = 2;
const BLS12_G2ADD_OPERATION_SHIM_VALUE: u8 = 3;
const BLS12_G2MULTIEXP_OPERATION_SHIM_VALUE: u8 = 4;
const BLS12_PAIR_OPERATION_SHIM_VALUE: u8 = 5;
const BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE: u8 = 6;
const BLS12_MAP_FP2_TO_G2_OPERATION_SHIM_VALUE: u8 = 7;

const RETURN_CODE_OK: i32 = 0;
const RETURN_CODE_ERROR: i32 = -1;
const RETURN_CODE_ERROR_PANIC: i32 = -2;

/// A boilerplate as_str function to pass error names to callers.
/// Implemented here to avoid adding external dependencies, such as "strum".
trait AsStr {
     fn as_str(&self) -> &str;
}
impl AsStr for PrecompileHalt {
    fn as_str(&self) -> &str {
        match self {
            PrecompileHalt::OutOfGas => "OutOfGas",
            PrecompileHalt::Blake2WrongLength => "Blake2WrongLength",
            PrecompileHalt::Blake2WrongFinalIndicatorFlag => "Blake2WrongFinalIndicatorFlag",
            PrecompileHalt::ModexpExpOverflow => "ModexpExpOverflow",
            PrecompileHalt::ModexpBaseOverflow => "ModexpBaseOverflow",
            PrecompileHalt::ModexpModOverflow => "ModexpModOverflow",
            PrecompileHalt::ModexpEip7823LimitSize => "ModexpEip7823LimitSize",
            PrecompileHalt::Bn254FieldPointNotAMember => "Bn254FieldPointNotAMember",
            PrecompileHalt::Bn254AffineGFailedToCreate => "Bn254AffineGFailedToCreate",
            PrecompileHalt::Bn254PairLength => "Bn254PairLength",
            PrecompileHalt::BlobInvalidInputLength => "BlobInvalidInputLength",
            PrecompileHalt::BlobMismatchedVersion => "BlobMismatchedVersion",
            PrecompileHalt::BlobVerifyKzgProofFailed => "BlobVerifyKzgProofFailed",
            PrecompileHalt::NonCanonicalFp => "NonCanonicalFp",
            PrecompileHalt::Bls12381G1NotOnCurve => "Bls12381G1NotOnCurve",
            PrecompileHalt::Bls12381G1NotInSubgroup => "Bls12381G1NotInSubgroup",
            PrecompileHalt::Bls12381G2NotOnCurve => "Bls12381G2NotOnCurve",
            PrecompileHalt::Bls12381G2NotInSubgroup => "Bls12381G2NotInSubgroup",
            PrecompileHalt::Bls12381ScalarInputLength => "Bls12381ScalarInputLength",
            PrecompileHalt::Bls12381G1AddInputLength => "Bls12381G1AddInputLength",
            PrecompileHalt::Bls12381G1MsmInputLength => "Bls12381G1MsmInputLength",
            PrecompileHalt::Bls12381G2AddInputLength => "Bls12381G2AddInputLength",
            PrecompileHalt::Bls12381G2MsmInputLength => "Bls12381G2MsmInputLength",
            PrecompileHalt::Bls12381PairingInputLength => "Bls12381PairingInputLength",
            PrecompileHalt::Bls12381MapFpToG1InputLength => "Bls12381MapFpToG1InputLength",
            PrecompileHalt::Bls12381MapFp2ToG2InputLength => "Bls12381MapFp2ToG2InputLength",
            PrecompileHalt::Bls12381FpPaddingInvalid => "Bls12381FpPaddingInvalid",
            PrecompileHalt::Bls12381FpPaddingLength => "Bls12381FpPaddingLength",
            PrecompileHalt::Bls12381G1PaddingLength => "Bls12381G1PaddingLength",
            PrecompileHalt::Bls12381G2PaddingLength => "Bls12381G2PaddingLength",
            PrecompileHalt::KzgInvalidG1Point => "KzgInvalidG1Point",
            PrecompileHalt::KzgG1PointNotOnCurve => "KzgG1PointNotOnCurve",
            PrecompileHalt::KzgG1PointNotInSubgroup => "KzgG1PointNotInSubgroup",
            PrecompileHalt::KzgInvalidInputLength => "KzgInvalidInputLength",
            PrecompileHalt::Secp256k1RecoverFailed => "Secp256k1RecoverFailed",
            PrecompileHalt::Other(reason) => reason,

            // Note that if a new PrecompileHalt variant is defined in the future,
            // this `match` clause will not compile until it's listed here.
            // So we don't have to process an "unknown" halt code explicitly.
        }
    }
}

/// Write Rust string as a 0-terminated C string into a destination buffer.
/// dst_len as input describes the dst initial size. Upon return,
/// the dst_len is populated with the actual length written.
/// The function is unsafe because it operates with raw pointers,
/// and it relies on a catch_unwind somewhere up the stack to avoid a panic
/// on unwrap(). Note that we use this internal function with hard-coded
/// strings only, so it's very unlikely for unwrap() to fail here.
unsafe fn write_c_str_bytes(msg: &str, dst: *mut u8, dst_len : *mut i32) {
    // unwrap() is safe because our as_str() is basically hard-coded here.
    // Even if it wasn't, our catch_unwind would take care of this anyway.
    let c_str = CString::new(msg).unwrap();
    let str_bytes = c_str.as_bytes_with_nul();
    let str_len = std::cmp::min(str_bytes.len(), *dst_len as usize);
    *dst_len = str_len as i32;
    std::ptr::copy_nonoverlapping(str_bytes.as_ptr(), dst, str_len);
}

/// Runs an eip2537 operation. The API is designed to be similar to the gnark library.
#[no_mangle]
pub unsafe extern "system" fn eip2537_perform_operation(
    op: u8,
    input: *const u8,
    input_len: i32,
    output: *mut u8,
    output_len: *mut i32,
    err: *mut u8,
    err_len : *mut i32,
    gas_limit: i64,
    gas_used: *mut i64
) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let input_slice = std::slice::from_raw_parts(input, input_len as usize);

        let result: EthPrecompileResult = match op {
            BLS12_G1ADD_OPERATION_SHIM_VALUE => g1_add(input_slice, gas_limit as u64),
            BLS12_G1MULTIEXP_OPERATION_SHIM_VALUE => g1_msm(input_slice, gas_limit as u64),
            BLS12_G2ADD_OPERATION_SHIM_VALUE => g2_add(input_slice, gas_limit as u64),
            BLS12_G2MULTIEXP_OPERATION_SHIM_VALUE => g2_msm(input_slice, gas_limit as u64),
            BLS12_PAIR_OPERATION_SHIM_VALUE => pairing(input_slice, gas_limit as u64),
            BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE => map_fp_to_g1(input_slice, gas_limit as u64),
            BLS12_MAP_FP2_TO_G2_OPERATION_SHIM_VALUE => map_fp2_to_g2(input_slice, gas_limit as u64),
            _ => {
                write_c_str_bytes(format!("hiero-cryptography:bls: Unknown EIP-2537 operation {op}").as_str(), err, err_len);
                *output_len = 0;
                return RETURN_CODE_ERROR
            }
        };

        let precompile_output: EthPrecompileOutput = match result {
            Ok(val) => val,
            Err(halt) => {
                write_c_str_bytes(halt.as_str(), err, err_len);
                *output_len = 0;
                return RETURN_CODE_ERROR
            }
        };

        // Populate the gasUsed/output and return success code:
        if !gas_used.is_null() {
            *gas_used = precompile_output.gas_used as i64;
        }

        if *output_len < precompile_output.bytes.len() as i32 {
            write_c_str_bytes(
                format!("hiero-cryptography:bls: output_len {} is less than required {}",
                        *output_len,
                        precompile_output.bytes.len()).as_str(),
                err,
                err_len);
            *output_len = 0;
            return RETURN_CODE_ERROR;
        }
        *output_len = precompile_output.bytes.len() as i32;
        std::slice::from_raw_parts_mut(output, precompile_output.bytes.len()).copy_from_slice(&precompile_output.bytes);

        *err_len = 0;

        RETURN_CODE_OK
    })).unwrap_or_else(|_| RETURN_CODE_ERROR_PANIC)
}
