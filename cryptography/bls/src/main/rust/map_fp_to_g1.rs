// SPDX-License-Identifier: Apache-2.0

use blst::{blst_fp, blst_map_to_g1, blst_p1, blst_p1_affine};
use crate::common::{encode_g1_point, p1_to_affine, pad_g1_point, read_fp, remove_fp_padding, BlsHalt, FP_LENGTH, G1_LENGTH, PADDED_FP_LENGTH, PADDED_G1_LENGTH};

pub(crate) fn map_fp_to_g1(input: &[u8]) -> Result<[u8; PADDED_G1_LENGTH], BlsHalt> {
    if input.len() != PADDED_FP_LENGTH {
        return Err(BlsHalt::Bls12381MapFpToG1InputLength);
    }

    let input_p0 = remove_fp_padding(input)?;

    let unpadded_result = map_fp_to_g1_bytes(input_p0)?;

    // Pad the result for EVM compatibility
    let padded_result = pad_g1_point(&unpadded_result);

    Ok(padded_result)
}

#[inline]
pub(crate) fn map_fp_to_g1_bytes(
    fp_bytes: &[u8; FP_LENGTH],
) -> Result<[u8; G1_LENGTH], BlsHalt> {
    let fp = read_fp(fp_bytes)?;
    let result = do_map_fp_to_g1(&fp);
    Ok(encode_g1_point(&result))
}

#[inline]
fn do_map_fp_to_g1(fp: &blst_fp) -> blst_p1_affine {
    // Create a new G1 point in Jacobian coordinates
    let mut p = blst_p1::default();

    // Map the field element to a point on the curve
    // SAFETY: `p` and `fp` are blst values
    // Third argument is unused if null
    unsafe { blst_map_to_g1(&mut p, fp, core::ptr::null()) };

    // Convert to affine coordinates
    p1_to_affine(&p)
}
