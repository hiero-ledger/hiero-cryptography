// SPDX-License-Identifier: Apache-2.0

use blst::{blst_fp2, blst_map_to_g2, blst_p2, blst_p2_affine};
use crate::common::{encode_g2_point, p2_to_affine, pad_g2_point, read_fp2, remove_fp_padding, BlsHalt, FP_LENGTH, G2_LENGTH, PADDED_FP2_LENGTH, PADDED_FP_LENGTH, PADDED_G2_LENGTH};

pub(crate) fn map_fp2_to_g2(input: &[u8]) -> Result<[u8; PADDED_G2_LENGTH], BlsHalt> {
    if input.len() != PADDED_FP2_LENGTH {
        return Err(BlsHalt::Bls12381MapFp2ToG2InputLength);
    }

    let input_p0_x = remove_fp_padding(&input[..PADDED_FP_LENGTH])?;
    let input_p0_y = remove_fp_padding(&input[PADDED_FP_LENGTH..PADDED_FP2_LENGTH])?;

    let unpadded_result = map_fp2_to_g2_bytes(input_p0_x, input_p0_y)?;

    // Pad the result for EVM compatibility
    let padded_result = pad_g2_point(&unpadded_result);

    Ok(padded_result)
}

#[inline]
pub(crate) fn map_fp2_to_g2_bytes(
    fp2_x: &[u8; FP_LENGTH],
    fp2_y: &[u8; FP_LENGTH],
) -> Result<[u8; G2_LENGTH], BlsHalt> {
    let fp2 = read_fp2(fp2_x, fp2_y)?;
    let result = do_map_fp2_to_g2(&fp2);
    Ok(encode_g2_point(&result))
}

#[inline]
fn do_map_fp2_to_g2(fp2: &blst_fp2) -> blst_p2_affine {
    // Create a new G2 point in Jacobian coordinates
    let mut p = blst_p2::default();

    // Map the field element to a point on the curve
    // SAFETY: `p` and `fp2` are blst values
    // Third argument is unused if null
    unsafe { blst_map_to_g2(&mut p, fp2, core::ptr::null()) };

    // Convert to affine coordinates
    p2_to_affine(&p)
}
