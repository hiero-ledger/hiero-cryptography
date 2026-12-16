// SPDX-License-Identifier: Apache-2.0

use crate::common::{encode_g2_point, p2_from_affine, p2_to_affine, pad_g2_point, read_g2_no_subgroup_check, remove_g2_padding, BlsHalt, G2Point, G2_ADD_INPUT_LENGTH, G2_LENGTH, PADDED_G2_LENGTH};
use blst::{blst_p2, blst_p2_add_or_double_affine, blst_p2_affine};

pub(crate) fn g2_add(input: &[u8]) -> Result<[u8; 256], BlsHalt> {
    if input.len() != G2_ADD_INPUT_LENGTH {
        return Err(BlsHalt::Bls12381G2AddInputLength);
    }

    // Extract coordinates from padded input
    let [a_x_0, a_x_1, a_y_0, a_y_1] = remove_g2_padding(&input[..PADDED_G2_LENGTH])?;
    let [b_x_0, b_x_1, b_y_0, b_y_1] = remove_g2_padding(&input[PADDED_G2_LENGTH..])?;

    let a = (*a_x_0, *a_x_1, *a_y_0, *a_y_1);
    let b = (*b_x_0, *b_x_1, *b_y_0, *b_y_1);

    let unpadded_result = p2_add_affine_bytes(a, b)?;

    // Pad the result for EVM compatibility
    let padded_result = pad_g2_point(&unpadded_result);

    Ok(padded_result)
}

#[inline]
fn p2_add_affine_bytes(
    a: G2Point,
    b: G2Point,
) -> Result<[u8; G2_LENGTH], BlsHalt> {
    let (a_x_0, a_x_1, a_y_0, a_y_1) = a;
    let (b_x_0, b_x_1, b_y_0, b_y_1) = b;
    // Parse first point
    let p1 = read_g2_no_subgroup_check(&a_x_0, &a_x_1, &a_y_0, &a_y_1)?;

    // Parse second point
    let p2 = read_g2_no_subgroup_check(&b_x_0, &b_x_1, &b_y_0, &b_y_1)?;

    // Perform addition
    let result = p2_add_affine(&p1, &p2);

    // Encode result
    Ok(encode_g2_point(&result))
}
#[inline]
fn p2_add_affine(a: &blst_p2_affine, b: &blst_p2_affine) -> blst_p2_affine {
    // Convert first point to Jacobian coordinates
    let a_jacobian = p2_from_affine(a);

    // Add second point (in affine) to first point (in Jacobian)
    let sum_jacobian = p2_add_or_double(&a_jacobian, b);

    // Convert result back to affine coordinates
    p2_to_affine(&sum_jacobian)
}
#[inline]
fn p2_add_or_double(p: &blst_p2, p_affine: &blst_p2_affine) -> blst_p2 {
    let mut result = blst_p2::default();
    // SAFETY: all inputs are valid blst types
    unsafe { blst_p2_add_or_double_affine(&mut result, p, p_affine) };
    result
}
