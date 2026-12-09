// SPDX-License-Identifier: Apache-2.0

use blst::{blst_bendian_from_fp, blst_fp, blst_fp2, blst_fp_from_bendian, blst_p1, blst_p1_affine, blst_p1_affine_in_g1, blst_p1_affine_on_curve, blst_p1_from_affine, blst_p1_to_affine, blst_p2, blst_p2_affine, blst_p2_affine_in_g2, blst_p2_affine_on_curve, blst_p2_from_affine, blst_p2_to_affine, blst_scalar, blst_scalar_from_bendian};

pub(crate) const FP_LENGTH: usize = 48;
pub(crate) const PADDED_FP_LENGTH: usize = 64;
pub(crate) const FP_PAD_BY: usize = 16;
pub(crate) const FP2_LENGTH: usize = 2 * FP_LENGTH;
pub(crate) const PADDED_FP2_LENGTH: usize = 2 * PADDED_FP_LENGTH;
pub(crate) const G2_LENGTH: usize = 2 * FP2_LENGTH;
pub(crate) const PADDED_G2_LENGTH: usize = 2 * PADDED_FP2_LENGTH;
pub(crate) const G2_ADD_INPUT_LENGTH: usize = 2 * PADDED_G2_LENGTH;
pub(crate) const G1_LENGTH: usize = 2 * FP_LENGTH;
pub(crate) const PADDED_G1_LENGTH: usize = 2 * PADDED_FP_LENGTH;
pub(crate) const SCALAR_LENGTH: usize = 32;
pub(crate) const SCALAR_LENGTH_BITS: usize = SCALAR_LENGTH * 8;
pub(crate) const G1_MSM_INPUT_LENGTH: usize = PADDED_G1_LENGTH + SCALAR_LENGTH;
pub(crate) const G2_MSM_INPUT_LENGTH: usize = PADDED_G2_LENGTH + SCALAR_LENGTH;

// Big-endian non-Montgomery form.
pub(crate) const MODULUS_REPR: [u8; 48] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum BlsHalt {
    Bls12381FpPaddingLength,
    Bls12381FpPaddingInvalid,
    NonCanonicalFp,
    Bls12381MapFpToG1InputLength,
    Bls12381MapFp2ToG2InputLength,
    Bls12381G1PaddingLength,
    Bls12381G1MsmInputLength,
    Bls12381G1NotInSubgroup,
    Bls12381G1NotOnCurve,
    Bls12381G2AddInputLength,
    Bls12381G2PaddingLength,
    Bls12381G2NotInSubgroup,
    Bls12381G2NotOnCurve,
    Bls12381G2MsmInputLength,
    Bls12381ScalarInputLength
}

pub(crate) type G1Point = ([u8; FP_LENGTH], [u8; FP_LENGTH]);

pub(crate) type G1PointScalar = (G1Point, [u8; SCALAR_LENGTH]);

pub(crate) type G2Point = (
    [u8; FP_LENGTH],
    [u8; FP_LENGTH],
    [u8; FP_LENGTH],
    [u8; FP_LENGTH],
);
pub(crate) type G2PointScalar = (G2Point, [u8; SCALAR_LENGTH]);

#[inline]
pub(crate) fn remove_g2_padding(input: &[u8]) -> Result<[&[u8; FP_LENGTH]; 4], BlsHalt> {
    if input.len() != PADDED_G2_LENGTH {
        return Err(BlsHalt::Bls12381G2PaddingLength);
    }

    let mut input_fps = [&[0; FP_LENGTH]; 4];
    for i in 0..4 {
        input_fps[i] = remove_fp_padding(&input[i * PADDED_FP_LENGTH..(i + 1) * PADDED_FP_LENGTH])?;
    }
    Ok(input_fps)
}

#[inline]
pub(crate) fn remove_fp_padding(input: &[u8]) -> Result<&[u8; FP_LENGTH], BlsHalt> {
    if input.len() != PADDED_FP_LENGTH {
        return Err(BlsHalt::Bls12381FpPaddingLength);
    }
    let (padding, unpadded) = input.split_at(FP_PAD_BY);
    if !padding.iter().all(|&x| x == 0) {
        return Err(BlsHalt::Bls12381FpPaddingInvalid);
    }
    Ok(unpadded.try_into().unwrap())
}

#[inline]
pub(crate) fn pad_g2_point(unpadded: &[u8]) -> [u8; PADDED_G2_LENGTH] {
    assert_eq!(
        unpadded.len(),
        4 * FP_LENGTH,
        "Invalid unpadded G2 point length"
    );

    let mut padded = [0u8; PADDED_G2_LENGTH];

    // Copy each field element (x.c0, x.c1, y.c0, y.c1) with padding
    for i in 0..4 {
        padded[i * PADDED_FP_LENGTH + FP_PAD_BY..(i + 1) * PADDED_FP_LENGTH]
            .copy_from_slice(&unpadded[i * FP_LENGTH..(i + 1) * FP_LENGTH]);
    }

    padded
}

#[inline]
pub(crate) fn pad_g1_point(unpadded: &[u8]) -> [u8; PADDED_G1_LENGTH] {
    assert_eq!(
        unpadded.len(),
        G1_LENGTH,
        "Invalid unpadded G1 point length"
    );

    let mut padded = [0u8; PADDED_G1_LENGTH];

    // Copy each field element (x, y) with padding
    for i in 0..2 {
        padded[i * PADDED_FP_LENGTH + FP_PAD_BY..(i + 1) * PADDED_FP_LENGTH]
            .copy_from_slice(&unpadded[i * FP_LENGTH..(i + 1) * FP_LENGTH]);
    }

    padded
}

#[inline]
pub(crate) fn remove_g1_padding(input: &[u8]) -> Result<[&[u8; FP_LENGTH]; 2], BlsHalt> {
    if input.len() != PADDED_G1_LENGTH {
        return Err(BlsHalt::Bls12381G1PaddingLength);
    }

    let x = remove_fp_padding(&input[..PADDED_FP_LENGTH])?;
    let y = remove_fp_padding(&input[PADDED_FP_LENGTH..PADDED_G1_LENGTH])?;
    Ok([x, y])
}


#[inline]
pub(crate) fn read_g1(x: &[u8; FP_LENGTH], y: &[u8; FP_LENGTH]) -> Result<blst_p1_affine, BlsHalt> {
    _extract_g1_input(x, y, true)
}

#[inline]
pub(crate) fn _extract_g1_input(
    x: &[u8; FP_LENGTH],
    y: &[u8; FP_LENGTH],
    subgroup_check: bool,
) -> Result<blst_p1_affine, BlsHalt> {
    let out = decode_g1_on_curve(x, y)?;

    if subgroup_check {
        // NB: Subgroup checks
        //
        // Scalar multiplications, MSMs and pairings MUST perform a subgroup check.
        //
        // Implementations SHOULD use the optimized subgroup check method:
        //
        // https://eips.ethereum.org/assets/eip-2537/fast_subgroup_checks
        //
        // On any input that fail the subgroup check, the precompile MUST return an error.
        //
        // As endomorphism acceleration requires input on the correct subgroup, implementers MAY
        // use endomorphism acceleration.
        if unsafe { !blst_p1_affine_in_g1(&out) } {
            return Err(BlsHalt::Bls12381G1NotInSubgroup);
        }
    }
    Ok(out)
}

#[inline]
pub(crate) fn decode_g1_on_curve(
    p0_x: &[u8; FP_LENGTH],
    p0_y: &[u8; FP_LENGTH],
) -> Result<blst_p1_affine, BlsHalt> {
    let out = blst_p1_affine {
        x: read_fp(p0_x)?,
        y: read_fp(p0_y)?,
    };

    // From EIP-2537:
    //
    // Error cases:
    //
    // * An input is neither a point on the G1 elliptic curve nor the infinity point
    //
    // SAFETY: Out is a blst value.
    if unsafe { !blst_p1_affine_on_curve(&out) } {
        return Err(BlsHalt::Bls12381G1NotOnCurve);
    }

    Ok(out)
}

#[inline]
pub(crate) fn p2_to_affine(p: &blst_p2) -> blst_p2_affine {
    let mut p_affine = blst_p2_affine::default();
    // SAFETY: both inputs are valid blst types
    unsafe { blst_p2_to_affine(&mut p_affine, p) };
    p_affine
}

#[inline]
pub(crate) fn encode_g2_point(input: &blst_p2_affine) -> [u8; G2_LENGTH] {
    let mut out = [0u8; G2_LENGTH];
    fp_to_bytes(&mut out[..FP_LENGTH], &input.x.fp[0]);
    fp_to_bytes(&mut out[FP_LENGTH..2 * FP_LENGTH], &input.x.fp[1]);
    fp_to_bytes(&mut out[2 * FP_LENGTH..3 * FP_LENGTH], &input.y.fp[0]);
    fp_to_bytes(&mut out[3 * FP_LENGTH..4 * FP_LENGTH], &input.y.fp[1]);
    out
}

#[inline]
pub(crate) fn fp_to_bytes(out: &mut [u8], input: &blst_fp) {
    if out.len() != FP_LENGTH {
        return;
    }
    // SAFETY: Out length is checked previously, `input` is a blst value.
    unsafe { blst_bendian_from_fp(out.as_mut_ptr(), input) };
}

#[inline]
pub(crate) fn read_g2(
    a_x_0: &[u8; FP_LENGTH],
    a_x_1: &[u8; FP_LENGTH],
    a_y_0: &[u8; FP_LENGTH],
    a_y_1: &[u8; FP_LENGTH],
) -> Result<blst_p2_affine, BlsHalt> {
    _extract_g2_input(a_x_0, a_x_1, a_y_0, a_y_1, true)
}

#[inline]
pub(crate) fn read_g2_no_subgroup_check(
    a_x_0: &[u8; FP_LENGTH],
    a_x_1: &[u8; FP_LENGTH],
    a_y_0: &[u8; FP_LENGTH],
    a_y_1: &[u8; FP_LENGTH],
) -> Result<blst_p2_affine, BlsHalt> {
    _extract_g2_input(a_x_0, a_x_1, a_y_0, a_y_1, false)
}

#[inline]
pub(crate) fn _extract_g2_input(
    a_x_0: &[u8; FP_LENGTH],
    a_x_1: &[u8; FP_LENGTH],
    a_y_0: &[u8; FP_LENGTH],
    a_y_1: &[u8; FP_LENGTH],
    subgroup_check: bool,
) -> Result<blst_p2_affine, BlsHalt> {
    let out = decode_g2_on_curve(a_x_0, a_x_1, a_y_0, a_y_1)?;

    if subgroup_check {
        // NB: Subgroup checks
        //
        // Scalar multiplications, MSMs and pairings MUST perform a subgroup check.
        //
        // Implementations SHOULD use the optimized subgroup check method:
        //
        // https://eips.ethereum.org/assets/eip-2537/fast_subgroup_checks
        //
        // On any input that fail the subgroup check, the precompile MUST return an error.
        //
        // As endomorphism acceleration requires input on the correct subgroup, implementers MAY
        // use endomorphism acceleration.
        if unsafe { !blst_p2_affine_in_g2(&out) } {
            return Err(BlsHalt::Bls12381G2NotInSubgroup);
        }
    }
    Ok(out)
}

#[inline]
pub(crate) fn decode_g2_on_curve(
    x1: &[u8; FP_LENGTH],
    x2: &[u8; FP_LENGTH],
    y1: &[u8; FP_LENGTH],
    y2: &[u8; FP_LENGTH],
) -> Result<blst_p2_affine, BlsHalt> {
    let out = blst_p2_affine {
        x: read_fp2(x1, x2)?,
        y: read_fp2(y1, y2)?,
    };

    // From EIP-2537:
    //
    // Error cases:
    //
    // * An input is neither a point on the G2 elliptic curve nor the infinity point
    //
    // SAFETY: Out is a blst value.
    if unsafe { !blst_p2_affine_on_curve(&out) } {
        return Err(BlsHalt::Bls12381G2NotOnCurve);
    }

    Ok(out)
}

#[inline]
pub(crate) fn read_fp2(
    input_1: &[u8; FP_LENGTH],
    input_2: &[u8; FP_LENGTH],
) -> Result<blst_fp2, BlsHalt> {
    let fp_1 = read_fp(input_1)?;
    let fp_2 = read_fp(input_2)?;

    let fp2 = blst_fp2 { fp: [fp_1, fp_2] };

    Ok(fp2)
}

#[inline]
pub(crate) fn read_fp(input: &[u8; FP_LENGTH]) -> Result<blst_fp, BlsHalt> {
    // Performs the check for canonical field elements
    if !is_valid_be(input) {
        return Err(BlsHalt::NonCanonicalFp);
    }
    let mut fp = blst_fp::default();
    // SAFETY: `input` has fixed length, and `fp` is a blst value.
    unsafe {
        blst_fp_from_bendian(&mut fp, input.as_ptr());
    }

    Ok(fp)
}

#[inline]
pub(crate) fn is_valid_be(input: &[u8; 48]) -> bool {
    *input < MODULUS_REPR
}

#[inline]
pub(crate) fn p2_from_affine(p_affine: &blst_p2_affine) -> blst_p2 {
    let mut p = blst_p2::default();
    // SAFETY: both inputs are valid blst types
    unsafe { blst_p2_from_affine(&mut p, p_affine) };
    p
}

#[inline]
pub(crate) fn read_scalar(input: &[u8]) -> Result<blst_scalar, BlsHalt> {
    if input.len() != SCALAR_LENGTH {
        return Err(BlsHalt::Bls12381ScalarInputLength);
    }

    let mut out = blst_scalar::default();
    // SAFETY: `input` length is checked previously, out is a blst value.
    unsafe {
        // Note: We do not use `blst_scalar_fr_check` here because, from EIP-2537:
        //
        // * The corresponding integer is not required to be less than or equal than main subgroup
        // order `q`.
        blst_scalar_from_bendian(&mut out, input.as_ptr())
    };

    Ok(out)
}

#[inline]
pub(crate) fn encode_g1_point(input: &blst_p1_affine) -> [u8; G1_LENGTH] {
    let mut out = [0u8; G1_LENGTH];
    fp_to_bytes(&mut out[..FP_LENGTH], &input.x);
    fp_to_bytes(&mut out[FP_LENGTH..], &input.y);
    out
}

#[inline]
pub(crate) fn p1_from_affine(p_affine: &blst_p1_affine) -> blst_p1 {
    let mut p = blst_p1::default();
    // SAFETY: both inputs are valid blst types
    unsafe { blst_p1_from_affine(&mut p, p_affine) };
    p
}

#[inline]
pub(crate) fn p1_to_affine(p: &blst_p1) -> blst_p1_affine {
    let mut p_affine = blst_p1_affine::default();
    // SAFETY: both inputs are valid blst types
    unsafe { blst_p1_to_affine(&mut p_affine, p) };
    p_affine
}
