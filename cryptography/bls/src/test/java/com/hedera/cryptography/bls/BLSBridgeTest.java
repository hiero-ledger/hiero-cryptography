// SPDX-License-Identifier: Apache-2.0
package com.hedera.cryptography.bls;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.foreign.MemorySegment;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Random;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class BLSBridgeTest {
    private static final BLSBridge BLS = BLSBridge.getInstance();

    // A helper assertion that also prints entire arrays in addition to the default first mismatching index only
    private void assertArrayEquals(byte[] expected, byte[] actual) {
        Assertions.assertArrayEquals(
                expected,
                actual,
                () -> "Expected:\n" + Arrays.toString(expected) + "\nbut got:\n" + Arrays.toString(actual) + "\n");
    }

    private interface BLSFunction {
        void func(MemorySegment input, MemorySegment output);
    }

    private void verifyConstraints(BLSFunction blsFunction, byte[] input, byte[] output) {
        assertThrows(NullPointerException.class, () -> blsFunction.func(null, MemorySegment.ofArray(output)));
        assertThrows(NullPointerException.class, () -> blsFunction.func(MemorySegment.ofArray(input), null));

        assertThrows(
                IllegalArgumentException.class,
                () -> blsFunction.func(MemorySegment.ofArray(reduce(input)), MemorySegment.ofArray(output)));
        assertThrows(
                IllegalArgumentException.class,
                () -> blsFunction.func(MemorySegment.ofArray(expand(input)), MemorySegment.ofArray(output)));
        assertThrows(
                IllegalArgumentException.class,
                () -> blsFunction.func(MemorySegment.ofArray(input), MemorySegment.ofArray(reduce(output))));
        assertThrows(
                IllegalArgumentException.class,
                () -> blsFunction.func(MemorySegment.ofArray(input), MemorySegment.ofArray(expand(output))));
    }

    private void assertHalt(int haltCode, BLSFunction blsFunction, byte[] input, byte[] output) {
        final BLSException blsException = assertThrows(
                BLSException.class,
                () -> blsFunction.func(MemorySegment.ofArray(input), MemorySegment.ofArray(output)));
        assertEquals(haltCode, blsException.haltCode);
    }

    @Test
    void testG1Mul() throws Throwable {
        byte[] input = concat(
                BLSConstants.pointAndScalar(BLSConstants.G1_EIP2537, BigInteger.ONE),
                BLSConstants.pointAndScalar(BLSConstants.G1_EIP2537, BigInteger.TWO),
                BLSConstants.pointAndScalar(BLSConstants.G1_EIP2537, BigInteger.TEN));

        byte[] output = new byte[128];

        verifyConstraints(BLS::g1Msm, input, output);
        assertHalt(
                2,
                BLS::g1Msm,
                concat(
                        BLSConstants.pointAndScalar(BLSConstants.G1_EIP2537, BigInteger.ONE),
                        BLSConstants.pointAndScalar(random(128), BigInteger.ONE)),
                output);
        assertHalt(
                9,
                BLS::g1Msm,
                concat(
                        BLSConstants.pointAndScalar(BLSConstants.G1_EIP2537, BigInteger.ONE),
                        BLSConstants.pointAndScalar(BLSConstants.G1_NOT_ON_CURVE, BigInteger.TWO)),
                output);

        BLS.g1Msm(MemorySegment.ofArray(input), MemorySegment.ofArray(output));

        assertArrayEquals(BLSConstants.G1_MUL_RESULT, output);
    }

    @Test
    void testG2Mul() throws Throwable {
        byte[] input = concat(
                BLSConstants.pointAndScalar(BLSConstants.G2_EIP2537, BigInteger.ONE),
                BLSConstants.pointAndScalar(BLSConstants.G2_EIP2537, BigInteger.TWO),
                BLSConstants.pointAndScalar(BLSConstants.G2_EIP2537, BigInteger.TEN));

        byte[] output = new byte[256];

        verifyConstraints(BLS::g2Msm, input, output);

        assertHalt(
                2,
                BLS::g2Msm,
                concat(
                        BLSConstants.pointAndScalar(BLSConstants.G2_EIP2537, BigInteger.ONE),
                        BLSConstants.pointAndScalar(random(256), BigInteger.ONE)),
                output);
        assertHalt(
                13,
                BLS::g2Msm,
                concat(
                        BLSConstants.pointAndScalar(BLSConstants.G2_EIP2537, BigInteger.ONE),
                        BLSConstants.pointAndScalar(BLSConstants.G2_NOT_ON_CURVE, BigInteger.ONE)),
                output);

        BLS.g2Msm(MemorySegment.ofArray(input), MemorySegment.ofArray(output));

        assertArrayEquals(BLSConstants.G2_MUL_RESULT, output);
    }

    @Test
    void testG2Add() throws Throwable {
        byte[] input = concat(BLSConstants.G2_EIP2537, BLSConstants.G2_EIP2537);

        byte[] output = new byte[256];

        verifyConstraints(BLS::g2Add, input, output);

        assertHalt(2, BLS::g2Add, concat(BLSConstants.G2_EIP2537, random(256)), output);
        assertHalt(13, BLS::g2Add, concat(BLSConstants.G2_EIP2537, BLSConstants.G2_NOT_ON_CURVE), output);

        BLS.g2Add(MemorySegment.ofArray(input), MemorySegment.ofArray(output));

        assertArrayEquals(BLSConstants.G2_ADD_RESULT, output);
    }

    @Test
    void testFpToG1() throws Throwable {
        // 64 byte Fp element, aka a number from 1..p-1.
        byte[] input = concat(
                BLSConstants.asPrivateKeyByteArray32(BigInteger.TWO.toByteArray()),
                BLSConstants.asPrivateKeyByteArray32(BigInteger.TEN.toByteArray()));

        byte[] output = new byte[128];

        verifyConstraints(BLS::mapFpToG1, input, output);

        final byte[] random = random(64);
        assertHalt(2, BLS::mapFpToG1, random, output);
        Arrays.fill(random, 0, 16, (byte) 0);
        assertHalt(3, BLS::mapFpToG1, random, output);

        BLS.mapFpToG1(MemorySegment.ofArray(input), MemorySegment.ofArray(output));

        assertArrayEquals(BLSConstants.FP_TO_G1_RESULT, output);
    }

    @Test
    void testFp2ToG2() throws Throwable {
        // 128 byte Fp2 element, aka two numbers from 1..p-1.
        byte[] input = concat(
                BLSConstants.asPrivateKeyByteArray32(BigInteger.TWO.toByteArray()),
                BLSConstants.asPrivateKeyByteArray32(BigInteger.TEN.toByteArray()),
                BLSConstants.asPrivateKeyByteArray32(BigInteger.ONE.toByteArray()),
                BLSConstants.asPrivateKeyByteArray32(BigInteger.ZERO.toByteArray()));

        byte[] output = new byte[256];

        verifyConstraints(BLS::mapFp2ToG2, input, output);

        final byte[] random = random(128);
        assertHalt(2, BLS::mapFp2ToG2, random, output);
        Arrays.fill(random, 0, 16, (byte) 0);
        Arrays.fill(random, 64, 64 + 16, (byte) 0);
        assertHalt(3, BLS::mapFp2ToG2, random, output);

        BLS.mapFp2ToG2(MemorySegment.ofArray(input), MemorySegment.ofArray(output));

        assertArrayEquals(BLSConstants.FP2_TO_G2_RESULT, output);
    }

    static byte[] concat(byte[]... parts) {
        int size = 0;
        for (byte[] part : parts) {
            size += part.length;
        }
        byte[] result = new byte[size];
        int offset = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, result, offset, part.length);
            offset += part.length;
        }
        return result;
    }

    static byte[] reduce(byte[] arr) {
        return Arrays.copyOf(arr, arr.length - 1);
    }

    static byte[] expand(byte[] arr) {
        return Arrays.copyOf(arr, arr.length + 1);
    }

    static byte[] random(int size) {
        byte[] result = new byte[size];
        new Random(93485793).nextBytes(result);
        return result;
    }
}
