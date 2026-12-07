// SPDX-License-Identifier: Apache-2.0
package com.hedera.cryptography.bls;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.foreign.MemorySegment;
import java.math.BigInteger;
import java.util.Arrays;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class EIP2537BridgeTest {
    private static final EIP2537Bridge EIP2537 = EIP2537Bridge.getInstance();

    // A helper assertion that also prints entire arrays in addition to the default first mismatching index only
    private void assertArrayEquals(byte[] expected, byte[] actual) {
        Assertions.assertArrayEquals(
                expected,
                actual,
                () -> "Expected:\n" + Arrays.toString(expected) + "\nbut got:\n" + Arrays.toString(actual) + "\n");
    }

    @Test
    void testG1Add() throws Throwable {
        byte[] input = concat(EIP2537Constants.G1_EIP2537, EIP2537Constants.G1_EIP2537);

        byte[] output = new byte[128];
        int[] outputLen = {output.length};

        byte[] err = new byte[256];
        int[] err_len = new int[] {err.length};

        long[] gasUsed = new long[1];
        int ret = EIP2537.eip2537PerformOperation(
                EIP2537Bridge.BLS12_G1ADD_OPERATION_SHIM_VALUE,
                MemorySegment.ofArray(input),
                input.length,
                MemorySegment.ofArray(output),
                MemorySegment.ofArray(outputLen),
                MemorySegment.ofArray(err),
                MemorySegment.ofArray(err_len),
                Long.MAX_VALUE,
                MemorySegment.ofArray(gasUsed));

        assertEquals(0, ret);
        assertEquals(375, gasUsed[0]);
        assertArrayEquals(EIP2537Constants.G1_ADD_RESULT, output);
    }

    @Test
    void testG1Mul() throws Throwable {
        byte[] input = concat(
                EIP2537Constants.pointAndScalar(EIP2537Constants.G1_EIP2537, BigInteger.ONE),
                EIP2537Constants.pointAndScalar(EIP2537Constants.G1_EIP2537, BigInteger.TWO),
                EIP2537Constants.pointAndScalar(EIP2537Constants.G1_EIP2537, BigInteger.TEN));

        byte[] output = new byte[128];
        int[] outputLen = {output.length};

        byte[] err = new byte[256];
        int[] err_len = new int[] {err.length};

        long[] gasUsed = new long[1];
        int ret = EIP2537.eip2537PerformOperation(
                EIP2537Bridge.BLS12_G1MULTIEXP_OPERATION_SHIM_VALUE,
                MemorySegment.ofArray(input),
                input.length,
                MemorySegment.ofArray(output),
                MemorySegment.ofArray(outputLen),
                MemorySegment.ofArray(err),
                MemorySegment.ofArray(err_len),
                Long.MAX_VALUE,
                MemorySegment.ofArray(gasUsed));

        assertEquals(0, ret);
        assertEquals(30528, gasUsed[0]);
        assertArrayEquals(EIP2537Constants.G1_MUL_RESULT, output);
    }

    @Test
    void testG2Mul() throws Throwable {
        byte[] input = concat(
                EIP2537Constants.pointAndScalar(EIP2537Constants.G2_EIP2537, BigInteger.ONE),
                EIP2537Constants.pointAndScalar(EIP2537Constants.G2_EIP2537, BigInteger.TWO),
                EIP2537Constants.pointAndScalar(EIP2537Constants.G2_EIP2537, BigInteger.TEN));

        byte[] output = new byte[256];
        int[] outputLen = {output.length};

        byte[] err = new byte[256];
        int[] err_len = new int[] {err.length};

        long[] gasUsed = new long[1];
        int ret = EIP2537.eip2537PerformOperation(
                EIP2537Bridge.BLS12_G2MULTIEXP_OPERATION_SHIM_VALUE,
                MemorySegment.ofArray(input),
                input.length,
                MemorySegment.ofArray(output),
                MemorySegment.ofArray(outputLen),
                MemorySegment.ofArray(err),
                MemorySegment.ofArray(err_len),
                Long.MAX_VALUE,
                MemorySegment.ofArray(gasUsed));

        assertEquals(0, ret);
        assertEquals(62302, gasUsed[0]);
        assertArrayEquals(EIP2537Constants.G2_MUL_RESULT, output);
    }

    @Test
    void testG2Add() throws Throwable {
        byte[] input = concat(EIP2537Constants.G2_EIP2537, EIP2537Constants.G2_EIP2537);

        byte[] output = new byte[256];
        int[] outputLen = {output.length};

        byte[] err = new byte[256];
        int[] err_len = new int[] {err.length};

        long[] gasUsed = new long[1];
        int ret = EIP2537.eip2537PerformOperation(
                EIP2537Bridge.BLS12_G2ADD_OPERATION_SHIM_VALUE,
                MemorySegment.ofArray(input),
                input.length,
                MemorySegment.ofArray(output),
                MemorySegment.ofArray(outputLen),
                MemorySegment.ofArray(err),
                MemorySegment.ofArray(err_len),
                Long.MAX_VALUE,
                MemorySegment.ofArray(gasUsed));

        assertEquals(0, ret);
        assertEquals(600, gasUsed[0]);
        assertArrayEquals(EIP2537Constants.G2_ADD_RESULT, output);
    }

    @Test
    void testPairing() throws Throwable {
        byte[] input = concat(
                EIP2537Constants.G1_EIP2537, EIP2537Constants.G2_EIP2537,
                EIP2537Constants.G1_EIP2537, EIP2537Constants.G2_EIP2537);

        byte[] output = new byte[32];
        int[] outputLen = {output.length};

        byte[] err = new byte[256];
        int[] err_len = new int[] {err.length};

        long[] gasUsed = new long[1];
        int ret = EIP2537.eip2537PerformOperation(
                EIP2537Bridge.BLS12_PAIR_OPERATION_SHIM_VALUE,
                MemorySegment.ofArray(input),
                input.length,
                MemorySegment.ofArray(output),
                MemorySegment.ofArray(outputLen),
                MemorySegment.ofArray(err),
                MemorySegment.ofArray(err_len),
                Long.MAX_VALUE,
                MemorySegment.ofArray(gasUsed));

        assertEquals(0, ret);
        assertEquals(102900, gasUsed[0]);
        assertArrayEquals(EIP2537Constants.PAIRING_RESULT, output);
    }

    @Test
    void testFpToG1() throws Throwable {
        // 64 byte Fp element, aka a number from 1..p-1.
        byte[] input = concat(
                EIP2537Constants.asPrivateKeyByteArray32(BigInteger.TWO.toByteArray()),
                EIP2537Constants.asPrivateKeyByteArray32(BigInteger.TEN.toByteArray()));

        byte[] output = new byte[128];
        int[] outputLen = {output.length};

        byte[] err = new byte[256];
        int[] err_len = new int[] {err.length};

        long[] gasUsed = new long[1];
        int ret = EIP2537.eip2537PerformOperation(
                EIP2537Bridge.BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE,
                MemorySegment.ofArray(input),
                input.length,
                MemorySegment.ofArray(output),
                MemorySegment.ofArray(outputLen),
                MemorySegment.ofArray(err),
                MemorySegment.ofArray(err_len),
                Long.MAX_VALUE,
                MemorySegment.ofArray(gasUsed));

        assertEquals(0, ret);
        assertEquals(5500, gasUsed[0]);
        assertArrayEquals(EIP2537Constants.FP_TO_G1_RESULT, output);
    }

    @Test
    void testFp2ToG2() throws Throwable {
        // 128 byte Fp2 element, aka two numbers from 1..p-1.
        byte[] input = concat(
                EIP2537Constants.asPrivateKeyByteArray32(BigInteger.TWO.toByteArray()),
                EIP2537Constants.asPrivateKeyByteArray32(BigInteger.TEN.toByteArray()),
                EIP2537Constants.asPrivateKeyByteArray32(BigInteger.ONE.toByteArray()),
                EIP2537Constants.asPrivateKeyByteArray32(BigInteger.ZERO.toByteArray()));

        byte[] output = new byte[256];
        int[] outputLen = {output.length};

        byte[] err = new byte[256];
        int[] err_len = new int[] {err.length};

        long[] gasUsed = new long[1];
        int ret = EIP2537.eip2537PerformOperation(
                EIP2537Bridge.BLS12_MAP_FP2_TO_G2_OPERATION_SHIM_VALUE,
                MemorySegment.ofArray(input),
                input.length,
                MemorySegment.ofArray(output),
                MemorySegment.ofArray(outputLen),
                MemorySegment.ofArray(err),
                MemorySegment.ofArray(err_len),
                Long.MAX_VALUE,
                MemorySegment.ofArray(gasUsed));

        assertEquals(0, ret);
        assertEquals(23800, gasUsed[0]);
        assertArrayEquals(EIP2537Constants.FP2_TO_G2_RESULT, output);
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

    @Test
    void testUnknownOperation() throws Throwable {
        byte[] input = concat(EIP2537Constants.G1_EIP2537, EIP2537Constants.G1_EIP2537);

        byte[] output = new byte[128];
        int[] outputLen = {output.length};

        byte[] err = new byte[256];
        int[] err_len = new int[] {err.length};

        long[] gasUsed = new long[1];
        assertThrows(
                IllegalArgumentException.class,
                () -> EIP2537.eip2537PerformOperation(
                        (byte) 37,
                        MemorySegment.ofArray(input),
                        input.length,
                        MemorySegment.ofArray(output),
                        MemorySegment.ofArray(outputLen),
                        MemorySegment.ofArray(err),
                        MemorySegment.ofArray(err_len),
                        Long.MAX_VALUE,
                        MemorySegment.ofArray(gasUsed)));
    }
}
