// SPDX-License-Identifier: Apache-2.0
package com.hedera.cryptography.mldsa;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.Arrays;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

public class MLDSATest {
    static final byte[] MESSAGE = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    static final byte[] CONTEXT = {20, 30, 50};

    private static Stream<Arguments> provideMLDSA() {
        return Stream.of(
                Arguments.of(MLDSA.getMLDSA44()), Arguments.of(MLDSA.getMLDSA65()), Arguments.of(MLDSA.getMLDSA87()));
    }

    @ParameterizedTest
    @MethodSource("provideMLDSA")
    void testKeypair(MLDSA mldsa) {
        byte[] pk = new byte[mldsa.level.publicKeyLength()];
        byte[] sk = new byte[mldsa.level.secretKeyLength()];

        assertThrows(NullPointerException.class, () -> mldsa.keypair(null, MemorySegment.ofArray(sk)));
        assertThrows(
                IllegalArgumentException.class, () -> mldsa.keypair(MemorySegment.NULL, MemorySegment.ofArray(sk)));
        assertThrows(
                IllegalArgumentException.class,
                () -> mldsa.keypair(MemorySegment.ofArray(reduce(pk)), MemorySegment.ofArray(sk)));
        assertThrows(
                IllegalArgumentException.class,
                () -> mldsa.keypair(MemorySegment.ofArray(expand(pk)), MemorySegment.ofArray(sk)));

        assertThrows(NullPointerException.class, () -> mldsa.keypair(MemorySegment.ofArray(pk), null));
        assertThrows(
                IllegalArgumentException.class, () -> mldsa.keypair(MemorySegment.ofArray(pk), MemorySegment.NULL));
        assertThrows(
                IllegalArgumentException.class,
                () -> mldsa.keypair(MemorySegment.ofArray(pk), MemorySegment.ofArray(reduce(sk))));
        assertThrows(
                IllegalArgumentException.class,
                () -> mldsa.keypair(MemorySegment.ofArray(pk), MemorySegment.ofArray(expand(sk))));

        mldsa.keypair(MemorySegment.ofArray(pk), MemorySegment.ofArray(sk));
        hasNonZero(pk);
        hasNonZero(sk);
    }

    @ParameterizedTest
    @MethodSource("provideMLDSA")
    void testSignVerify(MLDSA mldsa) {
        byte[] pk = new byte[mldsa.level.publicKeyLength()];
        byte[] sk = new byte[mldsa.level.secretKeyLength()];
        mldsa.keypair(MemorySegment.ofArray(pk), MemorySegment.ofArray(sk));

        byte[] sig = new byte[mldsa.level.signatureLength()];

        assertThrows(
                NullPointerException.class,
                () -> mldsa.signature(null, MemorySegment.ofArray(MESSAGE), null, MemorySegment.ofArray(sk)));
        assertThrows(
                IllegalArgumentException.class,
                () -> mldsa.signature(
                        MemorySegment.NULL, MemorySegment.ofArray(MESSAGE), null, MemorySegment.ofArray(sk)));
        assertThrows(
                IllegalArgumentException.class,
                () -> mldsa.signature(
                        MemorySegment.ofArray(reduce(sig)),
                        MemorySegment.ofArray(MESSAGE),
                        null,
                        MemorySegment.ofArray(sk)));
        assertThrows(
                IllegalArgumentException.class,
                () -> mldsa.signature(
                        MemorySegment.ofArray(expand(sig)),
                        MemorySegment.ofArray(MESSAGE),
                        null,
                        MemorySegment.ofArray(sk)));

        // It's legal to pass null, NULL, or an empty segment for message:
        mldsa.signature(MemorySegment.ofArray(sig), null, null, MemorySegment.ofArray(sk));
        mldsa.signature(MemorySegment.ofArray(sig), MemorySegment.NULL, null, MemorySegment.ofArray(sk));
        mldsa.signature(
                MemorySegment.ofArray(sig), MemorySegment.ofArray(new byte[0]), null, MemorySegment.ofArray(sk));

        assertThrows(
                NullPointerException.class,
                () -> mldsa.signature(MemorySegment.ofArray(sig), MemorySegment.ofArray(MESSAGE), null, null));
        assertThrows(
                IllegalArgumentException.class,
                () -> mldsa.signature(
                        MemorySegment.ofArray(sig), MemorySegment.ofArray(MESSAGE), null, MemorySegment.NULL));
        assertThrows(
                IllegalArgumentException.class,
                () -> mldsa.signature(
                        MemorySegment.ofArray(sig),
                        MemorySegment.ofArray(MESSAGE),
                        null,
                        MemorySegment.ofArray(reduce(sk))));
        assertThrows(
                IllegalArgumentException.class,
                () -> mldsa.signature(
                        MemorySegment.ofArray(sig),
                        MemorySegment.ofArray(MESSAGE),
                        null,
                        MemorySegment.ofArray(expand(sk))));

        mldsa.signature(MemorySegment.ofArray(sig), MemorySegment.ofArray(MESSAGE), null, MemorySegment.ofArray(sk));

        assertTrue(mldsa.verify(
                MemorySegment.ofArray(sig), MemorySegment.ofArray(MESSAGE), null, MemorySegment.ofArray(pk)));

        assertFalse(mldsa.verify(
                MemorySegment.ofArray(reduce(sig)), MemorySegment.ofArray(MESSAGE), null, MemorySegment.ofArray(pk)));
        assertFalse(mldsa.verify(
                MemorySegment.ofArray(expand(sig)), MemorySegment.ofArray(MESSAGE), null, MemorySegment.ofArray(pk)));
        assertFalse(mldsa.verify(
                MemorySegment.ofArray(tamper(sig)), MemorySegment.ofArray(MESSAGE), null, MemorySegment.ofArray(pk)));
        assertFalse(mldsa.verify(
                MemorySegment.ofArray(sig), MemorySegment.ofArray(tamper(MESSAGE)), null, MemorySegment.ofArray(pk)));
        assertFalse(mldsa.verify(
                MemorySegment.ofArray(sig), MemorySegment.ofArray(MESSAGE), null, MemorySegment.ofArray(tamper(pk))));
    }

    @ParameterizedTest
    @MethodSource("provideMLDSA")
    void testSignVerifyWithContext(MLDSA mldsa) {
        byte[] pk = new byte[mldsa.level.publicKeyLength()];
        byte[] sk = new byte[mldsa.level.secretKeyLength()];
        mldsa.keypair(MemorySegment.ofArray(pk), MemorySegment.ofArray(sk));

        byte[] sig = new byte[mldsa.level.signatureLength()];

        assertThrows(
                IllegalArgumentException.class,
                () -> mldsa.signature(
                        MemorySegment.ofArray(sig),
                        MemorySegment.ofArray(MESSAGE),
                        MemorySegment.ofArray(new byte[256]),
                        MemorySegment.ofArray(sk)));

        mldsa.signature(
                MemorySegment.ofArray(sig),
                MemorySegment.ofArray(MESSAGE),
                MemorySegment.ofArray(CONTEXT),
                MemorySegment.ofArray(sk));

        assertThrows(
                IllegalArgumentException.class,
                () -> mldsa.verify(
                        MemorySegment.ofArray(sig),
                        MemorySegment.ofArray(MESSAGE),
                        MemorySegment.ofArray(new byte[256]),
                        MemorySegment.ofArray(pk)));

        assertTrue(mldsa.verify(
                MemorySegment.ofArray(sig),
                MemorySegment.ofArray(MESSAGE),
                MemorySegment.ofArray(CONTEXT),
                MemorySegment.ofArray(pk)));

        assertFalse(mldsa.verify(
                MemorySegment.ofArray(sig),
                MemorySegment.ofArray(MESSAGE),
                MemorySegment.ofArray(reduce(CONTEXT)),
                MemorySegment.ofArray(pk)));
        assertFalse(mldsa.verify(
                MemorySegment.ofArray(sig),
                MemorySegment.ofArray(MESSAGE),
                MemorySegment.ofArray(expand(CONTEXT)),
                MemorySegment.ofArray(pk)));
        assertFalse(mldsa.verify(
                MemorySegment.ofArray(sig), MemorySegment.ofArray(MESSAGE), null, MemorySegment.ofArray(pk)));
    }

    @ParameterizedTest
    @MethodSource("provideMLDSA")
    void testOffHeapSegments(MLDSA mldsa) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment pk = arena.allocate(mldsa.level.publicKeyLength());
            MemorySegment sk = arena.allocate(mldsa.level.secretKeyLength());
            MemorySegment sig = arena.allocate(mldsa.level.signatureLength());
            MemorySegment m = arena.allocate(MESSAGE.length).copyFrom(MemorySegment.ofArray(MESSAGE));
            MemorySegment ctx = arena.allocate(CONTEXT.length).copyFrom(MemorySegment.ofArray(CONTEXT));

            mldsa.keypair(pk, sk);
            hasNonZero(pk.toArray(ValueLayout.JAVA_BYTE));
            hasNonZero(sk.toArray(ValueLayout.JAVA_BYTE));

            final byte[] skBefore = sk.toArray(ValueLayout.JAVA_BYTE);
            mldsa.signature(sig, m, ctx, sk);
            // The caller's own off-heap secret key must never be cleared:
            assertArrayEquals(skBefore, sk.toArray(ValueLayout.JAVA_BYTE));

            assertTrue(mldsa.verify(sig, m, ctx, pk));
            // Mixed on-heap and off-heap arguments:
            assertTrue(mldsa.verify(
                    MemorySegment.ofArray(sig.toArray(ValueLayout.JAVA_BYTE)),
                    m,
                    MemorySegment.ofArray(CONTEXT),
                    MemorySegment.ofArray(pk.toArray(ValueLayout.JAVA_BYTE))));
            assertFalse(mldsa.verify(sig, MemorySegment.ofArray(tamper(MESSAGE)), ctx, pk));
        }
    }

    static byte[] reduce(byte[] arr) {
        return Arrays.copyOf(arr, arr.length - 1);
    }

    static byte[] expand(byte[] arr) {
        return Arrays.copyOf(arr, arr.length + 1);
    }

    static byte[] tamper(byte[] arr) {
        arr = Arrays.copyOf(arr, arr.length);
        // Flip a bit in the second half of the array:
        arr[arr.length / 2 + 2] ^= 1;
        return arr;
    }

    static void hasNonZero(byte[] arr) {
        for (int i = 0; i < arr.length; i++) {
            if (arr[i] != 0) return;
        }
        fail("Array of length " + arr.length + " is all zeros");
    }
}
