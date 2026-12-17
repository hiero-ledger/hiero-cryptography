// SPDX-License-Identifier: Apache-2.0
package com.hedera.cryptography.mldsa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.MemorySegment;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

public class MLDSAJDKInteropTest {
    private static Stream<Arguments> provideMLDSA() {
        return Stream.of(
                Arguments.of(MLDSA.getMLDSA44()), Arguments.of(MLDSA.getMLDSA65()), Arguments.of(MLDSA.getMLDSA87()));
    }

    private static final byte[] ML_DSA_44_HEADER =
            HexFormat.of().parseHex("30820532300b06096086480165030403110382052100");
    private static final byte[] ML_DSA_65_HEADER =
            HexFormat.of().parseHex("308207b2300b0609608648016503040312038207a100");
    private static final byte[] ML_DSA_87_HEADER =
            HexFormat.of().parseHex("30820a32300b060960864801650304031303820a2100");

    static PublicKey fromRawPublicKey(byte[] rawPublicKey) throws GeneralSecurityException {
        byte[] header =
                switch (rawPublicKey.length) {
                    case 1312 -> ML_DSA_44_HEADER;
                    case 1952 -> ML_DSA_65_HEADER;
                    case 2592 -> ML_DSA_87_HEADER;
                    default ->
                        throw new IllegalArgumentException("Invalid ML-DSA public key length: " + rawPublicKey.length);
                };

        byte[] x509Bytes = new byte[header.length + rawPublicKey.length];
        System.arraycopy(header, 0, x509Bytes, 0, header.length);
        System.arraycopy(rawPublicKey, 0, x509Bytes, header.length, rawPublicKey.length);

        KeyFactory keyFactory = KeyFactory.getInstance("ML-DSA");
        return keyFactory.generatePublic(new X509EncodedKeySpec(x509Bytes));
    }

    static byte[] fromJDKPublicKey(PublicKey jdkPublicKey) {
        assertEquals(ML_DSA_44_HEADER.length, ML_DSA_65_HEADER.length);
        assertEquals(ML_DSA_87_HEADER.length, ML_DSA_44_HEADER.length);

        final byte[] encoded = jdkPublicKey.getEncoded();
        return Arrays.copyOfRange(encoded, ML_DSA_44_HEADER.length, encoded.length);
    }

    @ParameterizedTest
    @MethodSource("provideMLDSA")
    void testNativeSignsJDKVerifies(MLDSA mldsa) throws Throwable {
        byte[] pk = new byte[mldsa.level.publicKeyLength()];
        byte[] sk = new byte[mldsa.level.secretKeyLength()];
        mldsa.keypair(MemorySegment.ofArray(pk), MemorySegment.ofArray(sk));

        byte[] sig = new byte[mldsa.level.signatureLength()];
        mldsa.signature(
                MemorySegment.ofArray(sig), MemorySegment.ofArray(MLDSATest.MESSAGE), null, MemorySegment.ofArray(sk));

        Signature jdkSignature = Signature.getInstance("ML-DSA");
        jdkSignature.initVerify(fromRawPublicKey(pk));
        jdkSignature.update(MLDSATest.MESSAGE);
        assertTrue(jdkSignature.verify(sig));
    }

    @ParameterizedTest
    @MethodSource("provideMLDSA")
    void testJDKSignsNativeVerifies(MLDSA mldsa) throws Throwable {
        KeyPair jdkKp =
                KeyPairGenerator.getInstance("ML-DSA-" + mldsa.level.level()).generateKeyPair();

        Signature jdkSignature = Signature.getInstance("ML-DSA");
        jdkSignature.initSign(jdkKp.getPrivate());
        jdkSignature.update(MLDSATest.MESSAGE);
        final byte[] sig = jdkSignature.sign();

        assertTrue(mldsa.verify(
                MemorySegment.ofArray(sig),
                MemorySegment.ofArray(MLDSATest.MESSAGE),
                null,
                MemorySegment.ofArray(fromJDKPublicKey(jdkKp.getPublic()))));
    }
}
