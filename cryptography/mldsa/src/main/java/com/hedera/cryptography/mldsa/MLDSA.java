// SPDX-License-Identifier: Apache-2.0
package com.hedera.cryptography.mldsa;

import com.hedera.common.nativesupport.ForeignLibrary;
import com.hedera.common.nativesupport.NativeLibrary;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.util.Map;

/// Java FFM bindings for mldsa-native library.
/// The native library uses the native OS secure cryptographic random numbers generator,
/// and therefore, the generated keys and signatures are not deterministic by design.
/// Note: the x86-64 libraries are currently built without AVX2, so mldsa-native runs its
/// portable C code there and is slower than the JDK's built-in ML-DSA. See #822.
public class MLDSA {
    /// An ML-DSA level description.
    public record Level(int level, int publicKeyLength, int secretKeyLength, int signatureLength) {}

    /// ML-DSA-44 level.
    public static final Level MLDSA_44 = new Level(44, 1312, 2560, 2420);

    /// ML-DSA-65 level.
    public static final Level MLDSA_65 = new Level(65, 1952, 4032, 3309);

    /// ML-DSA-87 level.
    public static final Level MLDSA_87 = new Level(87, 2592, 4896, 4627);

    /// Singleton support
    private static final class MLDSA44InstanceHolder {
        private static final MLDSA INSTANCE = new MLDSA(MLDSA_44);
    }

    /// Return a singleton instance for ML-DSA-44.
    public static MLDSA getMLDSA44() {
        return MLDSA44InstanceHolder.INSTANCE;
    }

    /// Singleton support
    private static final class MLDSA65InstanceHolder {
        private static final MLDSA INSTANCE = new MLDSA(MLDSA_65);
    }

    /// Return a singleton instance for ML-DSA-65.
    public static MLDSA getMLDSA65() {
        return MLDSA65InstanceHolder.INSTANCE;
    }

    /// Singleton support
    private static final class MLDSA87InstanceHolder {
        private static final MLDSA INSTANCE = new MLDSA(MLDSA_87);
    }

    /// Return a singleton instance for ML-DSA-87.
    public static MLDSA getMLDSA87() {
        return MLDSA87InstanceHolder.INSTANCE;
    }

    /// Defined in mldsa_native.h.
    private static final int MLD_ERR_INVALID_SIGNATURE = -6;

    /// The level of this MLDSA instance.
    public final Level level;

    /// Native size_t for Java FFM.
    private static final MemoryLayout C_SIZE_T =
            Linker.nativeLinker().canonicalLayouts().get("size_t");

    static {
        // !!! NOTE !!!: we assume we run on a 64-bit system, and size_t is 64 bits, aka long.
        // To support 32-bit systems, we'd need a conditional at runtime to cast the value to either int or long.
        // This would have a performance penalty, and would complicate the code unnecessarily.
        if (C_SIZE_T.byteSize() != Long.BYTES) {
            throw new IllegalStateException(
                    "Only 64-bit systems are supported. size_t is not a long. Instead its size is "
                            + C_SIZE_T.byteSize());
        }
    }

    /// Determine the name of the native library based on CPU arch/capabilities
    /// and any restrictions set in system properties.
    private static String composeLibraryName(int level) {
        final String baseName = "mldsa" + level;

        final AVXUtil.AVXLevel supportedLevel = AVXUtil.getAVXLevel();
        final AVXUtil.AVXLevel maxLevel =
                switch (System.getProperty("com.hiero.cryptography.mldsa.avx.max", "")) {
                    case "none" -> AVXUtil.AVXLevel.NONE;
                    case "avx2" -> AVXUtil.AVXLevel.AVX2;
                    // cover "avx512", undefined, or a random value, which all mean unrestricted:
                    default -> AVXUtil.AVXLevel.AVX512;
                };

        if (supportedLevel == AVXUtil.AVXLevel.NONE || maxLevel == AVXUtil.AVXLevel.NONE) {
            return baseName;
        }

        if (supportedLevel == AVXUtil.AVXLevel.AVX2 || maxLevel == AVXUtil.AVXLevel.AVX2) {
            return baseName + "avx2";
        }

        return baseName + "avx512";
    }

    /// int _mldsa_keypair(pk[], sk[])
    private final MethodHandle mldsaKeypair;
    /// int _mldsa_signature(sig[], m[], mlen, ctx[], ctxlen (<=255), sk[]);
    private final MethodHandle mldsaSignature;
    /// int _mldsa_verify(sig[], m[], mlen, ctx[], ctxlen, pk[])
    private final MethodHandle mldsaVerify;

    @SuppressWarnings("restricted") // lookup() and downcallHandle() are restricted
    private MLDSA(Level level) {
        this.level = level;

        final ForeignLibrary library = ForeignLibrary.withName(
                composeLibraryName(level.level), Map.of(), NativeLibrary.DEFAULT_LIB_EXTENSIONS);

        // Open the package to allow access to the native library
        // This can be done in module-info.java as well, but by default the compiler complains since there are no
        // classes in the package, just resources
        MLDSA.class.getModule().addOpens(library.packageNameOfResource(), ForeignLibrary.class.getModule());

        // Use the global Arena because we intend to load the library once and never unload it again:
        final SymbolLookup lookup = library.lookup(MLDSA.class, Arena.global());
        final Linker linker = Linker.nativeLinker();

        this.mldsaKeypair = ForeignLibrary.findNoncritical(
                lookup,
                linker,
                "mldsa_keypair",
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

        this.mldsaSignature = ForeignLibrary.findNoncritical(
                lookup,
                linker,
                "mldsa_signature",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        C_SIZE_T,
                        ValueLayout.ADDRESS,
                        C_SIZE_T,
                        ValueLayout.ADDRESS));

        this.mldsaVerify = ForeignLibrary.findNoncritical(
                lookup,
                linker,
                "mldsa_verify",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        C_SIZE_T,
                        ValueLayout.ADDRESS,
                        C_SIZE_T,
                        ValueLayout.ADDRESS));
    }

    /// Generate a new keypair. The buffers pointed to by the pk and sk must have
    /// sizes as defined by this MLDSA.level.
    /// @throws NullPointerException if arguments are null
    /// @throws IllegalArgumentException if arguments have incorrect size
    /// @throws MLDSAException if native function call fails.
    public void keypair(MemorySegment pk, MemorySegment sk) {
        checkPublicKey(pk);
        checkSecretKey(sk);

        final int ret;
        try {
            try (Arena arena = Arena.ofConfined()) {
                final MemorySegment npk = ForeignLibrary.toNative(arena, pk);
                final MemorySegment nsk = ForeignLibrary.toNative(arena, sk);
                try {
                    ret = (int) mldsaKeypair.invokeExact(npk, nsk);
                    if (ret == 0) {
                        // Comparison by instance by design, per the ForeignLibrary.toNative() contract
                        if (pk != npk) pk.copyFrom(npk);
                        if (sk != nsk) sk.copyFrom(nsk);
                    }
                } finally {
                    // Don't leave the secret key in freed native memory
                    if (sk != nsk) nsk.fill((byte) 0);
                }
            }
        } catch (Throwable ex) {
            throw new MLDSAException(ex);
        }
        if (ret != 0) {
            throw new MLDSAException(ret);
        }
    }

    /// Sign a message with an optional context using the provided secret key.
    /// The signature and secret key sizes are defined by this MLDSA.level.
    /// The context may be null if unused by the application, or point to any 1..255 bytes
    /// to specify the kind of the signature as defined by the application.
    /// @throws NullPointerException if `sig` or `sk` is null
    /// @throws IllegalArgumentException if arguments have incorrect size
    /// @throws MLDSAException if the native function call fails.
    public void signature(MemorySegment sig, MemorySegment m, MemorySegment ctx, MemorySegment sk) {
        if (m == null) {
            m = MemorySegment.NULL;
        }
        if (ctx == null) {
            ctx = MemorySegment.NULL;
        }

        checkSignature(sig, false);
        checkContext(ctx);
        checkSecretKey(sk);

        final int ret;
        try {
            try (Arena arena = Arena.ofConfined()) {
                final MemorySegment nsig = ForeignLibrary.toNative(arena, sig);
                final MemorySegment nsk = ForeignLibrary.toNative(arena, sk);
                try {
                    ret = (int) mldsaSignature.invokeExact(
                            nsig,
                            ForeignLibrary.toNative(arena, m),
                            m.byteSize(),
                            ForeignLibrary.toNative(arena, ctx),
                            ctx.byteSize(),
                            nsk);
                    if (ret == 0) {
                        // Comparison by instance by design, per the ForeignLibrary.toNative() contract
                        if (sig != nsig) sig.copyFrom(nsig);
                    }
                } finally {
                    // Don't leave the secret key in freed native memory
                    if (sk != nsk) nsk.fill((byte) 0);
                }
            }
        } catch (Throwable ex) {
            throw new MLDSAException(ex);
        }
        if (ret != 0) {
            throw new MLDSAException(ret);
        }
    }

    /// Verify a signature for a given message with an optional context using the provided public key.
    /// The signature and public key sizes are defined by this MLDSA.level.
    /// The context may be null if unused by the application, or point to any 1..255 bytes
    /// to specify the kind of the signature as defined by the application.
    /// @return true if the signature verifies; false otherwise, including when `sig` has the wrong length
    /// @throws NullPointerException if `sig` or `pk` is null
    /// @throws IllegalArgumentException if `pk` has the wrong length or `ctx` is longer than 255 bytes
    /// @throws MLDSAException if the native function call fails.
    public boolean verify(MemorySegment sig, MemorySegment m, MemorySegment ctx, MemorySegment pk) {
        if (m == null) {
            m = MemorySegment.NULL;
        }
        if (ctx == null) {
            ctx = MemorySegment.NULL;
        }

        if (!checkSignature(sig, true)) {
            // Incorrectly-sized signature, don't throw exceptions because the signature is untrusted.
            // Simply return false to indicate it cannot be verified.
            return false;
        }
        checkContext(ctx);
        checkPublicKey(pk);

        final int ret;
        try {
            try (Arena arena = Arena.ofConfined()) {
                ret = (int) mldsaVerify.invokeExact(
                        ForeignLibrary.toNative(arena, sig),
                        ForeignLibrary.toNative(arena, m),
                        m.byteSize(),
                        ForeignLibrary.toNative(arena, ctx),
                        ctx.byteSize(),
                        ForeignLibrary.toNative(arena, pk));
            }
        } catch (Throwable ex) {
            throw new MLDSAException(ex);
        }
        return switch (ret) {
            case 0 -> true;
            case MLD_ERR_INVALID_SIGNATURE -> false;
            default -> throw new MLDSAException(ret);
        };
    }

    private void checkPublicKey(MemorySegment pk) {
        if (pk.byteSize() != level.publicKeyLength()) {
            throw new IllegalArgumentException(
                    "Public key must be " + level.publicKeyLength() + " bytes, got " + pk.byteSize());
        }
    }

    private void checkSecretKey(MemorySegment sk) {
        if (sk.byteSize() != level.secretKeyLength()) {
            throw new IllegalArgumentException(
                    "Secret key must be " + level.secretKeyLength() + " bytes, got " + sk.byteSize());
        }
    }

    private boolean checkSignature(MemorySegment sig, boolean soft) {
        if (sig.byteSize() != level.signatureLength()) {
            if (soft) {
                return false;
            } else {
                throw new IllegalArgumentException(
                        "Signature must be " + level.signatureLength() + " bytes, got " + sig.byteSize());
            }
        }
        return true;
    }

    private void checkContext(MemorySegment ctx) {
        if (ctx != MemorySegment.NULL && ctx.byteSize() > 255) {
            throw new IllegalArgumentException("Context must be no longer than 255 bytes, got " + ctx.byteSize());
        }
    }
}
