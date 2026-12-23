// SPDX-License-Identifier: Apache-2.0
package com.hedera.cryptography.libsodium;

import com.hedera.common.nativesupport.ForeignLibrary;
import com.hedera.common.nativesupport.NativeLibrary;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.util.Map;

/// Libsodium native library Java FFM bindings.
/// https://github.com/jedisct1/libsodium .
public final class Libsodium {

    /// Singleton support
    private static final class InstanceHolder {
        private static final Libsodium INSTANCE = new Libsodium();
    }

    /// Return a singleton instance of the Libsodium object.
    public static Libsodium getInstance() {
        return InstanceHolder.INSTANCE;
    }

    /// Key seed length.
    public static final int ED25519_SEEDBYTES = 32;

    /// Public Key length.
    public static final int ED25519_PUBLICKEYBYTES = 32;

    /// Secret Key length.
    public static final int ED25519_SECRETKEYBYTES = 64;

    /// Signature length.
    public static final int ED25519_BYTES = 64;

    // Handles for native functions
    private final MethodHandle cryptoSignKeypair;
    private final MethodHandle cryptoSignSeedKeypair;
    private final MethodHandle cryptoSignDetached;
    private final MethodHandle cryptoSignVerifyDetached;

    @SuppressWarnings("restricted") // lookup() and downcallHandle() are restricted
    private Libsodium() {
        // Libsodium always has the "lib" prefix on all platforms, so we pass Map.of() for prefixes:
        final ForeignLibrary library =
                ForeignLibrary.withName("libsodium", Map.of(), NativeLibrary.DEFAULT_LIB_EXTENSIONS);

        // Open the package to allow access to the native library
        // This can be done in module-info.java as well, but by default the compiler complains since there are no
        // classes in the package, just resources
        Libsodium.class.getModule().addOpens(library.packageNameOfResource(), ForeignLibrary.class.getModule());

        // Use the global Arena because we intend to load the library once and never unload it again:
        final SymbolLookup lookup = library.lookup(Libsodium.class, Arena.global());
        final Linker linker = Linker.nativeLinker();

        this.cryptoSignKeypair = ForeignLibrary.find(
                lookup,
                linker,
                "crypto_sign_keypair",
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

        this.cryptoSignSeedKeypair = ForeignLibrary.find(
                lookup,
                linker,
                "crypto_sign_seed_keypair",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

        this.cryptoSignDetached = ForeignLibrary.find(
                lookup,
                linker,
                "crypto_sign_detached",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS));

        this.cryptoSignVerifyDetached = ForeignLibrary.find(
                lookup,
                linker,
                "crypto_sign_verify_detached",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS));
    }

    /// Libsodium crypto_sign_keypair API to generate a key pair.
    /// @param pk receives public key, must be 32 bytes long.
    /// @param sk receives secret key, must be 64 bytes long.
    /// @return 0 at all times (per the current libsodium implementation as of June 2026)
    public int cryptoSignKeypair(final MemorySegment pk, final MemorySegment sk) {
        if (pk.byteSize() != ED25519_PUBLICKEYBYTES) {
            throw new IllegalArgumentException(
                    "pk must be " + ED25519_PUBLICKEYBYTES + " bytes long, got: " + pk.byteSize());
        }
        if (sk.byteSize() != ED25519_SECRETKEYBYTES) {
            throw new IllegalArgumentException(
                    "sk must be " + ED25519_SECRETKEYBYTES + " bytes long, got: " + sk.byteSize());
        }

        try (Arena arena = Arena.ofConfined()) {
            final MemorySegment npk = ForeignLibrary.toNative(arena, pk);
            final MemorySegment nsk = ForeignLibrary.toNative(arena, sk);
            try {
                int ret = (int) cryptoSignKeypair.invokeExact(npk, nsk);
                if (ret == 0) {
                    ForeignLibrary.fromNative(pk, npk);
                    ForeignLibrary.fromNative(sk, nsk);
                }
                return ret;
            } finally {
                ForeignLibrary.zeroOutNative(sk, nsk);
            }
        } catch (Throwable t) {
            throw new LibsodiumException(t);
        }
    }

    /// Libsodium crypto_sign_seed_keypair API to generate a key pair from a seed.
    /// @param pk receives public key, must be 32 bytes long.
    /// @param sk receives secret key, must be 64 bytes long.
    /// @param seed a seed to generate the key, must be 32 bytes long.
    /// @return 0 on success
    public int cryptoSignSeedKeypair(final MemorySegment pk, final MemorySegment sk, final MemorySegment seed) {
        if (pk.byteSize() != ED25519_PUBLICKEYBYTES) {
            throw new IllegalArgumentException(
                    "pk must be " + ED25519_PUBLICKEYBYTES + " bytes long, got: " + pk.byteSize());
        }
        if (sk.byteSize() != ED25519_SECRETKEYBYTES) {
            throw new IllegalArgumentException(
                    "sk must be " + ED25519_SECRETKEYBYTES + " bytes long, got: " + sk.byteSize());
        }
        if (seed.byteSize() != ED25519_SEEDBYTES) {
            throw new IllegalArgumentException(
                    "seed must be " + ED25519_SEEDBYTES + " bytes long, got: " + seed.byteSize());
        }

        try (Arena arena = Arena.ofConfined()) {
            final MemorySegment npk = ForeignLibrary.toNative(arena, pk);
            final MemorySegment nsk = ForeignLibrary.toNative(arena, sk);
            final MemorySegment nseed = ForeignLibrary.toNative(arena, seed);
            try {
                int ret = (int) cryptoSignSeedKeypair.invokeExact(npk, nsk, nseed);
                if (ret == 0) {
                    ForeignLibrary.fromNative(pk, npk);
                    ForeignLibrary.fromNative(sk, nsk);
                }
                return ret;
            } finally {
                ForeignLibrary.zeroOutNative(seed, nseed);
                ForeignLibrary.zeroOutNative(sk, nsk);
            }
        } catch (Throwable t) {
            throw new LibsodiumException(t);
        }
    }

    /// Libsodium crypto_sign_detached API to sign a message.
    /// @param sig receives a 64 byte signature
    /// @param siglenP optionally receives a long with the size of the signature, may be null/NULL
    /// @param m message to sign, must be >= 1 bytes long
    /// @param mlen the length of the message
    /// @param sk secret key
    /// @return 0 on success, 1..5 if arguments are invalid, or a non-zero failure code from libsodium
    public int cryptoSignDetached(
            final MemorySegment sig, MemorySegment siglenP, final MemorySegment m, final long mlen, MemorySegment sk) {
        if (sk.byteSize() != ED25519_SECRETKEYBYTES) {
            return 1;
        }
        if (mlen < 1) {
            return 2;
        }
        if (m.byteSize() < mlen) {
            return 3;
        }
        if (siglenP == null) {
            // For convenience:
            siglenP = MemorySegment.NULL;
        } else if (siglenP != MemorySegment.NULL && siglenP.byteSize() < Long.BYTES) {
            return 4;
        }
        if (sig.byteSize() < ED25519_BYTES) {
            return 5;
        }

        try (Arena arena = Arena.ofConfined()) {
            final MemorySegment nsig = ForeignLibrary.toNative(arena, sig);
            final MemorySegment nsk = ForeignLibrary.toNative(arena, sk);
            final MemorySegment nsiglenP = ForeignLibrary.toNative(arena, siglenP);
            try {
                int ret = (int)
                        cryptoSignDetached.invokeExact(nsig, nsiglenP, ForeignLibrary.toNative(arena, m), mlen, nsk);
                if (ret == 0) {
                    ForeignLibrary.fromNative(sig, nsig);
                }
                // A client code could in theory ignore the returned error code and use the siglen instead,
                // so we copy it unconditionally:
                ForeignLibrary.fromNative(siglenP, nsiglenP);
                return ret;
            } finally {
                ForeignLibrary.zeroOutNative(sk, nsk);
            }
        } catch (Throwable t) {
            throw new LibsodiumException(t);
        }
    }

    /// Libsodium crypto_sign_verify_detached API to sign a message.
    /// @param sig a 64 byte signature
    /// @param m a message, must be >= 1 bytes long
    /// @param mlen the length of the message
    /// @param pk public key
    /// @return 0 on success, 1..4 if arguments are invalid, or a non-zero failure code from libsodium
    public int cryptoSignVerifyDetached(
            final MemorySegment sig, final MemorySegment m, final long mlen, final MemorySegment pk) {
        if (pk.byteSize() != ED25519_PUBLICKEYBYTES) {
            return 1;
        }
        if (mlen < 1) {
            return 2;
        }
        if (m.byteSize() < mlen) {
            return 3;
        }
        if (sig.byteSize() < ED25519_BYTES) {
            return 4;
        }

        try (Arena arena = Arena.ofConfined()) {
            return (int) cryptoSignVerifyDetached.invokeExact(
                    ForeignLibrary.toNative(arena, sig),
                    ForeignLibrary.toNative(arena, m),
                    mlen,
                    ForeignLibrary.toNative(arena, pk));
        } catch (Throwable t) {
            throw new LibsodiumException(t);
        }
    }
}
