// SPDX-License-Identifier: Apache-2.0
package com.hedera.cryptography.bls;

import com.hedera.common.nativesupport.ForeignLibrary;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;

/// Java FFM bridge for BLS12-381 operations defined in EIP-2537.
/// NOTE: the g1_add and pairing operations aren't currently supported because we don't use them.
public class BLSBridge {
    /// Singleton support
    private static final class InstanceHolder {
        private static final BLSBridge INSTANCE = new BLSBridge();
    }

    /// Return a singleton instance of the BLS object.
    public static BLSBridge getInstance() {
        return InstanceHolder.INSTANCE;
    }

    private final MethodHandle g1Msm;
    private final MethodHandle g2Add;
    private final MethodHandle g2Msm;
    private final MethodHandle mapFpToG1;
    private final MethodHandle mapFp2ToG2;

    @SuppressWarnings("restricted") // lookup() is restricted
    private BLSBridge() {
        final ForeignLibrary library = ForeignLibrary.withName("bls");

        // Open the package to allow access to the native library
        // This can be done in module-info.java as well, but by default the compiler complains since there are no
        // classes in the package, just resources
        BLSBridge.class.getModule().addOpens(library.packageNameOfResource(), ForeignLibrary.class.getModule());

        // Use the global Arena because we intend to load the library once and never unload it again:
        final SymbolLookup lookup = library.lookup(BLSBridge.class, Arena.global());
        final Linker linker = Linker.nativeLinker();

        this.g1Msm = ForeignLibrary.find(
                lookup,
                linker,
                "g1_msm",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        this.g2Add = ForeignLibrary.find(
                lookup,
                linker,
                "g2_add",
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
        this.g2Msm = ForeignLibrary.find(
                lookup,
                linker,
                "g2_msm",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        this.mapFpToG1 = ForeignLibrary.find(
                lookup,
                linker,
                "map_fp_to_g1",
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
        this.mapFp2ToG2 = ForeignLibrary.find(
                lookup,
                linker,
                "map_fp2_to_g2",
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
    }

    /// Map 64 bytes Fp (1..p-1) to 128 bytes G1 point.
    public void mapFpToG1(MemorySegment input, MemorySegment output) {
        callExact(mapFpToG1, input, 64, output, 128);
    }

    /// Map 128 bytes Fp2 (two 1..p-1) to 256 bytes G2 point.
    public void mapFp2ToG2(MemorySegment input, MemorySegment output) {
        callExact(mapFp2ToG2, input, 128, output, 256);
    }

    /// Add 512 bytes of two concatenated G2 points and return 256 bytes G2 point.
    public void g2Add(MemorySegment input, MemorySegment output) {
        callExact(g2Add, input, 512, output, 256);
    }

    /// Multiply 160 bytes elements (concatenations of 128 bytes G1 point and 32 bytes scalar),
    /// and return 128 byte G1 point.
    public void g1Msm(MemorySegment input, MemorySegment output) {
        callMultiple(g1Msm, input, 160, output, 128);
    }

    /// Multiply 288 bytes elements (concatenations of 256 bytes G2 point and 32 bytes scalar),
    /// and return 256 byte G2 point.
    public void g2Msm(MemorySegment input, MemorySegment output) {
        callMultiple(g2Msm, input, 288, output, 256);
    }

    private void ensureExact(MemorySegment input, int inputSize, MemorySegment output, int outputSize) {
        if (input == null) {
            throw new NullPointerException("input segment must not be null");
        }
        if (input.byteSize() != inputSize) {
            throw new IllegalArgumentException("input segment must be " + inputSize + " bytes");
        }
        if (output == null) {
            throw new NullPointerException("output segment must not be null");
        }
        if (output.byteSize() != outputSize) {
            throw new IllegalArgumentException("output segment must be " + outputSize + " bytes");
        }
    }

    private void ensureMultiple(MemorySegment input, int inputSizeFactor, MemorySegment output, int outputSize) {
        if (input == null) {
            throw new NullPointerException("input segment must not be null");
        }
        if (input.byteSize() == 0 || input.byteSize() % inputSizeFactor != 0) {
            throw new IllegalArgumentException("input segment must be " + inputSizeFactor + "*k bytes");
        }
        if (output == null) {
            throw new NullPointerException("output segment must not be null");
        }
        if (output.byteSize() != outputSize) {
            throw new IllegalArgumentException("output segment must be " + outputSize + " bytes");
        }
    }

    private void callExact(
            MethodHandle method, MemorySegment input, int inputSize, MemorySegment output, int outputSize) {
        ensureExact(input, inputSize, output, outputSize);
        try (Arena arena = Arena.ofConfined()) {
            final MemorySegment noutput = ForeignLibrary.toNative(arena, output);
            int ret = (int) method.invokeExact(ForeignLibrary.toNative(arena, input), noutput);
            if (ret != 0) {
                throw new BLSException(ret);
            }
            ForeignLibrary.fromNative(output, noutput);
        } catch (Throwable e) {
            if (e instanceof BLSException be) {
                throw be;
            }
            throw new BLSException(e);
        }
    }

    private void callMultiple(
            MethodHandle method, MemorySegment input, int inputSizeFactor, MemorySegment output, int outputSize) {
        ensureMultiple(input, inputSizeFactor, output, outputSize);
        try (Arena arena = Arena.ofConfined()) {
            final MemorySegment noutput = ForeignLibrary.toNative(arena, output);
            int ret = (int) method.invokeExact(
                    ForeignLibrary.toNative(arena, input), Math.toIntExact(input.byteSize()), noutput);
            if (ret != 0) {
                throw new BLSException(ret);
            }
            ForeignLibrary.fromNative(output, noutput);
        } catch (Throwable e) {
            if (e instanceof BLSException be) {
                throw be;
            }
            throw new BLSException(e);
        }
    }
}
