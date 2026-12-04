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

/// Java FFM bridge for EIP2537 APIs.
public class EIP2537Bridge {
    /// Singleton support
    private static final class InstanceHolder {
        private static final EIP2537Bridge INSTANCE = new EIP2537Bridge();
    }

    /// Return a singleton instance of the BLS object.
    public static EIP2537Bridge getInstance() {
        return InstanceHolder.INSTANCE;
    }

    // These definitions must match the same constants in eip2537.rs.
    public static final byte BLS12_G1ADD_OPERATION_SHIM_VALUE = 1;
    public static final byte BLS12_G1MULTIEXP_OPERATION_SHIM_VALUE = 2;
    public static final byte BLS12_G2ADD_OPERATION_SHIM_VALUE = 3;
    public static final byte BLS12_G2MULTIEXP_OPERATION_SHIM_VALUE = 4;
    public static final byte BLS12_PAIR_OPERATION_SHIM_VALUE = 5;
    public static final byte BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE = 6;
    public static final byte BLS12_MAP_FP2_TO_G2_OPERATION_SHIM_VALUE = 7;

    private final MethodHandle eip2537PerformOperation;

    @SuppressWarnings("restricted") // lookup() is restricted
    private EIP2537Bridge() {
        final ForeignLibrary library = ForeignLibrary.withName("bls");

        // Open the package to allow access to the native library
        // This can be done in module-info.java as well, but by default the compiler complains since there are no
        // classes in the package, just resources
        EIP2537Bridge.class.getModule().addOpens(library.packageNameOfResource(), ForeignLibrary.class.getModule());

        // Use the global Arena because we intend to load the library once and never unload it again:
        final SymbolLookup lookup = library.lookup(EIP2537Bridge.class, Arena.global());
        final Linker linker = Linker.nativeLinker();

        this.eip2537PerformOperation = ForeignLibrary.find(
                lookup,
                linker,
                "eip2537_perform_operation",
                FunctionDescriptor.of(
                        ValueLayout.JAVA_INT,
                        ValueLayout.JAVA_BYTE,
                        ValueLayout.ADDRESS,
                        ValueLayout.JAVA_INT,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS,
                        ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS));
    }

    /// Performs an EIP-2537 operation.
    /// @param op an operation id, one of the EIP2537Bridge.BLS12_* constants.
    /// @param input an input which length depends on the operation.
    /// @param inputLen the length of the input
    /// @param output a segment that receives the output of the operation.
    ///               The length depends on the operation. However, it never exceeds 256 bytes,
    ///               and the API allows one to provide a larger segment than actually needed.
    ///               So it's safe to always use a 256 bytes buffer for any operations.
    /// @param outputLen an int[1] that contains the initial output length,
    ///                  and is populated with the actual output length upon return,
    ///                  or zero if the operation failed.
    /// @param err a segment populated with ASCII bytes of an error message if the operation fails.
    ///            Must be at least 128 bytes long. If the error message is longer (very unlikely),
    ///            then it will be truncated.
    /// @param errLen an int[1] that contains the initial err length, and is populated with the actual
    ///               err length upon return, or zero if no errors occurred.
    /// @param gasLimit the gas limit. If exceeded, then the operation would fail.
    ///                 It's safe to specify Long.MAX_VALUE which means "unlimited".
    /// @param gasUsed a long[1] that receives gas used. May be null to reduce allocations in application code.
    /// @return 0 on success, -1 with `err` populated with a failure message,
    ///         -2 with `err` and/or `output` in an unknown, likely not-populated state
    ///         (e.g. when the native code fails unexpectedly)
    /// @throws IllegalArgumentException if constraint checks on input arguments fail
    /// @throws IllegalStateException if native function call fails with an exception
    public int eip2537PerformOperation(
            byte op,
            MemorySegment input,
            int inputLen,
            MemorySegment output,
            MemorySegment outputLen,
            MemorySegment err,
            MemorySegment errLen,
            long gasLimit,
            MemorySegment gasUsed) {
        if (op < 1 || op > 7) {
            throw new IllegalArgumentException("Invalid op: " + op);
        }
        if (inputLen <= 0) {
            throw new IllegalArgumentException("Invalid input length: " + inputLen);
        }
        if (gasLimit < 0) {
            throw new IllegalArgumentException("Invalid gas limit: " + gasLimit);
        }
        if (input == null
                || input == MemorySegment.NULL
                || output == null
                || output == MemorySegment.NULL
                || outputLen == null
                || outputLen == MemorySegment.NULL
                || err == null
                || err == MemorySegment.NULL
                || errLen == null
                || errLen == MemorySegment.NULL) {
            throw new IllegalArgumentException("An argument is null or MemorySegment.NULL.");
        }
        if (gasUsed == null) {
            gasUsed = MemorySegment.NULL;
        }
        if (!gasUsed.equals(MemorySegment.NULL) && gasUsed.byteSize() != Long.BYTES) {
            throw new IllegalArgumentException("gasUsed must point to a long value with length " + Long.BYTES);
        }
        if (outputLen.byteSize() != Integer.BYTES || errLen.byteSize() != Integer.BYTES) {
            throw new IllegalArgumentException(
                    "outputLen and errLen must point to an integer value with length " + Integer.BYTES);
        }
        if (input.byteSize() != inputLen) {
            throw new IllegalArgumentException("input segment size and inputLen must be equal");
        }
        if (output.byteSize() != outputLen.get(ValueLayout.JAVA_INT, 0)) {
            throw new IllegalArgumentException("output segment size and initial outputLen must be equal");
        }
        if (err.byteSize() != errLen.get(ValueLayout.JAVA_INT, 0)) {
            throw new IllegalArgumentException("err segment size and initial errLen must be equal");
        }
        if (err.byteSize() < 128) {
            throw new IllegalArgumentException("err segment size must be >= 128");
        }
        switch (op) {
            case BLS12_G1ADD_OPERATION_SHIM_VALUE:
                ensureExact(input, 256, output, 128);
                break;
            case BLS12_G1MULTIEXP_OPERATION_SHIM_VALUE:
                ensureMultiple(input, 160, output, 128);
                break;
            case BLS12_G2ADD_OPERATION_SHIM_VALUE:
                ensureExact(input, 512, output, 256);
                break;
            case BLS12_G2MULTIEXP_OPERATION_SHIM_VALUE:
                ensureMultiple(input, 288, output, 256);
                break;
            case BLS12_PAIR_OPERATION_SHIM_VALUE:
                ensureMultiple(input, 384, output, 32);
                break;
            case BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE:
                ensureExact(input, 64, output, 128);
                break;
            case BLS12_MAP_FP2_TO_G2_OPERATION_SHIM_VALUE:
                ensureExact(input, 128, output, 256);
                break;
        }
        try {
            return eip2537PerformOperationNoChecks(
                    op, input, inputLen, output, outputLen, err, errLen, gasLimit, gasUsed);
        } catch (Throwable t) {
            throw new IllegalStateException(t);
        }
    }

    /// A fast, unsafe version of the method that doesn't validate arguments.
    /// May crash in native code, but is faster if the caller knows what it's doing.
    public int eip2537PerformOperationNoChecks(
            byte op,
            MemorySegment input,
            int inputLen,
            MemorySegment output,
            MemorySegment outputLen,
            MemorySegment err,
            MemorySegment errLen,
            long gasLimit,
            MemorySegment gasUsed)
            throws Throwable {
        return (int) eip2537PerformOperation.invokeExact(
                op, input, inputLen, output, outputLen, err, errLen, gasLimit, gasUsed);
    }

    private void ensureExact(MemorySegment input, int inputSize, MemorySegment output, int outputSize) {
        if (input.byteSize() != inputSize) {
            throw new IllegalArgumentException("input segment must be " + inputSize + " bytes");
        }
        if (output.byteSize() < outputSize) {
            throw new IllegalArgumentException("output segment must be at least " + outputSize + " bytes");
        }
    }

    private void ensureMultiple(MemorySegment input, int inputSizeFactor, MemorySegment output, int outputSize) {
        if (input.byteSize() == 0 || input.byteSize() % inputSizeFactor != 0) {
            throw new IllegalArgumentException("input segment must be " + inputSizeFactor + "*k bytes");
        }
        if (output.byteSize() < outputSize) {
            throw new IllegalArgumentException("output segment must be at least " + outputSize + " bytes");
        }
    }
}
