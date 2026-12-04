// SPDX-License-Identifier: Apache-2.0
package com.hedera.cryptography.bls;

import static org.hyperledger.besu.nativelib.gnark.LibGnarkEIP2537.EIP2537_PREALLOCATE_FOR_ERROR_BYTES;
import static org.hyperledger.besu.nativelib.gnark.LibGnarkEIP2537.EIP2537_PREALLOCATE_FOR_RESULT_BYTES;

import com.sun.jna.ptr.IntByReference;
import java.lang.foreign.MemorySegment;
import java.util.Arrays;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import org.hyperledger.besu.nativelib.gnark.LibGnarkEIP2537;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OperationsPerInvocation;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.TearDown;
import org.openjdk.jmh.annotations.Warmup;
import org.openjdk.jmh.infra.Blackhole;
import org.openjdk.jmh.profile.GCProfiler;
import org.openjdk.jmh.runner.Runner;
import org.openjdk.jmh.runner.options.Options;
import org.openjdk.jmh.runner.options.OptionsBuilder;

/// Compare our revm_precompile-based Rust/FFM library with the Besu gnark Go/JNA library.
/// Output/error arrays are on purpose allocated in the @Benchmark methods to replicate
/// the code pattern found at com.hedera.services.bdd.suites.clpr.ethereum.BlsSigner,
/// so that we compare apples to apples. And we benchmark all the operations it uses.
/// Also, we pass null for the gasUsed segment. Note that the gnark library doesn't even
/// support reporting the gasUsed. Our library skips reporting it if it's null.
@SuppressWarnings("unused")
@State(Scope.Benchmark)
@Fork(3)
@Warmup(iterations = 3)
@Measurement(iterations = 5)
@OutputTimeUnit(TimeUnit.MILLISECONDS)
@BenchmarkMode(Mode.Throughput)
public class EIP2537Bench {
    private static final int INVOCATIONS = 1000;

    private static final EIP2537Bridge INSTANCE = EIP2537Bridge.getInstance();

    @State(Scope.Thread)
    public static class Eip2537State {
        byte[][] randomFp;
        byte[][] randomG1;
        byte[][] randomFp2;
        byte[][] randomG2;
        byte[][] randomG2Pairs;
        byte[][] randomG1ScalarPairs;
        byte[][] randomG2ScalarPairs;

        static byte[] genFp(Random random) {
            byte[] fp = new byte[64];
            random.nextBytes(fp);
            // Pad to prevent Bls12381FpPaddingInvalid (16) or NonCanonicalFp (16+1 = 17):
            Arrays.fill(fp, 0, 17, (byte) 0);
            return fp;
        }

        static byte[] genFp2(Random random) {
            byte[] fp_1 = genFp(random);
            byte[] fp_2 = genFp(random);
            byte[] fp2 = new byte[128];
            System.arraycopy(fp_1, 0, fp2, 0, fp_1.length);
            System.arraycopy(fp_2, 0, fp2, fp_1.length, fp_2.length);
            return fp2;
        }

        static byte[] genG1(Random random) {
            final byte[] g1 = new byte[128];

            final byte[] fp = genFp(random);
            final int[] outputLen = {g1.length};
            final byte[] err = new byte[256];
            final int[] errLen = new int[] {err.length};
            INSTANCE.eip2537PerformOperation(
                    EIP2537Bridge.BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE,
                    MemorySegment.ofArray(fp),
                    fp.length,
                    MemorySegment.ofArray(g1),
                    MemorySegment.ofArray(outputLen),
                    MemorySegment.ofArray(err),
                    MemorySegment.ofArray(errLen),
                    Long.MAX_VALUE,
                    null);

            return g1;
        }

        static byte[] genG2(Random random) {
            final byte[] g2 = new byte[256];

            final byte[] fp2 = genFp2(random);
            final int[] outputLen = {g2.length};
            final byte[] err = new byte[256];
            final int[] errLen = new int[] {err.length};
            INSTANCE.eip2537PerformOperation(
                    EIP2537Bridge.BLS12_MAP_FP2_TO_G2_OPERATION_SHIM_VALUE,
                    MemorySegment.ofArray(fp2),
                    fp2.length,
                    MemorySegment.ofArray(g2),
                    MemorySegment.ofArray(outputLen),
                    MemorySegment.ofArray(err),
                    MemorySegment.ofArray(errLen),
                    Long.MAX_VALUE,
                    null);

            return g2;
        }

        static byte[] genScalar(Random random) {
            final byte[] s = new byte[32];
            random.nextBytes(s);
            return s;
        }

        @Setup(Level.Trial)
        public void setup() {
            randomFp = new byte[INVOCATIONS][];
            randomG1 = new byte[INVOCATIONS][];
            randomFp2 = new byte[INVOCATIONS][];
            randomG2 = new byte[INVOCATIONS][];
            randomG2Pairs = new byte[INVOCATIONS][];
            randomG1ScalarPairs = new byte[INVOCATIONS][];
            randomG2ScalarPairs = new byte[INVOCATIONS][];

            // Ensure determinism:
            final Random random = new Random(394857);

            for (int i = 0; i < INVOCATIONS; i++) {
                randomFp[i] = genFp(random);
                randomG1[i] = genG1(random);
                randomFp2[i] = concat(genFp(random), genFp(random));
                randomG2[i] = genG2(random);
                randomG2Pairs[i] = concat(genG2(random), genG2(random));

                randomG1ScalarPairs[i] = concat(
                        genG1(random), genScalar(random),
                        genG1(random), genScalar(random));
                randomG2ScalarPairs[i] = concat(
                        genG2(random), genScalar(random),
                        genG2(random), genScalar(random));
            }
        }

        @TearDown(Level.Trial)
        public void tearDown() {}
    }

    @Benchmark
    @OperationsPerInvocation(INVOCATIONS)
    public void revm_fpToG1(final Eip2537State state, final Blackhole blackhole) {
        for (int i = 0; i < INVOCATIONS; i++) {
            final byte[] output = new byte[256];
            final int[] outputLen = {output.length};

            final byte[] err = new byte[256];
            final int[] errLen = new int[] {err.length};

            blackhole.consume(INSTANCE.eip2537PerformOperation(
                    EIP2537Bridge.BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE,
                    MemorySegment.ofArray(state.randomFp[i]),
                    state.randomFp[i].length,
                    MemorySegment.ofArray(output),
                    MemorySegment.ofArray(outputLen),
                    MemorySegment.ofArray(err),
                    MemorySegment.ofArray(errLen),
                    Long.MAX_VALUE,
                    null));
        }
    }

    @Benchmark
    @OperationsPerInvocation(INVOCATIONS)
    public void gnark_fpToG1(final Eip2537State state, final Blackhole blackhole) {
        for (int i = 0; i < INVOCATIONS; i++) {
            final byte[] output = new byte[EIP2537_PREALLOCATE_FOR_RESULT_BYTES];
            final IntByReference outputLength = new IntByReference(EIP2537_PREALLOCATE_FOR_RESULT_BYTES);
            final byte[] error = new byte[EIP2537_PREALLOCATE_FOR_ERROR_BYTES];
            final IntByReference errorLength = new IntByReference(EIP2537_PREALLOCATE_FOR_ERROR_BYTES);
            blackhole.consume(LibGnarkEIP2537.eip2537_perform_operation(
                    LibGnarkEIP2537.BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE,
                    state.randomFp[i],
                    state.randomFp[i].length,
                    output,
                    outputLength,
                    error,
                    errorLength));
        }
    }

    @Benchmark
    @OperationsPerInvocation(INVOCATIONS)
    public void revm_fp2ToG2(final Eip2537State state, final Blackhole blackhole) {
        for (int i = 0; i < INVOCATIONS; i++) {
            final byte[] output = new byte[256];
            final int[] outputLen = {output.length};

            final byte[] err = new byte[256];
            final int[] errLen = new int[] {err.length};

            blackhole.consume(INSTANCE.eip2537PerformOperation(
                    EIP2537Bridge.BLS12_MAP_FP2_TO_G2_OPERATION_SHIM_VALUE,
                    MemorySegment.ofArray(state.randomFp2[i]),
                    state.randomFp2[i].length,
                    MemorySegment.ofArray(output),
                    MemorySegment.ofArray(outputLen),
                    MemorySegment.ofArray(err),
                    MemorySegment.ofArray(errLen),
                    Long.MAX_VALUE,
                    null));
        }
    }

    @Benchmark
    @OperationsPerInvocation(INVOCATIONS)
    public void gnark_fp2ToG2(final Eip2537State state, final Blackhole blackhole) {
        for (int i = 0; i < INVOCATIONS; i++) {
            final byte[] output = new byte[EIP2537_PREALLOCATE_FOR_RESULT_BYTES];
            final IntByReference outputLength = new IntByReference(EIP2537_PREALLOCATE_FOR_RESULT_BYTES);
            final byte[] error = new byte[EIP2537_PREALLOCATE_FOR_ERROR_BYTES];
            final IntByReference errorLength = new IntByReference(EIP2537_PREALLOCATE_FOR_ERROR_BYTES);
            blackhole.consume(LibGnarkEIP2537.eip2537_perform_operation(
                    LibGnarkEIP2537.BLS12_MAP_FP2_TO_G2_OPERATION_SHIM_VALUE,
                    state.randomFp2[i],
                    state.randomFp2[i].length,
                    output,
                    outputLength,
                    error,
                    errorLength));
        }
    }

    @Benchmark
    @OperationsPerInvocation(INVOCATIONS)
    public void revm_g2Add(final Eip2537State state, final Blackhole blackhole) {
        for (int i = 0; i < INVOCATIONS; i++) {
            final byte[] output = new byte[256];
            final int[] outputLen = {output.length};

            final byte[] err = new byte[256];
            final int[] errLen = new int[] {err.length};

            blackhole.consume(INSTANCE.eip2537PerformOperation(
                    EIP2537Bridge.BLS12_G2ADD_OPERATION_SHIM_VALUE,
                    MemorySegment.ofArray(state.randomG2Pairs[i]),
                    state.randomG2Pairs[i].length,
                    MemorySegment.ofArray(output),
                    MemorySegment.ofArray(outputLen),
                    MemorySegment.ofArray(err),
                    MemorySegment.ofArray(errLen),
                    Long.MAX_VALUE,
                    null));
        }
    }

    @Benchmark
    @OperationsPerInvocation(INVOCATIONS)
    public void gnark_g2Add(final Eip2537State state, final Blackhole blackhole) {
        for (int i = 0; i < INVOCATIONS; i++) {
            final byte[] output = new byte[EIP2537_PREALLOCATE_FOR_RESULT_BYTES];
            final IntByReference outputLength = new IntByReference(EIP2537_PREALLOCATE_FOR_RESULT_BYTES);
            final byte[] error = new byte[EIP2537_PREALLOCATE_FOR_ERROR_BYTES];
            final IntByReference errorLength = new IntByReference(EIP2537_PREALLOCATE_FOR_ERROR_BYTES);
            blackhole.consume(LibGnarkEIP2537.eip2537_perform_operation(
                    LibGnarkEIP2537.BLS12_G2ADD_OPERATION_SHIM_VALUE,
                    state.randomG2Pairs[i],
                    state.randomG2Pairs[i].length,
                    output,
                    outputLength,
                    error,
                    errorLength));
        }
    }

    @Benchmark
    @OperationsPerInvocation(INVOCATIONS)
    public void revm_g1Msm(final Eip2537State state, final Blackhole blackhole) {
        for (int i = 0; i < INVOCATIONS; i++) {
            final byte[] output = new byte[256];
            final int[] outputLen = {output.length};

            final byte[] err = new byte[256];
            final int[] errLen = new int[] {err.length};

            blackhole.consume(INSTANCE.eip2537PerformOperation(
                    EIP2537Bridge.BLS12_G1MULTIEXP_OPERATION_SHIM_VALUE,
                    MemorySegment.ofArray(state.randomG1ScalarPairs[i]),
                    state.randomG1ScalarPairs[i].length,
                    MemorySegment.ofArray(output),
                    MemorySegment.ofArray(outputLen),
                    MemorySegment.ofArray(err),
                    MemorySegment.ofArray(errLen),
                    Long.MAX_VALUE,
                    null));
        }
    }

    @Benchmark
    @OperationsPerInvocation(INVOCATIONS)
    public void gnark_g1Msm(final Eip2537State state, final Blackhole blackhole) {
        for (int i = 0; i < INVOCATIONS; i++) {
            final byte[] output = new byte[EIP2537_PREALLOCATE_FOR_RESULT_BYTES];
            final IntByReference outputLength = new IntByReference(EIP2537_PREALLOCATE_FOR_RESULT_BYTES);
            final byte[] error = new byte[EIP2537_PREALLOCATE_FOR_ERROR_BYTES];
            final IntByReference errorLength = new IntByReference(EIP2537_PREALLOCATE_FOR_ERROR_BYTES);
            blackhole.consume(LibGnarkEIP2537.eip2537_perform_operation(
                    LibGnarkEIP2537.BLS12_G1MULTIEXP_OPERATION_SHIM_VALUE,
                    state.randomG1ScalarPairs[i],
                    state.randomG1ScalarPairs[i].length,
                    output,
                    outputLength,
                    error,
                    errorLength));
        }
    }

    @Benchmark
    @OperationsPerInvocation(INVOCATIONS)
    public void revm_g2Msm(final Eip2537State state, final Blackhole blackhole) {
        for (int i = 0; i < INVOCATIONS; i++) {
            final byte[] output = new byte[256];
            final int[] outputLen = {output.length};

            final byte[] err = new byte[256];
            final int[] errLen = new int[] {err.length};

            blackhole.consume(INSTANCE.eip2537PerformOperation(
                    EIP2537Bridge.BLS12_G2MULTIEXP_OPERATION_SHIM_VALUE,
                    MemorySegment.ofArray(state.randomG2ScalarPairs[i]),
                    state.randomG2ScalarPairs[i].length,
                    MemorySegment.ofArray(output),
                    MemorySegment.ofArray(outputLen),
                    MemorySegment.ofArray(err),
                    MemorySegment.ofArray(errLen),
                    Long.MAX_VALUE,
                    null));
        }
    }

    @Benchmark
    @OperationsPerInvocation(INVOCATIONS)
    public void gnark_g2Msm(final Eip2537State state, final Blackhole blackhole) {
        for (int i = 0; i < INVOCATIONS; i++) {
            final byte[] output = new byte[EIP2537_PREALLOCATE_FOR_RESULT_BYTES];
            final IntByReference outputLength = new IntByReference(EIP2537_PREALLOCATE_FOR_RESULT_BYTES);
            final byte[] error = new byte[EIP2537_PREALLOCATE_FOR_ERROR_BYTES];
            final IntByReference errorLength = new IntByReference(EIP2537_PREALLOCATE_FOR_ERROR_BYTES);
            blackhole.consume(LibGnarkEIP2537.eip2537_perform_operation(
                    LibGnarkEIP2537.BLS12_G2MULTIEXP_OPERATION_SHIM_VALUE,
                    state.randomG2ScalarPairs[i],
                    state.randomG2ScalarPairs[i].length,
                    output,
                    outputLength,
                    error,
                    errorLength));
        }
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

    public static void main(String[] args) throws Exception {
        Options opt = new OptionsBuilder()
                .include(EIP2537Bench.class.getSimpleName())
                .addProfiler(GCProfiler.class)
                .build();

        new Runner(opt).run();
    }
}
