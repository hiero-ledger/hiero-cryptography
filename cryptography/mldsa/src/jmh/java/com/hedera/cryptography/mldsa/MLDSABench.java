// SPDX-License-Identifier: Apache-2.0
package com.hedera.cryptography.mldsa;

import java.lang.foreign.MemorySegment;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OperationsPerInvocation;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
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

@SuppressWarnings("unused")
@State(Scope.Benchmark)
@Fork(3)
@Warmup(iterations = 3)
@Measurement(iterations = 5)
@OutputTimeUnit(TimeUnit.MILLISECONDS)
@BenchmarkMode(Mode.Throughput)
public class MLDSABench {
    private static final int INVOCATIONS = 500;

    @State(Scope.Thread)
    public static class MLDSAState {
        @Param({"44", "65", "87"})
        String level;

        // With JDK, the TPS was the same for 64, 1024, and 10240 messages.
        // Also, it's likely we'll only ever sign hashes.
        // So testing for a 64 bytes message only is reasonable.
        @Param({"64"})
        int dataSize;

        KeyPair jdkKp;

        MLDSA mldsa;
        byte[] pk;
        byte[] sk;

        byte[][] data;
        byte[][] jdkSignature;
        byte[][] mldsaSignature;

        byte[][] dummySignature;

        @Setup(Level.Trial)
        public void setup() throws Throwable {
            jdkKp = KeyPairGenerator.getInstance("ML-DSA-" + level).generateKeyPair();

            mldsa = switch (level) {
                case "44" -> MLDSA.getMLDSA44();
                case "65" -> MLDSA.getMLDSA65();
                case "87" -> MLDSA.getMLDSA87();
                default -> throw new IllegalStateException("Unknown level: " + level);
            };
            pk = new byte[mldsa.level.publicKeyLength()];
            sk = new byte[mldsa.level.secretKeyLength()];
            mldsa.keypair(MemorySegment.ofArray(pk), MemorySegment.ofArray(sk));

            // For determinism
            final Random random = new Random(9823472);
            data = new byte[INVOCATIONS][];
            jdkSignature = new byte[INVOCATIONS][];
            mldsaSignature = new byte[INVOCATIONS][];
            dummySignature = new byte[INVOCATIONS][];
            Signature sig = Signature.getInstance("ML-DSA");
            for (int i = 0; i < INVOCATIONS; i++) {
                data[i] = new byte[dataSize];
                random.nextBytes(data[i]);

                sig.initSign(jdkKp.getPrivate());
                sig.update(data[i]);
                jdkSignature[i] = sig.sign();

                mldsaSignature[i] = new byte[mldsa.level.signatureLength()];
                mldsa.signature(
                        MemorySegment.ofArray(mldsaSignature[i]),
                        MemorySegment.ofArray(data[i]),
                        null,
                        MemorySegment.ofArray(sk));

                // Just a buffer.
                dummySignature[i] = new byte[mldsa.level.signatureLength()];
            }
        }

        @TearDown(Level.Trial)
        public void tearDown() {}
    }

    @Benchmark
    @OperationsPerInvocation(INVOCATIONS)
    public void sign_jdk(final MLDSAState state, final Blackhole blackhole) throws Throwable {
        for (int i = 0; i < INVOCATIONS; i++) {
            Signature sig = Signature.getInstance("ML-DSA");
            sig.initSign(state.jdkKp.getPrivate());
            sig.update(state.data[i]);
            blackhole.consume(sig.sign());
        }
    }

    @Benchmark
    @OperationsPerInvocation(INVOCATIONS)
    public void verify_jdk(final MLDSAState state, final Blackhole blackhole) throws Throwable {
        for (int i = 0; i < INVOCATIONS; i++) {
            Signature sig = Signature.getInstance("ML-DSA");
            sig.initVerify(state.jdkKp.getPublic());
            sig.update(state.data[i]);
            blackhole.consume(sig.verify(state.jdkSignature[i]));
        }
    }

    @Benchmark
    @OperationsPerInvocation(INVOCATIONS)
    public void sign_mldsa(final MLDSAState state, final Blackhole blackhole) throws Throwable {
        for (int i = 0; i < INVOCATIONS; i++) {
            state.mldsa.signature(
                    MemorySegment.ofArray(state.dummySignature[i]),
                    MemorySegment.ofArray(state.data[i]),
                    null,
                    MemorySegment.ofArray(state.sk));
            blackhole.consume(state.dummySignature[i]);
        }
    }

    @Benchmark
    @OperationsPerInvocation(INVOCATIONS)
    public void verify_mldsa(final MLDSAState state, final Blackhole blackhole) throws Throwable {
        for (int i = 0; i < INVOCATIONS; i++) {
            blackhole.consume(state.mldsa.verify(
                    MemorySegment.ofArray(state.mldsaSignature[i]),
                    MemorySegment.ofArray(state.data[i]),
                    null,
                    MemorySegment.ofArray(state.pk)));
        }
    }

    public static void main(String[] args) throws Exception {
        Options opt = new OptionsBuilder()
                .include(MLDSABench.class.getSimpleName())
                .jvmArgs("--enable-native-access=ALL-UNNAMED")
                .addProfiler(GCProfiler.class)
                .build();

        new Runner(opt).run();
    }
}
