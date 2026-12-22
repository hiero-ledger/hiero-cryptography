// SPDX-License-Identifier: Apache-2.0
package com.hedera.cryptography.mldsa;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.file.Files;
import java.nio.file.Path;

/// A utility to determine CPU AVX capabilities.
final class AVXUtil {
    private AVXUtil() {}

    /// AVX level support.
    public enum AVXLevel {
        NONE,
        AVX2,
        AVX512
    }

    /// Check if running on x86_64 arch.
    public static boolean isX86() {
        String arch = System.getProperty("os.arch").toLowerCase();
        return arch.equals("amd64") || arch.equals("x86_64");
    }

    /// Determine the AVX level supported by the CPU.
    @SuppressWarnings("restricted") // lookup() and downcallHandle() are restricted
    public static AVXLevel getAVXLevel() {
        if (!isX86()) {
            return AVXLevel.NONE;
        }

        // Try linux first:
        if (System.getProperty("os.name").toLowerCase().contains("nux")) {
            try {
                String cpuInfo = Files.readString(Path.of("/proc/cpuinfo"));
                if (cpuInfo.contains("avx512f")) {
                    return AVXLevel.AVX512;
                }

                if (cpuInfo.contains(" avx2 ")) {
                    return AVXLevel.AVX2;
                }

                return AVXLevel.NONE;
            } catch (Exception e) {
                // Either it's not linux, or maybe we don't have permissions.
            }
        }

        // Try Windows next
        if (System.getProperty("os.name").toLowerCase().startsWith("win")) {
            Linker linker = Linker.nativeLinker();
            try (Arena arena = Arena.ofConfined()) {
                SymbolLookup kernel32 = SymbolLookup.libraryLookup("Kernel32.dll", arena);

                MemorySegment symbol = kernel32.find("IsProcessorFeaturePresent")
                        .orElseThrow(() -> new UnsatisfiedLinkError("IsProcessorFeaturePresent not found"));

                // C signature: BOOL IsProcessorFeaturePresent(DWORD ProcessorFeature)
                // Win32 BOOL and DWORD are both 32-bit integers (JAVA_INT)
                FunctionDescriptor descriptor = FunctionDescriptor.of(
                        ValueLayout.JAVA_INT, // return: BOOL (non-zero = true, 0 = false)
                        ValueLayout.JAVA_INT // param: DWORD ProcessorFeature
                        );

                MethodHandle isProcessorFeaturePresent = linker.downcallHandle(symbol, descriptor);

                // From winnt.h:
                final int PF_AVX2_INSTRUCTIONS_AVAILABLE = 40;
                final int PF_AVX512F_INSTRUCTIONS_AVAILABLE = 41;

                int result = (int) isProcessorFeaturePresent.invokeExact(PF_AVX512F_INSTRUCTIONS_AVAILABLE);
                if (result != 0) {
                    return AVXLevel.AVX512;
                }

                result = (int) isProcessorFeaturePresent.invokeExact(PF_AVX2_INSTRUCTIONS_AVAILABLE);
                if (result != 0) {
                    return AVXLevel.AVX2;
                }

                return AVXLevel.NONE;
            } catch (Throwable e) {
                // Unable to call a WinAPI function for whatever reason.
            }
        }

        // We don't really support Mac x86_64 well, if at all. Not for production anyway.
        return AVXLevel.NONE;
    }
}
