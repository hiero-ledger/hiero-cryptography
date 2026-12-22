// SPDX-License-Identifier: Apache-2.0
package com.hedera.common.nativesupport;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;
import java.util.Map;

/**
 * <p>
 * Handles loading of foreign binary libraries from within a JAR file based on operating system and architecture
 * for use with Java FFM APIs.
 * <p>
 * Example usage:
 * <pre>
 * {@code
 * ForeignLibrary library = ForeignLibrary.withName("example");
 * SymbolLookup lookup = library.lookup(getClass(), myArena);
 * }
 * </pre>
 *
 * @see Architecture Current system architecture (e.g., x86, x64).
 * @see OperatingSystem Current operating system (e.g., Windows, Linux, macOS).
 */
public class ForeignLibrary extends NativeBinary {

    /**
     *
     * @implNote This method expects the executable to be present at the following location in the JAR file:
     * {@code /com/hedera/nativelib/name/<os>/<arch>/name}.
     *
     * @param name the library to load.
     * @param libExtensions defaults extensions for each os to use to load the library
     */
    protected ForeignLibrary(
            final String name,
            final Map<OperatingSystem, String> libPrefixes,
            final Map<OperatingSystem, String> libExtensions) {
        super(name, libPrefixes, libExtensions);
    }

    /**
     * Factory method to create a ForeignLibrary instance with custom library extensions.
     *
     * @param name The name of the library.
     * @param libPrefixes Custom library file prefixes for each operating system.
     * @param libExtensions Custom library file extensions for each operating system.
     * @return An instance of ForeignLibrary.
     */
    public static ForeignLibrary withName(
            final String name,
            final Map<OperatingSystem, String> libPrefixes,
            final Map<OperatingSystem, String> libExtensions) {
        return new ForeignLibrary(name, libPrefixes, libExtensions);
    }

    /**
     * Factory method to create a {@link ForeignLibrary} instance using default library extensions.
     *
     * @param name The name of the library.
     * @return An instance of ForeignLibrary.
     */
    public static ForeignLibrary withName(final String name) {
        return withName(name, NativeLibrary.DEFAULT_LIB_PREFIXES, NativeLibrary.DEFAULT_LIB_EXTENSIONS);
    }

    /**
     * Unpackages the native library to a temporary dir, sets appropriate file permissions, and loads the library into
     * the JVM.
     * <p>
     * Technically, an application may call this method multiple times, even with different arenas, and the JVM/OS
     * will take care of loading the native library only once. The `NativeBinary` would also take care of unpacking
     * the binary file from the .JAR file only once. However, generally this is discouraged because a single
     * `SymbolLookup` instance should suffice for most applications.
     *
     * @param c the class whose module contains the native library
     * @param arena an arena that controls the lifecycle of the lookup.
     * @return a SymbolLookup instance to find symbols exported by the library
     * @throws IllegalStateException if the module does not open the package where the resource is located
     */
    @SuppressWarnings("restricted") // SymbolLookup.libraryLookup() is restricted
    public SymbolLookup lookup(final Class<?> c, final Arena arena) {
        final Path path = extract(c);
        return SymbolLookup.libraryLookup(path, arena);
    }

    /// Finds a `MethodHandle` by `name` with the provided `FunctionDescriptor` and links it as "critical"
    /// to allow passing Java on-heap arrays directly to the native function w/o copying them.
    ///
    /// Per benchmarks at https://github.com/hiero-ledger/hiero-cryptography/pull/820#discussion_r4968778864
    /// this saves around 0.5 microseconds compared to making native copies of on-heap buffers.
    /// However, for longer-running native functions, the critical linking will block the Garbage Collection
    /// until the native function returns, which may stall the GC altogether if an application calls these
    /// native functions from multiple threads at a high TPS. From this perspective, the critical linking only
    /// makes sense for native functions that take literally under a few microseconds to run, where the overhead
    /// of making off-heap copies would become noticeable.
    ///
    /// CONCLUSION: This translates to something like >200 ops / ms, meaning that the function runs no longer
    /// than 5 microseconds.
    /// For anything slower than 5 microseconds, i.e. TPS <200 ops / ms, non-critical linking is likely
    /// more beneficial as it will prevent GC from stalling.
    /// However, one also needs to consider the average expected size of data being passed to/from native
    /// functions. If it's too very large (megabytes+), then critical linking might still be beneficial
    /// in certain cases. For small buffers under 16KB, this shouldn't be an issue at all, though.
    ///
    /// @param lookup a SymbolLookup (see `ForeignLibrary.lookup()`)
    /// @param linker a native linker (e.g. `Linker.nativeLinker()`)
    /// @param name a name of the native function
    /// @param descriptor a FunctionDescriptor with return/arguments types
    /// @return a MethodHandle for the function
    /// @throws IllegalStateException if the function cannot be found
    @SuppressWarnings("restricted")
    public static MethodHandle findCritical(
            final SymbolLookup lookup, final Linker linker, final String name, final FunctionDescriptor descriptor) {
        return lookup.find(name)
                .map(symbol -> linker.downcallHandle(symbol, descriptor, Linker.Option.critical(true)))
                .orElseThrow(() -> new IllegalStateException("Function '" + name + "' not found"));
    }

    /// Finds a `MethodHandle` by `name` with the provided `FunctionDescriptor` and links it as "non-critical",
    /// which means that the client code must pass off-heap MemorySegments as arguments, creating copies of on-heap
    /// segments if needed. Passing on-heap segments (e.g. backed by Java arrays) directly is unsupported
    /// by non-critical methods.
    /// Use `toNative()`, `fromNative()`, and `zeroOutNative()` helper methods to simplify calling such non-critical
    /// functions.
    /// @param lookup a SymbolLookup (see `ForeignLibrary.lookup()`)
    /// @param linker a native linker (e.g. `Linker.nativeLinker()`)
    /// @param name a name of the native function
    /// @param descriptor a FunctionDescriptor with return/arguments types
    /// @return a MethodHandle for the function
    /// @throws IllegalStateException if the function cannot be found
    @SuppressWarnings("restricted")
    public static MethodHandle find(
            final SymbolLookup lookup, final Linker linker, final String name, final FunctionDescriptor descriptor) {
        return lookup.find(name)
                .map(symbol -> linker.downcallHandle(symbol, descriptor))
                .orElseThrow(() -> new IllegalStateException("Function '" + name + "' not found"));
    }

    /// Returns a native, off-heap segment as is, or creates an off-heap copy of the given on-heap segment
    /// in the provided arena and returns it.
    /// This is a helper method to support methods linked via `findNoncritical` which must always
    /// use off-heap segments only. The caller is responsible for managing the arena, e.g. via
    /// `try (...Arena.ofConfined()) { ... }`.
    /// @param arena an arena to create an off-heap segment at, if necessary
    /// @param segment a segment, either off-heap or on-heap
    /// @return the segment itself if it's off-heap, or an off-heap copy of the segment otherwise
    public static MemorySegment toNative(final Arena arena, final MemorySegment segment) {
        return segment.isNative() ? segment : arena.allocate(segment.byteSize()).copyFrom(segment);
    }

    /// Copy bytes from a native, off-heap segment into the original on-heap segment,
    /// or do nothing if both the segments are the same object using instance comparison
    /// per the `ForeignLibrary.toNative()` contract.
    /// This is a helper method to allow FFM wrappers to copy output data back to Java on-heap
    /// buffers if/when necessary.
    /// @param segment the original segment as passed to the FFM wrapper by the client
    ///                and to the `toNative()` by the wrapper itself
    /// @param nativeSegment the segment previously returned by the `toNative()` method.
    public static void fromNative(final MemorySegment segment, final MemorySegment nativeSegment) {
        if (segment != nativeSegment) segment.copyFrom(nativeSegment);
    }

    /// Zero out a native off-heap segment if it differs from the `segment`, or do nothing if both
    /// the segments are the same object by instance comparison per the `ForeignLibrary.toNative()` contract.
    /// This is a helper method to allow FFM wrappers to zero out off-heap copies of buffers with sensitive
    /// data, such as secret keys.
    /// @param segment the original segment as passed to the FFM wrapper by the client
    ///                and to the `toNative()` by the wrapper itself
    /// @param nativeSegment the segment previously returned by the `toNative()` method.
    public static void zeroOutNative(final MemorySegment segment, final MemorySegment nativeSegment) {
        if (segment != nativeSegment) nativeSegment.fill((byte) 0);
    }
}
