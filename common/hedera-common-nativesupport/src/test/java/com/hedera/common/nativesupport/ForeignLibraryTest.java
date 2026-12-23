// SPDX-License-Identifier: Apache-2.0
package com.hedera.common.nativesupport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import org.junit.jupiter.api.Test;

public class ForeignLibraryTest {
    @Test
    void testToNativeFromOnHeap() throws Exception {
        try (Arena arena = Arena.ofConfined()) {
            byte[] onHeapArray = new byte[16];
            MemorySegment onHeapSegment = MemorySegment.ofArray(onHeapArray);

            MemorySegment offHeapSegment = ForeignLibrary.toNative(arena, onHeapSegment);

            assertNotSame(offHeapSegment, onHeapSegment);

            offHeapSegment.set(ValueLayout.JAVA_BYTE, 0, (byte) 1);
            assertEquals((byte) 1, offHeapSegment.get(ValueLayout.JAVA_BYTE, 0));
            assertEquals((byte) 0, onHeapSegment.get(ValueLayout.JAVA_BYTE, 0));
            assertEquals((byte) 0, onHeapArray[0]);

            onHeapArray[0] = 2;
            assertEquals((byte) 2, onHeapArray[0]);
            assertEquals((byte) 2, onHeapSegment.get(ValueLayout.JAVA_BYTE, 0));
            assertEquals((byte) 1, offHeapSegment.get(ValueLayout.JAVA_BYTE, 0));
        }
    }

    @Test
    void testToNativeFromOffHeap() throws Exception {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment origOffHeapSegment = arena.allocate(16);

            MemorySegment offHeapSegment = ForeignLibrary.toNative(arena, origOffHeapSegment);

            assertSame(offHeapSegment, origOffHeapSegment);

            offHeapSegment.set(ValueLayout.JAVA_BYTE, 0, (byte) 1);
            assertEquals((byte) 1, offHeapSegment.get(ValueLayout.JAVA_BYTE, 0));
            assertEquals((byte) 1, origOffHeapSegment.get(ValueLayout.JAVA_BYTE, 0));

            origOffHeapSegment.set(ValueLayout.JAVA_BYTE, 0, (byte) 2);
            assertEquals((byte) 2, origOffHeapSegment.get(ValueLayout.JAVA_BYTE, 0));
            assertEquals((byte) 2, offHeapSegment.get(ValueLayout.JAVA_BYTE, 0));
        }
    }

    @Test
    void testFromNativeFromOnHeap() throws Exception {
        try (Arena arena = Arena.ofConfined()) {
            byte[] onHeapArray = new byte[16];
            MemorySegment onHeapSegment = MemorySegment.ofArray(onHeapArray);
            MemorySegment offHeapSegment = ForeignLibrary.toNative(arena, onHeapSegment);

            onHeapArray[0] = 1;
            ForeignLibrary.fromNative(onHeapSegment, offHeapSegment);
            assertEquals((byte) 0, onHeapArray[0]);

            offHeapSegment.set(ValueLayout.JAVA_BYTE, 0, (byte) 2);
            ForeignLibrary.fromNative(onHeapSegment, offHeapSegment);
            assertEquals((byte) 2, onHeapArray[0]);
        }
    }

    @Test
    void testFromNativeFromOffHeap() throws Exception {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment origOffHeapSegment = arena.allocate(16);
            MemorySegment offHeapSegment = ForeignLibrary.toNative(arena, origOffHeapSegment);

            origOffHeapSegment.set(ValueLayout.JAVA_BYTE, 0, (byte) 1);
            assertEquals((byte) 1, offHeapSegment.get(ValueLayout.JAVA_BYTE, 0));
            ForeignLibrary.fromNative(origOffHeapSegment, offHeapSegment);
            assertEquals((byte) 1, origOffHeapSegment.get(ValueLayout.JAVA_BYTE, 0));

            offHeapSegment.set(ValueLayout.JAVA_BYTE, 0, (byte) 2);
            assertEquals((byte) 2, origOffHeapSegment.get(ValueLayout.JAVA_BYTE, 0));
            ForeignLibrary.fromNative(origOffHeapSegment, offHeapSegment);
            assertEquals((byte) 2, origOffHeapSegment.get(ValueLayout.JAVA_BYTE, 0));
        }
    }

    @Test
    void testZeroOutForOnHeap() throws Exception {
        try (Arena arena = Arena.ofConfined()) {
            byte[] onHeapArray = new byte[16];
            onHeapArray[0] = 1;
            MemorySegment onHeapSegment = MemorySegment.ofArray(onHeapArray);

            MemorySegment offHeapSegment = ForeignLibrary.toNative(arena, onHeapSegment);
            assertEquals((byte) 1, offHeapSegment.get(ValueLayout.JAVA_BYTE, 0));

            ForeignLibrary.zeroOutNative(onHeapSegment, offHeapSegment);
            assertEquals((byte) 0, offHeapSegment.get(ValueLayout.JAVA_BYTE, 0));
            assertEquals((byte) 1, onHeapArray[0]);
        }
    }

    @Test
    void testZeroOutForOffHeap() throws Exception {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment origOffHeapSegment = arena.allocate(16);
            origOffHeapSegment.set(ValueLayout.JAVA_BYTE, 0, (byte) 1);
            MemorySegment offHeapSegment = ForeignLibrary.toNative(arena, origOffHeapSegment);

            assertEquals((byte) 1, offHeapSegment.get(ValueLayout.JAVA_BYTE, 0));

            ForeignLibrary.zeroOutNative(origOffHeapSegment, offHeapSegment);
            assertEquals((byte) 1, offHeapSegment.get(ValueLayout.JAVA_BYTE, 0));
            assertEquals((byte) 1, origOffHeapSegment.get(ValueLayout.JAVA_BYTE, 0));
        }
    }
}
