package dev.latchet

import java.io.Closeable
import java.io.FileInputStream
import java.io.FileOutputStream

/** Desktop JVM: the native layer builds a FileDescriptor around the descriptor. */
internal object PlatformFd {
    fun adopt(fd: Int): FdStreams {
        val descriptor = Native.fileDescriptor(fd)
        val input = FileInputStream(descriptor)
        val output = FileOutputStream(descriptor)
        // The two streams share one FileDescriptor, so closing either closes
        // the descriptor once.
        return FdStreams(input, output, Closeable { input.close() })
    }
}
