package dev.latchet

import android.os.ParcelFileDescriptor
import java.io.Closeable

/**
 * Android: the platform FileDescriptor class hides its field, so the descriptor
 * is adopted by a ParcelFileDescriptor, which owns it and closes it once.
 */
internal object PlatformFd {
    fun adopt(fd: Int): FdStreams {
        val parcel = ParcelFileDescriptor.adoptFd(fd)
        return FdStreams(
            ParcelFileDescriptor.AutoCloseInputStream(parcel),
            ParcelFileDescriptor.AutoCloseOutputStream(parcel),
            Closeable { parcel.close() },
        )
    }
}
