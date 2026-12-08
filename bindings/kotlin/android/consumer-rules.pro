# The native layer builds these classes and calls LatchetException from C by
# name and signature; shrinking must not rename or remove them.
-keep class dev.latchet.Native { *; }
-keep class dev.latchet.NativeStream { *; }
-keep class dev.latchet.NativeProxy { *; }
-keep class dev.latchet.NativeDatagram { *; }
-keep class dev.latchet.LatchetException { <init>(int, byte[]); }
