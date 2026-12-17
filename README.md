# Mert Arı

Computer engineering student in Eskişehir, Türkiye. I work on Linux internals and binary analysis: reversing with radare2 and Binary Ninja, and small tools in C and C++.

## Upstream fixes (merged)

- [radareorg/r2ghidra#312](https://github.com/radareorg/r2ghidra/pull/312): stopped the decompiler from leaking a copy of every annotation (156 leaked blocks on a small binary before, none after).
- [radareorg/iaito#321](https://github.com/radareorg/iaito/pull/321): fixed the same annotation leak in the radare2 GUI, about 8 MB per 100k annotations.
- [radareorg/sdb#337](https://github.com/radareorg/sdb/pull/337): freed a key list in mirror mode, so the test suite runs clean under LeakSanitizer.
- [jmcnamara/libxlsxwriter#535](https://github.com/jmcnamara/libxlsxwriter/pull/535): fixed a leak when page breaks are set more than once; Valgrind now reports every allocation freed.
- [radareorg/radare2#27574](https://github.com/radareorg/radare2/pull/27574): fixed the graph view's scroll speed toggle, which read an integer setting as a boolean.
- [radareorg/radare2#27518](https://github.com/radareorg/radare2/pull/27518): colored variables and arguments in the decompiler output.

## Projects

- [gom](https://github.com/bedeaf/gom): runs untrusted native Linux games at full speed in a layered sandbox (bubblewrap, Landlock, seccomp, gamescope).
- [emap](https://github.com/bedeaf/emap): draws a file's byte entropy as a grayscale image along a Hilbert curve, so packed or encrypted sections stand out.
- [honeypot](https://github.com/bedeaf/honeypot): a fake OpenSSH server in C++ (libssh) that logs logins and shell commands.
- [ppwm](https://github.com/bedeaf/ppwm): a minimal C++20 X11 window manager with autotiling, a bar and an XEmbed tray.
- [void-config](https://github.com/bedeaf/void-config): Void Linux on a ThinkPad (runit, ZFS, nftables), with every change measured, such as runit stage 1 cut from 1.86 s to 0.34 s.
- [mukemmel-reversing](https://github.com/bedeaf/mukemmel-reversing): a Turkish book on exploit development and a Binary Ninja guide, with real output and working examples.

## Elsewhere

- Writeups and notes: [bedeaf.pages.dev](https://bedeaf.pages.dev)
- Crackmes: [crackmes.one/user/linkola](https://crackmes.one/user/linkola)
