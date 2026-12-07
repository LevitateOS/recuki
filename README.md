# recuki

Library that builds Unified Kernel Images (UKI) from kernel + initramfs + cmdline with `ukify` from systemd. Used by `reciso` and `distro-builder`; there is no command-line binary.

A UKI combines kernel, initramfs and boot parameters into a single UEFI PE binary, so Secure Boot has one file to sign (recuki does not sign).

Every UKI is built on an explicit EFI stub, `UkiConfig::stub`, passed to ukify as `--stub`. Callers pass the stub of the rootfs the image is built from (`<rootfs>/usr/lib/systemd/boot/efi/linuxx64.efi.stub`: `systemd-boot-unsigned` on LevitateOS, `systemd-efistub` on AcornOS), so the UKI does not depend on the build machine. `build_uki` refuses when the stub file does not exist. The host's `ukify` only assembles the sections.

recuki also reads UKIs back: `read_section(uki, name)` returns the bytes of one PE section (`.initrd`, `.cmdline`, ...), or `None` when there is none, and `read_cmdline(uki)` returns the built-in kernel command line (the `.cmdline` section without trailing NULs; empty when the UKI has none). The builder's release-media gate (`distro-builder`'s `release_media`) uses them to check what a release ISO actually boots: the command line of each live UKI, and the initramfs inside it.
