# recuki

Build, sign and read Unified Kernel Images from Rust.

A Unified Kernel Image (UKI) is one UEFI file that holds a Linux kernel, its initramfs and its command line. The firmware or a boot loader starts it directly, and Secure Boot has a single file to check.

recuki is a library around systemd's `ukify`. LevitateOS, EmberOS and AcornOS use it for their images, and [reciso](https://github.com/LevitateOS/reciso) uses it for the boot entries of an ISO. There is no command-line program.

## Use

```rust
use recuki::{build_uki, read_cmdline, UkiConfig};

let config = UkiConfig::new(
    "vmlinuz",
    "initramfs.img",
    "root=LABEL=MYOS",
    "myos.efi",
    "/usr/lib/systemd/boot/efi/linuxx64.efi.stub",
);
build_uki(&config)?;
assert_eq!(read_cmdline("myos.efi".as_ref())?, "root=LABEL=MYOS");
```

- **The stub.** Every UKI is built on the EFI stub you name. Take it from the system the image is for, not from the computer you build on: that computer's `ukify` only puts the parts together. A missing stub is an error.
- **Signing.** Set `UkiConfig::secure_boot` to a private key and its certificate, and the UKI is signed while it is built. `sign_efi` signs another UEFI program, such as systemd-boot, with the same key. Without a key the UKI is unsigned. You make and keep the key; recuki only takes its path.
- **Reading.** `read_section` returns one part of a UKI (`.initrd`, `.cmdline`, ...) and `read_cmdline` its kernel command line, so you can check what an image really starts.
- **Command-line options.** `SecureBootArgs` and `OsReleaseArgs` are ready-made [clap](https://docs.rs/clap) arguments for programs that use recuki.

## Requirements

- Linux on x86_64
- `ukify` (on Fedora: `sudo dnf install systemd-ukify`)
- an EFI stub, `linuxx64.efi.stub` (Fedora: `systemd-boot-unsigned`; Alpine: `systemd-efistub`)
- for signing: `sbsign` (on Fedora: `sudo dnf install sbsigntools`); `/usr/lib/systemd/systemd-sbsign` (systemd 257 or newer) does instead and is used first

## Building

recuki is built inside the LevitateOS repository, with the crates it shares (Linux x86_64, Rust 1.93 or newer):

```sh
git clone --recurse-submodules https://github.com/LevitateOS/LevitateOS.git
cd LevitateOS
cargo build --release -p recuki
```

## License

MIT OR Apache-2.0, at your choice: [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE).
