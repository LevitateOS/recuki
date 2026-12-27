//! recuki - Unified Kernel Image (UKI) builder.
//!
//! Builds UKIs using `ukify` from systemd. A UKI combines kernel + initramfs +
//! cmdline into one PE binary, so Secure Boot has a single file to sign.
//!
//! Signing is optional and off by default: without a [`SecureBootSign`] the
//! UKI is built unsigned. With one, ukify signs the UKI
//! while building it (`--secureboot-private-key`/`--secureboot-certificate`).
//! [`sign_efi`] signs an already-built PE binary (such as systemd-boot) with
//! the same key, through `systemd-sbsign` (systemd 257 or newer) or `sbsign`.
//! The signing key is given by path and never stored here.

use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::process::Command;

/// systemd's signing tool (systemd 257 or newer), which is not on the `PATH`.
const SYSTEMD_SBSIGN: &str = "/usr/lib/systemd/systemd-sbsign";

/// A Secure Boot signing key, given by path.
#[derive(Debug, Clone)]
pub struct SecureBootSign {
    /// The PEM private key ukify/`systemd-sbsign`/`sbsign` signs with.
    pub private_key: PathBuf,
    /// The PEM X.509 certificate the signature names.
    pub certificate: PathBuf,
}

/// The `--secureboot-private-key`/`--secureboot-certificate` arguments, both
/// or neither: a UKI (or PE binary) is signed only when both are given.
#[derive(Debug, Clone, clap::Args)]
pub struct SecureBootArgs {
    /// Sign with this Secure Boot private key (needs `--secureboot-certificate` too)
    #[arg(long = "secureboot-private-key", value_name = "KEY")]
    pub private_key: Option<PathBuf>,

    /// The X.509 certificate the Secure Boot signature names (needs `--secureboot-private-key` too)
    #[arg(long = "secureboot-certificate", value_name = "CERT")]
    pub certificate: Option<PathBuf>,
}

impl SecureBootArgs {
    /// The signing key, or `None` when neither flag was given. One flag
    /// without the other, or a path that is not a file, is an error.
    pub fn sign(&self) -> Result<Option<SecureBootSign>> {
        match (&self.private_key, &self.certificate) {
            (None, None) => Ok(None),
            (Some(key), Some(cert)) => {
                for path in [key, cert] {
                    if !path.is_file() {
                        bail!(
                            "the Secure Boot signing file {} does not exist",
                            path.display()
                        );
                    }
                }
                Ok(Some(SecureBootSign {
                    private_key: key.clone(),
                    certificate: cert.clone(),
                }))
            }
            _ => bail!(
                "--secureboot-private-key and --secureboot-certificate go together: \
a PE binary is signed only with a key and the certificate that names it"
            ),
        }
    }
}

#[derive(Debug, Clone)]
pub struct UkiConfig {
    /// Path to the kernel image (vmlinuz).
    pub kernel: PathBuf,
    pub initrd: PathBuf,
    pub cmdline: String,
    /// Output path for the .efi file.
    pub output: PathBuf,
    /// The systemd EFI stub the UKI is built on (`linuxx64.efi.stub`), from
    /// the rootfs the image is built from, so the UKI does not depend on the
    /// build machine. Passed to ukify as `--stub`.
    pub stub: PathBuf,
    /// Sign the UKI while building it (`None` builds it unsigned).
    pub secure_boot: Option<SecureBootSign>,
    /// Optional OS branding for boot menu display.
    pub os_release: Option<OsRelease>,
}

/// OS release information for UKI branding.
#[derive(Debug, Clone)]
pub struct OsRelease {
    /// OS name (e.g., "LevitateOS").
    pub name: String,
    /// OS identifier (e.g., "levitateos").
    pub id: String,
    /// OS version (e.g., "1.0").
    pub version: String,
}

/// The `--os-name`/`--os-id`/`--os-version` arguments, all or none, for
/// every CLI that brands a UKI.
#[derive(Debug, Clone, clap::Args)]
pub struct OsReleaseArgs {
    /// OS name for the boot menu (e.g., "LevitateOS")
    #[arg(long = "os-name", requires_all = ["os_id", "os_version"])]
    pub os_name: Option<String>,

    /// OS identifier (e.g., "levitateos")
    #[arg(long = "os-id", requires_all = ["os_name", "os_version"])]
    pub os_id: Option<String>,

    /// OS version (e.g., "1.0")
    #[arg(long = "os-version", requires_all = ["os_name", "os_id"])]
    pub os_version: Option<String>,
}

impl OsReleaseArgs {
    pub fn os_release(&self) -> Option<OsRelease> {
        match (&self.os_name, &self.os_id, &self.os_version) {
            (Some(name), Some(id), Some(version)) => Some(OsRelease::new(name, id, version)),
            _ => None,
        }
    }
}

impl UkiConfig {
    pub fn new(
        kernel: impl Into<PathBuf>,
        initrd: impl Into<PathBuf>,
        cmdline: impl Into<String>,
        output: impl Into<PathBuf>,
        stub: impl Into<PathBuf>,
    ) -> Self {
        Self {
            kernel: kernel.into(),
            initrd: initrd.into(),
            cmdline: cmdline.into(),
            output: output.into(),
            stub: stub.into(),
            os_release: None,
            secure_boot: None,
        }
    }
}

impl OsRelease {
    pub fn new(name: impl Into<String>, id: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            id: id.into(),
            version: version.into(),
        }
    }

    /// Generate os-release file content.
    pub fn to_content(&self) -> String {
        format!(
            "NAME=\"{}\"\n\
             ID={}\n\
             VERSION=\"{}\"\n\
             PRETTY_NAME=\"{} {}\"\n",
            self.name, self.id, self.version, self.name, self.version
        )
    }
}

/// Uses `ukify` from systemd on the stub in `config.stub`. Requires
/// systemd-ukify to be installed; ukify only assembles the PE sections.
/// With `config.secure_boot`, ukify signs the UKI while building it; without
/// it the UKI is unsigned. Also refuses a missing signing key or certificate.
///
/// # Errors
///
/// Returns an error if:
/// - `ukify` is not installed
/// - The kernel or initrd files don't exist
/// - The EFI stub (`config.stub`) does not exist
/// - The output directory cannot be created
/// - `ukify` fails to build the UKI (or to sign it, when asked)
pub fn build_uki(config: &UkiConfig) -> Result<()> {
    if let Some(ref sign) = config.secure_boot {
        if !sign.private_key.is_file() {
            bail!("cannot sign the UKI: the private key {} does not exist", sign.private_key.display());
        }
        if !sign.certificate.is_file() {
            bail!("cannot sign the UKI: the certificate {} does not exist", sign.certificate.display());
        }
    }
    if !config.kernel.exists() {
        bail!("Kernel not found: {}", config.kernel.display());
    }
    if !config.initrd.exists() {
        bail!("Initrd not found: {}", config.initrd.display());
    }
    if !config.stub.is_file() {
        bail!(
            "the EFI stub {} does not exist, so the UKI {} cannot be built. \
The stub comes from the rootfs the image is built from: systemd-boot-unsigned on LevitateOS, \
systemd-efistub on AcornOS. Add that package to the variant's rootfs and rebuild it, \
or pass the path of a linuxx64.efi.stub that exists",
            config.stub.display(),
            config.output.display()
        );
    }

    if let Some(parent) = config.output.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create output directory: {}", parent.display())
            })?;
        }
    }

    // ukify reads the cmdline and os-release from files (`@path`).
    let scratch = tempfile::tempdir().context("creating ukify scratch directory")?;
    let cmdline_file = scratch.path().join("cmdline");
    std::fs::write(&cmdline_file, &config.cmdline)
        .with_context(|| format!("Failed to write cmdline file: {}", cmdline_file.display()))?;

    let mut cmd = Command::new("ukify");
    cmd.arg("build")
        // Not the build machine's ukify.conf.
        .arg("--config=/dev/null")
        .arg("--linux")
        .arg(&config.kernel)
        .arg("--initrd")
        .arg(&config.initrd)
        .arg("--stub")
        .arg(&config.stub)
        .arg("--cmdline")
        .arg(at_file(&cmdline_file))
        .arg("--output")
        .arg(&config.output);

    if let Some(ref os_release) = config.os_release {
        let path = scratch.path().join("os-release");
        std::fs::write(&path, os_release.to_content())
            .with_context(|| format!("Failed to write os-release file: {}", path.display()))?;
        cmd.arg("--os-release").arg(at_file(&path));
    }

    if let Some(ref sign) = config.secure_boot {
        cmd.arg("--secureboot-private-key")
            .arg(&sign.private_key)
            .arg("--secureboot-certificate")
            .arg(&sign.certificate);
        // Else ukify signs with sbsign. systemd-sbsign cannot tell whether
        // the kernel is already signed, so ukify has to be told to sign it.
        if std::path::Path::new(SYSTEMD_SBSIGN).is_file() {
            cmd.arg("--signtool=systemd-sbsign").arg("--sign-kernel");
        }
    }

    let output = cmd
        .output()
        .context("Failed to execute 'ukify' (systemd's UKI builder); is it installed?")?;

    if !output.status.success() {
        use std::os::unix::process::ExitStatusExt;
        let status = match (output.status.code(), output.status.signal()) {
            (Some(code), _) => format!("exit code {code}"),
            (None, Some(signal)) => format!("killed by signal {signal}"),
            (None, None) => output.status.to_string(),
        };
        bail!("ukify failed ({status}):\n{}", String::from_utf8_lossy(&output.stderr));
    }

    Ok(())
}

/// Signs an already-built PE binary (such as systemd-boot) with `key`, writing
/// the signed binary to `output` (which may name the same file).
///
/// Uses `systemd-sbsign sign` (systemd 257 or newer), else `sbsign`. Either the
/// signer is missing (then the error names what provides it) or the command
/// fails (then the error carries its output).
///
/// # Errors
///
/// Returns an error if:
/// - `input`, the key or the certificate is not a file
/// - neither `systemd-sbsign` nor `sbsign` is installed
/// - the signer fails, or `output` is missing afterwards
pub fn sign_efi(input: &std::path::Path, output: &std::path::Path, key: &SecureBootSign) -> Result<()> {
    for (what, path) in [
        ("PE binary", input),
        ("private key", &key.private_key),
        ("certificate", &key.certificate),
    ] {
        if !path.is_file() {
            bail!("cannot sign: the {what} {} does not exist", path.display());
        }
    }
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create output directory: {}", parent.display()))?;
        }
    }
    // systemd-sbsign first (design 12: systemd 257 or newer), sbsign after.
    // Each signer gets its own explicit argument list; only the program that
    // is installed runs.
    let attempts: Vec<(&str, Vec<std::ffi::OsString>)> = vec![
        (
            SYSTEMD_SBSIGN,
            vec![
                "sign".into(),
                format!("--private-key={}", key.private_key.display()).into(),
                format!("--certificate={}", key.certificate.display()).into(),
                format!("--output={}", output.display()).into(),
                input.as_os_str().into(),
            ],
        ),
        (
            "sbsign",
            vec![
                "--key".into(),
                key.private_key.as_os_str().into(),
                "--cert".into(),
                key.certificate.as_os_str().into(),
                "--output".into(),
                output.as_os_str().into(),
                input.as_os_str().into(),
            ],
        ),
    ];
    let mut missing = Vec::new();
    for (program, args) in &attempts {
        let result = Command::new(program).args(args).output();
        let run = match result {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                missing.push((*program).to_string());
                continue;
            }
            Err(err) => {
                bail!("failed to run '{program}': {err:#}");
            }
            Ok(out) => out,
        };
        if !run.status.success() {
            use std::os::unix::process::ExitStatusExt;
            let status = match (run.status.code(), run.status.signal()) {
                (Some(code), _) => format!("exit code {code}"),
                (None, Some(signal)) => format!("killed by signal {signal}"),
                (None, None) => run.status.to_string(),
            };
            bail!(
                "'{program}' failed ({status}):\n{}",
                String::from_utf8_lossy(&run.stderr)
            );
        }
        if !output.is_file() {
            bail!("'{program}' said it signed {}, but {} is missing", input.display(), output.display());
        }
        return Ok(());
    }
    bail!(
        "cannot sign {}: neither signer is installed ({}: {}). systemd-sbsign comes with systemd 257 or newer; \
sbsign comes with sbsigntools (Fedora/RHEL) or sbsigntool (Debian/Ubuntu)",
        input.display(),
        if missing.is_empty() { "no signer was tried" } else { "missing" },
        missing.join(", ")
    );
}
/// ukify's `@<path>` argument (read the value from the file), with the path's
/// bytes as they are.
fn at_file(path: &std::path::Path) -> std::ffi::OsString {
    let mut arg = std::ffi::OsString::from("@");
    arg.push(path);
    arg
}

/// The kernel command line built into the UKI at `uki`: its `.cmdline` PE
/// section, without trailing NULs. A UKI without one has an empty line.
pub fn read_cmdline(uki: &std::path::Path) -> Result<String> {
    Ok(match read_section(uki, ".cmdline")? {
        Some(bytes) => String::from_utf8_lossy(&bytes).trim_end_matches('\0').trim_end().to_string(),
        None => String::new(),
    })
}

/// The bytes of the PE section `name` (such as `.initrd` or `.cmdline`) in
/// the UKI at `uki`, cut to the section's virtual size; `None` when the UKI
/// has no such section.
pub fn read_section(uki: &std::path::Path, name: &str) -> Result<Option<Vec<u8>>> {
    let data = std::fs::read(uki).with_context(|| format!("reading {}", uki.display()))?;
    let bad = || anyhow::anyhow!("{} is not a PE image", uki.display());
    let u16_at = |at: usize| -> Result<usize> {
        data.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize).ok_or_else(bad)
    };
    let u32_at = |at: usize| -> Result<usize> {
        data.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize).ok_or_else(bad)
    };
    if data.get(..2) != Some(b"MZ") {
        return Err(bad());
    }
    let pe = u32_at(0x3c)?;
    if data.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err(bad());
    }
    let mut wanted = [0u8; 8];
    if name.len() > wanted.len() {
        anyhow::bail!("PE section names have at most 8 bytes; '{name}' has {}", name.len());
    }
    wanted[..name.len()].copy_from_slice(name.as_bytes());
    let sections = u16_at(pe + 6)?;
    let table = pe + 24 + u16_at(pe + 20)?;
    for index in 0..sections {
        let header = table + index * 40;
        if data.get(header..header + 8).ok_or_else(bad)? != wanted {
            continue;
        }
        let size = u32_at(header + 8)?.min(u32_at(header + 16)?);
        let start = u32_at(header + 20)?;
        return Ok(Some(data.get(start..start + size).ok_or_else(bad)?.to_vec()));
    }
    Ok(None)
}
