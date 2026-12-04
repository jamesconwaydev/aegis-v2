// SPDX-License-Identifier: MIT OR Apache-2.0
//! Build tasks. Every compile runs inside the Rocky Linux 10 container
//! from `build/Containerfile`, so the host only needs Rust and podman or
//! docker.

use std::{env, path::PathBuf, process::Command};

use anyhow::{bail, Context as _, Result};
use clap::{Parser, Subcommand, ValueEnum};

mod e2e;
mod rpm;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Build aegisd, aegisctl, aegis-honeypot and aegis-box into dist/<arch>/.
    Build {
        #[arg(long, value_enum, default_value_t = Arch::host())]
        arch: Arch,
        #[arg(long)]
        release: bool,
    },
    /// Build release binaries, then the aegis-v2 and aegis-v2-selinux
    /// RPMs into dist/rpm/.
    Rpm {
        #[arg(long, value_enum, default_value_t = Arch::host())]
        arch: Arch,
    },
    /// Build or refresh the aegis-build:rocky10-<arch> image.
    Container {
        #[arg(long, value_enum, default_value_t = Arch::host())]
        arch: Arch,
    },
    /// Build RPMs for a test host, install them, run every scenario in
    /// tests/e2e/scenarios.toml, and assert what aegisd recorded.
    ///
    /// Destructive: it reinstalls aegis-v2, wipes /var/lib/aegis-v2 and
    /// adds and removes packages on the host. It runs only on a host
    /// that has the marker file /etc/aegis-e2e-host, or with --yes-wipe.
    E2e(e2e::Args),
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
#[value(rename_all = "snake_case")]
enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    fn host() -> Self {
        if env::consts::ARCH == "x86_64" {
            Self::X86_64
        } else {
            Self::Aarch64
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    fn platform(self) -> &'static str {
        match self {
            Self::X86_64 => "linux/amd64",
            Self::Aarch64 => "linux/arm64",
        }
    }

    fn image(self) -> String {
        format!("aegis-build:rocky10-{}", self.name())
    }
}

impl std::fmt::Display for Arch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Cmd::Container { arch } => container(&engine(arch)?, arch),
        Cmd::Build { arch, release } => build(&engine(arch)?, arch, release),
        Cmd::Rpm { arch } => rpm::rpm(&engine(arch)?, arch),
        Cmd::E2e(args) => e2e::run(args),
    }
}

/// `AEGIS_CONTAINER_ENGINE` if set, otherwise podman, then docker. The
/// exception is a cross-arch build on macOS: podman's qemu crashes rustc
/// there, so docker (Rosetta) goes first.
fn engine(arch: Arch) -> Result<String> {
    let cross_on_mac = cfg!(target_os = "macos") && arch != Arch::host();
    let engine = match env::var("AEGIS_CONTAINER_ENGINE") {
        Ok(engine) => engine,
        Err(_) => {
            let order = if cross_on_mac {
                ["docker", "podman"]
            } else {
                ["podman", "docker"]
            };
            order
                .into_iter()
                .find(|e| Command::new(e).arg("--version").output().is_ok())
                .context("neither podman nor docker found; set AEGIS_CONTAINER_ENGINE")?
                .into()
        }
    };
    if cross_on_mac && engine == "podman" {
        eprintln!(
            "warning: podman on macOS crashes rustc under emulation; \
             use AEGIS_CONTAINER_ENGINE=docker for {arch}"
        );
    }
    Ok(engine)
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_owned()
}

fn run(cmd: &mut Command) -> Result<()> {
    let status = cmd.status().with_context(|| format!("running {cmd:?}"))?;
    if !status.success() {
        bail!("{cmd:?} failed: {status}");
    }
    Ok(())
}

/// The sha256 of build/Containerfile, stamped on the image as a label so
/// a changed Containerfile means a rebuild. CI stamps the same value with
/// `sha256sum`, so xtask accepts an image CI built.
fn containerfile_hash() -> Result<String> {
    use sha2::{Digest, Sha256};
    let body = std::fs::read(root().join("build/Containerfile"))?;
    // sha2 0.11 digests no longer implement LowerHex.
    Ok(Sha256::digest(body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

const LABEL: &str = "aegis.containerfile";

fn container(engine: &str, arch: Arch) -> Result<()> {
    let dir = root().join("build");
    run(Command::new(engine)
        .args(["build", "--platform", arch.platform(), "-t", &arch.image()])
        .args(["--label", &format!("{LABEL}={}", containerfile_hash()?)])
        .arg("-f")
        .arg(dir.join("Containerfile"))
        .arg(dir))
}

fn build(engine: &str, arch: Arch, release: bool) -> Result<()> {
    let (flag, profile) = if release {
        ("--release", "release")
    } else {
        ("", "debug")
    };
    in_container(
        engine,
        arch,
        &format!(
            // aegis-honeypot alone: built with the others, cargo unifies
            // features and can hide one it forgot to ask for.
            "cargo build --locked -p aegisd -p aegisctl {flag} \
             && cargo build --locked -p aegis-honeypot {flag} \
             && RUSTFLAGS='-C target-feature=+crt-static' \
                cargo build --locked -p aegis-box --target {arch}-unknown-linux-gnu {flag} \
             && mkdir -p dist/{arch} \
             && cp /target/{profile}/aegisd /target/{profile}/aegisctl \
                /target/{profile}/aegis-honeypot \
                /target/{arch}-unknown-linux-gnu/{profile}/aegis-box dist/{arch}/"
        ),
    )?;
    let helper = PathBuf::from(format!("dist/{arch}/aegis-box"));
    if has_interp(&std::fs::read(&helper).with_context(|| helper.display().to_string())?)? {
        bail!(
            "{} is dynamically linked: the box init would load the box's libc",
            helper.display()
        );
    }
    println!("built dist/{arch}/aegisd, aegisctl, aegis-honeypot and aegis-box");
    Ok(())
}

/// Whether an ELF64 little-endian file asks for a dynamic loader
/// (a `PT_INTERP` program header).
fn has_interp(elf: &[u8]) -> Result<bool> {
    let u16_at = |o: usize| elf.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |o: usize| {
        elf.get(o..o + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    let u64_at = |o: usize| {
        elf.get(o..o + 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    };
    if elf.get(..6) != Some(b"\x7fELF\x02\x01".as_slice()) {
        bail!("not a 64-bit little-endian ELF file");
    }
    let (Some(phoff), Some(phentsize), Some(phnum)) = (u64_at(0x20), u16_at(0x36), u16_at(0x38))
    else {
        bail!("truncated ELF header");
    };
    for i in 0..usize::from(phnum) {
        let at = usize::try_from(phoff)? + i * usize::from(phentsize);
        match u32_at(at) {
            Some(3) => return Ok(true),
            Some(_) => {}
            None => bail!("truncated program headers"),
        }
    }
    Ok(false)
}

/// Runs `script` in the build image with the repo at /src, building the
/// image first if it's missing or older than build/Containerfile.
fn in_container(engine: &str, arch: Arch, script: &str) -> Result<()> {
    let label = Command::new(engine)
        .args(["image", "inspect", "-f"])
        .arg(format!("{{{{index .Config.Labels \"{LABEL}\"}}}}"))
        .arg(arch.image())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    if label.as_deref() != Some(containerfile_hash()?.as_str()) {
        eprintln!("{} is missing or stale; building it", arch.image());
        container(engine, arch)?;
    }
    // The target dir lives in a named volume rather than the bind-mounted
    // repo: faster on macOS, and it keeps Linux artifacts out of ./target.
    run(Command::new(engine)
        .args(["run", "--rm", "--platform", arch.platform()])
        .arg("-v")
        .arg(format!("{}:/src:z", root().display()))
        .args([
            "-v",
            &format!("aegis-cargo-{arch}:/usr/local/cargo/registry"),
        ])
        .args(["-v", &format!("aegis-target-{arch}:/target")])
        .args(["-e", "CARGO_TARGET_DIR=/target", "-w", "/src"])
        .args([&arch.image(), "sh", "-c", script]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An ELF64 header with program headers of the given types.
    fn elf(types: &[u32]) -> Vec<u8> {
        let mut e = vec![0u8; 64 + 56 * types.len()];
        e[..6].copy_from_slice(b"\x7fELF\x02\x01");
        e[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        e[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        e[0x38..0x3a].copy_from_slice(&(types.len() as u16).to_le_bytes());
        for (i, t) in types.iter().enumerate() {
            e[64 + 56 * i..68 + 56 * i].copy_from_slice(&t.to_le_bytes());
        }
        e
    }

    #[test]
    fn a_dynamic_helper_is_caught_by_its_interpreter_header() {
        // PT_PHDR, PT_INTERP, PT_LOAD: dynamic.
        assert!(has_interp(&elf(&[6, 3, 1])).unwrap());
        // PT_LOAD, PT_DYNAMIC (a static PIE has one), PT_GNU_STACK: static.
        assert!(!has_interp(&elf(&[1, 2, 0x6474_e551])).unwrap());
        assert!(has_interp(b"#!/bin/sh").is_err());
        let mut short = elf(&[1, 3]);
        short.truncate(100);
        assert!(has_interp(&short).is_err());
    }
}
