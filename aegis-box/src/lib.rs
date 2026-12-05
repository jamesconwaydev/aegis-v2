// SPDX-License-Identifier: MIT OR Apache-2.0
//! The logic aegis-box decides with before it touches anything: which
//! trees qualify for a box (design §4.4) and how their mounts are
//! carried into it (§4.5); then the box itself.

use std::fmt;

pub mod build;
pub mod check;
pub mod criu;
mod diag;
pub mod ends;
pub mod image;
pub mod init;
pub mod mounts;
pub mod net;
pub mod scope;
pub mod seed;
pub mod teardown;
pub mod verify;

/// Where aegisd keeps incidents: the default `[incidents] dir`, which
/// aegisd requires with `filesystem = "overlay"`.
pub const INCIDENTS: &str = aegis_proto::INCIDENTS;
/// Size of the box's `/dev` and each other small tmpfs it makes.
pub const BOX_TMPFS_MB: u32 = 16;

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Cmd {
    /// `run <incident>`: the unit's `ExecStart`, the id from `%i`.
    Run(String),
    /// `init [fd...]`: PID 1 of a box, keeping the stand-ins' far ends.
    Init(Vec<std::os::fd::RawFd>),
    /// `stop <incident>`: the unit's `ExecStopPost`.
    Stop(String),
}

/// Reads the command line, without the program name. The incident id is
/// only ever taken from here, and only in its one shape.
pub fn cmd(args: &[String]) -> Option<Cmd> {
    match args {
        [c, id] if c == "run" && aegis_proto::is_incident_id(id) => Some(Cmd::Run(id.clone())),
        [c, fds @ ..] if c == "init" => fds
            .iter()
            .map(|f| f.parse().ok().filter(|&n| n > 2))
            .collect::<Option<_>>()
            .map(Cmd::Init),
        [c, id] if c == "stop" && aegis_proto::is_incident_id(id) => Some(Cmd::Stop(id.clone())),
        _ => None,
    }
}

/// Runs `prog args` to the end; stdout, or stderr as the error.
pub(crate) fn run_prog(prog: &str, args: &[String]) -> Result<String, String> {
    let o = std::process::Command::new(prog)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("{prog}: {e}"))?;
    answer(prog, o)
}

/// `run_prog`, with `input` on its stdin.
pub(crate) fn run_prog_with(prog: &str, args: &[String], input: &[u8]) -> Result<String, String> {
    use std::io::Write;
    use std::process::Stdio;
    let mut c = std::process::Command::new(prog)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{prog}: {e}"))?;
    // Small enough for the pipe: written whole before the output is read.
    let w = c.stdin.take().map(|mut i| i.write_all(input));
    let o = c.wait_with_output().map_err(|e| format!("{prog}: {e}"))?;
    if let Some(Err(e)) = w {
        return Err(format!("{prog}: stdin: {e}"));
    }
    answer(prog, o)
}

fn answer(prog: &str, o: std::process::Output) -> Result<String, String> {
    if !o.status.success() {
        let err = String::from_utf8_lossy(&o.stderr);
        return Err(format!("{prog}: {}: {}", o.status, err.trim()));
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

pub use check::{qualify, ExternalEnd, Tree};

/// Why a tree is not migrated. It stays quarantined as it was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    NotFrozen,
    LowPid {
        tgid: u32,
    },
    Gone {
        tgid: u32,
    },
    Recycled {
        tgid: u32,
    },
    OutsideScope {
        tgid: u32,
    },
    NotOneRoot,
    Container {
        tgid: u32,
    },
    MixedNamespaces,
    SandboxedUnit,
    /// A member's SELinux domain isn't one criu can restore into;
    /// `domain` is empty when its context couldn't be read.
    Confined {
        tgid: u32,
        domain: String,
    },
    Traced {
        tgid: u32,
    },
    ForeignTty {
        tgid: u32,
        tty: String,
        sid: u32,
    },
    IoUring {
        tgid: u32,
    },
    MemfdExe {
        tgid: u32,
    },
    SysvShm {
        tgid: u32,
    },
    AbsentFs {
        tgid: u32,
        fstype: String,
    },
    ForeignNetNs,
    HiddenMount {
        tgid: u32,
    },
    UnsupportedMapping {
        tgid: u32,
        kind: String,
    },
    UnknownSocket {
        tgid: u32,
    },
    Unlisted {
        tgid: u32,
    },
    UnsupportedFd {
        tgid: u32,
        kind: String,
    },
    NamespaceFd {
        tgid: u32,
    },
    Device {
        tgid: u32,
        major: u32,
        minor: u32,
    },
    MountNotMigrated {
        mount_point: String,
    },
    MountLeftOut {
        mount_point: String,
    },
    Unreadable {
        what: String,
    },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::NotFrozen => write!(f, "the tree's scope wasn't frozen"),
            Self::LowPid { tgid } => write!(
                f,
                "process {tgid} has a PID below 100, which the box keeps for itself"
            ),
            Self::Gone { tgid } => write!(f, "process {tgid} has exited or can't be read"),
            Self::Recycled { tgid } => write!(
                f,
                "process {tgid} isn't the one quarantined: its start time differs"
            ),
            Self::OutsideScope { tgid } => {
                write!(f, "process {tgid} isn't in the incident's scope")
            }
            Self::NotOneRoot => write!(
                f,
                "the tree has more than one root, and criu dumps a tree, not a forest"
            ),
            Self::Container { tgid } => write!(
                f,
                "process {tgid} runs in a container: its own PID or user namespace, \
                 or a root filesystem that isn't the host's"
            ),
            Self::MixedNamespaces => {
                write!(f, "the tree's processes don't share one set of namespaces")
            }
            Self::SandboxedUnit => write!(
                f,
                "the tree has its own mount namespace, as a sandboxed service does, \
                 and only trees in the host's are boxed"
            ),
            Self::Confined { tgid, domain } if domain.is_empty() => write!(
                f,
                "process {tgid}'s SELinux context can't be read, and only trees running \
                 unconfined are boxed"
            ),
            Self::Confined { tgid, domain } => write!(
                f,
                "a member runs confined ({domain}, pid {tgid}); criu can't restore a confined \
                 tree, since it sets each task's label before its credentials"
            ),
            Self::Traced { tgid } => write!(f, "process {tgid} is being traced"),
            Self::ForeignTty { tgid, tty, sid } => write!(
                f,
                "process {tgid} has {tty} as its controlling terminal, in session {sid}, \
                 which is led from outside the tree: criu can't restore that terminal"
            ),
            Self::IoUring { tgid } => write!(f, "process {tgid} has an io_uring"),
            Self::MemfdExe { tgid } => write!(
                f,
                "process {tgid} runs from a memfd, an executable with no file behind it, \
                 which criu can't restore"
            ),
            Self::SysvShm { tgid } => write!(f, "process {tgid} has SysV shared memory mapped"),
            Self::AbsentFs { tgid, fstype } => write!(
                f,
                "process {tgid} uses a file on {fstype:?}, which the box doesn't have"
            ),
            Self::HiddenMount { tgid } => write!(
                f,
                "process {tgid} maps a file on a mount its namespace doesn't show"
            ),
            Self::UnsupportedMapping { tgid, kind } => {
                write!(
                    f,
                    "process {tgid} has a {kind:?} mapping, which can't be moved"
                )
            }
            Self::ForeignNetNs => write!(
                f,
                "the tree has its own network namespace, so its sockets can't be checked"
            ),
            Self::UnknownSocket { tgid } => write!(
                f,
                "process {tgid} has a unix socket the kernel's socket table doesn't list"
            ),
            Self::Unlisted { tgid } => write!(
                f,
                "process {tgid} is in the incident's scope but wasn't recorded as part of the tree"
            ),
            Self::UnsupportedFd { tgid, kind } => {
                write!(
                    f,
                    "process {tgid} has a {kind:?} descriptor, which can't be moved"
                )
            }
            Self::NamespaceFd { tgid } => {
                write!(f, "process {tgid} holds a namespace open as a file")
            }
            Self::Device { tgid, major, minor } => write!(
                f,
                "process {tgid} has device {major}:{minor} open, which the box doesn't have"
            ),
            Self::MountNotMigrated { mount_point } => write!(
                f,
                "the tree uses {mount_point:?}, a writable mount the box can't overlay"
            ),
            Self::MountLeftOut { mount_point } => write!(
                f,
                "the tree uses {mount_point:?}, a mount the box leaves out"
            ),
            Self::Unreadable { what } => write!(f, "couldn't read {what}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_command_line_takes_an_incident_id_or_init_and_nothing_else() {
        let id = "AEG-20261203-101500-0123456789abcdef";
        assert_eq!(cmd(&a(&["run", id])), Some(Cmd::Run(id.into())));
        assert_eq!(cmd(&a(&["init"])), Some(Cmd::Init(vec![])));
        assert_eq!(cmd(&a(&["init", "3", "7"])), Some(Cmd::Init(vec![3, 7])));
        assert_eq!(cmd(&a(&["stop", id])), Some(Cmd::Stop(id.into())));
        assert_eq!(cmd(&a(&["stop", "../x"])), None);
        for bad in [
            &["run", "../../etc"][..],
            &["run", "AEG-20261203-101500-0123456789ABCDEF"],
            &["run"],
            &["run", id, "x"],
            &["init", "x"],
            &["init", "2"],
            &["init", "-1"],
            &[],
            &["teardown", id],
        ] {
            assert_eq!(cmd(&a(bad)), None, "{bad:?}");
        }
    }
}
