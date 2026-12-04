// SPDX-License-Identifier: MIT OR Apache-2.0
//! The logic aegis-box decides with before it touches anything: which
//! trees qualify for a box (design §4.4) and how their mounts are
//! carried into it (§4.5).

use std::fmt;

pub mod check;
mod diag;
pub mod mounts;

pub use check::{qualify, ExternalEnd, Tree};

/// Why a tree is not migrated. It stays quarantined as it was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    NotFrozen,
    LowPid { tgid: u32 },
    Gone { tgid: u32 },
    Recycled { tgid: u32 },
    OutsideScope { tgid: u32 },
    NotOneRoot,
    Container { tgid: u32 },
    MixedNamespaces,
    SandboxedUnit,
    Traced { tgid: u32 },
    IoUring { tgid: u32 },
    SysvShm { tgid: u32 },
    AbsentFs { tgid: u32, fstype: String },
    ForeignNetNs,
    HiddenMount { tgid: u32 },
    UnsupportedMapping { tgid: u32, kind: String },
    UnknownSocket { tgid: u32 },
    Unlisted { tgid: u32 },
    UnsupportedFd { tgid: u32, kind: String },
    NamespaceFd { tgid: u32 },
    Device { tgid: u32, major: u32, minor: u32 },
    MountNotMigrated { mount_point: String },
    Unreadable { what: String },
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
            Self::Traced { tgid } => write!(f, "process {tgid} is being traced"),
            Self::IoUring { tgid } => write!(f, "process {tgid} has an io_uring"),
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
            Self::Unreadable { what } => write!(f, "couldn't read {what}"),
        }
    }
}
