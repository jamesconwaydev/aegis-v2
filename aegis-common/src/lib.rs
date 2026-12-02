// SPDX-License-Identifier: MIT OR Apache-2.0
//! Types shared between the eBPF programs and userspace. The `user`
//! feature pulls in aya so userspace can implement `aya::Pod` for them.
#![cfg_attr(not(test), no_std)]

pub const PATH_MAX_EV: usize = 256;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Exec = 1,
    Fork = 2,
    Exit = 3,
    Ptrace = 4,
    MemfdCreate = 5,
    Connect = 6,
    /// The environment a just-committed exec started with, read at
    /// `sched_process_exec`. Carries only `tgid`, `start_time_ns` and the
    /// `ENV_*` flags.
    ExecEnv = 7,
}

impl TryFrom<u32> for EventKind {
    type Error = u32;

    fn try_from(v: u32) -> Result<Self, u32> {
        Ok(match v {
            1 => Self::Exec,
            2 => Self::Fork,
            3 => Self::Exit,
            4 => Self::Ptrace,
            5 => Self::MemfdCreate,
            6 => Self::Connect,
            7 => Self::ExecEnv,
            _ => return Err(v),
        })
    }
}

/// `Event::flags` bits.
pub const EXEC_FROM_TMP: u32 = 1;
pub const EXEC_MEMFD: u32 = 2;
pub const PATH_TRUNCATED: u32 = 4;
pub const HAS_TTY: u32 = 8;
/// Exec: no depth-0 record matched, so the path and flags describe the
/// file the commit hook saw (for a script, its interpreter).
pub const EXEC_FALLBACK: u32 = 16;
/// ExecEnv: LD_PRELOAD, LD_AUDIT or LD_LIBRARY_PATH is set.
pub const ENV_LOADER_VAR: u32 = 32;
/// ExecEnv: the environment runs past what the probe reads (32 KiB).
pub const ENV_TRUNCATED: u32 = 64;
/// ExecEnv: the environment could not be read.
pub const ENV_UNREADABLE: u32 = 128;

/// One record on the `EVENTS` ring buffer. Fields after `flags` are only
/// meaningful for the kind named beside them; the rest are zero.
///
/// Padding is spelled out as `_pad*` so there are no uninitialised holes:
/// the eBPF side zeroes the whole record, and that soundness is what lets
/// userspace treat it as `aya::Pod`.
///
/// The `daddr` IPv6 bytes aren't normalised: an IPv4-mapped v6 address
/// arrives as-is, and ptrace `target_tgid` is a pid in the tracer's pid
/// namespace. Both are translated in userspace (Task 7), not here.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub kind: u32,
    pub tgid: u32,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub _pad0: u32,
    /// Thread-group leader's start time, CLOCK_MONOTONIC. With `tgid` this
    /// is the process identity that survives pid reuse.
    pub start_time_ns: u64,
    /// CLOCK_MONOTONIC.
    pub ts_ns: u64,
    pub cgroup_id: u64,
    pub comm: [u8; 16],
    /// Exec: the file's resolved path. MemfdCreate: the memfd name.
    pub path: [u8; PATH_MAX_EV],
    pub path_len: u32,
    pub flags: u32,
    // Ptrace
    pub target_tgid: u32,
    pub ptrace_request: u32,
    // Fork
    pub child_tgid: u32,
    // Connect
    pub family: u16,
    pub dport: u16,
    pub daddr: [u8; 16],
    pub ret: i32,
    pub _pad1: u32,
    /// Fork: the child's own start time, so the child's `(tgid,
    /// start_time_ns)` identity can be formed from the fork event alone.
    pub child_start_time_ns: u64,
    /// Exec: the executed file's inode number and its superblock's
    /// `s_dev` (kernel encoding, `major << 20 | minor`). What the process
    /// really ran, whatever `path` says.
    pub exe_ino: u64,
    pub exe_dev: u32,
    pub _pad2: u32,
}

/// Kernel struct member offsets, in bytes. Rust has no CO-RE, so
/// userspace reads them from the running kernel's BTF and patches them
/// into the eBPF object's `OFFSETS` global before loading.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KernelOffsets {
    pub task_tgid: u32,
    pub task_real_parent: u32,
    pub task_group_leader: u32,
    pub task_start_time: u32,
    pub task_signal: u32,
    pub signal_tty: u32,
    pub signal_live: u32,
    pub bprm_file: u32,
    pub bprm_filename: u32,
    pub bprm_interp: u32,
    pub file_f_path: u32,
    pub file_f_inode: u32,
    pub inode_i_sb: u32,
    pub super_block_s_magic: u32,
    pub sock_sk_err: u32,
    pub inode_i_ino: u32,
    pub super_block_s_dev: u32,
    pub task_mm: u32,
    pub mm_env_start: u32,
    pub mm_env_end: u32,
    pub sock_sk: u32,
    /// `sock.__sk_common.skc_family`.
    pub sk_family: u32,
    /// `sock.__sk_common.skc_net`, a `struct net *`.
    pub sk_net: u32,
    /// `sock.sk_cgrp_data.cgroup`, a `struct cgroup *`.
    pub sk_cgrp_data: u32,
    pub cgroup_kn: u32,
    pub kn_id: u32,
    /// `net.ns.inum`.
    pub net_inum: u32,
    pub inode_i_mode: u32,
    /// Not an offset: the inode number of the initial network
    /// namespace, which is how the hold recognises `init_net`.
    pub init_net_inum: u32,
    /// `path.dentry`.
    pub path_dentry: u32,
    /// `dentry.d_name.name`, a `const unsigned char *`.
    pub dentry_name: u32,
}

const S_IFMT: u16 = 0o170000;
const S_IFSOCK: u16 = 0o140000;
/// `ANON_INODE_FS_MAGIC`: the filesystem every eventfd, epoll, timerfd
/// and fanotify file shares, told apart only by its dentry's name.
pub const ANON_INODE_FS_MAGIC: u64 = 0x0904_1934;
/// "[eventfd]\0", the name `eventfd2` gives its file, as the first eight
/// bytes and the last two read little-endian (both target arches are).
pub const EVENTFD_NAME: (u64, u16) = (
    u64::from_le_bytes(*b"[eventfd"),
    u16::from_le_bytes(*b"]\0"),
);

/// Whether an open hold (honeypot mode) may write to a file with this
/// inode mode, superblock magic and dentry name: a socket, which
/// `socket_sendmsg` then judges, or an eventfd. A thread that finished
/// work wakes the next one through an eventfd (curl's resolver, Go's and
/// tokio's pollers), so refusing it fails a lookup the honeypot already
/// answered. Writing a counter carries nothing a held tree can't already
/// signal through shared memory. Every other file stays refused, fanotify
/// replies (another anon inode) among them.
pub fn open_hold_may_write(mode: u16, sb_magic: u64, name: (u64, u16)) -> bool {
    mode & S_IFMT == S_IFSOCK || (sb_magic == ANON_INODE_FS_MAGIC && name == EVENTFD_NAME)
}

/// A `HELD` value. `net_cgroup` is 0 for a plain hold (no network); set
/// to a cgroup id, the held process may use sockets created in that
/// cgroup, and its new processes inherit the hold.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hold {
    /// The group leader's start time, so a recycled tgid isn't held.
    pub start_time_ns: u64,
    pub net_cgroup: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Event {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for KernelOffsets {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for Hold {}

// The eBPF side and userspace must agree on this layout byte for byte.
const _: () = assert!(core::mem::offset_of!(Event, cgroup_id) == 40);
const _: () = assert!(core::mem::offset_of!(Event, child_start_time_ns) == 368);
const _: () = assert!(core::mem::offset_of!(Event, exe_ino) == 376);
const _: () = assert!(core::mem::size_of::<Event>() == 392);
const _: () = assert!(core::mem::size_of::<Hold>() == 16);

#[cfg(test)]
mod tests {
    use super::*;

    fn name(n: &[u8; 10]) -> (u64, u16) {
        (
            u64::from_le_bytes(n[..8].try_into().unwrap()),
            u16::from_le_bytes([n[8], n[9]]),
        )
    }

    #[test]
    fn an_open_hold_writes_only_to_sockets_and_eventfds() {
        let none = (0, 0);
        assert!(open_hold_may_write(0o140777, 0, none));
        assert!(open_hold_may_write(
            0o600,
            ANON_INODE_FS_MAGIC,
            name(b"[eventfd]\0")
        ));
        // Another anon inode, a lookalike name elsewhere, and the files a
        // held tree must never write.
        assert!(!open_hold_may_write(
            0o600,
            ANON_INODE_FS_MAGIC,
            name(b"[fanotify]")
        ));
        assert!(!open_hold_may_write(
            0o600,
            ANON_INODE_FS_MAGIC,
            name(b"[eventfdx\0")
        ));
        assert!(!open_hold_may_write(0o100644, 0xef53, name(b"[eventfd]\0")));
        assert!(!open_hold_may_write(0o010600, 0x5049_5045, none));
        assert!(!open_hold_may_write(0o020620, 0x1cd1, none));
    }

    #[test]
    fn event_size_is_a_multiple_of_eight() {
        assert_eq!(core::mem::size_of::<Event>() % 8, 0);
    }
}
