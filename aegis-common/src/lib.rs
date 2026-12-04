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
    /// `inode.i_rdev`, a `dev_t` (`major << 20 | minor`).
    pub inode_i_rdev: u32,
    /// `task_struct.ptrace`, non-zero while the task is traced.
    pub task_ptrace: u32,
    /// `task_struct.parent`: the tracer while the task is traced.
    pub task_parent: u32,
    /// `sock.sk_type`.
    pub sk_type: u32,
    /// `task_struct.cred`: the credentials the task acts with, which
    /// the kernel overrides for a while on some paths (overlayfs).
    pub task_cred: u32,
    /// `task_struct.real_cred`: the task's own credentials.
    pub task_real_cred: u32,
    /// `task_struct.cgroups`, a `struct css_set *`.
    pub task_cgroups: u32,
    /// `css_set.dfl_cgrp`: the task's cgroup v2 cgroup.
    pub css_set_dfl_cgrp: u32,
    /// `cgroup.level`: the root is 0.
    pub cgroup_level: u32,
    /// `cgroup.ancestors`: one `struct cgroup *` per level, itself last.
    pub cgroup_ancestors: u32,
    /// Not offsets: the `kernel_read_file_id` values a box may not read
    /// (`box_refuses_load`), from BTF.
    pub box_read_ids: [u32; 4],
    /// The same for `kernel_load_data_id`.
    pub box_load_ids: [u32; 4],
    /// `pt_regs.orig_ax` on x86_64, `pt_regs.syscallno` on aarch64: the
    /// syscall the task is in.
    pub pt_regs_syscall: u32,
    /// Not offsets: `name_to_handle_at` and `open_by_handle_at` on this
    /// arch, native and compat (`box_denies_cap_in`).
    pub handle_syscalls: [u32; 4],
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

/// Whether `mode` is a socket's: an open hold's writes to one are
/// judged by `socket_sendmsg`, and nothing else need be read.
pub fn is_socket(mode: u16) -> bool {
    mode & S_IFMT == S_IFSOCK
}

/// Whether an open hold (honeypot mode) may write to a file with this
/// inode mode, superblock magic and dentry name: a socket, which
/// `socket_sendmsg` then judges, or an eventfd. A thread that finished
/// work wakes the next one through an eventfd (curl's resolver, Go's and
/// tokio's pollers), so refusing it fails a lookup the honeypot already
/// answered.
///
/// The write adds no outward primitive. The kernel's eventfd consumers
/// (KVM irqfd, vhost's kick, VFIO's virqfd) fire on an eventfd that is
/// already readable when they register it, and `eventfd2` with a
/// non-zero initial value is unrestricted, so a write only repeats what
/// creating one already does; aio and io_uring only signal eventfds,
/// they aren't driven by them. Every other file stays refused, fanotify
/// replies (another anon inode) among them.
pub fn open_hold_may_write(mode: u16, sb_magic: u64, name: (u64, u16)) -> bool {
    is_socket(mode) || (sb_magic == ANON_INODE_FS_MAGIC && name == EVENTFD_NAME)
}

const AF_UNIX: i32 = 1;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;

/// Whether a held task, open hold or plain, may create a socket of
/// `family`: only IPv4, IPv6 and unix ones, which `socket_connect` and
/// `socket_sendmsg` then judge. A packet socket (or any other family)
/// handed to vhost-net or a tap device would send through the driver,
/// past those hooks, nft and the egress guard, so none is made at all.
/// A socket the kernel makes for itself (`kern`) isn't the task's.
pub fn hold_may_create_socket(family: i32, kern: bool) -> bool {
    kern || matches!(family, AF_UNIX | AF_INET | AF_INET6)
}

const S_IFCHR: u16 = 0o020000;
const MISC_MAJOR: u32 = 10;
/// Misc devices that put packets on the wire past the socket hooks, nft
/// and the guard, by their fixed minors: tun/tap (200), kvm (232),
/// vhost-net (238), vhost-vsock (241).
const NET_MISC_MINORS: [u32; 4] = [200, 232, 238, 241];
/// Slots in `HOLD_DEVS`, the devices whose numbers the kernel hands out
/// at load (macvtap, ipvtap, vhost-vdpa, vhost-scsi), which aegisd reads
/// from /proc and writes there.
pub const HOLD_DEVS: usize = 16;
/// The minor in a `HOLD_DEVS` entry that stands for every minor of its
/// major. 0 is an unused slot.
pub const ANY_MINOR: u32 = 0xf_ffff;

/// A `HOLD_DEVS` entry, in the kernel's `dev_t` layout.
pub const fn hold_dev(major: u32, minor: u32) -> u32 {
    major << 20 | minor
}

/// Whether a held task, open hold or plain, may open a file, from its
/// inode mode and `i_rdev`. Only a character device is judged, by its
/// number, never its name, which a held root could change: the fixed
/// misc minors, and each `devs` entry (one minor, or `ANY_MINOR` for a
/// whole major). None is a read that faulted, and refuses.
pub fn hold_may_open(mode: Option<u16>, rdev: Option<u32>, devs: &[u32]) -> bool {
    let Some(mode) = mode else {
        return false;
    };
    if mode & S_IFMT != S_IFCHR {
        return true;
    }
    let Some(rdev) = rdev else {
        return false;
    };
    let (major, minor) = (rdev >> 20, rdev & ANY_MINOR);
    if major == MISC_MAJOR && NET_MISC_MINORS.contains(&minor) {
        return false;
    }
    !devs.iter().any(|&d| {
        d != 0 && d >> 20 == major && (d & ANY_MINOR == ANY_MINOR || d & ANY_MINOR == minor)
    })
}

/// The depth of an incident's `-b` scope in the cgroup tree
/// (`aegis.slice/aegis-quarantine.slice/<scope>`). A task is boxed if
/// its ancestor at this level is in `BOXED`, so a sub-cgroup made inside
/// the box changes nothing.
pub const BOX_LEVEL: i32 = 3;

/// The capabilities a boxed task never has, whatever its credentials
/// say: SYS_ADMIN, SYS_MODULE, SYS_RAWIO, SYS_BOOT, SYS_TIME, SYS_PACCT,
/// SYS_TTY_CONFIG, NET_ADMIN, MKNOD, SYSLOG, AUDIT_CONTROL, MAC_ADMIN,
/// MAC_OVERRIDE, BPF, PERFMON, CHECKPOINT_RESTORE, WAKE_ALARM and
/// SYS_NICE (real-time scheduling could starve the host's CPUs). One
/// check on `capable` instead of a hook for each thing root could do to
/// the host with them (the clock, I/O ports, swap, the kernel log, the
/// box's own network). DAC_READ_SEARCH is refused only in the handle
/// syscalls (`box_denies_cap_in`).
pub const BOX_DENIED_CAPS: [u8; 18] = [
    21, 16, 17, 22, 25, 20, 26, 12, 27, 34, 30, 33, 32, 39, 38, 40, 35, 23,
];

pub const CAP_DAC_READ_SEARCH: u32 = 2;

/// Whether a boxed task acting with its own credentials is refused
/// `cap` inside `syscall` (None: it couldn't be read). DAC_READ_SEARCH
/// is refused only in `name_to_handle_at` and `open_by_handle_at`
/// (`handle_syscalls`, native and compat numbers), which open a host
/// file by handle, past the
/// box's mounts; everywhere else it lets root, and helpers like
/// `unix_chkpwd` that SELinux allows only it, read what they could on
/// the host. An unread syscall refuses it.
pub fn box_denies_cap_in(cap: u32, syscall: Option<u32>, handle_syscalls: &[u32; 4]) -> bool {
    box_denies_cap(cap)
        || (cap == CAP_DAC_READ_SEARCH && syscall.is_none_or(|n| handle_syscalls.contains(&n)))
}

const BOX_CAP_MASK: u64 = {
    let mut m = 0u64;
    let mut i = 0;
    while i < BOX_DENIED_CAPS.len() {
        m |= 1 << BOX_DENIED_CAPS[i];
        i += 1;
    }
    m
};

/// Whether a boxed task acting with its own credentials is refused
/// `cap`. The hook passes a check made under overridden credentials:
/// overlayfs makes the whiteout and the opaque xattr with the mounter's.
pub fn box_denies_cap(cap: u32) -> bool {
    cap < 64 && BOX_CAP_MASK >> cap & 1 != 0
}

const S_IFBLK: u16 = 0o060000;

/// Whether a boxed task may `mknod` a node of `mode` and `rdev`: no
/// device node but character 0:0, the whiteout overlayfs makes in the
/// task's context when a lower file is unlinked or renamed.
pub fn box_may_mknod(mode: u16, rdev: u32) -> bool {
    match mode & S_IFMT {
        S_IFCHR => rdev == 0,
        S_IFBLK => false,
        _ => true,
    }
}

/// Whether a boxed task may open a file, from its inode mode and
/// `i_rdev`: no block device, and no character device but the box's
/// own set, by number: null, zero, full, random, urandom, tty, ptmx and
/// the pts majors (136 to 143). None is a read that faulted, and
/// refuses.
pub fn box_may_open(mode: Option<u16>, rdev: Option<u32>) -> bool {
    let Some(mode) = mode else {
        return false;
    };
    match mode & S_IFMT {
        S_IFBLK => false,
        S_IFCHR => rdev.is_some_and(|r| {
            let (major, minor) = (r >> 20, r & ANY_MINOR);
            matches!((major, minor), (1, 3 | 5 | 7 | 8 | 9) | (5, 0 | 2))
                || (136..=143).contains(&major)
        }),
        _ => true,
    }
}

/// A `box_read_ids` / `box_load_ids` slot that matches no id: a value
/// the kernel lacks.
pub const LOAD_ID_NONE: u32 = u32::MAX;
/// A slot that matches every id: a value that should be there and
/// couldn't be resolved, so the box refuses every read and load.
pub const LOAD_ID_ANY: u32 = u32::MAX - 1;

/// Whether a boxed task is refused a kernel read or load of `id`
/// (modules and kexec images), given the ids resolved at load.
pub fn box_refuses_load(id: u32, ids: &[u32; 4]) -> bool {
    ids.iter().any(|&i| i == LOAD_ID_ANY || i == id)
}

const AF_NETLINK: i32 = 16;
const EPERM: i32 = 1;
const EAFNOSUPPORT: i32 = 97;

/// The errno a box refuses a new socket of `family` with, or 0 if it
/// may have one: the families a hold allows (`hold_may_create_socket`).
/// Netlink is refused as unsupported, not forbidden: libaudit takes
/// EAFNOSUPPORT as "no audit here" and carries on, where EPERM fails
/// PAM, and with it `sudo`, `su` and `runuser`.
pub fn box_socket_errno(family: i32, kern: bool) -> i32 {
    if hold_may_create_socket(family, kern) {
        0
    } else if family == AF_NETLINK {
        EAFNOSUPPORT
    } else {
        EPERM
    }
}

const S_IFIFO: u16 = 0o010000;
/// `PIPEFS_MAGIC`: the filesystem of every `pipe(2)`, and of no FIFO
/// that has a name on disk.
pub const PIPEFS_MAGIC: u64 = 0x5049_5045;
const SOCK_SEQPACKET: u16 = 5;

/// Whether a plain hold in the dump state may write to a file with this
/// inode mode and superblock magic: an anonymous pipe only. criu's
/// parasite writes its log lines to the descriptor criu hands it, and
/// criu is given a pipe for its log. A named FIFO, a regular file, a
/// socket written with write(2) and a device stay refused; the
/// parasite's pages leave by `vmsplice`, which no hook sees.
pub fn dump_hold_may_write(mode: u16, sb_magic: u64) -> bool {
    mode & S_IFMT == S_IFIFO && sb_magic == PIPEFS_MAGIC
}

/// Whether a plain hold in the dump state may connect or send on a
/// socket of `family` and `sk_type`: the parasite's transport to criu,
/// which compel makes `AF_UNIX`, `SOCK_SEQPACKET`. Stream and datagram
/// unix sockets, the kind dbus, systemd and container daemons listen
/// on, stay refused. Any seqpacket peer is allowed, not only criu's,
/// and the tracer is named by tgid alone: acceptable only because the
/// state applies just while criu traces the task, and the caller
/// froze the scope before setting it (`Holds::dumping`).
pub fn dump_hold_may_connect(family: u16, sk_type: u16) -> bool {
    family == AF_UNIX as u16 && sk_type == SOCK_SEQPACKET
}

/// `Hold::flags`: the process is being dumped by criu, and the hooks
/// allow what `dump_hold_may_write` and `dump_hold_may_connect` do, but
/// only under `dump_hold_applies`.
pub const HOLD_DUMPING: u64 = 1;

/// Whether `h` puts the current task in the dump state: a plain hold
/// with the flag and a dumper named, and the task ptraced by that
/// dumper. `ptrace` is the task's `ptrace` field, `tracer` the tgid of
/// its `parent` (the tracer while it is traced), and `tracer_is_parent`
/// whether `parent` is its `real_parent`, as it is after
/// `PTRACE_TRACEME`; criu attaches with `PTRACE_SEIZE` and is never the
/// tree's parent. None is a read that faulted, and refuses. A task that
/// runs untraced (criu crashed and let go), traced by anyone else, or
/// traced by its own parent gets the plain hold: the flag is only safe
/// while the parasite is all that runs.
pub fn dump_hold_applies(
    h: &Hold,
    ptrace: Option<u32>,
    tracer: Option<u32>,
    tracer_is_parent: Option<bool>,
) -> bool {
    h.net_cgroup == 0
        && h.flags & HOLD_DUMPING != 0
        && h.tracer_tgid != 0
        && ptrace.is_some_and(|p| p != 0)
        && tracer.is_some_and(|t| u64::from(t) == h.tracer_tgid)
        && tracer_is_parent == Some(false)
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
    /// `HOLD_DUMPING` or 0. A field of its own, not a value of
    /// `net_cgroup`, so a hook that never reads it sees a plain hold.
    pub flags: u64,
    /// With `HOLD_DUMPING`, the tgid of the criu that dumps the tree;
    /// 0 otherwise.
    pub tracer_tgid: u64,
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
const _: () = assert!(core::mem::size_of::<Hold>() == 32);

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
    fn dump_state_allows_only_pipes_and_unix_sockets() {
        const S_IFREG: u16 = 0o100000;
        const EXT4: u64 = 0xef53;
        assert!(dump_hold_may_write(S_IFIFO | 0o600, PIPEFS_MAGIC));
        // A named FIFO on disk, a regular file, a socket written with
        // write(2) and a device stay refused.
        assert!(!dump_hold_may_write(S_IFIFO | 0o600, EXT4));
        assert!(!dump_hold_may_write(S_IFREG | 0o644, PIPEFS_MAGIC));
        assert!(!dump_hold_may_write(S_IFSOCK | 0o777, 0x534f_434b));
        assert!(!dump_hold_may_write(S_IFCHR | 0o620, 0x1cd1));
        assert!(!dump_hold_may_write(0, 0));
        // Only compel's transport: AF_UNIX, SOCK_SEQPACKET.
        assert!(dump_hold_may_connect(1, 5));
        // SOCK_STREAM and SOCK_DGRAM (dbus, systemd, docker.sock).
        assert!(!dump_hold_may_connect(1, 1));
        assert!(!dump_hold_may_connect(1, 2));
        // AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, AF_UNSPEC.
        for f in [2, 10, 16, 17, 0] {
            assert!(!dump_hold_may_connect(f, 5), "{f}");
        }
    }

    #[test]
    fn the_dump_state_applies_only_while_traced_by_the_dumper() {
        let h = Hold {
            start_time_ns: 7,
            net_cgroup: 0,
            flags: HOLD_DUMPING,
            tracer_tgid: 500,
        };
        assert!(dump_hold_applies(&h, Some(0x1), Some(500), Some(false)));
        // Untraced (criu crashed and the tasks ran on), traced by
        // anyone else (PTRACE_TRACEME to its own parent), a read that
        // faulted.
        assert!(!dump_hold_applies(&h, Some(0), Some(500), Some(false)));
        assert!(!dump_hold_applies(&h, Some(0x1), Some(501), Some(false)));
        assert!(!dump_hold_applies(&h, None, Some(500), Some(false)));
        assert!(!dump_hold_applies(&h, Some(0x1), None, Some(false)));
        // PTRACE_TRACEME by a held task whose own parent has the dumper's
        // tgid: criu seizes and is never the tree's parent. A read of
        // either parent that faulted.
        assert!(!dump_hold_applies(&h, Some(0x1), Some(500), Some(true)));
        assert!(!dump_hold_applies(&h, Some(0x1), Some(500), None));
        // No flag, no tracer stored, or an open hold.
        let plain = Hold { flags: 0, ..h };
        assert!(!dump_hold_applies(
            &plain,
            Some(0x1),
            Some(500),
            Some(false)
        ));
        let nobody = Hold {
            tracer_tgid: 0,
            ..h
        };
        assert!(!dump_hold_applies(&nobody, Some(0x1), Some(0), Some(false)));
        let open = Hold {
            net_cgroup: 99,
            ..h
        };
        assert!(!dump_hold_applies(&open, Some(0x1), Some(500), Some(false)));
    }

    #[test]
    fn a_hold_creates_only_inet_inet6_and_unix_sockets() {
        for f in [1, 2, 10] {
            assert!(hold_may_create_socket(f, false), "{f}");
        }
        // AF_PACKET, AF_NETLINK, AF_VSOCK, AF_XDP, AF_ALG, AF_UNSPEC,
        // and the neighbours of the three allowed.
        for f in [17, 16, 40, 44, 38, 0, 3, 9, 11, -1] {
            assert!(!hold_may_create_socket(f, false), "{f}");
        }
        // The kernel's own sockets, made in the task's context.
        assert!(hold_may_create_socket(17, true));
    }

    #[test]
    fn a_hold_opens_no_device_that_sends_past_the_hooks() {
        let dev = |ma: u32, mi: u32| Some(ma << 20 | mi);
        let chr = Some(0o020600);
        // macvtap (whole major 241), vhost-vdpa (whole major 509) and
        // vhost-scsi (misc 10:60), as aegisd reads them from /proc.
        let mut devs = [0; HOLD_DEVS];
        devs[..3].copy_from_slice(&[
            hold_dev(241, ANY_MINOR),
            hold_dev(509, ANY_MINOR),
            hold_dev(10, 60),
        ]);
        // /dev/net/tun, /dev/kvm, /dev/vhost-net, /dev/vhost-vsock, with
        // or without the list.
        for mi in [200, 232, 238, 241] {
            assert!(!hold_may_open(chr, dev(10, mi), &[]), "{mi}");
            assert!(!hold_may_open(chr, dev(10, mi), &devs), "{mi}");
        }
        // Listed: any minor of a listed major, the one listed minor. The
        // node's name never enters into it, so a renamed or linked
        // /dev/tap7 or /dev/vhost-vdpa-0 is the same device.
        for (ma, mi) in [(241, 0), (241, 7), (241, 0xf_fffe), (509, 0), (10, 60)] {
            assert!(!hold_may_open(chr, dev(ma, mi), &devs), "{ma}:{mi}");
        }
        // Near misses: other misc minors, a neighbouring major, an
        // ordinary device, the listed majors' numbers as minors, and
        // what an empty list allows.
        for (ma, mi) in [
            (10, 59),
            (10, 61),
            (10, 199),
            (10, 201),
            (240, 0),
            (242, 0),
            (1, 3),
            (5, 0),
            (1, 241),
            (1, 509),
        ] {
            assert!(hold_may_open(chr, dev(ma, mi), &devs), "{ma}:{mi}");
        }
        assert!(hold_may_open(chr, dev(241, 7), &[]));
        assert!(hold_may_open(chr, dev(10, 60), &[0; HOLD_DEVS]));
        // Not a character device.
        assert!(hold_may_open(Some(0o100644), dev(10, 200), &devs));
        assert!(hold_may_open(Some(0o060660), dev(241, 0), &devs));
        assert!(hold_may_open(Some(0o040755), None, &devs));
        // A read that faulted refuses.
        assert!(!hold_may_open(None, dev(1, 3), &devs));
        assert!(!hold_may_open(chr, None, &devs));
    }

    const S_IFREG: u16 = 0o100000;
    const S_IFDIR: u16 = 0o040000;

    #[test]
    fn the_box_denies_exactly_the_eighteen_capabilities() {
        // SYS_ADMIN 21, SYS_MODULE 16, SYS_RAWIO 17, SYS_BOOT 22, SYS_TIME 25,
        // SYS_PACCT 20, SYS_TTY_CONFIG 26, NET_ADMIN 12, MKNOD 27, SYSLOG 34,
        // AUDIT_CONTROL 30, MAC_ADMIN 33, MAC_OVERRIDE 32, BPF 39, PERFMON 38,
        // CHECKPOINT_RESTORE 40, WAKE_ALARM 35
        // SYS_NICE 23
        let mut want = [
            21, 16, 17, 22, 25, 20, 26, 12, 27, 34, 30, 33, 32, 39, 38, 40, 35, 23,
        ];
        want.sort();
        let got: Vec<u32> = (0..64).filter(|c| box_denies_cap(*c)).collect();
        // CAP_SETUID 7, CAP_NET_RAW 13, CAP_SYS_CHROOT 18, CAP_DAC_OVERRIDE 1
        // and, outside two syscalls, CAP_DAC_READ_SEARCH 2 pass.
        assert_eq!(got, want);
        let mut listed = BOX_DENIED_CAPS.map(u32::from);
        listed.sort();
        assert_eq!(listed, want);
        // Out of range, as a negative int arrives once cast.
        assert!(!box_denies_cap(64));
        assert!(!box_denies_cap(u32::MAX));
    }

    #[test]
    fn dac_read_search_is_refused_only_in_the_handle_syscalls() {
        // x86_64 native and ia32; aarch64, which has no compat table on el10.
        for (h, other) in [([303, 304, 341, 342], 257), ([264, 265, 264, 265], 56)] {
            // name_to_handle_at, open_by_handle_at, and an unread syscall.
            for n in h {
                assert!(box_denies_cap_in(2, Some(n), &h), "{n}");
            }
            assert!(box_denies_cap_in(2, None, &h));
            // openat (unix_chkpwd reading /etc/shadow), and no syscall.
            assert!(!box_denies_cap_in(2, Some(other), &h));
            assert!(!box_denies_cap_in(2, Some(u32::MAX), &h));
            // The others go by the list alone.
            assert!(box_denies_cap_in(21, Some(other), &h));
            assert!(!box_denies_cap_in(1, Some(h[1]), &h));
            assert!(!box_denies_cap_in(1, None, &h));
        }
    }

    #[test]
    fn a_whiteout_is_the_only_device_node_a_box_may_make() {
        // An overlayfs whiteout.
        assert!(box_may_mknod(S_IFCHR, hold_dev(0, 0)));
        assert!(!box_may_mknod(S_IFCHR, hold_dev(1, 3)));
        assert!(!box_may_mknod(S_IFBLK, hold_dev(8, 0)));
        assert!(!box_may_mknod(S_IFBLK, hold_dev(0, 0)));
        assert!(box_may_mknod(S_IFREG, 0));
        assert!(box_may_mknod(S_IFIFO, 0));
        assert!(box_may_mknod(S_IFSOCK, 0));
    }

    #[test]
    fn a_box_opens_only_its_small_device_set() {
        // null 1:3, zero 1:5, full 1:7, random 1:8, urandom 1:9, tty 5:0,
        // ptmx 5:2, pts 136..=143
        for (ma, mi) in [
            (1, 3),
            (1, 5),
            (1, 7),
            (1, 8),
            (1, 9),
            (5, 0),
            (5, 2),
            (136, 0),
            (143, 7),
        ] {
            assert!(
                box_may_open(Some(S_IFCHR), Some(hold_dev(ma, mi))),
                "{ma}:{mi}"
            );
        }
        // kvm, mem, kmsg, console, a tty, the neighbours of pts, the root disk.
        for (ma, mi) in [
            (10, 232),
            (1, 1),
            (1, 11),
            (5, 1),
            (4, 1),
            (135, 0),
            (144, 0),
        ] {
            assert!(
                !box_may_open(Some(S_IFCHR), Some(hold_dev(ma, mi))),
                "{ma}:{mi}"
            );
        }
        assert!(!box_may_open(Some(S_IFBLK), Some(hold_dev(8, 0))));
        assert!(box_may_open(Some(S_IFREG), None));
        assert!(box_may_open(Some(S_IFDIR), None));
        // Unreadable: refused.
        assert!(!box_may_open(Some(S_IFCHR), None));
        assert!(!box_may_open(None, Some(hold_dev(1, 3))));
    }

    #[test]
    fn a_box_refuses_the_loads_resolved_and_all_if_one_was_not() {
        let ids = [2, 3, 4, LOAD_ID_NONE];
        for id in [2, 3, 4] {
            assert!(box_refuses_load(id, &ids), "{id}");
        }
        // Firmware, a policy, a certificate; and the empty slot matches
        // nothing.
        for id in [0, 1, 5, 6, 7, LOAD_ID_ANY - 1] {
            assert!(!box_refuses_load(id, &ids), "{id}");
        }
        let unresolved = [2, LOAD_ID_ANY, 4, LOAD_ID_NONE];
        for id in [0, 1, 5, 99] {
            assert!(box_refuses_load(id, &unresolved), "{id}");
        }
    }

    #[test]
    fn a_box_refuses_netlink_so_pam_carries_on() {
        // libaudit takes EAFNOSUPPORT as "no audit" and carries on; EPERM
        // fails sudo, su and runuser.
        assert_eq!(box_socket_errno(16, false), 97);
        // AF_PACKET, AF_VSOCK, AF_XDP, AF_ALG, AF_UNSPEC: EPERM.
        for f in [17, 40, 44, 38, 0, -1] {
            assert_eq!(box_socket_errno(f, false), 1, "{f}");
        }
        for f in [1, 2, 10] {
            assert_eq!(box_socket_errno(f, false), 0, "{f}");
        }
        assert_eq!(box_socket_errno(16, true), 0);
    }

    #[test]
    fn event_size_is_a_multiple_of_eight() {
        assert_eq!(core::mem::size_of::<Event>() % 8, 0);
    }
}
