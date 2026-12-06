// SPDX-License-Identifier: MIT OR Apache-2.0
//! The pre-check (design §4.4): whether a quarantined tree can be moved
//! into a box, read from `/proc` before anything is touched. criu stays
//! the final judge; this refuses early, with a reason a person can read,
//! what is known not to work.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use std::os::fd::AsRawFd;

use aegis_proto::boxed::{Job, Proc};

use crate::mounts::Mount;

use crate::Refusal;

/// A tree that passed the pre-check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tree {
    pub root: Proc,
    pub procs: Vec<Proc>,
    /// Resident memory, summed over the tree's processes.
    pub rss_bytes: u64,
    /// The tree's mount namespace (an nsfs inode).
    pub mnt_ns: u64,
    /// Mount ids the tree has a descriptor, mapping, cwd or root on.
    pub used_mounts: BTreeSet<u32>,
    /// Ends whose other side is outside the tree, each once.
    pub external: Vec<ExternalEnd>,
    /// The tree's mount table, file mount points marked: what
    /// `mounts::plan` takes.
    pub mounts: Vec<Mount>,
}

/// A descriptor whose other end is outside the tree: restore hands criu
/// a silent stand-in for each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalEnd {
    /// A pipe the tree only writes to (`write`), or only reads from.
    Pipe { ino: u64, write: bool },
    /// A unix socket whose peer no member holds (a unit's journald stream).
    Unix { ino: u64 },
    /// A pty slave: the terminal of the shell that started the tree.
    Tty { rdev: u32, dev: u32 },
    /// A file on a mount the tree's namespace doesn't have.
    File { mnt_id: u32, ino: u64 },
}

/// What `qualify` reads about the host besides `/proc`.
pub struct Env {
    /// Clock ticks a second (`_SC_CLK_TCK`).
    pub hz: u64,
    /// `CLOCK_BOOTTIME` minus `CLOCK_MONOTONIC`, ns.
    pub offset_ns: u64,
    pub page_size: u64,
    /// `stat` of an open descriptor, through its `/proc/<pid>/fd/<n>`.
    pub stat: StatFn,
    /// Every unix socket in the helper's network namespace, by inode,
    /// with its peer's inode (0: none).
    pub unix_peers: BTreeMap<u64, u64>,
    /// The helper's own network namespace link (`net:[...]`).
    pub net_ns: String,
    /// Where cgroup2 is mounted, for the scope's `cgroup.procs`.
    pub cgroup_root: PathBuf,
    /// A socket's `system.sockprotoname`, through its fd path.
    pub sock_proto: SockProtoFn,
    /// `statfs(2)`'s `f_type` through a path.
    pub statfs: StatfsFn,
    /// Whether SELinux is on, enforcing or permissive: selinuxfs is
    /// mounted. Off, nothing has a label for criu to restore.
    pub selinux: bool,
}

/// `statfs(2)` through a path, as `Env` takes it: the magic number.
pub type StatfsFn = Box<dyn Fn(&Path) -> Option<i64>>;

/// `getxattr(system.sockprotoname)` through a path, as `Env` takes it.
pub type SockProtoFn = Box<dyn Fn(&Path) -> Option<String>>;

/// `stat(2)` through a path, as `Env` takes it.
pub type StatFn = Box<dyn Fn(&Path) -> Option<FileStat>>;

/// What `qualify` needs from a `stat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileStat {
    pub mode: u32,
    pub rdev: u64,
    pub dev: u64,
}

/// Whether the tree in `job` qualifies, read from `proc_root` (`/proc`).
/// `scope_frozen` is what the `-q` scope's `cgroup.events` says.
pub fn qualify(proc_root: &Path, job: &Job, scope_frozen: bool) -> Result<Tree, Refusal> {
    qualify_in(proc_root, job, scope_frozen, &Env::host()?)
}

impl Env {
    /// This host, now.
    pub fn host() -> Result<Self, Refusal> {
        let unix_peers = crate::diag::unix_peers().map_err(|e| Refusal::Unreadable {
            what: format!("the unix socket table: {e}"),
        })?;
        Ok(Self {
            hz: sysconf(libc::_SC_CLK_TCK, 100),
            offset_ns: boottime_offset_ns(),
            page_size: sysconf(libc::_SC_PAGESIZE, 4096),
            // fstatat, not std's statx: a mount point of an automount
            // must not be mounted on the host by looking at it.
            stat: Box::new(|p| {
                let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).ok()?;
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: a NUL-terminated path; fstatat fills st, which we own.
                let r = unsafe {
                    libc::fstatat(libc::AT_FDCWD, c.as_ptr(), &mut st, libc::AT_NO_AUTOMOUNT)
                };
                (r == 0).then_some(FileStat {
                    mode: st.st_mode,
                    rdev: st.st_rdev,
                    dev: st.st_dev,
                })
            }),
            unix_peers,
            net_ns: std::fs::read_link("/proc/self/ns/net")
                .map_err(|e| unreadable(format!("the helper's network namespace: {e}")))?
                .to_string_lossy()
                .into_owned(),
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
            sock_proto: Box::new(crate::diag::sock_proto),
            statfs: Box::new(|p| {
                let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).ok()?;
                let mut st: libc::statfs = unsafe { std::mem::zeroed() };
                // SAFETY: a NUL-terminated path; statfs fills st, which we own.
                (unsafe { libc::statfs(c.as_ptr(), &mut st) } == 0).then_some(st.f_type as i64)
            }),
            // Only a clear "not there" means off: an error counts as on.
            selinux: Path::new("/sys/fs/selinux/enforce")
                .try_exists()
                .unwrap_or(true),
        })
    }
}

pub(crate) fn sysconf(name: libc::c_int, default: u64) -> u64 {
    // SAFETY: sysconf takes a constant and only reads a value.
    let v = unsafe { libc::sysconf(name) };
    u64::try_from(v).ok().filter(|&v| v > 0).unwrap_or(default)
}

/// CLOCK_BOOTTIME minus CLOCK_MONOTONIC: time spent suspended, which
/// `/proc`'s start times count and the probe's don't.
pub(crate) fn boottime_offset_ns() -> u64 {
    let read = |clock| {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: clock_gettime writes one timespec we own.
        unsafe { libc::clock_gettime(clock, &mut ts) };
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    };
    read(libc::CLOCK_BOOTTIME).saturating_sub(read(libc::CLOCK_MONOTONIC))
}

/// The namespaces every member must share. A tree with its own PID or
/// user namespace is a container; one with its own mount namespace is
/// refused on its own count.
const NS: [&str; 8] = ["cgroup", "ipc", "mnt", "net", "pid", "time", "user", "uts"];
const NS_MNT: usize = 2;
const NS_NET: usize = 3;
const NS_PID: usize = 4;
const NS_USER: usize = 6;
const S_IFMT: u32 = 0o170000;
const S_IFCHR: u32 = 0o020000;
const S_IFBLK: u32 = 0o060000;
const S_IFDIR: u32 = 0o040000;
/// Socket protocols a tree may hold: the families a hold lets it make
/// (`hold_may_create_socket`) and criu restores, and of those only
/// stream and datagram. Raw, ping, packet, netlink and the rest refuse.
const SOCK_OK: [&str; 6] = ["UNIX", "UNIX-STREAM", "TCP", "UDP", "TCPv6", "UDPv6"];
/// Anonymous descriptors criu dumps and restores; any other kind refuses.
const ANON_OK: [&str; 5] = [
    "anon_inode:[eventfd]",
    "anon_inode:[eventpoll]",
    "anon_inode:[timerfd]",
    "anon_inode:[signalfd]",
    "anon_inode:inotify",
];

fn read(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

fn link(p: &Path) -> Option<String> {
    Some(std::fs::read_link(p).ok()?.to_string_lossy().into_owned())
}

/// The inode in an nsfs link (`mnt:[4026531841]`), if it is one.
fn ns_ino(l: &str) -> Option<u64> {
    let (kind, rest) = l.split_once(":[")?;
    if !NS.contains(&kind) {
        return None;
    }
    rest.strip_suffix(']')?.parse().ok()
}

/// One `key:\tvalue` field of an fdinfo or status file.
fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
        .map(str::trim)
}

/// The ABSENT_FS filesystem with statfs magic `m`, if it is one.
fn absent_magic(m: i64) -> Option<&'static str> {
    Some(match m {
        0x0027_e0eb => "cgroup",
        0x6367_7270 => "cgroup2",
        0xcafe_4a11 => "bpf",
        0x7472_6163 => "tracefs",
        0x6462_6720 => "debugfs",
        0x7363_6673 => "securityfs",
        0x6265_6570 => "configfs",
        0xde5e_81e4 => "efivarfs",
        _ => return None,
    })
}

fn unreadable(what: String) -> Refusal {
    Refusal::Unreadable { what }
}

/// Every namespace link under `d`, all of them read.
fn ns_of(d: &Path) -> Result<[String; 8], Refusal> {
    let mut out: [String; 8] = Default::default();
    for (i, n) in NS.iter().enumerate() {
        let p = d.join("ns").join(n);
        out[i] = link(&p).ok_or_else(|| unreadable(format!("namespace {n} of {}", d.display())))?;
    }
    Ok(out)
}

/// Fields 4 (ppid) and 22 (start time, in ticks) of a stat file.
fn stat_fields(d: &Path) -> Option<(u32, u64)> {
    let stat = read(&d.join("stat"))?;
    let rest: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
    Some((rest.get(1)?.parse().ok()?, rest.get(19)?.parse().ok()?))
}

/// A process's session and controlling terminal (0 for none), from
/// its `stat`.
fn ctty(d: &Path) -> Option<(u32, u32)> {
    let stat = read(&d.join("stat"))?;
    let rest: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
    Some((rest.get(3)?.parse().ok()?, rest.get(4)?.parse().ok()?))
}

/// A `tty_nr` as a name: `pts/<n>` for a pty, else its device number.
fn tty_name(nr: u32) -> String {
    let major = (nr >> 8) & 0xfff;
    let minor = (nr & 0xff) | ((nr >> 12) & 0xfff00);
    if (136..=143).contains(&major) {
        format!("pts/{}", (major - 136) * 256 + minor)
    } else {
        format!("tty {major}:{minor}")
    }
}

/// The tgids in `dir`'s `cgroup.procs` and every cgroup below it.
fn cgroup_members(dir: &Path, out: &mut BTreeSet<u32>) -> Result<(), Refusal> {
    let procs = read(&dir.join("cgroup.procs"))
        .ok_or_else(|| unreadable(format!("{}/cgroup.procs", dir.display())))?;
    for l in procs.lines() {
        out.insert(
            l.trim()
                .parse()
                .map_err(|_| unreadable(format!("{}/cgroup.procs", dir.display())))?,
        );
    }
    let entries =
        std::fs::read_dir(dir).map_err(|e| unreadable(format!("{}: {e}", dir.display())))?;
    for e in entries {
        let e = e.map_err(|e| unreadable(format!("{}: {e}", dir.display())))?;
        let kind = e
            .file_type()
            .map_err(|err| unreadable(format!("{}: {err}", e.path().display())))?;
        if kind.is_dir() {
            cgroup_members(&e.path(), out)?;
        }
    }
    Ok(())
}

/// `qualify` against a given host. Anything it can't read refuses.
pub fn qualify_in(
    proc_root: &Path,
    job: &Job,
    scope_frozen: bool,
    env: &Env,
) -> Result<Tree, Refusal> {
    if !scope_frozen {
        return Err(Refusal::NotFrozen);
    }
    let mut procs: BTreeMap<u32, Proc> = BTreeMap::new();
    for p in std::iter::once(&job.root).chain(&job.procs) {
        if p.tgid < 100 {
            return Err(Refusal::LowPid { tgid: p.tgid });
        }
        if procs.insert(p.tgid, *p).is_some_and(|q| q != *p) {
            return Err(Refusal::Recycled { tgid: p.tgid });
        }
    }

    // Pin each process: one descriptor on its /proc directory, its start
    // time checked through it, and everything after read through it. A
    // tgid reused after this reads as gone, never as someone else.
    // The suspend offset is read now; if the host suspends between the
    // freeze and here, start times stop matching and the check refuses.
    let tick = 1_000_000_000 / env.hz.max(1);
    let start_matches =
        |p: &Proc, ticks: u64| p.start_time_ns.saturating_add(env.offset_ns) / tick == ticks;
    let mut pins: BTreeMap<u32, (std::fs::File, PathBuf)> = BTreeMap::new();
    let mut parent = BTreeMap::new();
    for (&t, p) in &procs {
        let gone = Refusal::Gone { tgid: t };
        let f = std::fs::File::open(proc_root.join(t.to_string())).map_err(|_| gone.clone())?;
        let base = PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()));
        let (ppid, ticks) = stat_fields(&base).ok_or(gone.clone())?;
        if !start_matches(p, ticks) {
            return Err(Refusal::Recycled { tgid: t });
        }
        let cg = read(&base.join("cgroup")).ok_or(gone)?;
        let in_scope = cg.lines().any(|l| {
            l.strip_prefix("0::")
                .and_then(|path| path.rsplit('/').next())
                .is_some_and(|leaf| leaf == job.scope)
        });
        if !in_scope {
            return Err(Refusal::OutsideScope { tgid: t });
        }
        parent.insert(t, ppid);
        pins.insert(t, (f, base));
    }
    let base = |t: u32| pins[&t].1.clone();
    let root = job.root.tgid;
    for &t in procs.keys() {
        let (mut at, mut steps) = (t, 0);
        while at != root {
            match parent.get(&at) {
                Some(&up) if steps < procs.len() => (at, steps) = (up, steps + 1),
                _ => return Err(Refusal::NotOneRoot),
            }
        }
    }
    if parent.get(&root).is_some_and(|pp| procs.contains_key(pp)) {
        return Err(Refusal::NotOneRoot);
    }
    // A controlling terminal is restored by its session's leader. One led
    // from outside the tree (a payload started from a shell without
    // setsid) would fail criu's restore, after the whole dump.
    for &t in procs.keys() {
        let (sid, tty) = ctty(&base(t)).ok_or(Refusal::Gone { tgid: t })?;
        if tty != 0 && !procs.contains_key(&sid) {
            return Err(Refusal::ForeignTty {
                tgid: t,
                tty: tty_name(tty),
                sid,
            });
        }
    }

    // Every process in the scope, and below it, is one the job names.
    let cg = read(&base(root).join("cgroup")).ok_or(Refusal::Gone { tgid: root })?;
    let cg_path = cg
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or(Refusal::OutsideScope { tgid: root })?;
    let mut members = BTreeSet::new();
    cgroup_members(
        &env.cgroup_root.join(cg_path.trim_start_matches('/')),
        &mut members,
    )?;
    if let Some(&t) = members.iter().find(|t| !procs.contains_key(t)) {
        return Err(Refusal::Unlisted { tgid: t });
    }

    // Namespaces and the root filesystem, against the host's (pid 1).
    let host = proc_root.join("1");
    let host_ns = ns_of(&host)?;
    let mut tree_ns: Option<[String; 8]> = None;
    for &t in procs.keys() {
        let ns = ns_of(&base(t))?;
        if ns[NS_PID] != host_ns[NS_PID] || ns[NS_USER] != host_ns[NS_USER] {
            return Err(Refusal::Container { tgid: t });
        }
        if *tree_ns.get_or_insert_with(|| ns.clone()) != ns {
            return Err(Refusal::MixedNamespaces);
        }
    }
    let tree_ns = tree_ns.ok_or(Refusal::NotOneRoot)?;
    let gone = Refusal::Gone { tgid: root };
    let mut mounts = read(&base(root).join("mountinfo"))
        .and_then(|s| crate::mounts::parse(&s).ok())
        .ok_or(gone.clone())?;
    let host_mounts = read(&host.join("mountinfo"))
        .and_then(|s| crate::mounts::parse(&s).ok())
        .ok_or(unreadable("the host's mount table".into()))?;
    let slash =
        |m: &[Mount]| crate::mounts::mount_of(m, "/").map(|m| (m.major, m.minor, m.root.clone()));
    if slash(&mounts).is_none() || slash(&mounts) != slash(&host_mounts) {
        return Err(Refusal::Container { tgid: root });
    }
    if tree_ns[NS_MNT] != host_ns[NS_MNT] {
        return Err(Refusal::SandboxedUnit);
    }
    // criu's restorer sets each task's SELinux label before its
    // credentials, and a confined domain may not then setuid back: only
    // unconfined trees are boxed. A context that can't be read refuses.
    // With SELinux off there are no labels, and nothing to check. Every
    // thread: each has its own context, and a bounded type can be set on
    // one alone.
    for &t in procs.keys().filter(|_| env.selinux) {
        let tids: Vec<u32> = std::fs::read_dir(base(t).join("task"))
            .map(|r| {
                r.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        let confined = |domain: String| Err(Refusal::Confined { tgid: t, domain });
        if tids.is_empty() {
            return confined(String::new());
        }
        for tid in tids {
            let at = if tid == t {
                base(t)
            } else {
                base(t).join("task").join(tid.to_string())
            };
            let domain = read(&at.join("attr/current"))
                .and_then(|c| {
                    c.trim_end_matches(['\0', '\n'])
                        .split(':')
                        .nth(2)
                        .map(String::from)
                })
                .unwrap_or_default();
            if !UNCONFINED.contains(&domain.as_str()) {
                return confined(domain);
            }
        }
    }
    // The socket table is this namespace's; a tree in another can't be checked.
    if tree_ns[NS_NET] != env.net_ns {
        return Err(Refusal::ForeignNetNs);
    }
    let mnt_ns = ns_ino(&tree_ns[NS_MNT]).ok_or(gone)?;
    crate::mounts::mark_files(&mut mounts, &base(root).join("root"), |p| {
        (env.stat)(p).map(|st| st.mode & S_IFMT == S_IFDIR)
    });

    // What each process, and each of its threads, holds.
    let ids: BTreeSet<u32> = mounts.iter().map(|m| m.id).collect();
    let devs: BTreeSet<u64> = mounts
        .iter()
        .map(|m| libc::makedev(m.major, m.minor))
        .collect();
    let absent = |id: u32| {
        mounts
            .iter()
            .find(|m| m.id == id && crate::mounts::ABSENT_FS.contains(&m.fstype.as_str()))
            .map(|m| m.fstype.clone())
    };
    let mut used = BTreeSet::new();
    let mut external: Vec<ExternalEnd> = Vec::new();
    let mut sockets = BTreeSet::new();
    let mut pipes: BTreeMap<u64, BTreeSet<u32>> = BTreeMap::new();
    // Unix sockets that aren't streams (datagram or seqpacket), by owner.
    let mut datagram: BTreeMap<u64, u32> = BTreeMap::new();
    let mut rss_pages = 0u64;
    for &t in procs.keys() {
        let d = base(t);
        let gone = Refusal::Gone { tgid: t };
        // criu restores an open memfd, but not one that is only the
        // executable: restore would fail late, with the tree dumped.
        if link(&d.join("exe"))
            .ok_or(gone.clone())?
            .starts_with("/memfd:")
        {
            return Err(Refusal::MemfdExe { tgid: t });
        }
        let statm = read(&d.join("statm")).ok_or(gone.clone())?;
        rss_pages += statm
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(gone.clone())?;

        // A device, by its stat: the pty is an end, anything else must be
        // in the box's set.
        let device = |st: &FileStat, external: &mut Vec<ExternalEnd>| -> Result<bool, Refusal> {
            if !matches!(st.mode & S_IFMT, S_IFCHR | S_IFBLK) {
                return Ok(false);
            }
            let (major, minor) = (libc::major(st.rdev), libc::minor(st.rdev));
            if st.mode & S_IFMT == S_IFCHR && (136..=143).contains(&major) {
                let (Ok(rdev), Ok(dev)) = (u32::try_from(st.rdev), u32::try_from(st.dev)) else {
                    return Err(Refusal::Device {
                        tgid: t,
                        major,
                        minor,
                    });
                };
                push(external, ExternalEnd::Tty { rdev, dev });
                return Ok(true);
            }
            let mode = u16::try_from(st.mode).ok();
            if !aegis_common::box_may_open(mode, Some(aegis_common::hold_dev(major, minor))) {
                return Err(Refusal::Device {
                    tgid: t,
                    major,
                    minor,
                });
            }
            Ok(false)
        };
        // Mappings are the process's, shared by its threads.
        for l in read(&d.join("maps")).ok_or(gone.clone())?.lines() {
            let f: Vec<&str> = l.splitn(6, ' ').collect();
            let range = f.first().copied().unwrap_or_default();
            let inode = f
                .get(4)
                .and_then(|i| i.parse::<u64>().ok())
                .ok_or(gone.clone())?;
            let path = f.get(5).map_or("", |p| p.trim_start());
            if !path.starts_with('/') {
                // [heap], [stack], [vdso] and plain anonymous memory have
                // no inode; any other named mapping is a kernel object.
                if inode == 0 {
                    continue;
                }
                return Err(Refusal::UnsupportedMapping {
                    tgid: t,
                    kind: path.to_string(),
                });
            }
            if path.starts_with("/SYSV") {
                return Err(Refusal::SysvShm { tgid: t });
            }
            // map_files names a range without padding; maps pads to 8.
            let name = range
                .split_once('-')
                .and_then(|(a, b)| {
                    Some((
                        u64::from_str_radix(a, 16).ok()?,
                        u64::from_str_radix(b, 16).ok()?,
                    ))
                })
                .map(|(a, b)| format!("{a:x}-{b:x}"))
                .ok_or(gone.clone())?;
            let st = (env.stat)(&d.join("map_files").join(&name))
                .ok_or_else(|| unreadable(format!("mapping {name} of process {t}")))?;
            device(&st, &mut external)?;
            let memfd = path.starts_with("/memfd:")
                && path.ends_with(" (deleted)")
                && !devs.contains(&st.dev);
            if memfd {
                continue;
            }
            // The mount by the file's device, which the name can't fake:
            // the one the path names if its device agrees, else every
            // mount of that device.
            let on_dev: Vec<&Mount> = mounts
                .iter()
                .filter(|m| libc::makedev(m.major, m.minor) == st.dev)
                .collect();
            if on_dev.is_empty() {
                return Err(Refusal::HiddenMount { tgid: t });
            }
            let named =
                crate::mounts::mount_of(&mounts, path.strip_suffix(" (deleted)").unwrap_or(path))
                    .filter(|m| on_dev.iter().any(|d| d.id == m.id));
            for m in named.map_or(on_dev, |m| vec![m]) {
                if let Some(fstype) = absent(m.id) {
                    return Err(Refusal::AbsentFs { tgid: t, fstype });
                }
                used.insert(m.id);
            }
        }

        // A path on the tree's mounts: used, unless the box won't have it.
        let on_path = |path: &str, used: &mut BTreeSet<u32>| -> Result<(), Refusal> {
            let path = path.strip_suffix(" (deleted)").unwrap_or(path);
            if let Some(m) = crate::mounts::mount_of(&mounts, path) {
                if let Some(fstype) = absent(m.id) {
                    return Err(Refusal::AbsentFs { tgid: t, fstype });
                }
                used.insert(m.id);
            }
            Ok(())
        };
        let tids: Vec<u32> = std::fs::read_dir(d.join("task"))
            .map_err(|_| gone.clone())?
            .map(|e| e.ok()?.file_name().to_str()?.parse().ok())
            .collect::<Option<_>>()
            .ok_or_else(|| unreadable(format!("the threads of process {t}")))?;
        if tids.is_empty() {
            return Err(gone);
        }
        for tid in tids {
            let td = if tid == t {
                d.clone()
            } else {
                d.join("task").join(tid.to_string())
            };
            if ns_of(&td)? != tree_ns {
                return Err(Refusal::MixedNamespaces);
            }
            // unshare(CLONE_FS) gives a thread its own cwd and root.
            if link(&td.join("root")).ok_or(Refusal::Gone { tgid: t })? != "/" {
                return Err(Refusal::Container { tgid: t });
            }
            for l in ["cwd", "root"] {
                on_path(
                    &link(&td.join(l)).ok_or(Refusal::Gone { tgid: t })?,
                    &mut used,
                )?;
            }
            let status = read(&td.join("status")).ok_or(Refusal::Gone { tgid: t })?;
            if field(&status, "TracerPid").is_none_or(|v| v != "0") {
                return Err(Refusal::Traced { tgid: t });
            }
            // Descriptors, in number order. Frozen, so a read that fails
            // is no race: it refuses.
            let mut fds: Vec<u32> = std::fs::read_dir(td.join("fd"))
                .map_err(|_| unreadable(format!("the descriptors of process {t}")))?
                .map(|e| e.ok()?.file_name().to_str()?.parse().ok())
                .collect::<Option<_>>()
                .ok_or_else(|| unreadable(format!("the descriptors of process {t}")))?;
            fds.sort_unstable();
            for n in fds {
                let what = || unreadable(format!("descriptor {n} of process {t}"));
                let fd = td.join("fd").join(n.to_string());
                let target = link(&fd).ok_or_else(what)?;
                let info = read(&td.join("fdinfo").join(n.to_string())).ok_or_else(what)?;
                let num = |k: &str| field(&info, k).and_then(|v| v.parse::<u64>().ok());
                let inode = |pfx: &str| {
                    target
                        .strip_prefix(pfx)?
                        .strip_suffix(']')?
                        .parse::<u64>()
                        .ok()
                };
                if target == "anon_inode:[io_uring]" {
                    return Err(Refusal::IoUring { tgid: t });
                }
                if ns_ino(&target).is_some() {
                    return Err(Refusal::NamespaceFd { tgid: t });
                }
                if let Some(ino) = inode("socket:[") {
                    let proto = (env.sock_proto)(&fd).ok_or_else(what)?;
                    if !SOCK_OK.contains(&proto.as_str()) {
                        return Err(Refusal::UnsupportedFd {
                            tgid: t,
                            kind: proto,
                        });
                    }
                    if proto.starts_with("UNIX") {
                        if !env.unix_peers.contains_key(&ino) {
                            return Err(Refusal::UnknownSocket { tgid: t });
                        }
                        sockets.insert(ino);
                        if proto != "UNIX-STREAM" {
                            datagram.insert(ino, t);
                        }
                        push(&mut external, ExternalEnd::Unix { ino });
                    }
                    continue;
                }
                if let Some(ino) = inode("pipe:[") {
                    let flags = field(&info, "flags")
                        .and_then(|v| u32::from_str_radix(v, 8).ok())
                        .ok_or_else(what)?;
                    pipes.entry(ino).or_default().insert(flags & 3);
                    push(&mut external, ExternalEnd::Pipe { ino, write: false });
                    continue;
                }
                if ANON_OK.contains(&target.as_str()) {
                    continue;
                }
                if !target.starts_with('/') {
                    return Err(Refusal::UnsupportedFd {
                        tgid: t,
                        kind: target,
                    });
                }
                let mnt_id = num("mnt_id")
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(what)?;
                let mounted = ids.contains(&mnt_id);
                if mounted {
                    if let Some(fstype) = absent(mnt_id) {
                        return Err(Refusal::AbsentFs { tgid: t, fstype });
                    }
                    used.insert(mnt_id);
                }
                let st = (env.stat)(&fd).ok_or_else(what)?;
                if device(&st, &mut external)? {
                    continue;
                }
                // A memfd lives on a hidden mount: deleted, and on no mount
                // the tree has. criu dumps its contents.
                let memfd =
                    target.starts_with("/memfd:") && target.ends_with(" (deleted)") && !mounted;
                if !mounted && !memfd {
                    let magic = (env.statfs)(&fd).ok_or_else(what)?;
                    if let Some(fstype) = absent_magic(magic) {
                        return Err(Refusal::AbsentFs {
                            tgid: t,
                            fstype: fstype.into(),
                        });
                    }
                    let ino = num("ino").ok_or_else(what)?;
                    push(&mut external, ExternalEnd::File { mnt_id, ino });
                }
            }
        }
    }
    // Nothing above may have been read from a process that went away.
    for (&t, p) in &procs {
        let (_, ticks) = stat_fields(&base(t)).ok_or(Refusal::Gone { tgid: t })?;
        if !start_matches(p, ticks) {
            return Err(Refusal::Recycled { tgid: t });
        }
    }
    // A pipe is external when the tree holds only one end of it; a unix
    // socket, when its peer is a socket no member holds.
    external.retain(|e| match e {
        ExternalEnd::Pipe { ino, .. } => pipes
            .get(ino)
            .is_some_and(|m| m.len() == 1 && !m.contains(&2)),
        ExternalEnd::Unix { ino } => env
            .unix_peers
            .get(ino)
            .is_some_and(|peer| *peer != 0 && !sockets.contains(peer)),
        _ => true,
    });
    // The stand-in for an external unix socket is a stream; one of another
    // type would change under the tree.
    for e in &external {
        if let ExternalEnd::Unix { ino } = e {
            if let Some(&tgid) = datagram.get(ino) {
                return Err(Refusal::UnsupportedFd {
                    tgid,
                    kind: "unix datagram or seqpacket socket to a peer outside the tree".into(),
                });
            }
        }
    }
    // Its direction: restore hands the tree the same end of a new pipe.
    for e in &mut external {
        if let ExternalEnd::Pipe { ino, write } = e {
            *write = pipes.get(ino).is_some_and(|m| m.contains(&1));
        }
    }
    Ok(Tree {
        root: job.root,
        procs: procs.into_values().collect(),
        rss_bytes: rss_pages.saturating_mul(env.page_size),
        mnt_ns,
        used_mounts: used,
        external,
        mounts,
    })
}

/// The SELinux domains criu can restore a tree into.
const UNCONFINED: [&str; 2] = ["unconfined_t", "unconfined_service_t"];

fn push(v: &mut Vec<ExternalEnd>, e: ExternalEnd) {
    if !v.contains(&e) {
        v.push(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    const ROOT: u32 = 371833;
    const TREE: [u32; 6] = [371833, 371835, 371836, 371837, 371838, 371839];

    /// A copy of the captured shell tree that a test may change.
    struct Fx(PathBuf);

    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let (src, dst) = (e.path(), to.join(e.file_name()));
            let t = e.file_type().unwrap();
            // cwd and root are kept as text naming their target, so no
            // link in the repo leads a tree walk into a real directory.
            let as_link = matches!(e.file_name().to_str(), Some("cwd" | "root"));
            if t.is_symlink() {
                symlink(std::fs::read_link(&src).unwrap(), &dst).unwrap();
            } else if as_link && t.is_file() {
                let target = std::fs::read_to_string(&src).unwrap();
                symlink(target.trim_end(), &dst).unwrap();
            } else if t.is_dir() {
                copy(&src, &dst);
            } else {
                std::fs::copy(&src, &dst).unwrap();
            }
        }
    }

    impl Fx {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("aegis-box-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            copy(
                &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/proc/shell"),
                &dir,
            );
            // What /proc has and the capture left out: each process's own
            // task entry (single-threaded) and its map_files links.
            for t in TREE {
                let d = dir.join(t.to_string());
                std::fs::create_dir_all(d.join("task").join(t.to_string())).unwrap();
                std::fs::create_dir_all(d.join("map_files")).unwrap();
                // A root shell's context, as the kernel gives it.
                std::fs::create_dir_all(d.join("attr")).unwrap();
                std::fs::write(
                    d.join("attr/current"),
                    "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023\0",
                )
                .unwrap();
                // Its thread's view, which a copied thread inherits.
                let td = d.join("task").join(t.to_string()).join("attr");
                std::fs::create_dir_all(&td).unwrap();
                std::fs::copy(d.join("attr/current"), td.join("current")).unwrap();
                for l in std::fs::read_to_string(d.join("maps")).unwrap().lines() {
                    let f: Vec<&str> = l.splitn(6, ' ').collect();
                    if let Some(path) = f
                        .get(5)
                        .map(|p| p.trim_start())
                        .filter(|p| p.starts_with('/'))
                    {
                        let _ = symlink(path, d.join("map_files").join(f[0]));
                    }
                }
            }
            // The capture ran under an interactive shell (session 371832);
            // as a setsid tree, the root leads its own session.
            for t in TREE {
                let p = dir.join(t.to_string()).join("stat");
                let st = std::fs::read_to_string(&p).unwrap();
                let st = st.replacen(
                    " 371832 371832 34816 371832 ",
                    " 371833 371833 34816 371833 ",
                    1,
                );
                std::fs::write(&p, st).unwrap();
            }
            Fx(dir)
        }

        fn p(&self, rel: &str) -> PathBuf {
            self.0.join(rel)
        }

        fn write(&self, rel: &str, s: &str) {
            std::fs::write(self.p(rel), s).unwrap();
        }

        fn edit(&self, rel: &str, from: &str, to: &str) {
            let s = std::fs::read_to_string(self.p(rel)).unwrap();
            assert!(s.contains(from), "{rel}: no {from:?}");
            self.write(rel, &s.replacen(from, to, 1));
        }

        fn link(&self, rel: &str, target: &str) {
            let _ = std::fs::remove_file(self.p(rel));
            symlink(target, self.p(rel)).unwrap();
        }

        /// A new descriptor on `p`: `target` with this fdinfo.
        fn fd(&self, p: u32, n: u32, target: &str, flags: &str, mnt_id: u32, ino: u64) {
            self.link(&format!("{p}/fd/{n}"), target);
            self.write(
                &format!("{p}/fdinfo/{n}"),
                &format!("pos:\t0\nflags:\t{flags}\nmnt_id:\t{mnt_id}\nino:\t{ino}\n"),
            );
        }

        /// A new shared mapping of `path` in `p`, whose file is on `dev`.
        fn map(&self, p: u32, path: &str, dev: u64) {
            let maps = std::fs::read_to_string(self.p(&format!("{p}/maps"))).unwrap();
            let range = "ffff9c000000-ffff9c010000";
            self.write(
                &format!("{p}/maps"),
                &format!("{maps}{range} rw-s 00000000 00:00 77                         {path}\n"),
            );
            self.link(&format!("{p}/map_files/{range}"), path);
            let mut st = std::fs::read_to_string(self.p("fd_stat")).unwrap();
            st.push_str(&format!("{path} 81a4 0:0 {dev:x}\n"));
            self.write("fd_stat", &st);
        }

        /// The test host: 100 Hz, no suspend, 4 KiB pages, stat from
        /// `fd_stat` (link target, mode, major:minor, dev; all hex).
        fn env(&self) -> Env {
            let table: BTreeMap<String, FileStat> = std::fs::read_to_string(self.p("fd_stat"))
                .unwrap()
                .lines()
                .map(|l| {
                    // The target may hold spaces: the last three fields are fixed.
                    let mut f: Vec<&str> = l.rsplitn(4, ' ').collect();
                    f.reverse();
                    let hex = |s: &str| u64::from_str_radix(s, 16).unwrap();
                    let (ma, mi) = f[2].split_once(':').unwrap();
                    let rdev = libc::makedev(hex(ma) as u32, hex(mi) as u32);
                    let st = FileStat {
                        mode: hex(f[1]) as u32,
                        rdev,
                        dev: hex(f[3]),
                    };
                    (f[0].to_string(), st)
                })
                .collect();
            let peers = std::fs::read_to_string(self.p("unix_peers"))
                .unwrap()
                .lines()
                .map(|l| {
                    let (a, b) = l.split_once(' ').unwrap();
                    (a.parse().unwrap(), b.parse().unwrap())
                })
                .collect();
            let opt = |f: &str| std::fs::read_to_string(self.p(f)).unwrap_or_default();
            let files: BTreeSet<String> = opt("file_mounts").lines().map(String::from).collect();
            let magics: BTreeMap<String, i64> = opt("fd_statfs")
                .lines()
                .map(|l| {
                    let (t, m) = l.rsplit_once(' ').unwrap();
                    (t.to_string(), i64::from_str_radix(m, 16).unwrap())
                })
                .collect();
            let protos: BTreeMap<String, String> = std::fs::read_to_string(self.p("sock_proto"))
                .unwrap()
                .lines()
                .map(|l| {
                    let (a, b) = l.split_once(' ').unwrap();
                    (a.to_string(), b.to_string())
                })
                .collect();
            Env {
                selinux: !self.p("no_selinux").exists(),
                hz: 100,
                offset_ns: 0,
                page_size: 4096,
                stat: Box::new(move |p| {
                    let s = p.to_str()?;
                    // A mount point under the process's root: a directory,
                    // unless `file_mounts` says it is a file. The test host's
                    // own files are never looked at.
                    if let Some((_, mp)) = s.split_once("/root/") {
                        let file = files.contains(&format!("/{mp}"));
                        let mode = if file { 0o100644 } else { 0o040755 };
                        return Some(FileStat {
                            mode,
                            rdev: 0,
                            dev: 0xfc03,
                        });
                    }
                    let t = std::fs::read_link(p).ok()?;
                    Some(table.get(t.to_str()?).copied().unwrap_or(FileStat {
                        mode: 0o100644,
                        rdev: 0,
                        dev: 0xfc03,
                    }))
                }),
                statfs: Box::new(move |p| {
                    let t = std::fs::read_link(p).ok()?;
                    magics.get(t.to_str()?).copied().or(Some(0x5846_5342))
                }),
                unix_peers: peers,
                net_ns: "net:[4026531840]".into(),
                cgroup_root: self.p("cgroup"),
                sock_proto: Box::new(move |p| {
                    let t = std::fs::read_link(p).ok()?;
                    let ino = t.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?;
                    protos.get(ino).cloned()
                }),
            }
        }

        fn job(&self) -> Job {
            let start = |tgid: u32| {
                let s = std::fs::read_to_string(self.p(&format!("{tgid}/stat"))).unwrap();
                let ticks: u64 = s[s.rfind(')').unwrap() + 2..]
                    .split(' ')
                    .nth(19)
                    .unwrap()
                    .parse()
                    .unwrap();
                Proc {
                    tgid,
                    start_time_ns: ticks * 10_000_000,
                }
            };
            Job {
                op: aegis_proto::boxed::JobOp::Migrate,
                incident: "AEG-20261203-101500-0123456789abcdef".into(),
                root: start(ROOT),
                procs: TREE.iter().map(|&t| start(t)).collect(),
                scope: "fixture-q.scope".into(),
                network: "drop".into(),
                addr: None,
                tcp_port: 2580,
                dns_port: 2553,
                overlay_mb: 512,
                memory_high_mb: 384,
                max_tasks: 256,
                keep_images: false,
                baseline_unix_ns: 0,
            }
        }

        fn check(&self) -> Result<Tree, Refusal> {
            qualify_in(&self.0, &self.job(), true, &self.env())
        }
    }

    #[test]
    fn the_captured_shell_tree_qualifies() {
        let fx = Fx::new("ok");
        let t = fx.check().unwrap();
        assert_eq!(t.root.tgid, ROOT);
        assert_eq!(t.procs.len(), 6);
        assert_eq!(t.mnt_ns, 4026531841);
        // cwd /root, the script and every binary are on "/" (76); the
        // pty on devpts (40); /dev/null on devtmpfs (38).
        for id in [76, 40, 38] {
            assert!(t.used_mounts.contains(&id), "{:?}", t.used_mounts);
        }
        // The fixture's memfd mapping is on no mount the tree has, and passes.
        assert!(std::fs::read_to_string(fx.p("371835/maps"))
            .unwrap()
            .contains("/memfd:"));
        assert_eq!(t.mounts.len(), 29);
        assert!(t.mounts.iter().all(|m| !m.file));
        fx.write("file_mounts", "/boot\n");
        let t = fx.check().unwrap();
        let boot: Vec<bool> = t
            .mounts
            .iter()
            .filter(|m| m.mount_point == "/boot")
            .map(|m| m.file)
            .collect();
        assert_eq!(boot, [true]);
    }

    #[test]
    fn one_root_or_refused() {
        let fx = Fx::new("forest");
        // 371837 (a subshell) now hangs off the tree's parent, outside it.
        fx.edit("371837/stat", ") S 371833 ", ") S 371832 ");
        assert_eq!(fx.check().unwrap_err(), Refusal::NotOneRoot);
        // A root that isn't the tree's root.
        let fx = Fx::new("forest2");
        let mut job = fx.job();
        job.root = job.procs[1];
        assert_eq!(
            qualify_in(&fx.0, &job, true, &fx.env()).unwrap_err(),
            Refusal::NotOneRoot
        );
    }

    #[test]
    fn a_container_is_refused_by_pid_user_ns_or_foreign_root() {
        let fx = Fx::new("pidns");
        fx.link("371838/ns/pid", "pid:[4026532999]");
        assert_eq!(fx.check().unwrap_err(), Refusal::Container { tgid: 371838 });
        let fx = Fx::new("userns");
        fx.link("371833/ns/user", "user:[4026532998]");
        assert_eq!(fx.check().unwrap_err(), Refusal::Container { tgid: ROOT });
        let fx = Fx::new("chroot");
        fx.link("371836/root", "/srv/jail");
        assert_eq!(fx.check().unwrap_err(), Refusal::Container { tgid: 371836 });
        // podman --pid=host: host PID and user namespaces, its own mount
        // namespace and an overlay at "/". Refused for its root, not as a
        // sandboxed unit.
        let fx = Fx::new("podman");
        let mi = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mountinfo/podman"),
        )
        .unwrap();
        for t in TREE {
            fx.link(&format!("{t}/ns/mnt"), "mnt:[4026532500]");
            fx.write(&format!("{t}/mountinfo"), &mi);
        }
        assert_eq!(fx.check().unwrap_err(), Refusal::Container { tgid: ROOT });
    }

    #[test]
    fn a_sandboxed_unit_is_not_a_container_but_is_refused_in_v040() {
        // A private mount namespace over the host's root: no container,
        // and its PrivateTmp mapping is kept (mounts.rs), but by the
        // spike's reduced scope only host-namespace trees are boxed.
        let fx = Fx::new("sbx");
        let mi = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mountinfo/sandboxed-unit"),
        )
        .unwrap();
        for t in TREE {
            fx.link(&format!("{t}/ns/mnt"), "mnt:[4026532400]");
            fx.write(&format!("{t}/mountinfo"), &mi);
        }
        assert_eq!(fx.check().unwrap_err(), Refusal::SandboxedUnit);
    }

    #[test]
    fn a_confined_member_is_refused_by_its_domain() {
        // criu's restorer sets a task's label before its credentials, and
        // a confined domain may not then setuid: only unconfined trees go.
        let fx = Fx::new("confined");
        fx.write(
            "371837/attr/current",
            "staff_u:staff_r:staff_t:s0-s0:c0.c1023\0",
        );
        let r = fx.check().unwrap_err();
        assert_eq!(
            r,
            Refusal::Confined {
                tgid: 371837,
                domain: "staff_t".into()
            }
        );
        let why = r.to_string();
        assert!(why.contains("staff_t") && why.contains("371837"), "{why}");
        // A service's unconfined domain goes, as a root shell's does.
        let fx = Fx::new("unconfined-service");
        for t in TREE {
            fx.write(
                &format!("{t}/attr/current"),
                "system_u:system_r:unconfined_service_t:s0\n",
            );
        }
        fx.check().unwrap();
        // A context that can't be read, or doesn't parse, refuses.
        let fx = Fx::new("no-context");
        std::fs::remove_file(fx.p("371839/attr/current")).unwrap();
        assert!(matches!(
            fx.check().unwrap_err(),
            Refusal::Confined { tgid: 371839, .. }
        ));
        // A thread in a confined type, its leader unconfined.
        let fx = Fx::new("confined-thread");
        let th = fx.p("371837/task/371900");
        std::fs::create_dir_all(th.join("attr")).unwrap();
        fx.write(
            "371837/task/371900/attr/current",
            "staff_u:staff_r:staff_t:s0\0",
        );
        assert_eq!(
            fx.check().unwrap_err(),
            Refusal::Confined {
                tgid: 371837,
                domain: "staff_t".into()
            }
        );
        let fx = Fx::new("bad-context");
        fx.write("371833/attr/current", "kernel\0");
        assert!(matches!(
            fx.check().unwrap_err(),
            Refusal::Confined { tgid: 371833, .. }
        ));
        // With SELinux off (no selinuxfs) there's no label to restore:
        // a member with no context boxes.
        let fx = Fx::new("selinux-off");
        std::fs::remove_file(fx.p("371839/attr/current")).unwrap();
        fx.write("no_selinux", "");
        fx.check().unwrap();
    }

    #[test]
    fn mixed_namespaces_are_refused() {
        let fx = Fx::new("mixed");
        fx.link("371839/ns/net", "net:[4026532777]");
        assert_eq!(fx.check().unwrap_err(), Refusal::MixedNamespaces);
    }

    #[test]
    fn a_traced_process_is_refused() {
        let fx = Fx::new("traced");
        fx.edit("371836/status", "TracerPid:\t0", "TracerPid:\t5150");
        assert_eq!(fx.check().unwrap_err(), Refusal::Traced { tgid: 371836 });
    }

    #[test]
    fn a_controlling_terminal_of_a_session_led_outside_the_tree_is_refused() {
        // As captured: run from an interactive shell, its session's leader.
        let fx = Fx::new("ctty");
        fx.edit("371838/stat", " 371833 34816 ", " 371832 34816 ");
        let e = fx.check().unwrap_err();
        assert_eq!(
            e,
            Refusal::ForeignTty {
                tgid: 371838,
                tty: "pts/0".into(),
                sid: 371832
            }
        );
        assert!(e.to_string().contains("371838") && e.to_string().contains("pts/0"));
        // Outside the tree's session with no terminal: criu's --shell-job
        // gives it the restorer's session.
        let fx = Fx::new("no-ctty");
        fx.edit("371838/stat", " 371833 34816 ", " 371832 0 ");
        assert!(fx.check().is_ok());
        assert_eq!(tty_name(34816), "pts/0");
        assert_eq!(tty_name((137 << 8) | 4 | (1 << 20)), "pts/516");
        assert_eq!(tty_name((4 << 8) | 1), "tty 4:1");
    }

    #[test]
    fn io_uring_sysv_shm_cgroupfs_and_ns_fds_are_refused() {
        let fx = Fx::new("uring");
        fx.fd(371838, 7, "anon_inode:[io_uring]", "02", 15, 1);
        assert_eq!(fx.check().unwrap_err(), Refusal::IoUring { tgid: 371838 });

        let fx = Fx::new("shm");
        let maps = std::fs::read_to_string(fx.p("371835/maps")).unwrap();
        fx.write(
            "371835/maps",
            &format!("{maps}ffff9c000000-ffff9c010000 rw-s 00000000 00:01 32769                      /SYSV00000000 (deleted)\n"),
        );
        assert_eq!(fx.check().unwrap_err(), Refusal::SysvShm { tgid: 371835 });

        let fx = Fx::new("cgfs");
        fx.fd(
            371833,
            9,
            "/sys/fs/cgroup/system.slice/cgroup.procs",
            "0100000",
            43,
            77,
        );
        assert_eq!(
            fx.check().unwrap_err(),
            Refusal::AbsentFs {
                tgid: ROOT,
                fstype: "cgroup2".into()
            }
        );
        let fx = Fx::new("cgcwd");
        fx.link("371839/cwd", "/sys/fs/cgroup/system.slice");
        assert_eq!(
            fx.check().unwrap_err(),
            Refusal::AbsentFs {
                tgid: 371839,
                fstype: "cgroup2".into()
            }
        );

        let fx = Fx::new("nsfd");
        fx.fd(371837, 5, "net:[4026531840]", "0100000", 4, 4026531840);
        assert_eq!(
            fx.check().unwrap_err(),
            Refusal::NamespaceFd { tgid: 371837 }
        );
    }

    #[test]
    fn a_device_outside_the_box_set_is_refused() {
        let fx = Fx::new("dev");
        let mut s = std::fs::read_to_string(fx.p("fd_stat")).unwrap();
        s.push_str("/dev/mem 2180 1:1 6\n/dev/vda 6180 fc:0 6\n");
        fx.write("fd_stat", &s);
        fx.fd(371836, 4, "/dev/mem", "02", 38, 9);
        assert_eq!(
            fx.check().unwrap_err(),
            Refusal::Device {
                tgid: 371836,
                major: 1,
                minor: 1
            }
        );
        fx.fd(371836, 4, "/dev/vda", "02", 38, 10);
        assert!(matches!(
            fx.check().unwrap_err(),
            Refusal::Device { major: 252, .. }
        ));
        // /dev/null and the pty are in the box's set: the fixture passes.
        fx.fd(371836, 4, "/dev/null", "02", 38, 6);
        assert!(fx.check().is_ok());
    }

    #[test]
    fn check_refuses_a_recycled_tgid() {
        let fx = Fx::new("recycled");
        let mut job = fx.job();
        job.procs[2].start_time_ns += 10_000_000; // one tick at 100 Hz
        let e = qualify_in(&fx.0, &job, true, &fx.env()).unwrap_err();
        assert_eq!(e, Refusal::Recycled { tgid: TREE[2] });
        // The same tick, to the nanosecond within it, matches.
        let mut job = fx.job();
        job.procs[2].start_time_ns += 9_999_999;
        assert!(qualify_in(&fx.0, &job, true, &fx.env()).is_ok());
        // Gone altogether.
        let job = fx.job();
        std::fs::remove_dir_all(fx.p("371839")).unwrap();
        let e = qualify_in(&fx.0, &job, true, &fx.env()).unwrap_err();
        assert_eq!(e, Refusal::Gone { tgid: 371839 });
    }

    #[test]
    fn check_refuses_a_low_pid() {
        let fx = Fx::new("low");
        let mut job = fx.job();
        job.procs.push(Proc {
            tgid: 99,
            start_time_ns: 1,
        });
        let e = qualify_in(&fx.0, &job, true, &fx.env()).unwrap_err();
        assert_eq!(e, Refusal::LowPid { tgid: 99 });
    }

    #[test]
    fn check_refuses_a_process_outside_the_scope() {
        let fx = Fx::new("scope");
        fx.write("371838/cgroup", "0::/system.slice/fixture-q.scope.evil\n");
        assert_eq!(
            fx.check().unwrap_err(),
            Refusal::OutsideScope { tgid: 371838 }
        );
        fx.write("371838/cgroup", "0::/system.slice/fixture-q.scope/sub\n");
        assert_eq!(
            fx.check().unwrap_err(),
            Refusal::OutsideScope { tgid: 371838 }
        );
    }

    #[test]
    fn check_refuses_an_unfrozen_scope() {
        let fx = Fx::new("thawed");
        let e = qualify_in(&fx.0, &fx.job(), false, &fx.env()).unwrap_err();
        assert_eq!(e, Refusal::NotFrozen);
    }

    #[test]
    fn external_ends_are_listed_once_each() {
        // The pty on fds 0 and 2 of five processes; the pipe to `cat`
        // (outside) on fd 1 of four; the journald stream on fds 1 and 2
        // of systemd-cat's sleep. The pipe between the two inner sleeps
        // has both ends in the tree and isn't listed.
        let fx = Fx::new("ends");
        let t = fx.check().unwrap();
        assert_eq!(
            t.external,
            [
                ExternalEnd::Tty {
                    rdev: 0x8800,
                    dev: 0x1c
                },
                ExternalEnd::Pipe {
                    ino: 1599814,
                    write: true
                },
                ExternalEnd::Unix { ino: 1599242 },
            ]
        );
        // A file on a mount the tree's namespace doesn't have.
        fx.fd(371836, 3, "/dev/null", "0100001", 1234, 5);
        let t = fx.check().unwrap();
        assert_eq!(t.external.len(), 4);
        assert!(t.external.contains(&ExternalEnd::File {
            mnt_id: 1234,
            ino: 5
        }));
        assert!(!t.used_mounts.contains(&1234));
        // A memfd's hidden mount isn't one.
        fx.fd(371836, 3, "/memfd:x (deleted)", "0100002", 1, 6);
        assert_eq!(fx.check().unwrap().external.len(), 3);
        // A pipe the tree only reads from is the read end of one.
        fx.fd(371836, 9, "pipe:[777]", "0100000", 0, 777);
        assert!(fx.check().unwrap().external.contains(&ExternalEnd::Pipe {
            ino: 777,
            write: false
        }));
    }

    #[test]
    fn rss_is_the_sum_of_resident_pages() {
        let fx = Fx::new("rss");
        let pages: u64 = TREE
            .iter()
            .map(|t| {
                let s = std::fs::read_to_string(fx.p(&format!("{t}/statm"))).unwrap();
                s.split(' ').nth(1).unwrap().parse::<u64>().unwrap()
            })
            .sum();
        assert!(pages > 0);
        assert_eq!(fx.check().unwrap().rss_bytes, pages * 4096);
    }

    #[test]
    fn a_unix_socket_missing_from_the_table_is_refused() {
        let fx = Fx::new("nosock");
        fx.write("unix_peers", "1599816 1599242\n");
        assert_eq!(
            fx.check().unwrap_err(),
            Refusal::UnknownSocket { tgid: 371835 }
        );
        // A socket whose protocol can't be read is refused too.
        let fx = Fx::new("noproto");
        fx.write("sock_proto", "");
        assert!(matches!(
            fx.check().unwrap_err(),
            Refusal::Unreadable { .. }
        ));
        // A TCP socket isn't looked for in the unix table.
        let fx = Fx::new("tcp");
        fx.write("sock_proto", "1599242 TCP\n");
        fx.write("unix_peers", "");
        assert!(fx.check().is_ok());
    }

    #[test]
    fn a_tree_in_another_network_namespace_is_refused() {
        let fx = Fx::new("netns");
        for t in TREE {
            fx.link(&format!("{t}/ns/net"), "net:[4026532601]");
        }
        assert_eq!(fx.check().unwrap_err(), Refusal::ForeignNetNs);
    }

    #[test]
    fn a_memfd_name_is_no_way_past_the_checks() {
        // Not deleted: an ordinary path, on cgroupfs here.
        let fx = Fx::new("memfd1");
        fx.fd(371836, 3, "/memfd:x", "0100002", 43, 6);
        assert!(matches!(
            fx.check().unwrap_err(),
            Refusal::AbsentFs { tgid: 371836, .. }
        ));
        // Deleted, but on a mount the tree has: an ordinary path again.
        fx.fd(371836, 3, "/memfd:x (deleted)", "0100002", 46, 6);
        assert!(matches!(fx.check().unwrap_err(), Refusal::AbsentFs { .. }));
        // A real memfd, but a device all the same.
        let mut st = std::fs::read_to_string(fx.p("fd_stat")).unwrap();
        st.push_str("/memfd:x (deleted) 2180 1:1 6\n");
        fx.write("fd_stat", &st);
        fx.fd(371836, 3, "/memfd:x (deleted)", "0100002", 1, 6);
        assert!(matches!(
            fx.check().unwrap_err(),
            Refusal::Device {
                major: 1,
                minor: 1,
                ..
            }
        ));
        // A real memfd passes and is no external end.
        fx.fd(371836, 3, "/memfd:y (deleted)", "0100002", 1, 7);
        assert_eq!(fx.check().unwrap().external.len(), 3);
    }

    #[test]
    fn a_member_running_from_a_memfd_is_refused() {
        // criu dumps a memfd it finds open, but not one that is only the
        // executable: restore fails late, with "No entry for reg-file-ID".
        let fx = Fx::new("memfd-exe");
        fx.link("371838/exe", "/memfd:aegis-sim (deleted)");
        let r = fx.check().unwrap_err();
        assert_eq!(r, Refusal::MemfdExe { tgid: 371838 });
        let why = r.to_string();
        assert!(why.contains("memfd") && why.contains("371838"), "{why}");
        // Named like one but on disk: still not something criu restores.
        fx.link("371838/exe", "/memfd:aegis-sim");
        assert_eq!(fx.check().unwrap_err(), Refusal::MemfdExe { tgid: 371838 });
        // An executable that can't be read refuses too.
        std::fs::remove_file(fx.p("371838/exe")).unwrap();
        assert_eq!(fx.check().unwrap_err(), Refusal::Gone { tgid: 371838 });
    }

    #[test]
    fn every_thread_is_checked() {
        let thread = |fx: &Fx| {
            copy(&fx.p("371836/task/371836"), &fx.p("371836/task/371900"));
            let t = fx.p("371836/task/371900");
            copy(&fx.p("371836/ns"), &t.join("ns"));
            copy(&fx.p("371836/fd"), &t.join("fd"));
            copy(&fx.p("371836/fdinfo"), &t.join("fdinfo"));
            std::fs::copy(fx.p("371836/status"), t.join("status")).unwrap();
            for l in ["cwd", "root"] {
                symlink(
                    std::fs::read_link(fx.p(&format!("371836/{l}"))).unwrap(),
                    t.join(l),
                )
                .unwrap();
            }
        };
        let fx = Fx::new("thr-ok");
        thread(&fx);
        assert!(fx.check().is_ok());
        let fx = Fx::new("thr-trace");
        thread(&fx);
        fx.edit(
            "371836/task/371900/status",
            "TracerPid:\t0",
            "TracerPid:\t77",
        );
        assert_eq!(fx.check().unwrap_err(), Refusal::Traced { tgid: 371836 });
        let fx = Fx::new("thr-ns");
        thread(&fx);
        fx.link("371836/task/371900/ns/net", "net:[4026532602]");
        assert_eq!(fx.check().unwrap_err(), Refusal::MixedNamespaces);
        let fx = Fx::new("thr-fd");
        thread(&fx);
        // unshare(CLONE_FILES): this thread's table differs from the process's.
        fx.fd(371836, 0, "/dev/null", "0", 38, 1);
        fx.link("371836/task/371900/fd/9", "anon_inode:[io_uring]");
        fx.write(
            "371836/task/371900/fdinfo/9",
            "pos:\t0\nflags:\t02\nmnt_id:\t15\nino:\t1\n",
        );
        assert_eq!(fx.check().unwrap_err(), Refusal::IoUring { tgid: 371836 });
    }

    #[test]
    fn a_scope_member_missing_from_the_job_is_refused() {
        let fx = Fx::new("unlisted");
        let p = "cgroup/system.slice/fixture-q.scope/cgroup.procs";
        let mut s = std::fs::read_to_string(fx.p(p)).unwrap();
        s.push_str("371999\n");
        fx.write(p, &s);
        assert_eq!(fx.check().unwrap_err(), Refusal::Unlisted { tgid: 371999 });
        std::fs::remove_file(fx.p(p)).unwrap();
        assert!(matches!(
            fx.check().unwrap_err(),
            Refusal::Unreadable { .. }
        ));
    }

    #[test]
    fn an_unreadable_fd_or_fdinfo_is_refused() {
        let fx = Fx::new("nofdinfo");
        std::fs::remove_file(fx.p("371838/fdinfo/1")).unwrap();
        assert!(matches!(
            fx.check().unwrap_err(),
            Refusal::Unreadable { .. }
        ));
        let fx = Fx::new("nofdlink");
        std::fs::remove_file(fx.p("371838/fd/2")).unwrap();
        fx.write("371838/fd/2", "not a link");
        assert!(matches!(
            fx.check().unwrap_err(),
            Refusal::Unreadable { .. }
        ));
    }

    #[test]
    fn only_known_anonymous_fds_pass() {
        let fx = Fx::new("anon");
        for ok in [
            "anon_inode:[eventfd]",
            "anon_inode:[eventpoll]",
            "anon_inode:[timerfd]",
            "anon_inode:[signalfd]",
            "anon_inode:inotify",
        ] {
            fx.fd(371836, 5, ok, "02", 15, 1);
            assert!(fx.check().is_ok(), "{ok}");
        }
        for bad in [
            "anon_inode:[pidfd]",
            "anon_inode:bpf-map",
            "anon_inode:[perf_event]",
            "anon_inode:[userfaultfd]",
            "anon_inode:[fanotify]",
            "anon_inode:[vfio-device]",
            "weird:[1]",
        ] {
            fx.fd(371836, 5, bad, "02", 15, 1);
            assert!(
                matches!(
                    fx.check().unwrap_err(),
                    Refusal::UnsupportedFd { tgid: 371836, .. }
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_missing_namespace_link_is_refused_even_if_the_host_lacks_it_too() {
        let fx = Fx::new("nons");
        std::fs::remove_file(fx.p("1/ns/time")).unwrap();
        for t in TREE {
            std::fs::remove_file(fx.p(&format!("{t}/ns/time"))).unwrap();
        }
        assert!(matches!(
            fx.check().unwrap_err(),
            Refusal::Unreadable { .. }
        ));
    }

    #[test]
    fn an_fd_or_mapping_on_an_absent_filesystem_is_refused() {
        for (id, fs) in [
            (46, "bpf"),
            (31, "tracefs"),
            (42, "securityfs"),
            (30, "debugfs"),
            (47, "configfs"),
            (45, "efivarfs"),
        ] {
            let fx = Fx::new(&format!("absent-{fs}"));
            fx.fd(371837, 6, "/sys/x", "0", id, 3);
            assert_eq!(
                fx.check().unwrap_err(),
                Refusal::AbsentFs {
                    tgid: 371837,
                    fstype: fs.into()
                }
            );
        }
        // The same filesystems, mapped rather than open.
        for (dir, dev, fs) in [
            ("/sys/fs/bpf", (0, 33), "bpf"),
            ("/sys/kernel/tracing", (0, 13), "tracefs"),
            ("/sys/kernel/security", (0, 7), "securityfs"),
            ("/sys/kernel/debug", (0, 8), "debugfs"),
            ("/sys/kernel/config", (0, 21), "configfs"),
            ("/sys/firmware/efi/efivars", (0, 32), "efivarfs"),
        ] {
            let fx = Fx::new(&format!("absent-map-{fs}"));
            let path = format!("{dir}/x");
            fx.map(371838, &path, libc::makedev(dev.0, dev.1));
            assert_eq!(
                fx.check().unwrap_err(),
                Refusal::AbsentFs {
                    tgid: 371838,
                    fstype: fs.into()
                }
            );
        }
    }

    #[test]
    fn a_mapped_device_is_refused() {
        let fx = Fx::new("mapdev");
        let mut st = std::fs::read_to_string(fx.p("fd_stat")).unwrap();
        st.push_str("/dev/mem 2180 1:1 6\n");
        fx.write("fd_stat", &st);
        let maps = std::fs::read_to_string(fx.p("371835/maps")).unwrap();
        fx.write("371835/maps", &format!("{maps}ffff9c000000-ffff9c010000 rw-s 00000000 00:06 9                          /dev/mem\n"));
        fx.link("371835/map_files/ffff9c000000-ffff9c010000", "/dev/mem");
        assert_eq!(
            fx.check().unwrap_err(),
            Refusal::Device {
                tgid: 371835,
                major: 1,
                minor: 1
            }
        );
        // A mapping whose file can't be looked at is refused too.
        std::fs::remove_file(fx.p("371835/map_files/ffff9c000000-ffff9c010000")).unwrap();
        assert!(matches!(
            fx.check().unwrap_err(),
            Refusal::Unreadable { .. }
        ));
    }

    #[test]
    fn a_named_mapping_must_be_a_path_or_anonymous() {
        let fx = Fx::new("anonmap");
        let maps = std::fs::read_to_string(fx.p("371836/maps")).unwrap();
        for bad in [
            "ffff9d000000-ffff9d001000 rw-s 00000000 00:0f 4026 anon_inode:[io_uring]",
            "ffff9d000000-ffff9d001000 rw-s 00000000 00:09 1599242 socket:[1599242]",
            "ffff9d000000-ffff9d001000 rw-s 00000000 00:0f 77 ",
        ] {
            fx.write("371836/maps", &format!("{maps}{bad}\n"));
            assert!(
                matches!(
                    fx.check().unwrap_err(),
                    Refusal::UnsupportedMapping { tgid: 371836, .. }
                ),
                "{bad}"
            );
        }
        // [heap], [stack], [vdso] and plain anonymous memory: inode 0.
        assert!(maps.contains("[heap]") && maps.contains("[stack]"));
        fx.write(
            "371836/maps",
            &format!("{maps}ffff9d000000-ffff9d001000 rw-p 00000000 00:00 0 \n"),
        );
        assert!(fx.check().is_ok());
    }

    #[test]
    fn every_thread_has_its_cwd_and_root_checked() {
        let thread = |fx: &Fx| {
            let t = fx.p("371836/task/371900");
            copy(&fx.p("371836/task/371836"), &t);
            copy(&fx.p("371836/ns"), &t.join("ns"));
            copy(&fx.p("371836/fd"), &t.join("fd"));
            copy(&fx.p("371836/fdinfo"), &t.join("fdinfo"));
            std::fs::copy(fx.p("371836/status"), t.join("status")).unwrap();
            symlink("/root", t.join("cwd")).unwrap();
            symlink("/", t.join("root")).unwrap();
        };
        let fx = Fx::new("thr-root");
        thread(&fx);
        assert!(fx.check().is_ok());
        fx.link("371836/task/371900/root", "/srv/jail");
        assert_eq!(fx.check().unwrap_err(), Refusal::Container { tgid: 371836 });
        let fx = Fx::new("thr-cwd");
        thread(&fx);
        fx.link("371836/task/371900/cwd", "/sys/fs/cgroup/x");
        assert!(matches!(
            fx.check().unwrap_err(),
            Refusal::AbsentFs { tgid: 371836, .. }
        ));
    }

    #[test]
    fn only_known_socket_protocols_pass() {
        for ok in ["UNIX-STREAM", "TCP", "UDP", "TCPv6", "UDPv6"] {
            let fx = Fx::new(&format!("proto-{ok}"));
            fx.write("sock_proto", &format!("1599242 {ok}\n"));
            assert!(fx.check().is_ok(), "{ok}");
        }
        for bad in [
            "PACKET", "NETLINK", "AF_VSOCK", "ALG", "PING", "PINGv6", "RAW", "RAWv6", "MPTCP",
            "SCTP", "UDP-Lite", "",
        ] {
            let fx = Fx::new(&format!("proto-x{bad}"));
            fx.write("sock_proto", &format!("1599242 {bad}\n"));
            assert!(
                matches!(
                    fx.check().unwrap_err(),
                    Refusal::UnsupportedFd { tgid: 371835, .. }
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn an_external_unix_socket_that_isnt_a_stream_is_refused() {
        // 1599242 is the journald end; as a datagram socket it can't be
        // stood in for by a stream.
        let fx = Fx::new("dgram");
        fx.write("sock_proto", "1599242 UNIX\n");
        assert!(matches!(
            fx.check().unwrap_err(),
            Refusal::UnsupportedFd { tgid: 371835, ref kind } if kind.contains("datagram")
        ));
    }

    #[test]
    fn a_mapping_off_the_tree_mounts_is_refused() {
        let fx = Fx::new("hidden-map");
        fx.map(371838, "/opt/lib.so", 0x99);
        assert_eq!(
            fx.check().unwrap_err(),
            Refusal::HiddenMount { tgid: 371838 }
        );
        // The same dev as a mount the tree has: fine.
        let fx = Fx::new("seen-map");
        fx.map(371838, "/opt/lib.so", 0xfc03);
        assert!(fx.check().is_ok());
    }

    #[test]
    fn an_fd_off_the_mount_table_is_judged_by_its_filesystem() {
        let fx = Fx::new("offtable");
        fx.fd(371836, 3, "/y", "0", 999, 5);
        fx.write("fd_statfs", "/y 63677270\n");
        assert_eq!(
            fx.check().unwrap_err(),
            Refusal::AbsentFs {
                tgid: 371836,
                fstype: "cgroup2".into()
            }
        );
        fx.write("fd_statfs", "/y cafe4a11\n");
        assert!(matches!(fx.check().unwrap_err(), Refusal::AbsentFs { .. }));
        fx.write("fd_statfs", "");
        let ends = fx.check().unwrap().external;
        assert!(ends.contains(&ExternalEnd::File {
            mnt_id: 999,
            ino: 5
        }));
    }

    #[test]
    fn a_sub_cgroup_of_the_scope_is_searched_too() {
        let fx = Fx::new("subcg");
        let sub = "cgroup/system.slice/fixture-q.scope/payload";
        std::fs::create_dir_all(fx.p(sub)).unwrap();
        fx.write(&format!("{sub}/cgroup.procs"), "");
        assert!(fx.check().is_ok());
        fx.write(&format!("{sub}/cgroup.procs"), "371999\n");
        assert_eq!(fx.check().unwrap_err(), Refusal::Unlisted { tgid: 371999 });
        std::fs::remove_file(fx.p(&format!("{sub}/cgroup.procs"))).unwrap();
        assert!(matches!(
            fx.check().unwrap_err(),
            Refusal::Unreadable { .. }
        ));
    }

    #[test]
    fn a_process_replaced_during_the_check_is_refused_at_the_end() {
        let fx = Fx::new("swap");
        let mut env = fx.env();
        let stat = fx.p("371836/stat");
        let inner = std::mem::replace(&mut env.stat, Box::new(|_| None));
        let swapped = std::cell::Cell::new(false);
        env.stat = Box::new(move |p| {
            // Mid-check, 371836's start time moves on a tick.
            if !swapped.replace(true) {
                let s = std::fs::read_to_string(&stat).unwrap();
                let i = s.rfind(')').unwrap() + 2;
                let mut f: Vec<String> = s[i..].split(' ').map(String::from).collect();
                f[19] = (f[19].parse::<u64>().unwrap() + 1).to_string();
                std::fs::write(&stat, format!("{}{}", &s[..i], f.join(" "))).unwrap();
            }
            inner(p)
        });
        let e = qualify_in(&fx.0, &fx.job(), true, &env).unwrap_err();
        assert_eq!(e, Refusal::Recycled { tgid: 371836 });
    }
}
