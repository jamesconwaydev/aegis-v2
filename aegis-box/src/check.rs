// SPDX-License-Identifier: MIT OR Apache-2.0
//! The pre-check (design §4.4): whether a quarantined tree can be moved
//! into a box, read from `/proc` before anything is touched. criu stays
//! the final judge; this refuses early, with a reason a person can read,
//! what is known not to work.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use aegis_proto::boxed::{Job, Proc};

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
}

/// A descriptor whose other end is outside the tree: restore hands criu
/// a silent stand-in for each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalEnd {
    /// A pipe the tree only writes to, or only reads from.
    Pipe { ino: u64 },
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
    /// Each unix socket's peer, by inode.
    pub unix_peers: BTreeMap<u64, u64>,
}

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
            stat: Box::new(|p| {
                use std::os::unix::fs::MetadataExt;
                let m = std::fs::metadata(p).ok()?;
                Some(FileStat {
                    mode: m.mode(),
                    rdev: m.rdev(),
                    dev: m.dev(),
                })
            }),
            unix_peers,
        })
    }
}

fn sysconf(name: libc::c_int, default: u64) -> u64 {
    // SAFETY: sysconf takes a constant and only reads a value.
    let v = unsafe { libc::sysconf(name) };
    u64::try_from(v).ok().filter(|&v| v > 0).unwrap_or(default)
}

/// CLOCK_BOOTTIME minus CLOCK_MONOTONIC: time spent suspended, which
/// `/proc`'s start times count and the probe's don't.
fn boottime_offset_ns() -> u64 {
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
const S_IFMT: u32 = 0o170000;
const S_IFCHR: u32 = 0o020000;
const S_IFBLK: u32 = 0o060000;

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

/// `qualify` against a given host.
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
    let dir = |t: u32| proc_root.join(t.to_string());

    // Each is the process aegisd quarantined, in its scope; and they
    // make one tree under the root.
    let tick = 1_000_000_000 / env.hz.max(1);
    let mut parent = BTreeMap::new();
    for (&t, p) in &procs {
        let gone = Refusal::Gone { tgid: t };
        let stat = read(&dir(t).join("stat")).ok_or(gone.clone())?;
        let rest: Vec<&str> = stat
            .rfind(')')
            .map(|i| stat[i + 1..].split_whitespace().collect())
            .ok_or(gone.clone())?;
        let ppid: u32 = rest
            .get(1)
            .and_then(|s| s.parse().ok())
            .ok_or(gone.clone())?;
        let ticks: u64 = rest
            .get(19)
            .and_then(|s| s.parse().ok())
            .ok_or(gone.clone())?;
        if p.start_time_ns.saturating_add(env.offset_ns) / tick != ticks {
            return Err(Refusal::Recycled { tgid: t });
        }
        let cg = read(&dir(t).join("cgroup")).ok_or(gone)?;
        let in_scope = cg.lines().any(|l| {
            l.strip_prefix("0::")
                .and_then(|path| path.rsplit('/').next())
                .is_some_and(|leaf| leaf == job.scope)
        });
        if !in_scope {
            return Err(Refusal::OutsideScope { tgid: t });
        }
        parent.insert(t, ppid);
    }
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

    // Namespaces and the root filesystem, against the host's (pid 1).
    let host = proc_root.join("1");
    let ns_of = |d: &Path| NS.map(|n| link(&d.join("ns").join(n)));
    let host_ns = ns_of(&host);
    let mut tree_ns = None;
    for &t in procs.keys() {
        let ns = ns_of(&dir(t));
        let foreign = |n: &str| {
            let i = NS.iter().position(|x| *x == n).unwrap_or(0);
            ns[i] != host_ns[i]
        };
        if foreign("pid") || foreign("user") || link(&dir(t).join("root")).as_deref() != Some("/") {
            return Err(Refusal::Container { tgid: t });
        }
        if *tree_ns.get_or_insert(ns.clone()) != ns {
            return Err(Refusal::MixedNamespaces);
        }
    }
    let gone = Refusal::Gone { tgid: root };
    let mounts = read(&dir(root).join("mountinfo"))
        .and_then(|s| crate::mounts::parse(&s).ok())
        .ok_or(gone.clone())?;
    let host_mounts = read(&host.join("mountinfo"))
        .and_then(|s| crate::mounts::parse(&s).ok())
        .ok_or(Refusal::Unreadable {
            what: "the host's mount table".into(),
        })?;
    let slash = |m: &[crate::mounts::Mount]| {
        crate::mounts::mount_of(m, "/").map(|m| (m.major, m.minor, m.root.clone()))
    };
    if slash(&mounts).is_none() || slash(&mounts) != slash(&host_mounts) {
        return Err(Refusal::Container { tgid: root });
    }
    let tree_ns = tree_ns.unwrap_or_default();
    let mnt = NS.iter().position(|x| *x == "mnt").unwrap_or(0);
    if tree_ns[mnt] != host_ns[mnt] {
        return Err(Refusal::SandboxedUnit);
    }
    let mnt_ns = tree_ns[mnt].as_deref().and_then(ns_ino).ok_or(gone)?;

    // What each process holds.
    let ids: BTreeSet<u32> = mounts.iter().map(|m| m.id).collect();
    let cgroupfs = |id: u32| {
        mounts
            .iter()
            .any(|m| m.id == id && matches!(m.fstype.as_str(), "cgroup" | "cgroup2"))
    };
    let mut used = BTreeSet::new();
    let mut external: Vec<ExternalEnd> = Vec::new();
    let mut sockets = BTreeSet::new();
    let mut pipes: BTreeMap<u64, BTreeSet<u32>> = BTreeMap::new();
    let mut rss_pages = 0u64;
    for &t in procs.keys() {
        let d = dir(t);
        let gone = Refusal::Gone { tgid: t };
        let status = read(&d.join("status")).ok_or(gone.clone())?;
        if field(&status, "TracerPid").is_none_or(|v| v != "0") {
            return Err(Refusal::Traced { tgid: t });
        }
        let statm = read(&d.join("statm")).ok_or(gone.clone())?;
        rss_pages += statm
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(gone.clone())?;

        // cwd, root and every mapping: by path, on the tree's mounts.
        let mut on_path = |path: &str| -> Result<(), Refusal> {
            let path = path.strip_suffix(" (deleted)").unwrap_or(path);
            if path.starts_with("/SYSV") {
                return Err(Refusal::SysvShm { tgid: t });
            }
            if !path.starts_with('/') || path.starts_with("/memfd:") {
                return Ok(());
            }
            if let Some(m) = crate::mounts::mount_of(&mounts, path) {
                if cgroupfs(m.id) {
                    return Err(Refusal::Cgroupfs { tgid: t });
                }
                used.insert(m.id);
            }
            Ok(())
        };
        for l in ["cwd", "root"] {
            on_path(&link(&d.join(l)).ok_or(gone.clone())?)?;
        }
        for l in read(&d.join("maps")).ok_or(gone.clone())?.lines() {
            if let Some(path) = l.splitn(6, ' ').nth(5) {
                on_path(path.trim_start())?;
            }
        }

        // Descriptors, in number order.
        let mut fds: Vec<u32> = std::fs::read_dir(d.join("fd"))
            .map_err(|_| gone.clone())?
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
            .collect();
        fds.sort_unstable();
        for n in fds {
            let fd = d.join("fd").join(n.to_string());
            // Closed since the listing: nothing to dump.
            let Some(target) = link(&fd) else { continue };
            let info = read(&d.join("fdinfo").join(n.to_string())).unwrap_or_default();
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
                sockets.insert(ino);
                push(&mut external, ExternalEnd::Unix { ino });
                continue;
            }
            if let Some(ino) = inode("pipe:[") {
                let flags = field(&info, "flags").and_then(|v| u32::from_str_radix(v, 8).ok());
                pipes
                    .entry(ino)
                    .or_default()
                    .insert(flags.map_or(2, |f| f & 3));
                push(&mut external, ExternalEnd::Pipe { ino });
                continue;
            }
            if !target.starts_with('/') || target.starts_with("/memfd:") {
                continue;
            }
            let mnt_id = num("mnt_id")
                .and_then(|v| u32::try_from(v).ok())
                .ok_or(gone.clone())?;
            let mounted = ids.contains(&mnt_id);
            if mounted {
                if cgroupfs(mnt_id) {
                    return Err(Refusal::Cgroupfs { tgid: t });
                }
                used.insert(mnt_id);
            }
            let st = (env.stat)(&fd).ok_or(gone.clone())?;
            if matches!(st.mode & S_IFMT, S_IFCHR | S_IFBLK) {
                let (major, minor) = (libc::major(st.rdev), libc::minor(st.rdev));
                if st.mode & S_IFMT == S_IFCHR && (136..=143).contains(&major) {
                    let (Ok(rdev), Ok(dev)) = (u32::try_from(st.rdev), u32::try_from(st.dev))
                    else {
                        return Err(Refusal::Device {
                            tgid: t,
                            major,
                            minor,
                        });
                    };
                    push(&mut external, ExternalEnd::Tty { rdev, dev });
                    continue;
                }
                let mode = u16::try_from(st.mode).ok();
                if !aegis_common::box_may_open(mode, Some(aegis_common::hold_dev(major, minor))) {
                    return Err(Refusal::Device {
                        tgid: t,
                        major,
                        minor,
                    });
                }
            }
            if !mounted {
                let ino = num("ino").ok_or(gone.clone())?;
                push(&mut external, ExternalEnd::File { mnt_id, ino });
            }
        }
    }
    // A pipe is external when the tree holds only one end of it; a unix
    // socket, when its peer is a socket no member holds.
    external.retain(|e| match e {
        ExternalEnd::Pipe { ino } => pipes
            .get(ino)
            .is_some_and(|m| m.len() == 1 && !m.contains(&2)),
        ExternalEnd::Unix { ino } => env
            .unix_peers
            .get(ino)
            .is_some_and(|peer| *peer != 0 && !sockets.contains(peer)),
        _ => true,
    });
    Ok(Tree {
        root: job.root,
        procs: procs.into_values().collect(),
        rss_bytes: rss_pages.saturating_mul(env.page_size),
        mnt_ns,
        used_mounts: used,
        external,
    })
}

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

        /// The test host: 100 Hz, no suspend, 4 KiB pages, stat from
        /// `fd_stat` (link target, mode, major:minor, dev; all hex).
        fn env(&self) -> Env {
            let table: BTreeMap<String, FileStat> = std::fs::read_to_string(self.p("fd_stat"))
                .unwrap()
                .lines()
                .map(|l| {
                    let f: Vec<&str> = l.split(' ').collect();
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
            Env {
                hz: 100,
                offset_ns: 0,
                page_size: 4096,
                stat: Box::new(move |p| {
                    let t = std::fs::read_link(p).ok()?;
                    Some(table.get(t.to_str()?).copied().unwrap_or(FileStat {
                        mode: 0o100644,
                        rdev: 0,
                        dev: 0xfc03,
                    }))
                }),
                unix_peers: peers,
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
        assert_eq!(fx.check().unwrap_err(), Refusal::Cgroupfs { tgid: ROOT });
        let fx = Fx::new("cgcwd");
        fx.link("371839/cwd", "/sys/fs/cgroup/system.slice");
        assert_eq!(fx.check().unwrap_err(), Refusal::Cgroupfs { tgid: 371839 });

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
                ExternalEnd::Pipe { ino: 1599814 },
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
}
