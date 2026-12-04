// SPDX-License-Identifier: MIT OR Apache-2.0
//! What the helper checks before it answers ok (design §4.2 steps 7 and
//! 9): after the dump, that every original is the process it dumped and
//! its scope is frozen again, and whether it is still as it was before
//! criu touched it; after the restore, that every process has one copy in
//! the box, as it was, and stopped, and criu is gone.

use std::collections::BTreeMap;
use std::path::Path;

use crate::check::Tree;

fn read(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

/// A process's start time in clock ticks (`stat` field 22).
pub fn start_ticks(proc_root: &Path, tgid: u32) -> Option<u64> {
    let stat = read(&proc_root.join(tgid.to_string()).join("stat"))?;
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

fn frozen(events: &str) -> bool {
    events.lines().any(|l| l == "frozen 1")
}

/// One thread of an original, as it was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Thread {
    /// `/proc/<tid>/syscall`: where it stopped.
    pub syscall: String,
    /// The signals it had blocked.
    pub sigblk: String,
}

/// An original as it was, frozen, before criu was let near it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Orig {
    pub ticks: u64,
    pub threads: BTreeMap<u32, Thread>,
    pub maps: String,
}

/// Bytes in the instruction that enters a syscall.
pub const SYSCALL_INSN: u64 = if cfg!(target_arch = "x86_64") { 2 } else { 4 };

/// Every original, by tgid.
pub type Snapshot = BTreeMap<u32, Orig>;

/// An original now. Only a stopped one can be compared: a thread that is
/// running has no place it stopped at.
fn orig(proc_root: &Path, tgid: u32) -> Result<Orig, String> {
    let d = proc_root.join(tgid.to_string());
    let unread = || format!("original {tgid} can't be read");
    let mut threads = BTreeMap::new();
    for e in std::fs::read_dir(d.join("task")).map_err(|_| unread())? {
        let e = e.map_err(|_| unread())?;
        let tid: u32 = e
            .file_name()
            .to_str()
            .and_then(|t| t.parse().ok())
            .ok_or_else(unread)?;
        let syscall = read(&e.path().join("syscall")).ok_or_else(unread)?;
        if syscall.trim() == "running" {
            return Err(format!("original {tgid} is running (thread {tid})"));
        }
        let st = read(&e.path().join("status")).ok_or_else(unread)?;
        let sigblk = status_field(&st, "SigBlk").ok_or_else(unread)?;
        threads.insert(tid, Thread { syscall, sigblk });
    }
    Ok(Orig {
        ticks: start_ticks(proc_root, tgid).ok_or_else(unread)?,
        threads,
        maps: read(&d.join("maps")).ok_or_else(unread)?,
    })
}

/// Whether a thread stopped at `now` is stopped where it was `before`:
/// the same, or the same syscall with the same arguments and stack, its
/// PC one syscall instruction back, which is how an interrupted syscall
/// waits to be restarted.
fn same_stop(before: &str, now: &str) -> bool {
    if before == now {
        return true;
    }
    let (b, n): (Vec<&str>, Vec<&str>) = (
        before.split_whitespace().collect(),
        now.split_whitespace().collect(),
    );
    let pc = |v: &[&str]| u64::from_str_radix(v.last()?.strip_prefix("0x")?, 16).ok();
    b.len() == 9
        && n.len() == 9
        && b[..8] == n[..8]
        && matches!((pc(&b), pc(&n)), (Some(x), Some(y)) if y.checked_add(SYSCALL_INSN) == Some(x))
}

/// The originals `tgids` as they are now.
pub fn snapshot(proc_root: &Path, tgids: &[u32]) -> Result<Snapshot, String> {
    tgids
        .iter()
        .map(|&t| orig(proc_root, t).map(|o| (t, o)))
        .collect()
}

/// After the dump: each original alive with the start time it had before,
/// and its scope's `cgroup.events` frozen.
pub fn originals(proc_root: &Path, before: &Snapshot, events: &str) -> Result<(), String> {
    for (&t, o) in before {
        if start_ticks(proc_root, t) != Some(o.ticks) {
            return Err(format!("original {t} is gone or isn't the process dumped"));
        }
    }
    if !frozen(events) {
        return Err("the original's scope isn't frozen".into());
    }
    Ok(())
}

/// Whether every original is exactly as `before` found it: alive, not a
/// zombie, the same threads stopped at the same places, the same
/// mappings. Anything else may be criu's parasite left behind, and the
/// original must not be let run again.
pub fn intact(proc_root: &Path, before: &Snapshot) -> Result<(), String> {
    for (&t, o) in before {
        let st = read(&proc_root.join(t.to_string()).join("status")).unwrap_or_default();
        if status_field(&st, "State").is_none_or(|s| s.starts_with('Z') || s.starts_with('X')) {
            return Err(format!("original {t} has died"));
        }
        let now = orig(proc_root, t)?;
        let what = if now.ticks != o.ticks {
            "its start time"
        } else if now.threads.len() != o.threads.len() {
            "its threads"
        } else if !now
            .threads
            .iter()
            .zip(&o.threads)
            .all(|((t, a), (u, b))| t == u && same_stop(&b.syscall, &a.syscall))
        {
            "where its threads stopped"
        } else if now
            .threads
            .values()
            .map(|t| &t.sigblk)
            .ne(o.threads.values().map(|t| &t.sigblk))
        {
            "the signals its threads block"
        } else if now.maps != o.maps {
            "its mappings"
        } else {
            continue;
        };
        return Err(format!(
            "original {t} isn't as it was before the dump: {what}"
        ));
    }
    Ok(())
}

/// Whether the originals may run again: never once criu was killed with
/// them, whatever they look like; otherwise only if criu was never let
/// near them (`before` is none) or each is as `before` found it.
pub fn resumable(proc_root: &Path, before: Option<&Snapshot>, criu_killed: bool) -> bool {
    !criu_killed && before.is_none_or(|b| intact(proc_root, b).is_ok())
}

/// One `Key:\tvalue` line of a status file, the value as is.
fn status_field(status: &str, key: &str) -> Option<String> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
        .map(|v| v.trim().to_string())
}

/// The last `NSpid` entry: the PID as the innermost namespace sees it.
fn inner_pid(status: &str) -> Option<u32> {
    status_field(status, "NSpid")?
        .split_whitespace()
        .last()?
        .parse()
        .ok()
}

fn ns(proc_root: &Path, pid: u32, kind: &str) -> Option<String> {
    let l = std::fs::read_link(proc_root.join(pid.to_string()).join("ns").join(kind)).ok()?;
    Some(l.to_string_lossy().into_owned())
}

fn label(proc_root: &Path, pid: u32) -> Option<String> {
    let l = read(&proc_root.join(pid.to_string()).join("attr/current"))?;
    Some(l.trim_end_matches(['\0', '\n']).to_string())
}

/// What a copy must share with its original, from `status`.
const SAME: [&str; 11] = [
    "Uid",
    "Gid",
    "Groups",
    "CapInh",
    "CapPrm",
    "CapEff",
    "CapBnd",
    "CapAmb",
    "NoNewPrivs",
    "Seccomp",
    "Threads",
];

/// The device and inode of a file, following links.
pub fn file_id(p: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()))
}

/// After the restore: the box scope whose cgroup is `scope_cgroup` holds
/// the init `init_pid` and one copy of each of the tree's processes and
/// nothing else, criu (the executable `criu`, by device and inode) least
/// of all. Each copy has its original's PID inside the box, its
/// credentials, capabilities, groups, seccomp mode, thread count and
/// SELinux label and user namespace; the init's mount, PID, network, IPC,
/// UTS and cgroup namespaces; and is stopped. The originals are read
/// from `proc_root` as they are now.
pub fn check(
    proc_root: &Path,
    tree: &Tree,
    init_pid: u32,
    scope_cgroup: &Path,
    criu: (u64, u64),
) -> Result<(), String> {
    let scope = scope_cgroup
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let procs =
        read(&scope_cgroup.join("cgroup.procs")).ok_or_else(|| format!("{scope}: unreadable"))?;
    let members: Vec<u32> = procs
        .lines()
        .filter_map(|l| l.trim().parse().ok())
        .collect();
    if !members.contains(&init_pid) {
        return Err(format!("the box init {init_pid} isn't in {scope}"));
    }
    let status = |p: u32| read(&proc_root.join(p.to_string()).join("status"));
    let wanted: Vec<u32> = tree.procs.iter().map(|p| p.tgid).collect();
    // Copy by its PID inside the box, as host PID.
    let mut copies = BTreeMap::new();
    for &m in members.iter().filter(|&&m| m != init_pid) {
        let st = status(m).ok_or_else(|| format!("process {m} in the box can't be read"))?;
        if file_id(&proc_root.join(m.to_string()).join("exe")) == Some(criu) {
            return Err(format!("criu still runs in the box (process {m})"));
        }
        match inner_pid(&st) {
            Some(i) if wanted.contains(&i) && copies.insert(i, m).is_none() => {}
            i => {
                return Err(format!(
                    "process {m} in the box isn't a copy of the tree's (its PID there is {i:?})"
                ))
            }
        }
    }
    if copies.len() != wanted.len() {
        return Err(format!(
            "the box holds copies of {} of the tree's {} processes",
            copies.len(),
            wanted.len()
        ));
    }
    const BOX_NS: [&str; 6] = ["mnt", "pid", "net", "ipc", "uts", "cgroup"];
    let init_ns: Vec<Option<String>> = BOX_NS.iter().map(|k| ns(proc_root, init_pid, k)).collect();
    for &t in &wanted {
        let c = copies[&t];
        let orig = status(t).ok_or_else(|| format!("original {t} can't be read"))?;
        let copy = status(c).ok_or_else(|| format!("the copy of {t} can't be read"))?;
        for key in SAME {
            if status_field(&orig, key).is_none()
                || status_field(&orig, key) != status_field(&copy, key)
            {
                return Err(format!(
                    "the copy of {t} has another {}",
                    key.to_lowercase()
                ));
            }
        }
        if label(proc_root, t) != label(proc_root, c) {
            return Err(format!("the copy of {t} has another SELinux label"));
        }
        let user = ns(proc_root, c, "user");
        if user.is_none() || user != ns(proc_root, t, "user") {
            return Err(format!(
                "the copy of {t} isn't in its original's user namespace"
            ));
        }
        for (k, want) in BOX_NS.iter().zip(&init_ns) {
            let got = ns(proc_root, c, k);
            if got.is_none() || got != *want {
                return Err(format!("the copy of {t} isn't in the box's {k} namespace"));
            }
        }
        let cg = read(&proc_root.join(c.to_string()).join("cgroup")).unwrap_or_default();
        let inside = cg
            .lines()
            .filter_map(|l| l.strip_prefix("0::"))
            .any(|p| p.rsplit('/').next() == Some(scope.as_str()));
        if !inside {
            return Err(format!("the copy of {t} is outside {scope}"));
        }
        if !status_field(&copy, "State").is_some_and(|s| s.starts_with('T')) {
            return Err(format!("the copy of {t} isn't stopped"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_proto::boxed::Proc;
    use std::collections::BTreeSet;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    const INIT: u32 = 9000;
    /// Originals and their copies' host PIDs.
    const PAIRS: [(u32, u32); 2] = [(4242, 9001), (4243, 9002)];
    const SCOPE: &str = "aegis-incident-AEG-20261203-101500-0123456789abcdef-b.scope";
    const NS: [&str; 7] = ["mnt", "pid", "net", "ipc", "uts", "cgroup", "user"];

    struct Fx(PathBuf);

    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn status(name: &str, nspid: &str, uid: &str, state: &str) -> String {
        format!(
            "Name:\t{name}\nState:\t{state}\nNSpid:\t{nspid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n\
             Gid:\t{uid}\t{uid}\t{uid}\t{uid}\nGroups:\t{uid} 10\nThreads:\t1\n\
             CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n\
             CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\nSeccomp:\t0\n"
        )
    }

    fn nss(base: u64) -> Vec<String> {
        NS.iter()
            .enumerate()
            .map(|(i, k)| {
                // Every process shares the host's user namespace.
                let n = if *k == "user" {
                    4026531837
                } else {
                    base + i as u64
                };
                format!("{k}:[{n}]")
            })
            .collect()
    }

    impl Fx {
        /// Originals on the host, the init and both copies in the box,
        /// all as they should be.
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!("aegis-box-v-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            for b in ["criu-bin", "fx-bin", "init-bin"] {
                std::fs::write(d.join(b), b).unwrap();
            }
            let fx = Fx(d);
            let st = |n, ns: &str, s| status(n, ns, "1001", s);
            fx.proc(
                INIT,
                &status("aegis-box", "9000\t1", "0", "S (sleeping)"),
                &nss(4026532300),
                SCOPE,
                "init-bin",
            );
            for (o, c) in PAIRS {
                fx.proc(
                    o,
                    &st("fx", &o.to_string(), "t (tracing stop)"),
                    &nss(4026531800),
                    "x-q.scope",
                    "fx-bin",
                );
                fx.proc(
                    c,
                    &st("fx", &format!("{c}\t{o}"), "T (stopped)"),
                    &nss(4026532300),
                    SCOPE,
                    "fx-bin",
                );
            }
            fx.procs(&[INIT, 9001, 9002]);
            fx
        }

        fn proc(&self, p: u32, st: &str, nss: &[String], scope: &str, exe: &str) {
            let d = self.0.join(p.to_string());
            for sub in ["ns", "attr", &format!("task/{p}")] {
                std::fs::create_dir_all(d.join(sub)).unwrap();
            }
            std::fs::write(d.join("status"), st).unwrap();
            let lbl = "unconfined_u:unconfined_r:unconfined_t:s0\0";
            std::fs::write(d.join("attr/current"), lbl).unwrap();
            let cg = format!("0::/aegis.slice/aegis-quarantine.slice/{scope}\n");
            std::fs::write(d.join("cgroup"), cg).unwrap();
            std::fs::write(
                d.join("stat"),
                format!("{p} (fx) S 1 {p} {p} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 5550{p} 0\n"),
            )
            .unwrap();
            std::fs::write(
                d.join(format!("task/{p}/syscall")),
                "230 0x0 0x0 0xffffd0\n",
            )
            .unwrap();
            std::fs::write(
                d.join(format!("task/{p}/status")),
                "SigBlk:\t0000000000010000\n",
            )
            .unwrap();
            std::fs::write(
                d.join("maps"),
                "aaaab000-aaaac000 r-xp 00000000 fd:00 77 /usr/local/bin/fx\n",
            )
            .unwrap();
            let _ = std::fs::remove_file(d.join("exe"));
            symlink(self.0.join(exe), d.join("exe")).unwrap();
            for (k, l) in NS.iter().zip(nss) {
                let _ = std::fs::remove_file(d.join("ns").join(k));
                symlink(l, d.join("ns").join(k)).unwrap();
            }
        }

        fn procs(&self, pids: &[u32]) {
            let s = self.0.join("cg").join(SCOPE);
            std::fs::create_dir_all(&s).unwrap();
            let text: String = pids.iter().map(|p| format!("{p}\n")).collect();
            std::fs::write(s.join("cgroup.procs"), text).unwrap();
        }

        fn edit(&self, rel: &str, from: &str, to: &str) {
            let p = self.0.join(rel);
            let s = std::fs::read_to_string(&p).unwrap();
            assert!(s.contains(from), "{rel}: no {from:?}");
            std::fs::write(&p, s.replacen(from, to, 1)).unwrap();
        }

        fn relink(&self, rel: &str, to: &str) {
            std::fs::remove_file(self.0.join(rel)).unwrap();
            symlink(to, self.0.join(rel)).unwrap();
        }

        fn check(&self) -> Result<(), String> {
            let criu = file_id(&self.0.join("criu-bin")).unwrap();
            check(&self.0, &tree(), INIT, &self.0.join("cg").join(SCOPE), criu)
        }
    }

    fn tree() -> Tree {
        Tree {
            root: Proc {
                tgid: 4242,
                start_time_ns: 1,
            },
            procs: PAIRS
                .iter()
                .map(|&(t, _)| Proc {
                    tgid: t,
                    start_time_ns: 1,
                })
                .collect(),
            rss_bytes: 0,
            mnt_ns: 4026531841,
            used_mounts: BTreeSet::new(),
            external: vec![],
            mounts: vec![],
        }
    }

    fn fails_with(fx: &Fx, what: &str) {
        let e = fx.check().unwrap_err();
        assert!(e.contains(what), "want {what:?} in {e:?}");
    }

    #[test]
    fn verify_wants_every_process_with_its_pid_uid_gid_label_namespaces_scope_and_stopped() {
        assert_eq!(Fx::new("ok").check(), Ok(()));

        let fx = Fx::new("missing");
        fx.procs(&[INIT, 9001]);
        fails_with(&fx, "copies of 1 of the tree's 2");

        let fx = Fx::new("pid");
        fx.edit("9002/status", "9002\t4243", "9002\t4244");
        fails_with(&fx, "isn't a copy of the tree's");

        for (key, from, to) in [
            ("uid", "Uid:\t1001", "Uid:\t0"),
            ("gid", "Gid:\t1001", "Gid:\t0"),
            ("groups", "Groups:\t1001 10", "Groups:\t1001 10 0"),
            (
                "capinh",
                "CapInh:\t0000000000000000",
                "CapInh:\t0000000000000001",
            ),
            (
                "capprm",
                "CapPrm:\t0000000000000000",
                "CapPrm:\t0000000000200000",
            ),
            (
                "capeff",
                "CapEff:\t0000000000000000",
                "CapEff:\t0000000000200000",
            ),
            (
                "capbnd",
                "CapBnd:\t000001ffffffffff",
                "CapBnd:\t0000000000000000",
            ),
            (
                "capamb",
                "CapAmb:\t0000000000000000",
                "CapAmb:\t0000000000000001",
            ),
            ("nonewprivs", "NoNewPrivs:\t0", "NoNewPrivs:\t1"),
            ("seccomp", "Seccomp:\t0", "Seccomp:\t2"),
            ("threads", "Threads:\t1", "Threads:\t2"),
        ] {
            let fx = Fx::new(key);
            fx.edit("9001/status", from, to);
            fails_with(&fx, &format!("another {key}"));
        }

        let fx = Fx::new("label");
        fx.edit("9001/attr/current", "unconfined_t", "unconfined_service_t");
        fails_with(&fx, "another SELinux label");

        for k in ["mnt", "pid", "net", "ipc", "uts", "cgroup"] {
            let fx = Fx::new(&format!("ns-{k}"));
            fx.relink(&format!("9002/ns/{k}"), &format!("{k}:[4026531999]"));
            fails_with(&fx, &format!("box's {k} namespace"));
        }
        let fx = Fx::new("ns-user");
        fx.relink("9002/ns/user", "user:[4026532999]");
        fails_with(&fx, "user namespace");

        let fx = Fx::new("scope");
        fx.edit("9001/cgroup", "-b.scope", "-q.scope");
        fails_with(&fx, "is outside");

        let fx = Fx::new("state");
        fx.edit("9002/status", "T (stopped)", "R (running)");
        fails_with(&fx, "isn't stopped");

        // The init itself must be in the scope.
        let fx = Fx::new("noinit");
        fx.procs(&[9001, 9002]);
        fails_with(&fx, "box init");
    }

    #[test]
    fn verify_fails_while_criu_still_runs() {
        let fx = Fx::new("criu");
        // Named anything at all: criu is known by its executable.
        let st = status("kworker", "9003\t3", "0", "S (sleeping)");
        fx.proc(9003, &st, &nss(4026532300), SCOPE, "criu-bin");
        fx.procs(&[INIT, 9001, 9002, 9003]);
        fails_with(&fx, "criu still runs");
        // Called criu but not criu: still not a copy.
        fx.edit("9003/status", "Name:\tkworker", "Name:\tcriu");
        fx.relink("9003/exe", fx.0.join("init-bin").to_str().unwrap());
        fails_with(&fx, "isn't a copy");
    }

    #[test]
    fn after_the_dump_every_original_must_be_alive_with_its_start_time_and_the_scope_frozen() {
        let fx = Fx::new("orig");
        let tgids: Vec<u32> = PAIRS.iter().map(|&(t, _)| t).collect();
        let before = snapshot(&fx.0, &tgids).unwrap();
        let frozen = "populated 1\nfrozen 1\n";
        assert_eq!(originals(&fx.0, &before, frozen), Ok(()));
        // Thawed: criu didn't put the freeze back.
        assert!(originals(&fx.0, &before, "populated 1\nfrozen 0\n").is_err());
        // A different process under the same PID.
        fx.edit("4243/stat", "55504243", "55509999");
        assert!(originals(&fx.0, &before, frozen)
            .unwrap_err()
            .contains("4243"));
        // Gone.
        std::fs::remove_dir_all(fx.0.join("4242")).unwrap();
        assert!(originals(&fx.0, &before, frozen)
            .unwrap_err()
            .contains("4242"));
    }

    #[test]
    fn an_original_criu_left_changed_is_not_intact() {
        let tgids: Vec<u32> = PAIRS.iter().map(|&(t, _)| t).collect();
        let fresh = |tag: &str| {
            let fx = Fx::new(tag);
            let before = snapshot(&fx.0, &tgids).unwrap();
            (fx, before)
        };
        let (fx, before) = fresh("intact");
        assert_eq!(intact(&fx.0, &before), Ok(()));
        // Stopped somewhere else: the parasite's code, say.
        let (fx, before) = fresh("syscall");
        fx.edit("4242/task/4242/syscall", "230 0x0", "-1 0xffff");
        assert!(intact(&fx.0, &before)
            .unwrap_err()
            .contains("threads stopped"));
        // The same syscall, re-armed for restart: the PC one syscall
        // instruction back, as criu leaves an interrupted pselect6.
        let (fx, before) = fresh("restart");
        let back = format!(
            "230 0x0 0x0 0x0 0x0 0x0 0x0 0xffffd0 0x{:x}",
            0x7f00_1000 - SYSCALL_INSN
        );
        std::fs::write(
            fx.0.join("4242/task/4242/syscall"),
            "230 0x0 0x0 0x0 0x0 0x0 0x0 0xffffd0 0x7f001000\n",
        )
        .unwrap();
        let before2 = snapshot(&fx.0, &tgids).unwrap();
        std::fs::write(fx.0.join("4242/task/4242/syscall"), format!("{back}\n")).unwrap();
        assert_eq!(intact(&fx.0, &before2), Ok(()));
        // Anything else that moved the PC isn't.
        std::fs::write(
            fx.0.join("4242/task/4242/syscall"),
            "230 0x0 0x0 0x0 0x0 0x0 0x0 0xffffd0 0x7f000f00\n",
        )
        .unwrap();
        assert!(intact(&fx.0, &before2).is_err());
        // Nor a different syscall at the rewound PC.
        std::fs::write(
            fx.0.join("4242/task/4242/syscall"),
            back.replacen("230", "231", 1) + "\n",
        )
        .unwrap();
        assert!(intact(&fx.0, &before2).is_err());
        let _ = before;
        // A mapping left behind.
        let (fx, before) = fresh("maps");
        let m = fx.0.join("4243/maps");
        let mut t = std::fs::read_to_string(&m).unwrap();
        t.push_str("ffff8000-ffff9000 rwxp 00000000 00:00 0\n");
        std::fs::write(&m, t).unwrap();
        assert!(intact(&fx.0, &before).unwrap_err().contains("mappings"));
        // A thread more, or fewer.
        let (fx, before) = fresh("threads");
        std::fs::create_dir_all(fx.0.join("4242/task/4250")).unwrap();
        std::fs::write(fx.0.join("4242/task/4250/syscall"), "7 0x0\n").unwrap();
        std::fs::write(fx.0.join("4242/task/4250/status"), "SigBlk:\t0\n").unwrap();
        assert!(intact(&fx.0, &before).unwrap_err().contains("threads"));
        // Signals blocked that weren't, as a parasite leaves them.
        let (fx, before) = fresh("sigblk");
        fx.edit(
            "4243/task/4243/status",
            "0000000000010000",
            "fffffffffffbfeff",
        );
        assert!(intact(&fx.0, &before).unwrap_err().contains("block"));
        // A thread that runs has no place it stopped at: no snapshot of it.
        let fx = Fx::new("running");
        std::fs::write(fx.0.join("4242/task/4242/syscall"), "running\n").unwrap();
        assert!(snapshot(&fx.0, &tgids).unwrap_err().contains("running"));
        let (fx, before) = fresh("runlater");
        std::fs::write(fx.0.join("4242/task/4242/syscall"), "running\n").unwrap();
        assert!(intact(&fx.0, &before).unwrap_err().contains("running"));
        // Dead, if not yet reaped.
        let (fx, before) = fresh("zombie");
        fx.edit("4243/status", "t (tracing stop)", "Z (zombie)");
        assert!(intact(&fx.0, &before).unwrap_err().contains("died"));
    }

    #[test]
    fn a_killed_criu_leaves_no_original_resumable() {
        let fx = Fx::new("judge");
        let tgids: Vec<u32> = PAIRS.iter().map(|&(t, _)| t).collect();
        let before = snapshot(&fx.0, &tgids).unwrap();
        assert!(resumable(&fx.0, Some(&before), false));
        assert!(resumable(&fx.0, None, false));
        // Killed, the originals as they were or not: never.
        assert!(!resumable(&fx.0, Some(&before), true));
        assert!(!resumable(&fx.0, None, true));
        fx.edit("4242/maps", "r-xp", "rwxp");
        assert!(!resumable(&fx.0, Some(&before), false));
    }
}
