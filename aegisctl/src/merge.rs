// SPDX-License-Identifier: MIT OR Apache-2.0
//! `incidents merge` (design §4.9): what a dead box changed, put on the
//! host one approved path at a time. The upper layer and every name in
//! it are hostile, and the host may move while this runs, so the planner
//! is pure (it reads a `Walk` and a `HostView`, nothing else) and the
//! executor is small: each host target is reached from the host root
//! with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, its ctime is
//! read again just before it is replaced, and a file lands by rename.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString};
use std::fmt;
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::boxfs::{self, shown, FileType, Kind, Upper, Walk};

/// Which changes the admin said yes to, by host path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Approve {
    None,
    Paths(BTreeSet<Vec<u8>>),
    All,
}

impl Approve {
    fn has(&self, p: &[u8]) -> bool {
        match self {
            Approve::None => false,
            Approve::Paths(s) => s.contains(p),
            Approve::All => true,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Opts {
    /// setuid, setgid and file capabilities may be merged.
    pub allow_privileged: bool,
    /// Host paths whose conflict the admin confirmed, one by one.
    pub confirmed_conflicts: BTreeSet<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conflict {
    /// The host's copy changed after the tree was frozen, or since the plan.
    ChangedSinceQuarantine,
    /// The box made something where the host now has one.
    ExistsWhereBoxCreated,
    /// The directory it goes in isn't on the host (or isn't a directory).
    ParentGone,
    /// A link on the way to it; never followed.
    SymlinkOnPath,
    /// Two of the box's mounts wrote the same host path.
    TwoUppersDisagree,
}

impl Conflict {
    /// Whether `--confirm` can override it: only when there is somewhere
    /// to write and one thing to write there.
    fn confirmable(self) -> bool {
        matches!(
            self,
            Conflict::ChangedSinceQuarantine | Conflict::ExistsWhereBoxCreated
        )
    }

    fn text(self) -> &'static str {
        match self {
            Conflict::ChangedSinceQuarantine => "changed on the host since the quarantine",
            Conflict::ExistsWhereBoxCreated => "the host has one where the box made one",
            Conflict::ParentGone => "its directory isn't on the host",
            Conflict::SymlinkOnPath => "a link on the host path, not followed",
            Conflict::TwoUppersDisagree => "two of the box's mounts wrote it",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Skip {
    Unapproved,
    Conflict(Conflict),
    /// A device node, FIFO or socket: never merged.
    Device,
    /// setuid, setgid or file capabilities, without `--allow-privileged`.
    Privileged,
    /// A filesystem only the box had: no host path.
    BoxOnly,
    /// It couldn't be done; the host path is as it was.
    Error(String),
}

/// One operation on one host path. `was` is the ctime the plan saw
/// there, none for nothing; the executor does nothing unless it still is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// The box's file, written beside the path and renamed over it.
    /// `privileged` keeps setuid, setgid and `security.capability`.
    Write {
        path: Vec<u8>,
        src: Vec<u8>,
        was: Option<u64>,
        privileged: bool,
    },
    /// A directory made, or one already there given the box's owner,
    /// mode, times and ACLs.
    Mkdir {
        path: Vec<u8>,
        src: Vec<u8>,
        was: Option<u64>,
    },
    /// The box's link, made beside the path and renamed over it.
    Symlink {
        path: Vec<u8>,
        src: Vec<u8>,
        was: Option<u64>,
    },
    /// The host's entry removed; a directory only if it's empty.
    Delete {
        path: Vec<u8>,
        was: Option<u64>,
    },
    Skip {
        path: Vec<u8>,
        why: Skip,
    },
}

impl Step {
    pub fn path(&self) -> &[u8] {
        match self {
            Step::Write { path, .. }
            | Step::Mkdir { path, .. }
            | Step::Symlink { path, .. }
            | Step::Delete { path, .. }
            | Step::Skip { path, .. } => path,
        }
    }

    fn skip(path: &[u8], why: Skip) -> Step {
        Step::Skip {
            path: path.to_vec(),
            why,
        }
    }
}

/// What is at a host path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostStat {
    pub ctime_ns: u64,
    pub file_type: FileType,
}

/// The host as the planner sees it, so it can be tested without one.
pub trait HostView {
    /// What is at `path`, no link followed on the way: `None` for
    /// nothing, and the conflict if the path can't be reached.
    fn stat(&self, path: &[u8]) -> Result<Option<HostStat>, Conflict>;
    /// The names in the directory `path`, at most `max + 1` of them.
    fn list(&self, path: &[u8], max: usize) -> Result<Vec<Vec<u8>>, Conflict>;
}

thread_local! {
    /// Calls to `plan` on this thread, so a test can see the CLI plans once.
    static PLANS: Cell<usize> = const { Cell::new(0) };
}

/// Calls to `plan` on this thread so far.
pub fn plans() -> usize {
    PLANS.with(|p| p.get())
}

/// The directory a path is in.
fn parent(p: &[u8]) -> Option<&[u8]> {
    let i = p.iter().rposition(|&b| b == b'/')?;
    Some(if i == 0 { b"/" } else { &p[..i] })
}

fn special(t: FileType) -> bool {
    !matches!(t, FileType::File | FileType::Dir | FileType::Symlink)
}

/// The operations that put what the box changed onto the host, as far as
/// `approve` and `opts` allow, in the walk's order. Reads `walk` and
/// `host` only. A conflict is skipped unless its path was confirmed.
pub fn plan(
    walk: &Walk,
    host: &dyn HostView,
    baseline_ns: u64,
    approve: &Approve,
    opts: &Opts,
) -> Vec<Step> {
    PLANS.with(|p| p.set(p.get() + 1));
    let mut uppers: BTreeMap<&[u8], usize> = BTreeMap::new();
    for h in walk.changes.iter().filter_map(|c| c.host_path.as_deref()) {
        *uppers.entry(h).or_default() += 1;
    }
    // Every host path the box has an entry for, seeded ones included.
    let boxed: BTreeSet<&[u8]> = uppers
        .keys()
        .copied()
        .chain(walk.hidden.iter().map(Vec::as_slice))
        .collect();
    // Host directories the box replaced whole, and directories this plan makes.
    let mut replaced: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut made: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut listed = 0usize;
    let mut out = Vec::new();
    // A conflict skipped unless confirmed; None to go on.
    let conflict = |k: Conflict, p: &[u8]| {
        (!(k.confirmable() && opts.confirmed_conflicts.contains(p)))
            .then(|| Step::skip(p, Skip::Conflict(k)))
    };
    for c in &walk.changes {
        let Some(hp) = c.host_path.as_deref() else {
            out.push(Step::skip(&c.tree_path, Skip::BoxOnly));
            continue;
        };
        // A whiteout's type is the host's: deleting a device is touching one.
        let device = c.device
            || if c.kind == Kind::Deleted {
                matches!(c.file_type, FileType::Char | FileType::Block)
            } else {
                special(c.file_type)
            };
        if device {
            out.push(Step::skip(hp, Skip::Device));
            continue;
        }
        if !approve.has(hp) {
            out.push(Step::skip(hp, Skip::Unapproved));
            continue;
        }
        let privileged = c.setid || c.fcaps;
        if privileged && !opts.allow_privileged {
            out.push(Step::skip(hp, Skip::Privileged));
            continue;
        }
        if uppers[hp] > 1 {
            out.push(Step::skip(hp, Skip::Conflict(Conflict::TwoUppersDisagree)));
            continue;
        }
        let now = match host.stat(hp) {
            Ok(s) => s,
            // Its directory is one this plan makes first.
            Err(Conflict::ParentGone) if parent(hp).is_some_and(|p| made.contains(p)) => None,
            Err(k) => {
                out.push(Step::skip(hp, Skip::Conflict(k)));
                continue;
            }
        };
        // Nothing is written over, or in place of, a host device.
        if now.is_some_and(|s| matches!(s.file_type, FileType::Char | FileType::Block)) {
            out.push(Step::skip(hp, Skip::Device));
            continue;
        }
        let mut kind = c.kind;
        // Below a directory the box replaced whole, the walk compared
        // nothing: what the host has there, the box's copy replaces.
        if kind == Kind::Added && now.is_some() && parent(hp).is_some_and(|p| replaced.contains(p))
        {
            kind = Kind::Replaced;
        }
        let k = match (kind, now) {
            (Kind::Added, Some(_)) => Some(Conflict::ExistsWhereBoxCreated),
            (Kind::Modified | Kind::Meta, None) => Some(Conflict::ChangedSinceQuarantine),
            (_, Some(s)) if s.ctime_ns > baseline_ns => Some(Conflict::ChangedSinceQuarantine),
            _ => None,
        };
        if let Some(s) = k.and_then(|k| conflict(k, hp)) {
            out.push(s);
            continue;
        }
        let was = now.map(|s| s.ctime_ns);
        if kind == Kind::Deleted {
            out.push(Step::Delete {
                path: hp.to_vec(),
                was,
            });
            continue;
        }
        let box_dir = c.file_type == FileType::Dir;
        let host_dir = now.map(|s| s.file_type == FileType::Dir);
        if box_dir && host_dir == Some(true) && kind == Kind::Replaced {
            // Opaque: the host's entries the box doesn't have go, each on
            // its own approval, after the directory itself.
            let room = boxfs::MAX_ENTRIES.saturating_sub(listed);
            let names = match host.list(hp, room) {
                Ok(n) if n.len() > room => {
                    let e = format!(
                        "more than {} host entries to delete below directories the box replaced",
                        boxfs::MAX_ENTRIES
                    );
                    out.push(Step::skip(hp, Skip::Error(e)));
                    continue;
                }
                Ok(n) => n,
                Err(k) => {
                    out.push(Step::skip(hp, Skip::Conflict(k)));
                    continue;
                }
            };
            listed += names.len();
            out.push(Step::Mkdir {
                path: hp.to_vec(),
                src: c.src.clone(),
                was,
            });
            made.insert(hp.to_vec());
            replaced.insert(hp.to_vec());
            for n in names {
                let p = boxfs::join(hp, &n);
                if boxed.contains(p.as_slice()) {
                    continue;
                }
                if !approve.has(&p) {
                    out.push(Step::skip(&p, Skip::Unapproved));
                    continue;
                }
                let now = match host.stat(&p) {
                    Ok(s) => s,
                    Err(k) => {
                        out.push(Step::skip(&p, Skip::Conflict(k)));
                        continue;
                    }
                };
                if now.is_some_and(|s| matches!(s.file_type, FileType::Char | FileType::Block)) {
                    out.push(Step::skip(&p, Skip::Device));
                    continue;
                }
                if now.is_some_and(|s| s.ctime_ns > baseline_ns) {
                    if let Some(s) = conflict(Conflict::ChangedSinceQuarantine, &p) {
                        out.push(s);
                        continue;
                    }
                }
                out.push(Step::Delete {
                    path: p,
                    was: now.map(|s| s.ctime_ns),
                });
            }
            continue;
        }
        let mut create_was = was;
        // A directory and something else can't be renamed over each other.
        if host_dir.is_some_and(|d| d != box_dir) {
            out.push(Step::Delete {
                path: hp.to_vec(),
                was,
            });
            create_was = None;
        }
        let (path, src) = (hp.to_vec(), c.src.clone());
        out.push(match c.file_type {
            FileType::Dir => {
                made.insert(path.clone());
                if kind == Kind::Replaced {
                    replaced.insert(path.clone());
                }
                Step::Mkdir {
                    path,
                    src,
                    was: create_was,
                }
            }
            FileType::Symlink => Step::Symlink {
                path,
                src,
                was: create_was,
            },
            _ => Step::Write {
                path,
                src,
                was: create_was,
                privileged,
            },
        });
    }
    out
}

/// One step as a line, without a timestamp.
pub fn line(s: &Step) -> String {
    let p = shown(s.path());
    match s {
        Step::Write { .. } => format!("write {p}"),
        Step::Mkdir { .. } => format!("mkdir {p}"),
        Step::Symlink { .. } => format!("symlink {p}"),
        Step::Delete { was: None, .. } => format!("delete {p} (nothing there)"),
        Step::Delete { .. } => format!("delete {p}"),
        Step::Skip { why, .. } => match why {
            Skip::Unapproved => format!("skip {p} not approved"),
            Skip::BoxOnly => format!("skip {p} box only, no host path"),
            Skip::Device => format!("skip {p} a device node, FIFO or socket, never merged"),
            Skip::Privileged => {
                format!("skip {p} setuid, setgid or file capabilities; needs --allow-privileged")
            }
            Skip::Conflict(k) if k.confirmable() => {
                format!("conflict {p} {}; --confirm {p} merges it anyway", k.text())
            }
            Skip::Conflict(k) => format!("conflict {p} {}", k.text()),
            Skip::Error(e) => format!("failed {p} {}", aegis_proto::clean(e)),
        },
    }
}

/// The plan as `--dry-run` prints it: a line a step, then the count.
pub fn render(steps: &[Step]) -> String {
    let mut o = String::new();
    for s in steps {
        o += &line(s);
        o.push('\n');
    }
    let skips = steps
        .iter()
        .filter(|s| matches!(s, Step::Skip { .. }))
        .count();
    o += &format!("{} to do, {skips} skipped\n", steps.len() - skips);
    o
}

/// An answer to "merge this?".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Yes,
    No,
    Quit,
}

/// `y` is yes and `q` is quit; anything else is no.
pub fn answer(s: &str) -> Answer {
    match s.trim() {
        "y" | "Y" => Answer::Yes,
        "q" | "Q" => Answer::Quit,
        _ => Answer::No,
    }
}

/// `steps` with every path `ask` doesn't say yes to made a skip. Asks
/// once a path; after a quit, the rest are no.
pub fn ask_each(steps: Vec<Step>, ask: &mut dyn FnMut(&Step) -> Answer) -> Vec<Step> {
    let mut said: BTreeMap<Vec<u8>, bool> = BTreeMap::new();
    let mut quit = false;
    steps
        .into_iter()
        .map(|s| {
            if matches!(s, Step::Skip { .. }) {
                return s;
            }
            let yes = *said.entry(s.path().to_vec()).or_insert_with(|| {
                if quit {
                    return false;
                }
                match ask(&s) {
                    Answer::Yes => true,
                    Answer::No => false,
                    Answer::Quit => {
                        quit = true;
                        false
                    }
                }
            });
            if yes {
                s
            } else {
                Step::skip(s.path(), Skip::Unapproved)
            }
        })
        .collect()
}

/// Why `walk` is no view to merge from, if it isn't: an image whose log
/// wasn't replayed may lack its newest changes, and a walk that was cut
/// or couldn't read an entry hasn't seen everything below a directory
/// the box replaced, so the planner would delete what it missed.
pub fn mergeable(walk: &Walk) -> Result<(), String> {
    if walk.stale {
        return Err("the image wasn't unmounted cleanly and its log wasn't replayed, so the newest changes may be missing; merge won't work from it".into());
    }
    if walk.cut || walk.unread > 0 {
        return Err("the walk of the box didn't see all of it (`aegisctl incidents diff` says why), and merge won't work from part of it".into());
    }
    Ok(())
}

/// What a merge does with its plan: prints it, or carries it out.
pub enum Run<'a> {
    DryRun,
    Execute(&'a mut dyn FnMut(&[Step]) -> Vec<Step>),
}

/// `incidents merge` past its checks: plans once, asks about each step if
/// `ask` is given, then renders that list or executes it, so the two
/// can't disagree.
pub fn run(
    walk: &Walk,
    host: &dyn HostView,
    baseline_ns: u64,
    approve: &Approve,
    opts: &Opts,
    ask: Option<&mut dyn FnMut(&Step) -> Answer>,
    how: Run,
) -> String {
    let mut steps = plan(walk, host, baseline_ns, approve, opts);
    if let Some(ask) = ask {
        steps = ask_each(steps, ask);
    }
    match how {
        Run::DryRun => render(&steps),
        Run::Execute(exec) => {
            let failed = exec(&steps);
            let done = steps
                .iter()
                .filter(|s| !matches!(s, Step::Skip { .. }))
                .count()
                - failed.len();
            let mut o = format!(
                "{done} done, {} skipped; each is in box/merge.log\n",
                steps.len() - done
            );
            for s in &failed {
                o += &line(s);
                o.push('\n');
            }
            o
        }
    }
}

/// What `merge.log` adds up to, for `show`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LogSummary {
    pub merged: u64,
    pub skipped: u64,
    pub conflicts: u64,
    pub failed: u64,
}

impl fmt::Display for LogSummary {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let s = |n: u64| if n == 1 { "" } else { "s" };
        write!(
            f,
            "{} merged, {} skipped, {} conflict{}",
            self.merged,
            self.skipped,
            self.conflicts,
            s(self.conflicts)
        )?;
        if self.failed > 0 {
            write!(f, ", {} failed", self.failed)?;
        }
        Ok(())
    }
}

const MERGED: [&str; 4] = ["write", "mkdir", "symlink", "delete"];

/// The second word of each `merge.log` line, counted.
pub fn summarize(log: &[u8]) -> LogSummary {
    let mut s = LogSummary::default();
    for l in log.split(|&b| b == b'\n') {
        match l.split(|&b| b == b' ').nth(1) {
            Some(w) if MERGED.iter().any(|m| m.as_bytes() == w) => s.merged += 1,
            Some(b"skip") => s.skipped += 1,
            Some(b"conflict") => s.conflicts += 1,
            Some(b"failed") => s.failed += 1,
            _ => {}
        }
    }
    s
}

/// The path a log line names, as `shown` wrote it.
fn logged_path(rest: &str) -> &str {
    if let Some(q) = rest.strip_prefix('"') {
        let mut esc = false;
        for (i, c) in q.char_indices() {
            match c {
                _ if esc => esc = false,
                '\\' => esc = true,
                '"' => return &rest[..i + 2],
                _ => {}
            }
        }
        rest
    } else {
        rest.split(' ').next().unwrap_or("")
    }
}

/// How many of `walk`'s changes `merge.log` doesn't record as merged.
pub fn unmerged(walk: &Walk, log: &[u8]) -> u64 {
    let log = String::from_utf8_lossy(log);
    let merged: BTreeSet<&str> = log
        .lines()
        .filter_map(|l| {
            let mut w = l.splitn(3, ' ').skip(1);
            let (word, rest) = (w.next()?, w.next()?);
            MERGED.contains(&word).then(|| logged_path(rest))
        })
        .collect();
    walk.changes
        .iter()
        .filter(|c| {
            c.host_path
                .as_deref()
                .is_none_or(|h| !merged.contains(shown(h).as_str()))
        })
        .count() as u64
}

const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;

/// `struct open_how`.
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// `path` below `dir`, through no link and never out of `dir`.
fn openat2(dir: BorrowedFd, path: &CStr, flags: libc::c_int) -> std::io::Result<OwnedFd> {
    let how = OpenHow {
        flags: (flags | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    // SAFETY: a valid fd, a NUL-terminated path, an open_how we own and its size.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            path.as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(boxfs::last_err());
    }
    // SAFETY: fd was just returned to us and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn errno(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}

fn failed(e: std::io::Error) -> Skip {
    Skip::Error(e.to_string())
}

/// The directory a host path is in, open, and the name in it. A link on
/// the way is `SymlinkOnPath`; a part not there, or not a directory,
/// `ParentGone`.
fn reach(root: BorrowedFd, path: &[u8]) -> Result<(OwnedFd, CString), Skip> {
    let bad = || Skip::Error("not a path merge writes".into());
    let i = path.iter().rposition(|&b| b == b'/').ok_or_else(bad)?;
    let name = &path[i + 1..];
    if path[0] != b'/' || name.is_empty() || name == b"." || name == b".." {
        return Err(bad());
    }
    let rel = path[..i].strip_prefix(b"/").unwrap_or(&path[..i]);
    let rel = CString::new(if rel.is_empty() { b"." } else { rel }).map_err(|_| bad())?;
    let dir =
        openat2(root, &rel, libc::O_RDONLY | libc::O_DIRECTORY).map_err(|e| match errno(&e) {
            libc::ELOOP | libc::EXDEV => Skip::Conflict(Conflict::SymlinkOnPath),
            libc::ENOENT | libc::ENOTDIR => Skip::Conflict(Conflict::ParentGone),
            _ => failed(e),
        })?;
    Ok((dir, CString::new(name).map_err(|_| bad())?))
}

fn ctime_ns(st: &libc::stat) -> u64 {
    (st.st_ctime as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(st.st_ctime_nsec as u64)
}

/// The host, from its root.
pub struct Host(OwnedFd);

impl Host {
    pub fn open(root: &Path) -> Result<Host, String> {
        Ok(Host(boxfs::open_path_dir(root)?))
    }

    pub fn fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

fn conflict_of(s: Skip) -> Conflict {
    match s {
        Skip::Conflict(k) => k,
        _ => Conflict::ParentGone,
    }
}

impl HostView for Host {
    fn stat(&self, path: &[u8]) -> Result<Option<HostStat>, Conflict> {
        let (dir, name) = reach(self.fd(), path).map_err(conflict_of)?;
        match boxfs::lstatat(dir.as_fd(), &name) {
            Ok(st) => Ok(Some(HostStat {
                ctime_ns: ctime_ns(&st),
                file_type: boxfs::file_type(st.st_mode),
            })),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(_) => Err(Conflict::ParentGone),
        }
    }

    fn list(&self, path: &[u8], max: usize) -> Result<Vec<Vec<u8>>, Conflict> {
        let (dir, name) = reach(self.fd(), path).map_err(conflict_of)?;
        let d = boxfs::openat(
            dir.as_fd(),
            &name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
        .map_err(|e| match errno(&e) {
            libc::ELOOP => Conflict::SymlinkOnPath,
            _ => Conflict::ParentGone,
        })?;
        boxfs::names(d.as_fd(), max + 1).map_err(|_| Conflict::ParentGone)
    }
}

/// What is at `name` in `dir` now, read on a descriptor of it: its
/// ctime and type, or none.
fn now(dir: BorrowedFd, name: &CStr) -> Result<Option<(u64, FileType)>, Skip> {
    match boxfs::openat(dir, name, libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) {
        Ok(fd) => {
            let st = boxfs::fstat(fd.as_fd()).map_err(failed)?;
            Ok(Some((ctime_ns(&st), boxfs::file_type(st.st_mode))))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(failed(e)),
    }
}

/// The directory in the image `src` is in, and its name there, opened a
/// component at a time from the image's root, never through a link.
fn src_at(upper: &Upper, src: &[u8]) -> Result<(OwnedFd, CString), Skip> {
    let bad = || Skip::Error("not a path in the image".into());
    let parts: Vec<&[u8]> = src.split(|&b| b == b'/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == b"." || *p == b"..")
    {
        return Err(bad());
    }
    let (name, dirs) = parts.split_last().ok_or_else(bad)?;
    let mut d = boxfs::openat(upper.root.as_fd(), c".", boxfs::DIR_FLAGS).map_err(failed)?;
    for p in dirs {
        let c = CString::new(*p).map_err(|_| bad())?;
        d = boxfs::openat(d.as_fd(), &c, boxfs::DIR_FLAGS).map_err(failed)?;
    }
    Ok((d, CString::new(*name).map_err(|_| bad())?))
}

fn sys(r: libc::c_int) -> Result<(), Skip> {
    if r < 0 {
        Err(failed(boxfs::last_err()))
    } else {
        Ok(())
    }
}

/// A name for a file beside its target that no one else is writing.
fn temp_name() -> CString {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    CString::new(format!(".aegis-merge.{}.{n}", std::process::id())).expect("no NUL")
}

const XATTR_MAX: usize = 64 << 10;

/// The names of `fd`'s xattrs.
fn xattr_names(fd: BorrowedFd) -> Result<Vec<CString>, Skip> {
    let mut buf = vec![0u8; XATTR_MAX];
    // SAFETY: a valid fd and a buffer of buf.len().
    let n = unsafe { libc::flistxattr(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(failed(boxfs::last_err()));
    }
    Ok(buf[..n as usize]
        .split(|&b| b == 0)
        .filter(|n| !n.is_empty())
        .map(|n| CString::new(n).expect("split at NUL"))
        .collect())
}

fn get_xattr(fd: BorrowedFd, name: &CStr) -> Result<Vec<u8>, Skip> {
    let mut buf = vec![0u8; XATTR_MAX];
    // SAFETY: a valid fd, a NUL-terminated name, a buffer of buf.len().
    let n = unsafe {
        libc::fgetxattr(
            fd.as_raw_fd(),
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n < 0 {
        return Err(failed(boxfs::last_err()));
    }
    buf.truncate(n as usize);
    Ok(buf)
}

const ACL_ACCESS: &CStr = c"system.posix_acl_access";
const ACL_DEFAULT: &CStr = c"system.posix_acl_default";

/// Gives `dst` the box copy's owner, mode, POSIX ACLs, `user.*` xattrs
/// and times (`st`, read from `src`); `security.capability` and setuid
/// and setgid only if `privileged`. Never `trusted.*` (the overlay's own)
/// or `security.selinux` (restorecon decides the label).
fn attrs(dst: BorrowedFd, src: BorrowedFd, st: &libc::stat, privileged: bool) -> Result<(), Skip> {
    let dir = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
    // SAFETY: a valid fd.
    sys(unsafe { libc::fchown(dst.as_raw_fd(), st.st_uid, st.st_gid) })?;
    let names = xattr_names(src)?;
    // ACLs the target picked up from its directory's default go first.
    for acl in [ACL_ACCESS, ACL_DEFAULT] {
        if !names.iter().any(|n| n.as_c_str() == acl) {
            // SAFETY: a valid fd and a NUL-terminated name.
            unsafe { libc::fremovexattr(dst.as_raw_fd(), acl.as_ptr()) };
        }
    }
    let mut mode = st.st_mode & 0o7777;
    if !privileged && !dir {
        mode &= !(libc::S_ISUID | libc::S_ISGID);
    }
    // After the chown, which clears setuid and setgid.
    // SAFETY: a valid fd.
    sys(unsafe { libc::fchmod(dst.as_raw_fd(), mode) })?;
    for n in names {
        let b = n.to_bytes();
        let keep = (b.starts_with(b"user.") && !b.starts_with(b"user.overlay."))
            || n.as_c_str() == ACL_ACCESS
            || (dir && n.as_c_str() == ACL_DEFAULT)
            || (privileged && !dir && b == b"security.capability");
        if !keep {
            continue;
        }
        let v = get_xattr(src, &n)?;
        // SAFETY: a valid fd, a NUL-terminated name, a buffer of v.len().
        sys(unsafe {
            libc::fsetxattr(dst.as_raw_fd(), n.as_ptr(), v.as_ptr().cast(), v.len(), 0)
        })?;
    }
    let times = [
        libc::timespec {
            tv_sec: st.st_atime,
            tv_nsec: st.st_atime_nsec,
        },
        libc::timespec {
            tv_sec: st.st_mtime,
            tv_nsec: st.st_mtime_nsec,
        },
    ];
    // SAFETY: a valid fd and two timespecs.
    sys(unsafe { libc::futimens(dst.as_raw_fd(), times.as_ptr()) })
}

/// The box's regular file `src`, written to a temporary name in `dir`,
/// given its attributes, synced, and renamed over `name`. On any failure
/// the temporary is removed and `name` is as it was.
fn write(
    dir: BorrowedFd,
    name: &CStr,
    upper: &Upper,
    src: &[u8],
    privileged: bool,
) -> Result<(), Skip> {
    let (sdir, sname) = src_at(upper, src)?;
    let f = boxfs::openat(sdir.as_fd(), &sname, boxfs::FILE_FLAGS).map_err(failed)?;
    let st = boxfs::fstat(f.as_fd()).map_err(failed)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(Skip::Error("the box's copy isn't a regular file".into()));
    }
    let tmp = temp_name();
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: a valid fd, a NUL-terminated name, a mode.
    let t = unsafe { libc::openat(dir.as_raw_fd(), tmp.as_ptr(), flags, 0o600) };
    if t < 0 {
        return Err(failed(boxfs::last_err()));
    }
    // SAFETY: t was just returned to us and nothing else owns it.
    let mut t = File::from(unsafe { OwnedFd::from_raw_fd(t) });
    let mut f = File::from(f);
    let r = (|| {
        std::io::copy(&mut f, &mut t).map_err(failed)?;
        attrs(t.as_fd(), f.as_fd(), &st, privileged)?;
        t.sync_all().map_err(failed)?;
        // SAFETY: a valid fd and NUL-terminated names.
        sys(unsafe {
            libc::renameat(
                dir.as_raw_fd(),
                tmp.as_ptr(),
                dir.as_raw_fd(),
                name.as_ptr(),
            )
        })
    })();
    if r.is_err() {
        // SAFETY: a valid fd and a NUL-terminated name.
        unsafe { libc::unlinkat(dir.as_raw_fd(), tmp.as_ptr(), 0) };
    }
    r
}

/// The box's link `src`, made under a temporary name in `dir`, given its
/// owner and times, and renamed over `name`. Never followed.
fn symlink(dir: BorrowedFd, name: &CStr, upper: &Upper, src: &[u8]) -> Result<(), Skip> {
    let (sdir, sname) = src_at(upper, src)?;
    let st = boxfs::lstatat(sdir.as_fd(), &sname).map_err(failed)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFLNK {
        return Err(Skip::Error("the box's copy isn't a link".into()));
    }
    let target = boxfs::readlink(sdir.as_fd(), &sname)
        .ok_or_else(|| Skip::Error("the box's link can't be read".into()))?;
    let target = CString::new(target).map_err(|_| Skip::Error("a NUL in the link".into()))?;
    let tmp = temp_name();
    let (d, nofollow) = (dir.as_raw_fd(), libc::AT_SYMLINK_NOFOLLOW);
    // SAFETY: a valid fd and NUL-terminated strings.
    sys(unsafe { libc::symlinkat(target.as_ptr(), d, tmp.as_ptr()) })?;
    let times = [
        libc::timespec {
            tv_sec: st.st_atime,
            tv_nsec: st.st_atime_nsec,
        },
        libc::timespec {
            tv_sec: st.st_mtime,
            tv_nsec: st.st_mtime_nsec,
        },
    ];
    // SAFETY: a valid fd, NUL-terminated names, two timespecs.
    let r = sys(unsafe { libc::fchownat(d, tmp.as_ptr(), st.st_uid, st.st_gid, nofollow) })
        .and_then(|_| sys(unsafe { libc::utimensat(d, tmp.as_ptr(), times.as_ptr(), nofollow) }))
        .and_then(|_| sys(unsafe { libc::renameat(d, tmp.as_ptr(), d, name.as_ptr()) }));
    if r.is_err() {
        // SAFETY: a valid fd and a NUL-terminated name.
        unsafe { libc::unlinkat(d, tmp.as_ptr(), 0) };
    }
    r
}

/// The box's directory `src` made as `name` in `dir`, or given to the
/// one there, whose ctime must still be `was`.
fn mkdir(
    dir: BorrowedFd,
    name: &CStr,
    upper: &Upper,
    src: &[u8],
    was: Option<u64>,
) -> Result<(), Skip> {
    let (sdir, sname) = src_at(upper, src)?;
    let s = boxfs::openat(sdir.as_fd(), &sname, boxfs::DIR_FLAGS).map_err(failed)?;
    let st = boxfs::fstat(s.as_fd()).map_err(failed)?;
    if was.is_none() {
        // SAFETY: a valid fd and a NUL-terminated name.
        sys(unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) })?;
    }
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let d = boxfs::openat(dir, name, flags).map_err(|e| match errno(&e) {
        libc::ELOOP | libc::ENOTDIR => Skip::Conflict(Conflict::ChangedSinceQuarantine),
        _ => failed(e),
    })?;
    if was.is_some() && Some(ctime_ns(&boxfs::fstat(d.as_fd()).map_err(failed)?)) != was {
        return Err(Skip::Conflict(Conflict::ChangedSinceQuarantine));
    }
    attrs(d.as_fd(), s.as_fd(), &st, false)
}

/// One step on the host. Nothing is done unless the target is as the
/// plan saw it.
fn apply(s: &Step, upper: &Upper, root: BorrowedFd) -> Result<(), Skip> {
    let (Step::Write { was, .. }
    | Step::Mkdir { was, .. }
    | Step::Symlink { was, .. }
    | Step::Delete { was, .. }) = s
    else {
        return Ok(());
    };
    let (dir, name) = reach(root, s.path())?;
    let now = now(dir.as_fd(), &name)?;
    if now.map(|n| n.0) != *was {
        return Err(Skip::Conflict(match was {
            None => Conflict::ExistsWhereBoxCreated,
            Some(_) => Conflict::ChangedSinceQuarantine,
        }));
    }
    if matches!(now, Some((_, FileType::Char | FileType::Block))) {
        return Err(Skip::Device);
    }
    let d = dir.as_fd();
    match s {
        Step::Write {
            src, privileged, ..
        } => write(d, &name, upper, src, *privileged),
        Step::Symlink { src, .. } => symlink(d, &name, upper, src),
        Step::Mkdir { src, was, .. } => mkdir(d, &name, upper, src, *was),
        Step::Delete { .. } => match now {
            None => Ok(()),
            Some((_, t)) => {
                let flag = if t == FileType::Dir {
                    libc::AT_REMOVEDIR
                } else {
                    0
                };
                // SAFETY: a valid fd and a NUL-terminated name.
                match unsafe { libc::unlinkat(d.as_raw_fd(), name.as_ptr(), flag) } {
                    0 => Ok(()),
                    _ if errno(&boxfs::last_err()) == libc::ENOTEMPTY => Err(Skip::Error(
                        "a directory with something in it; merge deletes only an empty one".into(),
                    )),
                    _ => Err(failed(boxfs::last_err())),
                }
            }
        },
        Step::Skip { .. } => Ok(()),
    }
}

/// Runs `restorecon` on a merged path; an error is noted on its line.
pub type Relabel<'a> = &'a mut dyn FnMut(&[u8]) -> Result<(), String>;

/// Carries out `steps` on the host below `host_root`, reading the box's
/// side from `upper`, and logs each step and each skip to `log`, a line
/// each. Returns the steps it couldn't do, as the skips they became.
pub fn execute(
    steps: &[Step],
    upper: &Upper,
    host_root: BorrowedFd,
    log: &mut impl Write,
    restorecon: Relabel,
) -> Vec<Step> {
    let mut turned = Vec::new();
    for (i, s) in steps.iter().enumerate() {
        let entry = match apply(s, upper, host_root) {
            Ok(()) => {
                let mut l = line(s);
                if matches!(
                    s,
                    Step::Write { .. } | Step::Mkdir { .. } | Step::Symlink { .. }
                ) {
                    if let Err(e) = restorecon(s.path()) {
                        l += &format!(" (restorecon: {})", aegis_proto::clean(&e));
                    }
                }
                l
            }
            Err(why) => {
                let k = Step::skip(s.path(), why);
                let l = line(&k);
                turned.push(k);
                l
            }
        };
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        // One write a line, so lines appended by two runs never interleave.
        if log
            .write_all(format!("{secs} {entry}\n").as_bytes())
            .and_then(|_| log.flush())
            .is_err()
        {
            // Nothing more without a record of it.
            let why = || Skip::Error("box/merge.log can't be written; stopped".into());
            turned.extend(
                steps[i + 1..]
                    .iter()
                    .filter(|s| !matches!(s, Step::Skip { .. }))
                    .map(|s| Step::skip(s.path(), why())),
            );
            break;
        }
    }
    turned
}

/// The incident's root executable, from `incident.json`.
pub fn root_exe(incident: &Value) -> Result<&str, String> {
    incident["root"]["exe"]
        .as_str()
        .filter(|p| p.starts_with('/'))
        .ok_or_else(|| "the incident names no root executable".into())
}

/// The allowlist entry `merge --allow` adds for the incident's root
/// executable: a SHA-256 pin, and the list that forgives each signal that
/// fired. Refused unless the box's result carries the hash it saw before
/// the dump and the file still hashes to it (`exe_sha256_now`).
pub fn allow_rule(
    incident: &Value,
    exe_sha256_now: &str,
    seen: Option<&str>,
) -> Result<String, String> {
    let exe = root_exe(incident)?;
    let seen = seen.ok_or("the box's result.json carries no hash of the root executable")?;
    if exe_sha256_now != seen {
        return Err(format!(
            "{exe} hashes to {exe_sha256_now} now, not the {seen} the box saw; not allowing it"
        ));
    }
    let mut lists = BTreeSet::new();
    for e in incident["evidence"].as_array().into_iter().flatten() {
        match e["signal"].as_str() {
            Some("memfd_create" | "memfd_exec") => lists.insert("memfd_callers"),
            Some("ptrace_system_daemon") => lists.insert("ptrace_tracers"),
            Some("egress_scan") => lists.insert("scan_binaries"),
            _ => false,
        };
    }
    let mut al = toml::Table::new();
    for l in lists {
        al.insert(l.into(), toml::Value::Array(vec![exe.into()]));
    }
    let mut pinned = toml::Table::new();
    pinned.insert(exe.into(), seen.into());
    al.insert("pinned".into(), pinned.into());
    let mut t = toml::Table::new();
    t.insert("allowlist".into(), al.into());
    toml::to_string(&t).map_err(|e| e.to_string())
}

fn merge_tables(a: &mut toml::Table, b: toml::Table) {
    for (k, v) in b {
        match (a.get_mut(&k), v) {
            (Some(toml::Value::Table(x)), toml::Value::Table(y)) => merge_tables(x, y),
            (Some(toml::Value::Array(x)), toml::Value::Array(y)) => {
                for i in y {
                    if !x.contains(&i) {
                        x.push(i);
                    }
                }
            }
            (_, v) => {
                a.insert(k, v);
            }
        }
    }
}

/// `existing` (a drop-in's text) with `rule` added: lists joined, a pin
/// for the same path replaced. Written out whole, so comments go.
pub fn add_rule(existing: &str, rule: &str) -> Result<String, String> {
    let mut a: toml::Table =
        toml::from_str(existing).map_err(|e| format!("it doesn't parse: {}", e.message()))?;
    let b: toml::Table = toml::from_str(rule).map_err(|e| e.message().to_string())?;
    merge_tables(&mut a, b);
    toml::to_string(&a).map_err(|e| e.to_string())
}

/// The SHA-256 of the regular file at `path` below `root`, in hex,
/// reached through no link.
pub fn sha256_of(root: BorrowedFd, path: &str) -> Result<String, String> {
    let rel = CString::new(path.trim_start_matches('/')).map_err(|_| "a NUL in the path")?;
    let fd = openat2(
        root,
        &rel,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    )
    .map_err(|e| format!("{path}: {e}"))?;
    let st = boxfs::fstat(fd.as_fd()).map_err(|e| format!("{path}: {e}"))?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(format!("{path}: not a regular file"));
    }
    let mut f = File::from(fd);
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 << 10];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("{path}: {e}")),
        }
    }
    let d: [u8; 32] = h.finalize().into();
    Ok(d.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boxfs::Change;
    use aegis_proto::boxed::{Mounts, Seeded, UpperMount};
    use serde_json::json;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{symlink as ln, MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    const BASE: u64 = 1_000;

    /// A host as a map of paths; every ancestor must be a directory.
    #[derive(Default)]
    struct Fake(BTreeMap<Vec<u8>, HostStat>);

    impl Fake {
        fn with(mut self, p: &str, t: FileType, ctime_ns: u64) -> Self {
            self.0.insert(
                p.as_bytes().to_vec(),
                HostStat {
                    ctime_ns,
                    file_type: t,
                },
            );
            self
        }
    }

    impl HostView for Fake {
        fn stat(&self, p: &[u8]) -> Result<Option<HostStat>, Conflict> {
            let mut up = Vec::new();
            let mut a = p;
            while let Some(q) = parent(a).filter(|q| *q != b"/") {
                up.push(q);
                a = q;
            }
            for q in up.iter().rev() {
                match self.0.get(*q).map(|s| s.file_type) {
                    Some(FileType::Dir) => {}
                    Some(FileType::Symlink) => return Err(Conflict::SymlinkOnPath),
                    _ => return Err(Conflict::ParentGone),
                }
            }
            Ok(self.0.get(p).copied())
        }
        fn list(&self, p: &[u8], max: usize) -> Result<Vec<Vec<u8>>, Conflict> {
            Ok(self
                .0
                .keys()
                .filter(|k| parent(k) == Some(p))
                .map(|k| k[p.len() + 1..].to_vec())
                .take(max + 1)
                .collect())
        }
    }

    fn ch(kind: Kind, p: &str, t: FileType) -> Change {
        Change {
            kind,
            tree_path: p.as_bytes().to_vec(),
            host_path: Some(p.as_bytes().to_vec()),
            file_type: t,
            size: 1,
            device: matches!(t, FileType::Char | FileType::Block) && kind != Kind::Deleted,
            setid: false,
            fcaps: false,
            src: format!("u/0{p}").into_bytes(),
        }
    }

    fn walk_of(changes: Vec<Change>) -> Walk {
        Walk {
            changes,
            ..Walk::default()
        }
    }

    fn paths(p: &[&str]) -> Approve {
        Approve::Paths(p.iter().map(|p| p.as_bytes().to_vec()).collect())
    }

    fn sk(p: &str, why: Skip) -> Step {
        Step::skip(p.as_bytes(), why)
    }

    fn write(p: &str, was: Option<u64>) -> Step {
        Step::Write {
            path: p.as_bytes().to_vec(),
            src: format!("u/0{p}").into_bytes(),
            was,
            privileged: false,
        }
    }

    fn del(p: &str, was: Option<u64>) -> Step {
        Step::Delete {
            path: p.as_bytes().to_vec(),
            was,
        }
    }

    fn mixed() -> (Walk, Fake) {
        let w = walk_of(vec![
            ch(Kind::Added, "/new", FileType::File),
            ch(Kind::Modified, "/mod", FileType::File),
            ch(Kind::Deleted, "/gone", FileType::File),
            ch(Kind::Meta, "/meta", FileType::Dir),
            ch(Kind::Added, "/link", FileType::Symlink),
            ch(Kind::Replaced, "/rep", FileType::File),
        ]);
        let h = Fake::default()
            .with("/mod", FileType::File, BASE)
            .with("/gone", FileType::File, BASE)
            .with("/meta", FileType::Dir, BASE)
            .with("/rep", FileType::Symlink, BASE);
        (w, h)
    }

    fn acts(steps: &[Step]) -> Vec<&Step> {
        steps
            .iter()
            .filter(|s| !matches!(s, Step::Skip { .. }))
            .collect()
    }

    #[test]
    fn nothing_unapproved_is_touched() {
        let (w, h) = mixed();
        let s = plan(&w, &h, BASE, &Approve::None, &Opts::default());
        assert_eq!(s.len(), w.changes.len());
        for (s, c) in s.iter().zip(&w.changes) {
            assert_eq!(
                *s,
                Step::skip(c.host_path.as_deref().unwrap(), Skip::Unapproved)
            );
        }
        // Approving one path touches that one only.
        let s = plan(&w, &h, BASE, &paths(&["/mod"]), &Opts::default());
        assert_eq!(acts(&s), [&write("/mod", Some(BASE))]);
    }

    #[test]
    fn approve_all_still_skips_conflicts_devices_privileged_and_box_only() {
        let mut box_only = ch(Kind::Added, "/run/x", FileType::File);
        box_only.host_path = None;
        let mut suid = ch(Kind::Added, "/suid", FileType::File);
        suid.setid = true;
        let w = walk_of(vec![
            ch(Kind::Added, "/ok", FileType::File),
            ch(Kind::Modified, "/late", FileType::File),
            ch(Kind::Added, "/dev0", FileType::Char),
            suid,
            box_only,
        ]);
        let h = Fake::default().with("/late", FileType::File, BASE + 1);
        let s = plan(&w, &h, BASE, &Approve::All, &Opts::default());
        assert_eq!(
            s,
            [
                write("/ok", None),
                sk("/late", Skip::Conflict(Conflict::ChangedSinceQuarantine)),
                sk("/dev0", Skip::Device),
                sk("/suid", Skip::Privileged),
                sk("/run/x", Skip::BoxOnly),
            ]
        );
    }

    #[test]
    fn a_host_ctime_after_the_baseline_is_a_conflict() {
        let w = walk_of(vec![ch(Kind::Modified, "/f", FileType::File)]);
        let at = |ctime| {
            let h = Fake::default().with("/f", FileType::File, ctime);
            plan(&w, &h, BASE, &Approve::All, &Opts::default())
        };
        assert_eq!(
            at(BASE + 1),
            [sk("/f", Skip::Conflict(Conflict::ChangedSinceQuarantine))]
        );
        assert_eq!(at(BASE), [write("/f", Some(BASE))]);
        // A whiteout over a file changed since is one too.
        let w = walk_of(vec![ch(Kind::Deleted, "/f", FileType::File)]);
        let h = Fake::default().with("/f", FileType::File, BASE + 1);
        assert_eq!(
            plan(&w, &h, BASE, &Approve::All, &Opts::default()),
            [sk("/f", Skip::Conflict(Conflict::ChangedSinceQuarantine))]
        );
    }

    #[test]
    fn a_host_file_where_the_box_created_one_is_a_conflict() {
        let w = walk_of(vec![ch(Kind::Added, "/f", FileType::File)]);
        // An old ctime doesn't help: the box thought there was nothing.
        let h = Fake::default().with("/f", FileType::File, 1);
        assert_eq!(
            plan(&w, &h, BASE, &Approve::All, &Opts::default()),
            [sk("/f", Skip::Conflict(Conflict::ExistsWhereBoxCreated))]
        );
    }

    #[test]
    fn a_missing_parent_is_a_conflict() {
        let w = walk_of(vec![ch(Kind::Modified, "/gone/f", FileType::File)]);
        assert_eq!(
            plan(&w, &Fake::default(), BASE, &Approve::All, &Opts::default()),
            [sk("/gone/f", Skip::Conflict(Conflict::ParentGone))]
        );
        // A parent this plan makes first isn't missing, unless it was
        // never approved.
        let w = walk_of(vec![
            ch(Kind::Added, "/d", FileType::Dir),
            ch(Kind::Added, "/d/f", FileType::File),
        ]);
        let s = plan(&w, &Fake::default(), BASE, &Approve::All, &Opts::default());
        assert_eq!(s[1], write("/d/f", None));
        let s = plan(
            &w,
            &Fake::default(),
            BASE,
            &paths(&["/d/f"]),
            &Opts::default(),
        );
        assert_eq!(s[1], sk("/d/f", Skip::Conflict(Conflict::ParentGone)));
        // Nor is a parent symlink ever gone through.
        let h = Fake::default().with("/l", FileType::Symlink, 1);
        let w = walk_of(vec![ch(Kind::Added, "/l/f", FileType::File)]);
        assert_eq!(
            plan(&w, &h, BASE, &Approve::All, &Opts::default()),
            [sk("/l/f", Skip::Conflict(Conflict::SymlinkOnPath))]
        );
    }

    #[test]
    fn two_uppers_that_disagree_about_one_host_path_conflict() {
        let mut b = ch(Kind::Added, "/f", FileType::File);
        b.tree_path = b"/other/f".to_vec();
        b.src = b"u/1/f".to_vec();
        let w = walk_of(vec![ch(Kind::Added, "/f", FileType::File), b]);
        let opts = Opts {
            confirmed_conflicts: [b"/f".to_vec()].into(),
            ..Opts::default()
        };
        // Confirming doesn't pick one of them.
        let s = plan(&w, &Fake::default(), BASE, &Approve::All, &opts);
        let k = sk("/f", Skip::Conflict(Conflict::TwoUppersDisagree));
        assert_eq!(s, [k.clone(), k]);
    }

    #[test]
    fn a_confirmed_conflict_is_merged_and_only_that_one() {
        let w = walk_of(vec![
            ch(Kind::Modified, "/a", FileType::File),
            ch(Kind::Modified, "/b", FileType::File),
            ch(Kind::Added, "/c", FileType::File),
        ]);
        let h = Fake::default()
            .with("/a", FileType::File, BASE + 5)
            .with("/b", FileType::File, BASE + 5)
            .with("/c", FileType::File, 1);
        let opts = Opts {
            confirmed_conflicts: [b"/a".to_vec(), b"/c".to_vec()].into(),
            ..Opts::default()
        };
        let s = plan(&w, &h, BASE, &paths(&["/a", "/b", "/c"]), &opts);
        assert_eq!(
            s,
            [
                write("/a", Some(BASE + 5)),
                sk("/b", Skip::Conflict(Conflict::ChangedSinceQuarantine)),
                write("/c", Some(1)),
            ]
        );
        // Confirming isn't approving.
        let s = plan(&w, &h, BASE, &paths(&["/b"]), &opts);
        assert_eq!(s[0], sk("/a", Skip::Unapproved));
    }

    #[test]
    fn an_opaque_directory_becomes_one_delete_per_host_entry_each_needing_approval() {
        let mut w = walk_of(vec![
            ch(Kind::Replaced, "/d", FileType::Dir),
            ch(Kind::Added, "/d/kept", FileType::File),
        ]);
        w.hidden.insert(b"/d/seeded".to_vec());
        let h = Fake::default()
            .with("/d", FileType::Dir, BASE)
            .with("/d/a", FileType::File, BASE)
            .with("/d/b", FileType::File, BASE)
            .with("/d/late", FileType::File, BASE + 1)
            .with("/d/kept", FileType::File, BASE)
            .with("/d/seeded", FileType::File, BASE);
        let s = plan(
            &w,
            &h,
            BASE,
            &paths(&["/d", "/d/a", "/d/late", "/d/kept"]),
            &Opts::default(),
        );
        assert_eq!(
            s,
            [
                Step::Mkdir {
                    path: b"/d".to_vec(),
                    src: b"u/0/d".to_vec(),
                    was: Some(BASE),
                },
                del("/d/a", Some(BASE)),
                sk("/d/b", Skip::Unapproved),
                sk("/d/late", Skip::Conflict(Conflict::ChangedSinceQuarantine)),
                // The box's own copy replaces the host's: not "exists".
                write("/d/kept", Some(BASE)),
            ]
        );
    }

    #[test]
    fn a_whiteout_deletes_the_host_path() {
        let w = walk_of(vec![
            ch(Kind::Deleted, "/f", FileType::File),
            ch(Kind::Deleted, "/never", FileType::Unknown),
        ]);
        let h = Fake::default().with("/f", FileType::File, BASE);
        assert_eq!(
            plan(&w, &h, BASE, &Approve::All, &Opts::default()),
            [del("/f", Some(BASE)), del("/never", None)]
        );
    }

    #[test]
    fn device_nodes_are_never_merged() {
        let w = walk_of(vec![
            ch(Kind::Added, "/c", FileType::Char),
            ch(Kind::Modified, "/b", FileType::Block),
            ch(Kind::Added, "/p", FileType::Fifo),
            ch(Kind::Added, "/s", FileType::Socket),
            // A whiteout over a host device: deleting one is touching it.
            ch(Kind::Deleted, "/hd", FileType::Char),
            // A file the box wrote where the host has a device.
            ch(Kind::Modified, "/hostdev", FileType::File),
            ch(Kind::Replaced, "/hostdir", FileType::Dir),
            // Flagged a device, whatever else it says.
            Change {
                device: true,
                ..ch(Kind::Deleted, "/flagged", FileType::File)
            },
        ]);
        let h = Fake::default()
            .with("/b", FileType::Block, 1)
            .with("/hd", FileType::Char, 1)
            .with("/flagged", FileType::File, 1)
            .with("/hostdev", FileType::Char, 1)
            .with("/hostdir", FileType::Block, 1);
        let every = Opts {
            allow_privileged: true,
            confirmed_conflicts: w
                .changes
                .iter()
                .map(|c| c.host_path.clone().unwrap())
                .collect(),
        };
        let s = plan(&w, &h, BASE, &Approve::All, &every);
        assert!(
            s.iter().all(|s| matches!(
                s,
                Step::Skip {
                    why: Skip::Device,
                    ..
                }
            )),
            "{s:?}"
        );
    }

    #[test]
    fn setuid_setgid_and_file_capabilities_need_allow_privileged() {
        let mut a = ch(Kind::Added, "/suid", FileType::File);
        a.setid = true;
        let mut b = ch(Kind::Added, "/caps", FileType::File);
        b.fcaps = true;
        let w = walk_of(vec![a, b]);
        let s = plan(&w, &Fake::default(), BASE, &Approve::All, &Opts::default());
        assert_eq!(
            s,
            [sk("/suid", Skip::Privileged), sk("/caps", Skip::Privileged)]
        );
        let opts = Opts {
            allow_privileged: true,
            ..Opts::default()
        };
        let s = plan(&w, &Fake::default(), BASE, &Approve::All, &opts);
        assert!(
            s.iter().all(|s| matches!(
                s,
                Step::Write {
                    privileged: true,
                    was: None,
                    ..
                }
            )),
            "{s:?}"
        );
    }

    #[test]
    fn dry_run_and_the_real_run_use_one_list() {
        let (w, h) = mixed();
        let opts = Opts::default();
        let before = plans();
        let dry = run(&w, &h, BASE, &Approve::All, &opts, None, Run::DryRun);
        assert_eq!(plans(), before + 1);
        let mut got = Vec::new();
        let mut exec = |s: &[Step]| {
            got = s.to_vec();
            Vec::new()
        };
        let out = run(
            &w,
            &h,
            BASE,
            &Approve::All,
            &opts,
            None,
            Run::Execute(&mut exec),
        );
        assert_eq!(plans(), before + 2, "one plan a run");
        assert_eq!(render(&got), dry);
        assert!(
            dry.contains("write /mod\n") && dry.contains("delete /gone\n"),
            "{dry}"
        );
        assert!(
            out.starts_with(&format!("{} done, 0 skipped", got.len())),
            "{out}"
        );
        // Asked one at a time, the steps are still that one plan's.
        let mut n = 0;
        let mut ask = |_: &Step| {
            n += 1;
            if n == 1 {
                Answer::Yes
            } else {
                Answer::Quit
            }
        };
        let dry = run(
            &w,
            &h,
            BASE,
            &Approve::All,
            &opts,
            Some(&mut ask),
            Run::DryRun,
        );
        assert_eq!(plans(), before + 3);
        assert_eq!(n, 2, "nothing asked after a quit");
        assert!(dry.ends_with("1 to do, 5 skipped\n"), "{dry}");
    }

    #[test]
    fn a_stale_cut_or_partly_unread_walk_is_refused() {
        assert!(mergeable(&Walk::default()).is_ok());
        let stale = Walk {
            stale: true,
            ..Walk::default()
        };
        assert!(mergeable(&stale)
            .unwrap_err()
            .contains("log wasn't replayed"));
        let cut = Walk {
            cut: true,
            ..Walk::default()
        };
        assert!(mergeable(&cut)
            .unwrap_err()
            .contains("didn't see all of it"));
        let unread = Walk {
            unread: 1,
            ..Walk::default()
        };
        assert!(mergeable(&unread).is_err());
    }

    #[test]
    fn prompt_answers_are_y_n_q_and_anything_else_is_n() {
        assert_eq!(answer("y\n"), Answer::Yes);
        assert_eq!(answer("q"), Answer::Quit);
        for no in ["n", "", "yes", "yy", "\u{1b}y"] {
            assert_eq!(answer(no), Answer::No, "{no:?}");
        }
        // Each path is asked once, a delete and a write on it alike.
        let s = vec![del("/x", Some(1)), write("/x", None), write("/y", None)];
        let mut asked = Vec::new();
        let out = ask_each(s, &mut |s| {
            asked.push(s.path().to_vec());
            Answer::No
        });
        assert_eq!(asked, [b"/x".to_vec(), b"/y".to_vec()]);
        assert!(out.iter().all(|s| matches!(
            s,
            Step::Skip {
                why: Skip::Unapproved,
                ..
            }
        )));
    }

    #[test]
    fn the_merge_log_adds_up_and_names_what_was_merged() {
        let log = b"1 write /a\n2 skip /b not approved\n3 conflict /c changed\n\
                    4 failed /d boom\n5 delete \"/e f\" (nothing there)\n6 write /g (restorecon: x)\n";
        assert_eq!(
            summarize(log),
            LogSummary {
                merged: 3,
                skipped: 1,
                conflicts: 1,
                failed: 1
            }
        );
        assert_eq!(
            summarize(log).to_string(),
            "3 merged, 1 skipped, 1 conflict, 1 failed"
        );
        let w = walk_of(
            ["/a", "/b", "/c", "/e f", "/g", "/a2"]
                .iter()
                .map(|p| ch(Kind::Added, p, FileType::File))
                .collect(),
        );
        // /a, "/e f" and /g are merged; /a2 isn't, though /a is its prefix.
        assert_eq!(unmerged(&w, log), 3);
    }

    #[test]
    fn allow_writes_a_pin_and_the_list_for_the_signal_that_fired() {
        let h = "ab".repeat(32);
        for (sig, list) in [
            ("memfd_create", Some("memfd_callers")),
            ("memfd_exec", Some("memfd_callers")),
            ("ptrace_system_daemon", Some("ptrace_tracers")),
            ("egress_scan", Some("scan_binaries")),
            ("tmp_exec", None),
        ] {
            let inc = json!({"root": {"exe": "/opt/a \"b\"\n"}, "evidence": [{"signal": sig}]});
            let r = allow_rule(&inc, &h, Some(&h)).unwrap();
            let t: toml::Table = toml::from_str(&r).unwrap();
            let al = t["allowlist"].as_table().unwrap();
            assert_eq!(
                al["pinned"]["/opt/a \"b\"\n"].as_str(),
                Some(h.as_str()),
                "{r}"
            );
            let lists: Vec<&String> = al.keys().filter(|k| *k != "pinned").collect();
            match list {
                Some(l) => {
                    assert_eq!(lists, [l], "{sig}: {r}");
                    assert_eq!(al[l][0].as_str(), Some("/opt/a \"b\"\n"));
                }
                None => assert!(lists.is_empty(), "{sig}: {r}"),
            }
        }
        // Added twice to one file: the lists join, the pin is replaced.
        let a = json!({"root": {"exe": "/opt/a"}, "evidence": [{"signal": "memfd_exec"}]});
        let b = json!({"root": {"exe": "/opt/b"}, "evidence": [{"signal": "memfd_exec"}]});
        let hb = "cd".repeat(32);
        let mut f = add_rule("", &allow_rule(&a, &h, Some(&h)).unwrap()).unwrap();
        f = add_rule(&f, &allow_rule(&b, &hb, Some(&hb)).unwrap()).unwrap();
        f = add_rule(&f, &allow_rule(&a, &hb, Some(&hb)).unwrap()).unwrap();
        let t: toml::Table = toml::from_str(&f).unwrap();
        let al = t["allowlist"].as_table().unwrap();
        assert_eq!(al["memfd_callers"].as_array().unwrap().len(), 2, "{f}");
        assert_eq!(al["pinned"]["/opt/a"].as_str(), Some(hb.as_str()));
        assert!(add_rule("[allowlist\n", "").is_err());
    }

    #[test]
    fn allow_refuses_when_the_executable_hashes_differently() {
        let inc = json!({"root": {"exe": "/opt/a"}, "evidence": []});
        let (a, b) = ("ab".repeat(32), "cd".repeat(32));
        let e = allow_rule(&inc, &a, Some(&b)).unwrap_err();
        assert!(e.contains("not allowing"), "{e}");
        let e = allow_rule(&inc, &a, None).unwrap_err();
        assert!(e.contains("no hash"), "{e}");
        let e = allow_rule(&json!({"root": {}}), &a, Some(&a)).unwrap_err();
        assert!(e.contains("no root executable"), "{e}");
    }

    /// A box image (`img/u/0`) and a host root side by side, on tmpfs.
    struct Fx {
        base: PathBuf,
    }

    impl Fx {
        fn new(name: &str) -> Self {
            let shm = Path::new("/dev/shm");
            let tmp = if shm.is_dir() {
                shm.to_path_buf()
            } else {
                std::env::temp_dir()
            };
            let base = tmp.join(format!("aegisctl-merge-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(base.join("img/u/0")).unwrap();
            fs::create_dir_all(base.join("host")).unwrap();
            Fx { base }
        }
        fn up(&self, rel: &str) -> PathBuf {
            self.base.join("img/u/0").join(rel)
        }
        fn host(&self, rel: &str) -> PathBuf {
            self.base.join("host").join(rel)
        }
        fn upper(&self) -> Upper {
            Upper::at(&self.base.join("img")).unwrap()
        }
        fn hostv(&self) -> Host {
            Host::open(&self.base.join("host")).unwrap()
        }
        fn walk(&self) -> Walk {
            let m = Mounts {
                uppers: vec![UpperMount {
                    n: 0,
                    mount_point: "/".into(),
                    dev: "7:0".into(),
                    fs_root: "/".into(),
                    host_path: Some("/".into()),
                }],
            };
            boxfs::walk(
                &self.upper(),
                &m,
                &Seeded::default(),
                &self.base.join("host"),
            )
        }
        /// Plans everything against the real host view, a baseline after now.
        fn plan(&self) -> Vec<Step> {
            plan(
                &self.walk(),
                &self.hostv(),
                far(),
                &Approve::All,
                &Opts::default(),
            )
        }
        fn exec(&self, steps: &[Step]) -> (Vec<Step>, Vec<Vec<u8>>, String) {
            let mut log = Vec::new();
            let mut relabelled = Vec::new();
            let mut relabel = |p: &[u8]| {
                relabelled.push(p.to_vec());
                Ok(())
            };
            let h = self.hostv();
            let t = execute(steps, &self.upper(), h.fd(), &mut log, &mut relabel);
            (t, relabelled, String::from_utf8(log).unwrap())
        }
        fn temps(&self, rel: &str) -> Vec<String> {
            fs::read_dir(self.host(rel))
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with(".aegis-merge"))
                .collect()
        }
    }

    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    /// A baseline an hour from now: nothing on the host is after it.
    fn far() -> u64 {
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        d.as_nanos() as u64 + 3_600_000_000_000
    }

    fn cs(p: &Path) -> CString {
        CString::new(p.as_os_str().as_bytes()).unwrap()
    }

    fn set_x(p: &Path, k: &CStr, v: &[u8]) -> bool {
        // SAFETY: NUL-terminated path and name, a buffer of v.len().
        unsafe { libc::lsetxattr(cs(p).as_ptr(), k.as_ptr(), v.as_ptr().cast(), v.len(), 0) == 0 }
    }

    fn get_x(p: &Path, k: &CStr) -> Option<Vec<u8>> {
        let mut b = vec![0u8; 4096];
        // SAFETY: NUL-terminated path and name, a buffer of b.len().
        let n =
            unsafe { libc::lgetxattr(cs(p).as_ptr(), k.as_ptr(), b.as_mut_ptr().cast(), b.len()) };
        (n >= 0).then(|| {
            b.truncate(n as usize);
            b
        })
    }

    /// An access ACL giving uid 1000 rwx.
    fn acl() -> Vec<u8> {
        let mut v = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (0x01u16, 6u16, u32::MAX),
            (0x02, 7, 1000),
            (0x04, 4, u32::MAX),
            (0x10, 7, u32::MAX),
            (0x20, 0, u32::MAX),
        ] {
            v.extend(tag.to_le_bytes());
            v.extend(perm.to_le_bytes());
            v.extend(id.to_le_bytes());
        }
        v
    }

    fn set_times(p: &Path, sec: i64, nsec: i64) {
        let t = [libc::timespec {
            tv_sec: sec,
            tv_nsec: nsec,
        }; 2];
        // SAFETY: a NUL-terminated path and two timespecs.
        let r = unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                cs(p).as_ptr(),
                t.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        assert_eq!(r, 0);
    }

    #[test]
    fn a_file_lands_by_rename_with_owner_mode_times_acls_and_user_xattrs() {
        let f = Fx::new("lands");
        fs::write(f.host("f"), "old").unwrap();
        let old_ino = fs::metadata(f.host("f")).unwrap().ino();
        let src = f.up("f");
        fs::write(&src, "new").unwrap();
        std::os::unix::fs::chown(&src, Some(1234), Some(1235)).unwrap();
        fs::set_permissions(&src, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(set_x(&src, c"user.note", b"kept"));
        let acl_ok = set_x(&src, ACL_ACCESS, &acl());
        if !acl_ok {
            eprintln!("skipped the ACL case: this filesystem takes no POSIX ACLs");
        }
        let trusted = set_x(&src, c"trusted.overlay.origin", b"x");
        let label = set_x(&src, c"security.selinux", b"system_u:object_r:shadow_t:s0");
        if !trusted {
            eprintln!("skipped the trusted.overlay.* case: needs CAP_SYS_ADMIN");
        }
        if !label {
            eprintln!("skipped the security.selinux case: no label this policy lets us set");
        }
        set_times(&src, 1_000_000_000, 123);
        let s = f.plan();
        assert_eq!(acts(&s).len(), 1, "{s:?}");
        let (t, relabelled, _) = f.exec(&s);
        assert!(t.is_empty(), "{t:?}");
        let (a, b) = (
            fs::symlink_metadata(&src).unwrap(),
            fs::symlink_metadata(f.host("f")).unwrap(),
        );
        assert_ne!(b.ino(), old_ino, "renamed over, not written in place");
        assert_eq!((b.uid(), b.gid(), b.mode()), (a.uid(), a.gid(), a.mode()));
        assert_eq!((b.mtime(), b.mtime_nsec()), (1_000_000_000, 123));
        assert_eq!((b.atime(), b.atime_nsec()), (1_000_000_000, 123));
        assert_eq!(fs::read(f.host("f")).unwrap(), b"new");
        assert_eq!(
            get_x(&f.host("f"), c"user.note").as_deref(),
            Some(&b"kept"[..])
        );
        if acl_ok {
            assert_eq!(get_x(&f.host("f"), ACL_ACCESS), get_x(&src, ACL_ACCESS));
        }
        assert_eq!(get_x(&f.host("f"), c"trusted.overlay.origin"), None);
        if label {
            assert_ne!(
                get_x(&f.host("f"), c"security.selinux").as_deref(),
                Some(&b"system_u:object_r:shadow_t:s0"[..])
            );
        }
        assert_eq!(
            relabelled,
            [b"/f".to_vec()],
            "restorecon once per merged path"
        );
        assert!(f.temps("").is_empty());
    }

    #[test]
    fn a_failed_write_leaves_the_old_file_and_no_temporary() {
        let f = Fx::new("fails");
        // The rename itself fails: a file can't replace a directory.
        fs::create_dir(f.host("d")).unwrap();
        fs::write(f.host("d/inside"), "host").unwrap();
        fs::write(f.up("d"), "box").unwrap();
        let ctime = ctime_ns(&boxfs::lstatat(f.hostv().fd(), c"d").unwrap());
        let s = [write("/d", Some(ctime))];
        let (t, relabelled, log) = f.exec(&s);
        assert!(
            matches!(
                &t[..],
                [Step::Skip {
                    why: Skip::Error(_),
                    ..
                }]
            ),
            "{t:?}"
        );
        assert_eq!(fs::read(f.host("d/inside")).unwrap(), b"host");
        assert!(f.temps("").is_empty(), "{:?}", f.temps(""));
        assert!(relabelled.is_empty());
        assert!(log.contains(" failed /d "), "{log}");
        // A box copy that isn't a regular file fails before anything is made.
        fs::write(f.host("x"), "host").unwrap();
        ln("/etc/shadow", f.up("x")).unwrap();
        let ctime = ctime_ns(&boxfs::lstatat(f.hostv().fd(), c"x").unwrap());
        let (t, _, _) = f.exec(&[write("/x", Some(ctime))]);
        assert_eq!(t.len(), 1);
        assert_eq!(fs::read(f.host("x")).unwrap(), b"host");
        assert!(f.temps("").is_empty());
    }

    #[test]
    fn symlinks_are_recreated_not_followed() {
        let f = Fx::new("links");
        let outside = f.base.join("sentinel");
        fs::write(&outside, "untouched").unwrap();
        ln("/etc/shadow", f.up("l")).unwrap();
        ln(&outside, f.host("l")).unwrap();
        // The box made a file where the host has a link to the sentinel.
        fs::write(f.up("w"), "box").unwrap();
        ln(&outside, f.host("w")).unwrap();
        let s = f.plan();
        assert_eq!(acts(&s).len(), 2, "{s:?}");
        let (t, relabelled, _) = f.exec(&s);
        assert!(t.is_empty(), "{t:?}");
        assert_eq!(
            fs::read_link(f.host("l")).unwrap(),
            Path::new("/etc/shadow")
        );
        let w = fs::symlink_metadata(f.host("w")).unwrap();
        assert!(w.file_type().is_file());
        assert_eq!(fs::read(f.host("w")).unwrap(), b"box");
        assert_eq!(fs::read(&outside).unwrap(), b"untouched");
        assert_eq!(relabelled.len(), 2);
    }

    #[test]
    fn execute_rechecks_a_target_that_changed_after_the_plan() {
        let f = Fx::new("recheck");
        for n in ["a", "b"] {
            fs::write(f.host(n), "old").unwrap();
            fs::write(f.up(n), "new").unwrap();
        }
        let s = f.plan();
        assert_eq!(acts(&s).len(), 2, "{s:?}");
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::set_permissions(f.host("a"), fs::Permissions::from_mode(0o600)).unwrap();
        let (t, _, log) = f.exec(&s);
        assert_eq!(
            t,
            [sk("/a", Skip::Conflict(Conflict::ChangedSinceQuarantine))]
        );
        assert_eq!(fs::read(f.host("a")).unwrap(), b"old");
        assert_eq!(fs::read(f.host("b")).unwrap(), b"new");
        assert!(log.contains(" conflict /a changed"), "{log}");
        // Something new where the plan saw nothing is one too.
        fs::write(f.up("c"), "box").unwrap();
        let s = f.plan();
        fs::write(f.host("c"), "host").unwrap();
        let (t, _, _) = f.exec(&s);
        assert!(
            t.contains(&sk("/c", Skip::Conflict(Conflict::ExistsWhereBoxCreated))),
            "{t:?}"
        );
        assert_eq!(fs::read(f.host("c")).unwrap(), b"host");
    }

    #[test]
    fn a_symlink_on_the_host_path_is_a_conflict_and_is_not_followed() {
        let f = Fx::new("swap");
        fs::create_dir(f.host("d")).unwrap();
        fs::write(f.host("d/f"), "old").unwrap();
        fs::create_dir(f.up("d")).unwrap();
        fs::set_permissions(f.up("d"), fs::metadata(f.host("d")).unwrap().permissions()).unwrap();
        fs::write(f.up("d/f"), "new").unwrap();
        let s = f.plan();
        assert_eq!(
            acts(&s),
            [&write(
                "/d/f",
                Some(ctime_ns(&boxfs::lstatat(f.hostv().fd(), c"d/f").unwrap()))
            )]
        );
        // The parent swapped for a link to another directory after the plan.
        let elsewhere = f.base.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join("f"), "elsewhere").unwrap();
        fs::rename(f.host("d"), f.host("d.real")).unwrap();
        ln(&elsewhere, f.host("d")).unwrap();
        let (t, _, _) = f.exec(&s);
        assert_eq!(t, [sk("/d/f", Skip::Conflict(Conflict::SymlinkOnPath))]);
        assert_eq!(fs::read(elsewhere.join("f")).unwrap(), b"elsewhere");
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 1);
        // Planned now, it's the same conflict.
        assert!(f
            .plan()
            .contains(&sk("/d/f", Skip::Conflict(Conflict::SymlinkOnPath))));
        // A link to a directory inside the host root isn't followed either.
        fs::create_dir(f.host("inside")).unwrap();
        fs::remove_file(f.host("d")).unwrap();
        ln("inside", f.host("d")).unwrap();
        let (t, _, _) = f.exec(&s);
        assert_eq!(t, [sk("/d/f", Skip::Conflict(Conflict::SymlinkOnPath))]);
        assert_eq!(fs::read_dir(f.host("inside")).unwrap().count(), 0);
    }

    #[test]
    fn every_step_and_every_skip_is_logged() {
        let f = Fx::new("log");
        fs::write(f.up("ok"), "box").unwrap();
        let s = [
            write("/ok", None),
            sk("/x\u{1b}[2J\ny", Skip::Unapproved),
            del("/no/such", Some(1)),
            sk("/dev0", Skip::Device),
        ];
        let (t, _, log) = f.exec(&s);
        assert_eq!(t, [sk("/no/such", Skip::Conflict(Conflict::ParentGone))]);
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), s.len(), "{log}");
        assert!(lines[0].ends_with(" write /ok"), "{log}");
        assert!(
            lines[1].ends_with(" skip /x\\x1b[2J\\x0ay not approved"),
            "{log}"
        );
        assert!(log.chars().all(|c| c == '\n' || !c.is_control()), "{log:?}");
        assert!(
            lines[2].contains(" conflict /no/such its directory"),
            "{log}"
        );
        assert!(lines[3].contains(" skip /dev0 a device node"), "{log}");
        assert!(lines
            .iter()
            .all(|l| l.split(' ').next().unwrap().parse::<u64>().is_ok()));
    }

    #[test]
    fn mkdir_and_delete_do_what_they_say() {
        let f = Fx::new("dirs");
        fs::create_dir(f.up("new")).unwrap();
        fs::set_permissions(f.up("new"), fs::Permissions::from_mode(0o2751)).unwrap();
        set_times(&f.up("new"), 2_000_000_000, 7);
        fs::write(f.host("gone"), "x").unwrap();
        fs::create_dir(f.host("full")).unwrap();
        fs::write(f.host("full/x"), "x").unwrap();
        fs::create_dir(f.host("empty")).unwrap();
        let c = |n: &str| {
            let n = CString::new(n).unwrap();
            Some(ctime_ns(&boxfs::lstatat(f.hostv().fd(), &n).unwrap()))
        };
        let s = [
            Step::Mkdir {
                path: b"/new".to_vec(),
                src: b"u/0/new".to_vec(),
                was: None,
            },
            del("/gone", c("gone")),
            del("/full", c("full")),
            del("/empty", c("empty")),
            del("/never", None),
        ];
        let (t, relabelled, _) = f.exec(&s);
        assert!(
            matches!(&t[..], [Step::Skip { why: Skip::Error(e), .. }] if e.contains("empty one")),
            "{t:?}"
        );
        let m = fs::symlink_metadata(f.host("new")).unwrap();
        // A setgid directory is inheritance, kept without --allow-privileged.
        assert_eq!(m.mode() & 0o7777, 0o2751);
        assert_eq!((m.mtime(), m.mtime_nsec()), (2_000_000_000, 7));
        assert!(!f.host("gone").exists() && !f.host("empty").exists());
        assert!(f.host("full/x").exists());
        assert_eq!(
            relabelled,
            [b"/new".to_vec()],
            "nothing to label once deleted"
        );
    }

    #[test]
    fn privileged_bits_land_only_on_a_privileged_write() {
        let f = Fx::new("priv");
        fs::write(f.up("s"), "x").unwrap();
        fs::set_permissions(f.up("s"), fs::Permissions::from_mode(0o4755)).unwrap();
        // A v2 capability set: cap_net_raw permitted and effective.
        let mut caps = 0x0200_0001u32.to_le_bytes().to_vec();
        caps.extend(0x2000u32.to_le_bytes());
        caps.extend([0u8; 12]);
        let fcaps = set_x(&f.up("s"), c"security.capability", &caps);
        if !fcaps {
            eprintln!("skipped the file capabilities case: needs CAP_SETFCAP");
        }
        let src = |p: bool| Step::Write {
            path: b"/s".to_vec(),
            src: b"u/0/s".to_vec(),
            was: None,
            privileged: p,
        };
        let (t, _, _) = f.exec(&[src(false)]);
        assert!(t.is_empty(), "{t:?}");
        assert_eq!(fs::metadata(f.host("s")).unwrap().mode() & 0o7777, 0o755);
        assert_eq!(get_x(&f.host("s"), c"security.capability"), None);
        fs::remove_file(f.host("s")).unwrap();
        let (t, _, _) = f.exec(&[src(true)]);
        assert!(t.is_empty(), "{t:?}");
        assert_eq!(fs::metadata(f.host("s")).unwrap().mode() & 0o7777, 0o4755);
        if fcaps {
            assert!(get_x(&f.host("s"), c"security.capability").is_some());
        }
    }

    #[test]
    fn a_host_device_is_never_written_over_or_deleted() {
        let f = Fx::new("hostdev");
        // SAFETY: a NUL-terminated path.
        let made = unsafe {
            libc::mknod(
                cs(&f.host("dev")).as_ptr(),
                libc::S_IFCHR | 0o600,
                libc::makedev(1, 3),
            )
        } == 0;
        if !made {
            eprintln!("skipped: making a device node needs CAP_MKNOD");
            return;
        }
        fs::write(f.up("dev"), "box").unwrap();
        let c = Some(ctime_ns(&boxfs::lstatat(f.hostv().fd(), c"dev").unwrap()));
        let (t, _, _) = f.exec(&[write("/dev", c), del("/dev", c)]);
        assert_eq!(t, [sk("/dev", Skip::Device), sk("/dev", Skip::Device)]);
        let m = fs::symlink_metadata(f.host("dev")).unwrap();
        assert_eq!(m.mode() & libc::S_IFMT, libc::S_IFCHR);
    }

    #[test]
    fn sha256_of_reads_the_file_and_no_link() {
        let f = Fx::new("sha");
        fs::write(f.host("x"), "hello").unwrap();
        ln("x", f.host("l")).unwrap();
        let h = f.hostv();
        assert_eq!(
            sha256_of(h.fd(), "/x").unwrap(),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert!(sha256_of(h.fd(), "/l").is_err());
    }
}
