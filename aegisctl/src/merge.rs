// SPDX-License-Identifier: MIT OR Apache-2.0
//! `incidents merge` (design §4.9): what a dead box changed, put on the
//! host one approved path at a time. The upper layer and every name in
//! it are hostile, and the host may move while this runs, so the planner
//! is pure (it reads a `Walk` and a `HostView`, nothing else) and the
//! executor is small: each host target is reached from the host root
//! with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, its ctime is
//! read again just before it is replaced, and a file lands by rename.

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

use crate::boxfs::{self, shown, FileType, Kind, Meta, Upper, Walk};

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
    /// A file the helper put in the box (its CA), never the tree's.
    Seeded,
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
        meta: Meta,
    },
    /// A directory made, or one already there given the box's owner,
    /// mode, times and ACLs.
    Mkdir {
        path: Vec<u8>,
        src: Vec<u8>,
        was: Option<u64>,
        meta: Meta,
    },
    /// The box's link, made beside the path and renamed over it.
    Symlink {
        path: Vec<u8>,
        src: Vec<u8>,
        was: Option<u64>,
        meta: Meta,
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
    /// When it was made, where the filesystem records it.
    pub btime_ns: Option<u64>,
}

/// The host as the planner sees it, so it can be tested without one.
pub trait HostView {
    /// What is at `path`, no link followed on the way: `None` for
    /// nothing, and the conflict if the path can't be reached.
    fn stat(&self, path: &[u8]) -> Result<Option<HostStat>, Conflict>;
    /// The names in the directory `path`, at most `max + 1` of them.
    fn list(&self, path: &[u8], max: usize) -> Result<Vec<Vec<u8>>, Conflict>;
}

#[cfg(test)]
thread_local! {
    /// Calls to `plan` on this thread, so a test can see the CLI plans once.
    static PLANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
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
    #[cfg(test)]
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
        if walk.hidden.contains(hp) {
            out.push(Step::skip(hp, Skip::Seeded));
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
            // Made on the host since: the box's copy is new too, whatever
            // the walk, which compares with today's host, calls it.
            (_, Some(s))
                if kind != Kind::Deleted && s.btime_ns.is_some_and(|b| b > baseline_ns) =>
            {
                Some(Conflict::ExistsWhereBoxCreated)
            }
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
                meta: c.meta.clone(),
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
        let (path, src, meta) = (hp.to_vec(), c.src.clone(), c.meta.clone());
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
                    meta,
                }
            }
            FileType::Symlink => Step::Symlink {
                path,
                src,
                was: create_was,
                meta,
            },
            _ => Step::Write {
                path,
                src,
                was: create_was,
                privileged,
                meta,
            },
        });
    }
    out
}

/// One step as a line, without a timestamp.
pub fn line(s: &Step) -> String {
    let p = shown(s.path());
    let own = |m: &Meta| {
        format!(
            "{}:{} {:04o}{}",
            m.uid,
            m.gid,
            m.mode,
            if m.acl { " +acl" } else { "" }
        )
    };
    match s {
        Step::Write {
            meta, privileged, ..
        } => format!(
            "write {p} ({}, {} bytes){}",
            own(meta),
            meta.size,
            if *privileged {
                "; privileged: setuid/setgid/caps kept"
            } else {
                ""
            }
        ),
        Step::Mkdir {
            meta, was: None, ..
        } => format!("mkdir {p} ({})", own(meta)),
        Step::Mkdir { meta, .. } => format!("chown/chmod {p} ({})", own(meta)),
        Step::Symlink { meta, .. } => format!(
            "symlink {p} -> {} ({}:{})",
            shown(meta.target.as_deref().unwrap_or_default()),
            meta.uid,
            meta.gid
        ),
        Step::Delete { was: None, .. } => format!("delete {p} (nothing there)"),
        Step::Delete { .. } => format!("delete {p}"),
        Step::Skip { why, .. } => match why {
            Skip::Unapproved => format!("skip {p} not approved"),
            Skip::BoxOnly => format!("skip {p} box only, no host path"),
            Skip::Seeded => format!("skip {p} put there by the box helper, never merged"),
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
/// once a path, showing every operation on it (a delete and the create
/// that follows it, say); after a quit, the rest are no. Also says
/// whether it was quit.
pub fn ask_each(steps: Vec<Step>, ask: &mut dyn FnMut(&str) -> Answer) -> (Vec<Step>, bool) {
    let mut ops: BTreeMap<&[u8], Vec<String>> = BTreeMap::new();
    for s in steps.iter().filter(|s| !matches!(s, Step::Skip { .. })) {
        ops.entry(s.path()).or_default().push(line(s));
    }
    let mut said: BTreeMap<Vec<u8>, bool> = BTreeMap::new();
    let mut quit = false;
    for s in steps.iter().filter(|s| !matches!(s, Step::Skip { .. })) {
        if said.contains_key(s.path()) {
            continue;
        }
        let yes = !quit
            && match ask(&ops[s.path()].join(", then ")) {
                Answer::Yes => true,
                Answer::No => false,
                Answer::Quit => {
                    quit = true;
                    false
                }
            };
        said.insert(s.path().to_vec(), yes);
    }
    let steps = steps
        .into_iter()
        .map(|s| match said.get(s.path()) {
            Some(false) if !matches!(s, Step::Skip { .. }) => {
                Step::skip(s.path(), Skip::Unapproved)
            }
            _ => s,
        })
        .collect();
    (steps, quit)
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
    Execute(&'a mut dyn FnMut(&[Step]) -> Outcome),
}

/// What `execute` couldn't do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Steps that became skips: they failed, or the host moved under them.
    pub turned: Vec<Step>,
    /// Merged paths `restorecon` failed on, and its error.
    pub unlabelled: Vec<(Vec<u8>, String)>,
}

/// `incidents merge` past its checks: plans once, asks about each step if
/// `ask` is given, then renders that list or executes it, so the two
/// can't disagree. What to print, and whether everything planned was
/// done and labelled.
pub fn run(
    walk: &Walk,
    host: &dyn HostView,
    baseline_ns: u64,
    approve: &Approve,
    opts: &Opts,
    ask: Option<&mut dyn FnMut(&str) -> Answer>,
    how: Run,
) -> (String, bool) {
    let mut steps = plan(walk, host, baseline_ns, approve, opts);
    let mut o = String::new();
    if let Some(ask) = ask {
        let quit;
        (steps, quit) = ask_each(steps, ask);
        if quit {
            let n = steps
                .iter()
                .filter(|s| !matches!(s, Step::Skip { .. }))
                .count();
            o += &format!("merging {n} approved\n");
            // Said now, before the work, not with the summary after it.
            eprint!("{o}");
            o.clear();
        }
    }
    match how {
        Run::DryRun => (o + &render(&steps), true),
        Run::Execute(exec) => {
            let out = exec(&steps);
            let done = steps
                .iter()
                .filter(|s| !matches!(s, Step::Skip { .. }))
                .count()
                - out.turned.len();
            o += &format!("{done} done, {} skipped", steps.len() - done);
            if !out.unlabelled.is_empty() {
                o += &format!(", {} not relabelled", out.unlabelled.len());
            }
            o += "; each is in box/merge.log\n";
            for s in &out.turned {
                o += &line(s);
                o.push('\n');
            }
            for (p, e) in &out.unlabelled {
                o += &format!("restorecon failed {} {}\n", shown(p), aegis_proto::clean(e));
            }
            // A path approved by name that didn't land is a failure a
            // script must see; --approve-all promises no single path.
            let missed: Vec<&Step> = match approve {
                Approve::Paths(_) => steps
                    .iter()
                    .filter(|s| {
                        matches!(s, Step::Skip { why, .. } if *why != Skip::Unapproved)
                            && approve.has(s.path())
                    })
                    .collect(),
                _ => Vec::new(),
            };
            for s in &missed {
                o += &format!("approved but not merged: {}\n", line(s));
            }
            (o, out == Outcome::default() && missed.is_empty())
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
    /// Merged paths `restorecon` failed on.
    pub unlabelled: u64,
    /// The log was over `MAX_LOG`; only that much was counted.
    pub cut: bool,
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
        if self.unlabelled > 0 {
            write!(f, ", {} not relabelled", self.unlabelled)?;
        }
        if self.cut {
            write!(f, " (in its first {} MiB)", MAX_LOG >> 20)?;
        }
        Ok(())
    }
}

const MERGED: [&str; 5] = ["write", "mkdir", "chown/chmod", "symlink", "delete"];

/// How a log line says `restorecon` failed: after a tab, which no name
/// or error text can hold (each is escaped before it's written).
const RELABEL: &str = "\t(restorecon: ";

/// Most of `merge.log` read for `show` and `discard`.
pub const MAX_LOG: usize = 16 << 20;

/// `merge.log` by path: each path counted once, by its latest line,
/// so the counts are the box's state now, however many runs it took.
pub fn summarize(log: &[u8]) -> LogSummary {
    let mut s = LogSummary {
        cut: log.len() > MAX_LOG,
        ..LogSummary::default()
    };
    let log = String::from_utf8_lossy(&log[..log.len().min(MAX_LOG)]);
    let mut last: BTreeMap<&str, (&str, bool)> = BTreeMap::new();
    for l in log.lines() {
        let mut w = l.splitn(3, ' ').skip(1);
        let (Some(word), Some(rest)) = (w.next(), w.next()) else {
            continue;
        };
        last.insert(
            logged_path(rest),
            (word, rest.ends_with(')') && rest.contains(RELABEL)),
        );
    }
    for (word, unlabelled) in last.into_values() {
        match word {
            w if MERGED.contains(&w) => s.merged += 1,
            "skip" => s.skipped += 1,
            "conflict" => s.conflicts += 1,
            "failed" => s.failed += 1,
            _ => continue,
        }
        s.unlabelled += u64::from(unlabelled);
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
        rest.split([' ', '\t']).next().unwrap_or("")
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
    // Every component a name: none empty, `.` or `..`.
    let odd = path[1..]
        .split(|&b| b == b'/')
        .any(|c| c.is_empty() || c == b"." || c == b"..");
    if path[0] != b'/' || odd {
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
        // SAFETY: plain old data, filled by statx.
        let mut x: libc::statx = unsafe { std::mem::zeroed() };
        let flags = libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT;
        let mask = libc::STATX_BASIC_STATS | libc::STATX_BTIME;
        // SAFETY: a valid fd, a NUL-terminated name, an out-pointer we own.
        if unsafe { libc::statx(dir.as_raw_fd(), name.as_ptr(), flags, mask, &mut x) } != 0 {
            return match boxfs::last_err().kind() {
                ErrorKind::NotFound => Ok(None),
                _ => Err(Conflict::ParentGone),
            };
        }
        let ns = |t: libc::statx_timestamp| {
            (t.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(t.tv_nsec as u64)
        };
        Ok(Some(HostStat {
            ctime_ns: ns(x.stx_ctime),
            file_type: boxfs::file_type(x.stx_mode.into()),
            btime_ns: (x.stx_mask & libc::STATX_BTIME != 0).then(|| ns(x.stx_btime)),
        }))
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

// Test-only: runs between a step's copy and its rename (stage 1,
// before the target is checked again; stage 2, after), and between a
// new directory's lookup and its open (stage 3).
#[cfg(test)]
type Hook = Option<Box<dyn FnMut(u8)>>;

#[cfg(test)]
thread_local! {
    static HOOK: std::cell::RefCell<Hook> = const { std::cell::RefCell::new(None) };
}

fn hook(_stage: u8) {
    #[cfg(test)]
    HOOK.with(|h| {
        if let Some(f) = h.borrow_mut().as_mut() {
            f(_stage)
        }
    });
}

/// The target still as the plan saw it, read again on its name in the
/// held directory just before it is replaced.
fn still(dir: BorrowedFd, name: &CStr, was: Option<u64>) -> Result<(), Skip> {
    let now = match boxfs::lstatat(dir, name) {
        Ok(st) => Some(ctime_ns(&st)),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(failed(e)),
    };
    if now == was {
        return Ok(());
    }
    Err(Skip::Conflict(match was {
        None => Conflict::ExistsWhereBoxCreated,
        Some(_) => Conflict::ChangedSinceQuarantine,
    }))
}

const RENAME_NOREPLACE: libc::c_uint = 1;

/// `tmp` renamed to `name` in `dir`, after one last look at `name`. If the
/// plan saw nothing there, it never replaces something that appeared.
fn put(dir: BorrowedFd, tmp: &CStr, name: &CStr, was: Option<u64>) -> Result<(), Skip> {
    hook(1);
    still(dir, name, was)?;
    hook(2);
    let d = dir.as_raw_fd();
    let flags = if was.is_none() { RENAME_NOREPLACE } else { 0 };
    // SAFETY: a valid fd and NUL-terminated names.
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            d,
            tmp.as_ptr(),
            d,
            name.as_ptr(),
            flags,
        )
    };
    if r == 0 {
        return Ok(());
    }
    let e = boxfs::last_err();
    Err(if errno(&e) == libc::EEXIST {
        Skip::Conflict(Conflict::ExistsWhereBoxCreated)
    } else {
        failed(e)
    })
}

/// `src` into `dst` as it is, holes included: only the ranges that hold
/// data are copied, so a sparse file takes no more room on the host than
/// it did in the box.
fn copy_sparse(src: &File, dst: &File, size: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    let seek = |off: u64, whence| {
        // SAFETY: a valid fd.
        let r = unsafe { libc::lseek(src.as_raw_fd(), off as libc::off_t, whence) };
        if r < 0 {
            Err(boxfs::last_err())
        } else {
            Ok(r as u64)
        }
    };
    let mut buf = vec![0u8; 1 << 16];
    let mut off = 0;
    while off < size {
        let data = match seek(off, libc::SEEK_DATA) {
            Ok(d) => d,
            // No data past `off`: the rest is a hole.
            Err(e) if errno(&e) == libc::ENXIO => break,
            // No hole support: all of it is data.
            Err(e) if errno(&e) == libc::EINVAL => off,
            Err(e) => return Err(e),
        };
        let end = seek(data, libc::SEEK_HOLE).unwrap_or(size).min(size);
        let mut p = data;
        while p < end {
            let k = ((end - p) as usize).min(buf.len());
            let n = src.read_at(&mut buf[..k], p)?;
            if n == 0 {
                break;
            }
            dst.write_all_at(&buf[..n], p)?;
            p += n as u64;
        }
        off = end.max(data + 1);
    }
    dst.set_len(size)
}

/// The box's regular file `src`, written to a temporary name in `dir`,
/// given its attributes, synced, and renamed over `name`, which must
/// still be as `was` says. On any failure the temporary is removed and
/// `name` is as it was.
fn write(
    dir: BorrowedFd,
    name: &CStr,
    upper: &Upper,
    src: &[u8],
    was: Option<u64>,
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
    let t = File::from(unsafe { OwnedFd::from_raw_fd(t) });
    let f = File::from(f);
    let r = (|| {
        copy_sparse(&f, &t, st.st_size as u64).map_err(failed)?;
        attrs(t.as_fd(), f.as_fd(), &st, privileged)?;
        t.sync_all().map_err(failed)?;
        put(dir, &tmp, name, was)
    })();
    if r.is_err() {
        // SAFETY: a valid fd and a NUL-terminated name.
        unsafe { libc::unlinkat(dir.as_raw_fd(), tmp.as_ptr(), 0) };
    }
    r
}

/// The box's link `src`, made under a temporary name in `dir`, given its
/// owner and times, and renamed over `name`, which must still be as
/// `was` says. Never followed.
fn symlink(
    dir: BorrowedFd,
    name: &CStr,
    upper: &Upper,
    src: &[u8],
    was: Option<u64>,
) -> Result<(), Skip> {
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
        .and_then(|_| put(dir, &tmp, name, was));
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
        if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) } < 0 {
            let e = boxfs::last_err();
            return Err(if errno(&e) == libc::EEXIST {
                Skip::Conflict(Conflict::ExistsWhereBoxCreated)
            } else {
                failed(e)
            });
        }
    }
    // The one just made: looked up by name, then opened, the two the same
    // inode, and owned by us. A swap before the lookup passes the inode
    // test, but not this one: only root can make a directory root owns.
    // Not the mode: a default ACL on the parent sets its group bits.
    hook(4);
    let made = if was.is_none() {
        Some(boxfs::lstatat(dir, name).map_err(failed)?)
    } else {
        None
    };
    hook(3);
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let d = boxfs::openat(dir, name, flags).map_err(|e| match errno(&e) {
        libc::ELOOP | libc::ENOTDIR => Skip::Conflict(Conflict::ChangedSinceQuarantine),
        _ => failed(e),
    })?;
    if let Some(m) = made {
        let o = boxfs::fstat(d.as_fd()).map_err(failed)?;
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        if (o.st_dev, o.st_ino) != (m.st_dev, m.st_ino) || o.st_uid != me {
            return Err(Skip::Conflict(Conflict::ExistsWhereBoxCreated));
        }
    }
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
            src,
            was,
            privileged,
            ..
        } => write(d, &name, upper, src, *was, *privileged),
        Step::Symlink { src, was, .. } => symlink(d, &name, upper, src, *was),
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
/// each. Returns what it couldn't do: steps turned into skips, and
/// paths `restorecon` failed on.
pub fn execute(
    steps: &[Step],
    upper: &Upper,
    host_root: BorrowedFd,
    log: &mut impl Write,
    restorecon: Relabel,
) -> Outcome {
    let mut turned = Vec::new();
    let mut unlabelled = Vec::new();
    for (i, s) in steps.iter().enumerate() {
        let entry = match apply(s, upper, host_root) {
            Ok(()) => {
                let mut l = line(s);
                if matches!(
                    s,
                    Step::Write { .. } | Step::Mkdir { .. } | Step::Symlink { .. }
                ) {
                    if let Err(e) = restorecon(s.path()) {
                        l += &format!("{RELABEL}{})", aegis_proto::clean(&e));
                        unlabelled.push((s.path().to_vec(), e));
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
    Outcome { turned, unlabelled }
}

/// Whether `exe` runs other programs' code for them (a shell or a
/// language runtime): allowing it forgives every script it runs.
pub fn interpreter(exe: &str) -> bool {
    let b = exe.rsplit('/').next().unwrap_or(exe);
    matches!(
        b,
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "ksh"
            | "mksh"
            | "fish"
            | "tcsh"
            | "csh"
            | "busybox"
            | "java"
            | "env"
            | "awk"
            | "gawk"
            | "mawk"
            | "deno"
            | "bun"
            | "pwsh"
            | "osascript"
            | "R"
            | "Rscript"
            | "julia"
    ) || [
        "python", "perl", "ruby", "node", "php", "lua", "tclsh", "wish", "guile",
    ]
    .iter()
    .any(|p| b.starts_with(p))
}

/// The incident's root executable, from `incident.json`.
pub fn root_exe(incident: &Value) -> Result<&str, String> {
    incident["root"]["exe"]
        .as_str()
        .filter(|p| p.starts_with('/'))
        .ok_or_else(|| "the incident names no root executable".into())
}

/// The list that forgives `signal`, if one does.
fn list_for(signal: &str) -> Option<&'static str> {
    match signal {
        "memfd_create" | "memfd_exec" => Some("memfd_callers"),
        "ptrace_system_daemon" => Some("ptrace_tracers"),
        "egress_scan" => Some("scan_binaries"),
        _ => None,
    }
}

/// A process's (tgid, start time), as the incident and its timeline
/// write them.
fn key(v: &Value) -> Option<(u64, u64)> {
    Some((v["tgid"].as_u64()?, v["start_time_ns"].as_u64()?))
}

/// The allowlist entry `merge --allow` adds for the incident's root
/// executable: always a SHA-256 pin, and the list that forgives a
/// signal only when the timeline shows the root process itself fired
/// it. The evidence in `incident.json` doesn't say which process fired
/// what; each `timeline.jsonl` line does (its `tgid` and
/// `start_time_ns`, with the evidence that decision added). Every other
/// signal that fired gets a note naming where it came from, for a rule
/// by hand. Refused unless the box's result carries the hash it saw
/// before the dump and the file still hashes to it (`exe_sha256_now`).
pub fn allow_rule(
    incident: &Value,
    timeline: &[Value],
    exe_sha256_now: &str,
    seen: Option<&str>,
) -> Result<(String, Vec<String>), String> {
    let exe = root_exe(incident)?;
    let seen = seen.ok_or("the box's result.json carries no hash of the root executable")?;
    if exe_sha256_now != seen {
        return Err(format!(
            "{exe} hashes to {exe_sha256_now} now, not the {seen} the box saw; not allowing it"
        ));
    }
    let root = key(&incident["root"]);
    let fired: BTreeSet<&str> = incident["evidence"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| e["signal"].as_str())
        .collect();
    let exe_of = |k: (u64, u64)| {
        incident["process_tree"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|p| key(p) == Some(k))
            .and_then(|p| p["exe"].as_str())
            .unwrap_or("an unknown executable")
    };
    let mut lists = BTreeSet::new();
    let mut notes = Vec::new();
    for sig in fired {
        let by: BTreeSet<(u64, u64)> = timeline
            .iter()
            .filter(|l| {
                l["evidence"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|e| e["signal"] == sig)
            })
            .filter_map(key)
            .collect();
        if root.is_some_and(|r| by.contains(&r)) {
            if let Some(l) = list_for(sig) {
                lists.insert(l);
            }
            continue;
        }
        let from: Vec<String> = by
            .iter()
            .map(|&(pid, st)| format!("{} (pid {pid})", exe_of((pid, st))))
            .collect();
        notes.push(format!(
            "{sig}: not allowed, {}",
            if from.is_empty() {
                "the timeline doesn't say which process fired it".to_string()
            } else {
                format!("fired by {}, not the root process", from.join(", "))
            }
        ));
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
    Ok((toml::to_string(&t).map_err(|e| e.to_string())?, notes))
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
                    btime_ns: None,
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
            meta: Meta::default(),
        }
    }

    fn plans() -> usize {
        PLANS.with(|p| p.get())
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
            meta: Meta::default(),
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
    fn a_host_entry_made_since_the_quarantine_is_one_the_box_also_made() {
        // The walk, comparing with today's host, says modified.
        let w = walk_of(vec![ch(Kind::Modified, "/f", FileType::File)]);
        let mut h = Fake::default().with("/f", FileType::File, BASE + 5);
        h.0.get_mut(&b"/f"[..]).unwrap().btime_ns = Some(BASE + 5);
        assert_eq!(
            plan(&w, &h, BASE, &Approve::All, &Opts::default()),
            [sk("/f", Skip::Conflict(Conflict::ExistsWhereBoxCreated))]
        );
        // Made before it and changed since: changed.
        h.0.get_mut(&b"/f"[..]).unwrap().btime_ns = Some(BASE - 5);
        assert_eq!(
            plan(&w, &h, BASE, &Approve::All, &Opts::default()),
            [sk("/f", Skip::Conflict(Conflict::ChangedSinceQuarantine))]
        );
        // An added one over a host entry is that conflict whatever its times.
        let w = walk_of(vec![ch(Kind::Added, "/f", FileType::File)]);
        let h = Fake::default().with("/f", FileType::File, BASE + 5);
        assert_eq!(
            plan(&w, &h, BASE, &Approve::All, &Opts::default()),
            [sk("/f", Skip::Conflict(Conflict::ExistsWhereBoxCreated))]
        );
    }

    #[test]
    fn the_host_view_reads_when_a_file_was_made() {
        let f = Fx::new("btime");
        let before = far() - 3_600_000_000_000 - 1_000_000_000;
        fs::write(f.host("x"), "x").unwrap();
        let s = f.hostv().stat(b"/x").unwrap().unwrap();
        match s.btime_ns {
            Some(b) => assert!(b > before, "{b} {before}"),
            None => eprintln!("skipped: this filesystem records no birth time"),
        }
        assert_eq!(s.file_type, FileType::File);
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
                    meta: Meta::default(),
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
    fn a_seeded_path_is_never_touched() {
        let mut w = walk_of(vec![
            ch(Kind::Deleted, "/ca", FileType::File),
            ch(Kind::Modified, "/ca2", FileType::File),
        ]);
        w.hidden.extend([b"/ca".to_vec(), b"/ca2".to_vec()]);
        let h = Fake::default()
            .with("/ca", FileType::File, 1)
            .with("/ca2", FileType::File, 1);
        assert_eq!(
            plan(&w, &h, BASE, &Approve::All, &Opts::default()),
            [sk("/ca", Skip::Seeded), sk("/ca2", Skip::Seeded)]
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
        let (dry, ok) = run(&w, &h, BASE, &Approve::All, &opts, None, Run::DryRun);
        assert!(ok);
        assert_eq!(plans(), before + 1);
        let mut got = Vec::new();
        let mut exec = |s: &[Step]| {
            got = s.to_vec();
            Outcome::default()
        };
        let (out, ok) = run(
            &w,
            &h,
            BASE,
            &Approve::All,
            &opts,
            None,
            Run::Execute(&mut exec),
        );
        assert!(ok);
        assert_eq!(plans(), before + 2, "one plan a run");
        assert_eq!(render(&got), dry);
        assert!(
            dry.contains("write /mod (") && dry.contains("delete /gone\n"),
            "{dry}"
        );
        assert!(
            out.starts_with(&format!("{} done, 0 skipped", got.len())),
            "{out}"
        );
        // Asked one at a time, the steps are still that one plan's.
        let mut n = 0;
        let mut ask = |_: &str| {
            n += 1;
            if n == 1 {
                Answer::Yes
            } else {
                Answer::Quit
            }
        };
        let (dry, _) = run(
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
        let (out, quit) = ask_each(s, &mut |s| {
            asked.push(s.to_string());
            Answer::No
        });
        assert!(!quit);
        // Both halves of the pair are shown in the one question.
        assert_eq!(asked.len(), 2, "{asked:?}");
        assert!(
            asked[0].starts_with("delete /x, then write /x ("),
            "{asked:?}"
        );
        assert!(asked[1].starts_with("write /y ("), "{asked:?}");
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
                    4 failed /d boom\n5 delete \"/e f\" (nothing there)\n6 write /g\t(restorecon: x)\n";
        assert_eq!(
            summarize(log),
            LogSummary {
                merged: 3,
                skipped: 1,
                conflicts: 1,
                failed: 1,
                unlabelled: 1,
                cut: false,
            }
        );
        assert_eq!(
            summarize(log).to_string(),
            "3 merged, 1 skipped, 1 conflict, 1 failed, 1 not relabelled"
        );
        let w = walk_of(
            ["/a", "/b", "/c", "/e f", "/g", "/a2"]
                .iter()
                .map(|p| ch(Kind::Added, p, FileType::File))
                .collect(),
        );
        // /a, "/e f" and /g are merged; /a2 isn't, though /a is its prefix.
        assert_eq!(unmerged(&w, log), 3);
        // Eleven runs over two paths: each counted once, by its last line.
        let mut runs = Vec::new();
        for i in 0..10 {
            runs.extend(format!("{i} skip /x not approved\n{i} skip /y not approved\n").bytes());
        }
        runs.extend(b"11 conflict /x changed\n12 write /x (0:0 0644, 1 bytes)\n");
        let s = summarize(&runs);
        assert_eq!((s.merged, s.skipped, s.conflicts), (1, 1, 0), "{s}");
    }

    /// The root (pid 10) fired `sig`; so did pid 20, `/tmp/other`.
    fn fired_by_root(exe: &str, sig: &str) -> (Value, Vec<Value>) {
        let inc = json!({
            "root": {"tgid": 10, "start_time_ns": 1, "exe": exe},
            "process_tree": [
                {"tgid": 10, "start_time_ns": 1, "exe": exe},
                {"tgid": 20, "start_time_ns": 2, "exe": "/tmp/other"}
            ],
            "evidence": [{"signal": sig}]
        });
        let tl = vec![json!({"tgid": 10, "start_time_ns": 1, "evidence": [{"signal": sig}]})];
        (inc, tl)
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
            let (inc, tl) = fired_by_root("/opt/a \"b\"\n", sig);
            let (r, notes) = allow_rule(&inc, &tl, &h, Some(&h)).unwrap();
            assert!(notes.is_empty(), "{notes:?}");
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
        let (a, ta) = fired_by_root("/opt/a", "memfd_exec");
        let (b, tb) = fired_by_root("/opt/b", "memfd_exec");
        let hb = "cd".repeat(32);
        let mut f = add_rule("", &allow_rule(&a, &ta, &h, Some(&h)).unwrap().0).unwrap();
        f = add_rule(&f, &allow_rule(&b, &tb, &hb, Some(&hb)).unwrap().0).unwrap();
        f = add_rule(&f, &allow_rule(&a, &ta, &hb, Some(&hb)).unwrap().0).unwrap();
        let t: toml::Table = toml::from_str(&f).unwrap();
        let al = t["allowlist"].as_table().unwrap();
        assert_eq!(al["memfd_callers"].as_array().unwrap().len(), 2, "{f}");
        assert_eq!(al["pinned"]["/opt/a"].as_str(), Some(hb.as_str()));
        assert!(add_rule("[allowlist\n", "").is_err());
    }

    #[test]
    fn allow_lists_only_what_the_root_process_fired() {
        let h = "ab".repeat(32);
        let (mut inc, mut tl) = fired_by_root("/opt/a", "egress_scan");
        inc["evidence"] = json!([
            {"signal": "egress_scan"},
            {"signal": "ptrace_system_daemon"},
            {"signal": "memfd_create"}
        ]);
        // Another member traced a daemon; nobody's line says who made the memfd.
        tl.push(json!({"tgid": 20, "start_time_ns": 2,
            "evidence": [{"signal": "ptrace_system_daemon"}]}));
        let (r, notes) = allow_rule(&inc, &tl, &h, Some(&h)).unwrap();
        let t: toml::Table = toml::from_str(&r).unwrap();
        let al = t["allowlist"].as_table().unwrap();
        let lists: Vec<&String> = al.keys().filter(|k| *k != "pinned").collect();
        assert_eq!(lists, ["scan_binaries"], "{r}");
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(
            notes[0].starts_with("memfd_create: not allowed, the timeline doesn't say"),
            "{notes:?}"
        );
        assert_eq!(
            notes[1],
            "ptrace_system_daemon: not allowed, fired by /tmp/other (pid 20), not the root process"
        );
        // No timeline at all: the pin alone, and every signal named.
        let (r, notes) = allow_rule(&inc, &[], &h, Some(&h)).unwrap();
        let t: toml::Table = toml::from_str(&r).unwrap();
        assert_eq!(
            t["allowlist"]
                .as_table()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            ["pinned"]
        );
        assert_eq!(notes.len(), 3);
    }

    #[test]
    fn allow_refuses_when_the_executable_hashes_differently() {
        let inc = json!({"root": {"exe": "/opt/a"}, "evidence": []});
        let (a, b) = ("ab".repeat(32), "cd".repeat(32));
        let e = allow_rule(&inc, &[], &a, Some(&b)).unwrap_err();
        assert!(e.contains("not allowing"), "{e}");
        let e = allow_rule(&inc, &[], &a, None).unwrap_err();
        assert!(e.contains("no hash"), "{e}");
        let e = allow_rule(&json!({"root": {}}), &[], &a, Some(&a)).unwrap_err();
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
            assert!(t.unlabelled.is_empty());
            (t.turned, relabelled, String::from_utf8(log).unwrap())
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
        assert!(
            matches!(&acts(&s)[..], [Step::Write { path, was: Some(_), .. }] if path == b"/d/f"),
            "{s:?}"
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
        assert!(lines[0].contains(" write /ok ("), "{log}");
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
                meta: Meta::default(),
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
            meta: Meta::default(),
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

    /// Runs `f` at `stage` of the next copy-then-rename on this thread.
    fn at_stage(stage: u8, f: impl FnMut() + 'static) {
        let mut f = f;
        HOOK.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |s| {
                if s == stage {
                    f()
                }
            }))
        });
    }

    fn no_hook() {
        HOOK.with(|h| *h.borrow_mut() = None);
    }

    #[test]
    fn a_target_changed_between_copy_and_rename_is_a_conflict() {
        let f = Fx::new("late-change");
        fs::write(f.host("f"), "old").unwrap();
        fs::write(f.up("f"), "new").unwrap();
        ln("/new", f.up("l")).unwrap();
        ln("/old", f.host("l")).unwrap();
        let s = f.plan();
        assert_eq!(acts(&s).len(), 2, "{s:?}");
        let (hf, hl) = (f.host("f"), f.host("l"));
        at_stage(1, move || {
            std::thread::sleep(std::time::Duration::from_millis(20));
            fs::set_permissions(&hf, fs::Permissions::from_mode(0o600)).unwrap();
            let _ = fs::remove_file(&hl);
            ln("/moved", &hl).unwrap();
        });
        let (t, relabelled, _) = f.exec(&s);
        no_hook();
        let k = Skip::Conflict(Conflict::ChangedSinceQuarantine);
        assert_eq!(t, [sk("/f", k.clone()), sk("/l", k)]);
        assert_eq!(fs::read(f.host("f")).unwrap(), b"old");
        assert_eq!(fs::read_link(f.host("l")).unwrap(), Path::new("/moved"));
        assert!(relabelled.is_empty());
        assert!(f.temps("").is_empty(), "{:?}", f.temps(""));
    }

    #[test]
    fn a_target_that_appears_before_the_rename_is_never_replaced() {
        let f = Fx::new("appears");
        fs::write(f.up("f"), "box").unwrap();
        ln("/box", f.up("l")).unwrap();
        let s = f.plan();
        assert_eq!(acts(&s).len(), 2, "{s:?}");
        // After the last look, before the rename: only NOREPLACE stops it.
        let (hf, hl) = (f.host("f"), f.host("l"));
        at_stage(2, move || {
            if !hf.exists() {
                fs::write(&hf, "host").unwrap();
            }
            if fs::symlink_metadata(&hl).is_err() {
                fs::write(&hl, "host").unwrap();
            }
        });
        let (t, _, _) = f.exec(&s);
        no_hook();
        let k = Skip::Conflict(Conflict::ExistsWhereBoxCreated);
        assert_eq!(t, [sk("/f", k.clone()), sk("/l", k)]);
        assert_eq!(fs::read(f.host("f")).unwrap(), b"host");
        assert_eq!(fs::read(f.host("l")).unwrap(), b"host");
        assert!(f.temps("").is_empty(), "{:?}", f.temps(""));
    }

    #[test]
    fn a_sparse_file_lands_sparse() {
        let f = Fx::new("sparse");
        let size = 1u64 << 30;
        {
            use std::os::unix::fs::FileExt;
            let g = fs::File::create(f.up("big")).unwrap();
            g.set_len(size).unwrap();
            g.write_all_at(b"data in the middle", size / 2).unwrap();
        }
        let s = f.plan();
        assert!(
            render(&s).contains("write /big (") && render(&s).contains(&format!("{size} bytes)")),
            "{}",
            render(&s)
        );
        let (t, _, _) = f.exec(&s);
        assert!(t.is_empty(), "{t:?}");
        let m = fs::metadata(f.host("big")).unwrap();
        assert_eq!(m.len(), size);
        assert!(m.blocks() * 512 < 1 << 20, "{} blocks", m.blocks());
        let mut b = [0u8; 18];
        use std::os::unix::fs::FileExt;
        fs::File::open(f.host("big"))
            .unwrap()
            .read_exact_at(&mut b, size / 2)
            .unwrap();
        assert_eq!(&b, b"data in the middle");
    }

    #[test]
    fn plan_lines_show_what_is_approved() {
        let m = |uid, mode, acl, size| Meta {
            uid,
            gid: uid,
            mode,
            size,
            acl,
            target: None,
        };
        let s = [
            Step::Write {
                path: b"/w".to_vec(),
                src: b"u/0/w".to_vec(),
                was: None,
                privileged: true,
                meta: m(0, 0o4755, true, 10),
            },
            Step::Write {
                path: b"/plain".to_vec(),
                src: b"u/0/plain".to_vec(),
                was: Some(1),
                privileged: false,
                meta: m(0, 0o644, false, 3),
            },
            Step::Mkdir {
                path: b"/new".to_vec(),
                src: b"u/0/new".to_vec(),
                was: None,
                meta: m(1000, 0o750, false, 0),
            },
            Step::Mkdir {
                path: b"/old".to_vec(),
                src: b"u/0/old".to_vec(),
                was: Some(1),
                meta: m(1000, 0o2775, true, 0),
            },
            Step::Symlink {
                path: b"/l".to_vec(),
                src: b"u/0/l".to_vec(),
                was: None,
                meta: Meta {
                    target: Some(b"/etc/\x1b]0;x".to_vec()),
                    ..m(0, 0o777, false, 12)
                },
            },
        ];
        let lines: Vec<String> = s.iter().map(line).collect();
        assert_eq!(
            lines[0],
            "write /w (0:0 4755 +acl, 10 bytes); privileged: setuid/setgid/caps kept"
        );
        assert_eq!(lines[1], "write /plain (0:0 0644, 3 bytes)");
        assert_eq!(lines[2], "mkdir /new (1000:1000 0750)");
        assert_eq!(lines[3], "chown/chmod /old (1000:1000 2775 +acl)");
        assert_eq!(lines[4], "symlink /l -> /etc/\\x1b]0;x (0:0)");
        // The walk fills them in from the box's own entries.
        let f = Fx::new("meta");
        fs::write(f.up("a"), "abc").unwrap();
        fs::set_permissions(f.up("a"), fs::Permissions::from_mode(0o640)).unwrap();
        let acl_ok = set_x(&f.up("a"), ACL_ACCESS, &acl());
        ln("/etc/shadow", f.up("l")).unwrap();
        let w = f.walk();
        let a = w.changes.iter().find(|c| c.tree_path == b"/a").unwrap();
        assert_eq!((a.meta.size, a.meta.acl), (3, acl_ok));
        assert_eq!(a.meta.mode & 0o7, 0, "{:o}", a.meta.mode);
        let l = w.changes.iter().find(|c| c.tree_path == b"/l").unwrap();
        assert_eq!(l.meta.target.as_deref(), Some(&b"/etc/shadow"[..]));
    }

    #[test]
    fn a_failed_restorecon_is_printed_counted_and_fails_the_run() {
        let f = Fx::new("relabel");
        fs::write(f.up("a"), "box").unwrap();
        let s = f.plan();
        let mut log = Vec::new();
        let mut relabel = |_: &[u8]| Err("no policy".to_string());
        let h = f.hostv();
        let o = execute(&s, &f.upper(), h.fd(), &mut log, &mut relabel);
        assert!(o.turned.is_empty());
        assert_eq!(o.unlabelled, [(b"/a".to_vec(), "no policy".to_string())]);
        assert_eq!(summarize(&log).unlabelled, 1);
        let (w, hv) = mixed();
        let mut exec = |_: &[Step]| o.clone();
        let (out, ok) = run(
            &w,
            &hv,
            BASE,
            &Approve::All,
            &Opts::default(),
            None,
            Run::Execute(&mut exec),
        );
        assert!(!ok);
        assert!(out.contains(", 1 not relabelled;"), "{out}");
        assert!(out.contains("restorecon failed /a no policy\n"), "{out}");
    }

    #[test]
    fn steps_that_turn_into_skips_fail_the_run() {
        let (w, h) = mixed();
        let mut exec = |_: &[Step]| Outcome {
            turned: vec![sk("/mod", Skip::Conflict(Conflict::ChangedSinceQuarantine))],
            unlabelled: Vec::new(),
        };
        let (out, ok) = run(
            &w,
            &h,
            BASE,
            &Approve::All,
            &Opts::default(),
            None,
            Run::Execute(&mut exec),
        );
        assert!(!ok);
        assert!(out.contains("conflict /mod changed"), "{out}");
    }

    #[test]
    fn reach_refuses_any_odd_component() {
        let f = Fx::new("reach");
        fs::create_dir(f.host("a")).unwrap();
        let h = f.hostv();
        for p in [
            &b"/a/../x"[..],
            b"/a//x",
            b"/./x",
            b"/a/./x",
            b"a/x",
            b"/a/",
        ] {
            assert!(matches!(reach(h.fd(), p), Err(Skip::Error(_))), "{p:?}");
        }
        assert!(reach(h.fd(), b"/a/x").is_ok());
    }

    #[test]
    fn a_huge_merge_log_is_counted_to_its_cap_and_says_so() {
        let mut log = b"1 write /a\n".repeat(MAX_LOG / 11 + 2);
        log.truncate(MAX_LOG + 1);
        let s = summarize(&log);
        assert!(s.cut);
        assert_eq!(s.merged, 1);
        assert!(s.to_string().ends_with(" (in its first 16 MiB)"), "{s}");
    }

    #[test]
    fn a_path_approved_by_name_that_doesnt_land_fails_the_run() {
        let mut suid = ch(Kind::Added, "/suid", FileType::File);
        suid.setid = true;
        let w = walk_of(vec![suid, ch(Kind::Added, "/ok", FileType::File)]);
        let h = Fake::default();
        let mut exec = |_: &[Step]| Outcome::default();
        let (out, ok) = run(
            &w,
            &h,
            BASE,
            &paths(&["/suid", "/ok"]),
            &Opts::default(),
            None,
            Run::Execute(&mut exec),
        );
        assert!(!ok, "{out}");
        assert!(
            out.contains("approved but not merged: skip /suid setuid"),
            "{out}"
        );
        // Not asked for by name: only the ones that were count.
        let (out, ok) = run(
            &w,
            &h,
            BASE,
            &paths(&["/ok"]),
            &Opts::default(),
            None,
            Run::Execute(&mut exec),
        );
        assert!(ok, "{out}");
        // --approve-all names no path.
        let (_, ok) = run(
            &w,
            &h,
            BASE,
            &Approve::All,
            &Opts::default(),
            None,
            Run::Execute(&mut exec),
        );
        assert!(ok);
    }

    #[test]
    fn a_directory_swapped_after_mkdir_is_left_alone() {
        let f = Fx::new("mkdir-swap");
        fs::create_dir(f.up("new")).unwrap();
        fs::set_permissions(f.up("new"), fs::Permissions::from_mode(0o750)).unwrap();
        let s = f.plan();
        assert!(
            matches!(&acts(&s)[..], [Step::Mkdir { was: None, .. }]),
            "{s:?}"
        );
        let hn = f.host("new");
        at_stage(3, move || {
            fs::remove_dir(&hn).unwrap();
            fs::create_dir(&hn).unwrap();
            fs::set_permissions(&hn, fs::Permissions::from_mode(0o755)).unwrap();
        });
        let (t, relabelled, _) = f.exec(&s);
        no_hook();
        assert_eq!(
            t,
            [sk("/new", Skip::Conflict(Conflict::ExistsWhereBoxCreated))]
        );
        assert_eq!(fs::metadata(f.host("new")).unwrap().mode() & 0o7777, 0o755);
        assert!(relabelled.is_empty());
    }

    #[test]
    fn a_directory_swapped_before_its_lookup_is_left_alone() {
        let f = Fx::new("mkdir-swap-early");
        fs::create_dir(f.up("new")).unwrap();
        fs::set_permissions(f.up("new"), fs::Permissions::from_mode(0o750)).unwrap();
        let s = f.plan();
        let hn = f.host("new");
        at_stage(4, move || {
            // Another user's directory in its place.
            fs::remove_dir(&hn).unwrap();
            fs::create_dir(&hn).unwrap();
            fs::set_permissions(&hn, fs::Permissions::from_mode(0o755)).unwrap();
            std::os::unix::fs::chown(&hn, Some(65534), Some(65534)).unwrap();
        });
        let (t, relabelled, _) = f.exec(&s);
        no_hook();
        assert_eq!(
            t,
            [sk("/new", Skip::Conflict(Conflict::ExistsWhereBoxCreated))]
        );
        assert_eq!(fs::metadata(f.host("new")).unwrap().mode() & 0o7777, 0o755);
        assert!(relabelled.is_empty());
    }

    #[test]
    fn a_name_cannot_fake_a_failed_restorecon() {
        let fake = Step::Write {
            path: b"/x (restorecon: y)".to_vec(),
            src: b"u/0/x".to_vec(),
            was: None,
            privileged: false,
            meta: Meta::default(),
        };
        let link = Step::Symlink {
            path: b"/l".to_vec(),
            src: b"u/0/l".to_vec(),
            was: None,
            meta: Meta {
                target: Some(b"t (restorecon: y)".to_vec()),
                ..Meta::default()
            },
        };
        let log = format!("1 {}\n2 {}\n", line(&fake), line(&link));
        assert_eq!(summarize(log.as_bytes()).unlabelled, 0, "{log}");
        assert_eq!(summarize(log.as_bytes()).merged, 2, "{log}");
        // A real failure, as execute writes it, still counts.
        let f = Fx::new("relabel-field");
        fs::write(f.up("a"), "x").unwrap();
        let mut log = Vec::new();
        let mut relabel = |_: &[u8]| Err("no) (restorecon: x".to_string());
        let h = f.hostv();
        execute(&f.plan(), &f.upper(), h.fd(), &mut log, &mut relabel);
        assert_eq!(
            summarize(&log).unlabelled,
            1,
            "{}",
            String::from_utf8_lossy(&log)
        );
    }

    #[test]
    fn interpreters_are_told_apart() {
        for i in [
            "/bin/sh",
            "/usr/bin/bash",
            "/usr/bin/python3.12",
            "/usr/bin/perl",
            "/usr/bin/node",
            "/usr/sbin/busybox",
            "/usr/bin/lua5.4",
            "/usr/bin/php8",
            "/usr/bin/ksh",
            "/usr/bin/env",
            "/usr/bin/gawk",
            "/usr/bin/tclsh8.6",
            "/usr/bin/Rscript",
            "/usr/bin/java",
            "/usr/bin/guile3.0",
        ] {
            assert!(interpreter(i), "{i}");
        }
        for i in ["/usr/bin/backup", "/usr/local/bin/shred", "/opt/rsync"] {
            assert!(!interpreter(i), "{i}");
        }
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
