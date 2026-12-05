// SPDX-License-Identifier: MIT OR Apache-2.0
//! The box (design §4.2): under `filesystem = "overlay"` a tree aegisd
//! quarantines is copied into a box and the copy runs on an overlay.
//! aegisd decides and records; the helper, `aegis-box`, does the
//! privileged work and answers in `box/result.json`. The order is the
//! safety argument: the tree reaches the floor (held, in its -q scope,
//! frozen, cut off) and that is recorded before the helper starts; every
//! failure returns there; the original is sent its kill only once its
//! copy is verified and armed; and the copy runs only once the original
//! has gone. Once the kill is sent the box is never killed for want of
//! it landing: the copies wait, stopped and armed, until it does.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use aegis_proto::boxed::{read_capped, read_job, read_result, BoxResult, Job, JobOp, Proc, Stage};
use anyhow::{anyhow, Context, Result};

use super::honeypot::{cgroup_dir, cgroup_id, open_addr, pick_addr};
use super::{act, q_unit, state, tgids, EnforceJob, Enforcer, QUARANTINE_SLICE};
use crate::config::{Config, FilesystemMode};
use crate::enforce::systemd::{in_unit, Systemd};
use crate::incident::{ActionRecord, IncidentId};
use crate::proctable::ProcKey;

/// How long the helper has to answer before its unit is stopped.
pub const HELPER_LIMIT: Duration = Duration::from_secs(120);
/// How long a cutover waits for the original's scope to empty after its
/// kill; past it the copies wait, stopped, and every tick looks again.
pub const CUTOVER_WAIT: Duration = Duration::from_secs(5);
/// How often a watcher looks for the helper's files.
const POLL: Duration = Duration::from_millis(100);
/// The least a box's `memory.high` is over the tree's resident size.
const HEADROOM_MB: u64 = 128;
/// What the host must have available over the box's `memory.high`.
const HOST_SPARE_MB: u64 = 256;
/// The helper's files in `box/`, as aegis-box names them.
const JOB: &str = "job.json";
const RESULT: &str = "result.json";
const CRIU_PID: &str = "criu.pid";
const DUMP_ARMED: &str = "dump-armed";
const IMAGES: &str = "criu";
/// The detail on a failed stage after which the original may carry
/// criu's code: it may be killed, never let run.
const NOT_RESUMABLE: &str = "not resumable";
/// A `dumping` act recorded at start: -q was marked, so dump-armed may
/// have gone out and criu run, though nothing said so before the crash.
const DUMP_UNRECORDED: &str = "unrecorded: criu may have run";
/// The detail on a cutover refused because the scope holds a process
/// the dump doesn't.
const CHANGED: &str = "tree changed during migration";
/// The detail on a cutover refused because the original's scope wasn't
/// frozen just before its kill.
const THAWED: &str = "original not frozen at cutover";
/// The detail on a cutover whose kill hasn't landed yet.
const PENDING: &str = "kill sent, original not yet gone";
/// Why a box was frozen (`box_close`): its window passed, it grew past
/// its memory bound, aegisd restarted while it ran, or the box was
/// switched off.
const WINDOW: &str = "window ended";
const MEMORY: &str = "memory bound";
const RESTARTED: &str = "aegisd restarted";
const MODE_CHANGED: &str = "filesystem mode changed";
const AUDIT: &str = "audit mode";
/// The detail on a `box_close` recorded at start for a box that was
/// running when the host went down.
const REBOOTED: &str = "host rebooted";
/// The detail on a `box_close` for a box found empty at start, its
/// original gone too: nothing of the tree is left.
const GONE: &str = "gone";
/// The detail on a box found populated at start, its originals dead,
/// though it was never armed nor its original sent a kill: the copy
/// was never checked, and an admin decides.
const UNVERIFIED: &str = "unverified: the original died before its kill";
/// The detail on a cutover stopped because the arm couldn't be recorded
/// before the kill.
const UNRECORDED: &str = "not on the record before the kill";

/// The helper, one run per incident: `aegis-box@<id>.service`.
pub trait Helper: Send {
    fn start(&mut self, id: &str) -> Result<()>;
    fn stop(&mut self, id: &str) -> Result<()>;
}

/// The helper through systemd.
pub struct SystemdHelper(pub Systemd);

impl Helper for SystemdHelper {
    fn start(&mut self, id: &str) -> Result<()> {
        self.0.start_unit(&format!("aegis-box@{id}.service"))
    }
    fn stop(&mut self, id: &str) -> Result<()> {
        self.0.stop_unit(&format!("aegis-box@{id}.service"))
    }
}

/// The settings a box is built with.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BoxSettings {
    pub max_incidents: u32,
    pub max_memory_mb: u32,
    pub max_tasks: u32,
    pub keep_images: bool,
    /// `quarantine.overlay_max_size_mb`.
    pub overlay_mb: u32,
    /// `quarantine.auto_expire_seconds`.
    pub window: Duration,
}

impl BoxSettings {
    /// None unless `quarantine.filesystem = "overlay"`.
    pub fn from_config(c: &Config) -> Option<Self> {
        (c.quarantine.filesystem == FilesystemMode::Overlay).then(|| Self {
            max_incidents: c.boxed.max_incidents,
            max_memory_mb: c.boxed.max_memory_mb,
            max_tasks: c.boxed.max_tasks,
            keep_images: c.boxed.keep_images,
            overlay_mb: c.quarantine.overlay_max_size_mb,
            window: Duration::from_secs(c.quarantine.auto_expire_seconds),
        })
    }

    /// `from_config` for a reload, with the store opened at `open_dir`.
    /// A reload can't move the store, so while it's anywhere but the
    /// default the helper would never find its job: the box stays off,
    /// and `told` makes aegisd say so only once.
    pub fn on_reload(c: &Config, open_dir: &Path, told: &mut bool) -> Option<Self> {
        let settings = Self::from_config(c)?;
        if open_dir == Path::new(aegis_proto::INCIDENTS) {
            return Some(settings);
        }
        if !std::mem::replace(told, true) {
            eprintln!(
                "aegisd: filesystem = \"overlay\" takes a restart here: incidents are still in \
                 {}, and a box works only with {}; boxes stay off until aegisd restarts",
                open_dir.display(),
                aegis_proto::INCIDENTS
            );
        }
        None
    }
}

/// What the enforcer needs from main for the box: the settings, which a
/// reload replaces, and the helper.
pub struct BoxParts {
    pub settings: Arc<Mutex<Option<BoxSettings>>>,
    pub helper: Box<dyn Helper>,
    /// Shared with the pipeline: the criu each armed dump names.
    pub dumpers: crate::pipeline::Dumpers,
    /// Shared with the pipeline: the migrations under way, with their
    /// helper unit's and box scope's cgroup ids.
    pub migrations: crate::pipeline::Migrations,
    /// Shared with the pipeline: each box armed, by its cgroup id.
    pub joined: crate::pipeline::Joined,
}

/// The box's `memory.high` for a tree of `rss_mb`: half as much again,
/// at least 128 MiB more, at most `max_mb`.
pub fn box_high_mb(rss_mb: u64, max_mb: u64) -> u64 {
    max_mb.min(rss_mb + (rss_mb / 2).max(HEADROOM_MB))
}

/// The box's `memory.high` if a tree of `rss_mb` may be boxed now: it
/// fits under `max_mb` with 128 MiB to spare, and the host has that
/// `memory.high` and 256 MiB more available, since the original and the
/// copy are both resident until cutover.
pub fn admit(rss_mb: u64, max_mb: u64, avail_mb: u64) -> Result<u64, String> {
    if rss_mb + HEADROOM_MB > max_mb {
        return Err(format!(
            "its resident size, {rss_mb} MiB, and {HEADROOM_MB} MiB more don't fit under \
             [box] max_memory_mb ({max_mb})"
        ));
    }
    let high = box_high_mb(rss_mb, max_mb);
    let need = high + HOST_SPARE_MB;
    if avail_mb < need {
        return Err(format!(
            "the host has {avail_mb} MiB available, {need} MiB needed"
        ));
    }
    Ok(high)
}

/// The box's scope.
pub fn b_unit(id: &str) -> String {
    format!("aegis-incident-{id}-b.scope")
}

/// The helper unit's cgroup directory.
fn helper_cgroup(id: &str) -> String {
    format!("/sys/fs/cgroup/system.slice/system-aegis\\x2dbox.slice/aegis-box@{id}.service")
}

/// The kernel cgroup id of incident `id`'s helper unit, while it runs.
pub fn helper_cgroup_id(id: &str) -> Option<u64> {
    cgroup_id(&helper_cgroup(id)).ok()
}

/// What a migration reads from the host. Tests pass fakes.
#[derive(Clone, Copy)]
pub struct Reads {
    /// A process's resident bytes.
    pub rss: fn(u32) -> Option<u64>,
    /// `MemAvailable`, in MiB.
    pub avail_mb: fn() -> Option<u64>,
    /// Is this tgid still the process that started at this time?
    pub alive: fn(u32, u64) -> bool,
    /// `/proc/<tgid>/cgroup`.
    pub cgroup: fn(u32) -> Option<String>,
    /// A process's parent tgid.
    pub ppid: fn(u32) -> Option<u32>,
    /// Whether a dumped original is provably gone, given its tgid and
    /// start time. Anything /proc can't say counts as alive.
    pub gone: fn(u32, u64) -> bool,
    /// Sends SIGKILL to the original `tgid` that started at the given
    /// time, and to nothing else: Ok(true) if it was signalled, Ok(false)
    /// if that process is gone (the pid is free or someone else's).
    pub kill: fn(u32, u64) -> Result<bool, String>,
    /// A process's start time, in the probe's clock as /proc gives it.
    pub start: fn(u32) -> Option<u64>,
    /// Every tgid with a process or thread in a cgroup directory or
    /// below it; None if any of it can't be read.
    pub members: fn(&str) -> Option<Vec<u32>>,
    /// A cgroup directory's `memory.current`, in bytes.
    pub memory: fn(&str) -> Option<u64>,
}

impl Default for Reads {
    fn default() -> Self {
        Self {
            rss: rss_bytes,
            avail_mb,
            alive: crate::pipeline::proc_start_matches,
            cgroup: |t| std::fs::read_to_string(format!("/proc/{t}/cgroup")).ok(),
            ppid: |t| crate::pipeline::proc_stat(t).map(|s| s.0),
            members: cgroup_members,
            gone: original_gone,
            kill: kill_original,
            start: |t| crate::pipeline::proc_stat(t).map(|s| s.1),
            memory: |d| {
                let s = std::fs::read_to_string(format!("{d}/memory.current")).ok()?;
                s.trim().parse().ok()
            },
        }
    }
}

/// Resident bytes from `/proc/<tgid>/statm`. Shared pages count in each
/// process that maps them, which errs towards not boxing.
fn rss_bytes(tgid: u32) -> Option<u64> {
    let s = std::fs::read_to_string(format!("/proc/{tgid}/statm")).ok()?;
    let pages: u64 = s.split_whitespace().nth(1)?.parse().ok()?;
    // SAFETY: sysconf only reads a constant.
    let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok()?;
    pages.checked_mul(page)
}

/// Every tgid in cgroup `dir` and below it: its processes, and the
/// process of each thread there. A thread that exits mid-read is
/// skipped; anything else unreadable is None.
fn cgroup_members(dir: &str) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    let mut dirs = vec![PathBuf::from(dir)];
    while let Some(d) = dirs.pop() {
        let procs = std::fs::read_to_string(d.join("cgroup.procs")).ok()?;
        out.extend(procs.lines().filter_map(|l| l.trim().parse::<u32>().ok()));
        let threads = std::fs::read_to_string(d.join("cgroup.threads")).ok()?;
        for tid in threads.lines().filter_map(|l| l.trim().parse::<u32>().ok()) {
            let Ok(st) = std::fs::read_to_string(format!("/proc/{tid}/status")) else {
                continue;
            };
            out.extend(
                st.lines()
                    .find_map(|l| l.strip_prefix("Tgid:"))
                    .and_then(|t| t.trim().parse::<u32>().ok()),
            );
        }
        for e in std::fs::read_dir(&d).ok()? {
            let e = e.ok()?;
            if e.file_type().ok()?.is_dir() {
                dirs.push(e.path());
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    Some(out)
}

fn kill_original(tgid: u32, start: u64) -> Result<bool, String> {
    kill_checked(tgid, start, &pidfd_open, &stat_same, &pidfd_kill)
}

fn pidfd_open(tgid: u32) -> std::io::Result<std::os::fd::OwnedFd> {
    let pid =
        libc::pid_t::try_from(tgid).map_err(|_| std::io::Error::from_raw_os_error(libc::ESRCH))?;
    // SAFETY: pidfd_open takes a pid and flags; it returns a new fd or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = std::os::fd::RawFd::try_from(fd).map_err(|_| std::io::Error::other("fd range"))?;
    // SAFETY: a descriptor just returned to us that nothing else owns.
    Ok(unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) })
}

fn pidfd_kill(fd: &std::os::fd::OwnedFd) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let null = std::ptr::null::<libc::siginfo_t>();
    // SAFETY: a pidfd we own, a signal number, no siginfo, no flags.
    let r = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            libc::SIGKILL,
            null,
            0,
        )
    };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Whether /proc says `tgid` is the process that started at `start`;
/// Some(false) if there's no such pid, None if it can't be read.
fn stat_same(tgid: u32, start: u64) -> Option<bool> {
    match std::fs::read_to_string(format!("/proc/{tgid}/stat")) {
        Ok(s) => crate::pipeline::stat_matches(&s, start),
        Err(e) if is_absent(&e) => Some(false),
        Err(_) => None,
    }
}

fn is_absent(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
}

/// SIGKILL to the original `tgid` started at `start`, through a pidfd
/// opened first, so the pid can't be reused under the check: the start
/// time is read after the pidfd is held, read once more if it differs,
/// and nothing is signalled unless it matches. Ok(true) if signalled,
/// Ok(false) if that process is gone; an error if it can't be told.
pub(super) fn kill_checked(
    tgid: u32,
    start: u64,
    open: &dyn Fn(u32) -> std::io::Result<std::os::fd::OwnedFd>,
    same: &dyn Fn(u32, u64) -> Option<bool>,
    signal: &dyn Fn(&std::os::fd::OwnedFd) -> std::io::Result<()>,
) -> Result<bool, String> {
    let fd = match open(tgid) {
        Ok(fd) => fd,
        Err(e) if is_absent(&e) => return Ok(false),
        Err(e) => return Err(format!("pidfd_open {tgid}: {e}")),
    };
    let ours = match same(tgid, start) {
        Some(false) => same(tgid, start),
        other => other,
    };
    match ours {
        Some(true) => {}
        Some(false) => return Ok(false),
        None => return Err(format!("{tgid}: its start time can't be read")),
    }
    match signal(&fd) {
        Ok(()) => Ok(true),
        Err(e) if is_absent(&e) => Ok(false),
        Err(e) => Err(format!("SIGKILL to {tgid}: {e}")),
    }
}

fn original_gone(tgid: u32, start: u64) -> bool {
    gone_in(
        Path::new("/proc"),
        tgid,
        start,
        crate::pipeline::stat_matches,
    )
}

/// Whether /proc (at `proc`) proves the process `tgid` that started at
/// `start` gone: no such pid, the pid now someone else's, or a zombie
/// whose every thread is dead. Any other error, or text that doesn't
/// parse, counts as alive: the box must never open over a live original.
pub(super) fn gone_in(
    proc: &Path,
    tgid: u32,
    start: u64,
    matches: fn(&str, u64) -> Option<bool>,
) -> bool {
    let absent = |e: &std::io::Error| {
        e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
    };
    let dir = proc.join(tgid.to_string());
    let stat = match std::fs::read_to_string(dir.join("stat")) {
        Ok(s) => s,
        Err(e) => return absent(&e),
    };
    // A mismatch is read once more before the pid counts as someone
    // else's.
    let stat = match matches(&stat, start) {
        Some(true) => stat,
        None => return false,
        Some(false) => match std::fs::read_to_string(dir.join("stat")) {
            Ok(again) => match matches(&again, start) {
                Some(true) => again,
                Some(false) => return true,
                None => return false,
            },
            Err(e) => return absent(&e),
        },
    };
    if !dead_state(&stat) {
        return false;
    }
    // A zombie leader can still have live threads.
    let tasks = match std::fs::read_dir(dir.join("task")) {
        Ok(t) => t,
        Err(e) => return absent(&e),
    };
    for t in tasks {
        let Ok(t) = t else { return false };
        match std::fs::read_to_string(t.path().join("stat")) {
            Ok(s) if dead_state(&s) => {}
            Err(e) if absent(&e) => {}
            _ => return false,
        }
    }
    true
}

/// Whether stat text's state is zombie (Z) or dead (X).
fn dead_state(stat: &str) -> bool {
    stat.rfind(')')
        .and_then(|i| stat[i + 1..].split_whitespace().next())
        .is_some_and(|s| matches!(s, "Z" | "X"))
}

fn avail_mb() -> Option<u64> {
    let m = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kb: u64 = m
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse()
        .ok()?;
    Some(kb / 1024)
}

/// A migration the helper is working on.
pub(super) struct Migration {
    pub(super) job: Job,
    /// criu's tgid, once the tree's holds are in the dump state for it.
    pub(super) criu: Option<u32>,
}

/// A box whose scope is armed: waiting on its cutover, or cut over.
/// After a restart nothing is armed (the policy died with the last
/// aegisd), and `cgroup_id` is 0.
pub(super) struct Armed {
    pub(super) job: Job,
    pub(super) cgroup_id: u64,
    /// When the copies were let run; None while they are stopped or
    /// frozen. Expiry and the memory bound watch only a running box.
    pub(super) opened: Option<Instant>,
    /// Why the cutover must leave the copies frozen, never let them run:
    /// aegisd restarted, or the box was switched off, while it waited.
    pub(super) stay: Option<&'static str>,
    /// A freeze that failed and is tried again every tick, and why it
    /// was asked for: until it lands the box may run unwatched.
    pub(super) must_freeze: Option<&'static str>,
}

impl Armed {
    fn new(job: Job, cgroup_id: u64) -> Self {
        Self {
            job,
            cgroup_id,
            opened: None,
            stay: None,
            must_freeze: None,
        }
    }
}

/// A tree that may be boxed: its job, and what the plan found.
pub(super) struct Plan {
    job: Job,
    pub(super) found: String,
}

/// Whether the incident's original was cut over to its box: after that
/// its -q scope is gone, and a newcomer starts a fresh one.
pub(super) fn was_cut_over(acts: &[ActionRecord]) -> bool {
    acts.iter().any(|a| a.ok && a.kind == "box_cutover")
}

/// Whether the original may have been sent its kill: the box was armed,
/// and recorded so, just before the kill, and no abort followed.
fn kill_sent(acts: &[ActionRecord]) -> bool {
    acts.iter().any(|a| a.ok && a.kind == "box_arm")
        && !acts.iter().any(|a| {
            a.kind == "box_cutover"
                && matches!(a.detail.as_deref(), Some(CHANGED | THAWED | UNRECORDED))
        })
}

/// Whether the incident has a box that hasn't ended: tried for one, and
/// neither returned to the floor (a failed stage, arm or abort) nor found
/// gone. A box an admin killed ends with the incident.
fn box_live(acts: &[ActionRecord]) -> bool {
    let Some(i) = acts.iter().position(|a| a.ok && a.kind == "box") else {
        return false;
    };
    !acts[i + 1..].iter().any(|a| {
        let floor = !a.ok
            && (matches!(
                a.kind.as_str(),
                "box"
                    | "box_check"
                    | "box_build"
                    | "box_dump"
                    | "box_restore"
                    | "box_verify"
                    | "box_timeout"
                    | "box_arm"
            ) || (a.kind == "box_cutover"
                && matches!(a.detail.as_deref(), Some(CHANGED | THAWED | UNRECORDED))));
        floor || (a.ok && a.kind == "box_close" && a.detail.as_deref() == Some(GONE))
    })
}

/// Whether a box was opened and nothing has ended it since.
pub(super) fn is_open(acts: &[ActionRecord]) -> bool {
    acts.iter()
        .rev()
        .filter(|a| a.ok)
        .find(|a| {
            matches!(
                a.kind.as_str(),
                "box_open" | "box_close" | "kill" | "thaw" | "lift_limits" | "expired"
            )
        })
        .is_some_and(|a| a.kind == "box_open")
}

fn keys(job: &Job) -> Vec<ProcKey> {
    job.procs
        .iter()
        .map(|p| ProcKey {
            tgid: p.tgid,
            start_time_ns: p.start_time_ns,
        })
        .collect()
}

fn stage_name(s: Stage) -> &'static str {
    match s {
        Stage::Check => "check",
        Stage::Build => "build",
        Stage::Dump => "dump",
        Stage::Restore => "restore",
        Stage::Verify => "verify",
        Stage::Teardown => "teardown",
        Stage::Timeout => "timeout",
    }
}

/// One action per stage the helper passed, then the one that failed.
fn stage_acts(r: &BoxResult, b: &str) -> Vec<ActionRecord> {
    let mut acts: Vec<ActionRecord> = ["build", "dump", "restore", "verify"]
        .into_iter()
        .filter(|s| r.ms.contains_key(*s))
        .map(|s| act(&format!("box_{s}"), Some(b), vec![], Ok(None)))
        .collect();
    if let (false, Some(s)) = (r.ok, r.stage) {
        let why = r.error.as_deref().unwrap_or("no reason given");
        let mut a = act(
            &format!("box_{}", stage_name(s)),
            Some(b),
            vec![],
            Err(anyhow!("{why}")),
        );
        if !r.resumable {
            a.detail = Some(NOT_RESUMABLE.into());
        }
        acts.push(a);
    }
    acts
}

/// Writes `job` as `dir/job.json`, whole or not at all.
fn write_job(dir: &Path, job: &Job) -> Result<()> {
    let tmp = dir.join(".job.json.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(&serde_json::to_vec(job)?)?;
    f.sync_all()?;
    std::fs::rename(&tmp, dir.join(JOB))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// One watcher per migration: says when the helper names criu, then
/// when it answers or `limit` has passed, and ends. It is how the
/// enforcer hears from the helper without ever waiting on it.
pub(super) fn watch(
    dir: &Path,
    id: &str,
    tx: &SyncSender<EnforceJob>,
    closing: &AtomicBool,
    limit: Duration,
) {
    let t0 = Instant::now();
    let mut named = false;
    while !closing.load(Ordering::Relaxed) {
        if !named && dir.join(CRIU_PID).symlink_metadata().is_ok() {
            named = true;
            if tx.send(EnforceJob::DumpArm { id: id.into() }).is_err() {
                return;
            }
        }
        let answered = dir.join(RESULT).symlink_metadata().is_ok();
        if answered || t0.elapsed() >= limit {
            let _ = tx.send(EnforceJob::BoxResult {
                id: id.into(),
                timed_out: !answered,
            });
            return;
        }
        std::thread::sleep(POLL);
    }
}

impl Enforcer {
    fn dumpers_mut(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<u32, u64>> {
        self.dumpers.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn migrations_mut(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, crate::pipeline::BoxCgroups>>
    {
        self.migrations.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ends `id`'s migration for the pipeline too: its criu are scored
    /// again from here.
    fn end_migration(&mut self, id: &str) -> Option<Migration> {
        self.migrations_mut().remove(id);
        let m = self.migrating.remove(id)?;
        if let Some(c) = m.criu {
            self.dumpers_mut().remove(&c);
        }
        Some(m)
    }

    /// `pids` less any running in a box (any incident's -b scope): a
    /// copy is never moved into a fresh -q or throttle scope. Looked up
    /// only while boxes may exist.
    pub(super) fn not_boxed(&self, pids: &[ProcKey]) -> Vec<ProcKey> {
        let armed = self.boxes.armed();
        let none = self.box_settings().is_none()
            && armed.is_empty()
            && self.migrating.is_empty()
            && self.pending.is_empty()
            && self.boxed.is_empty()
            && self.killing.is_empty()
            && self.draining.is_empty();
        if none {
            return pids.to_vec();
        }
        pids.iter()
            .filter(|k| !self.in_box(k.tgid, &armed))
            .copied()
            .collect()
    }

    /// Whether `tgid` runs in a box: in the -b scope (or below it) of an
    /// incident this aegisd is boxing, or in a cgroup whose id is armed.
    /// A name alone proves nothing: any root process can make a scope
    /// called aegis-incident-...-b.scope.
    fn in_box(&self, tgid: u32, armed: &[u64]) -> bool {
        let Some(cg) = (self.reads.cgroup)(tgid) else {
            return false;
        };
        let Some(path) = cg
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .map(str::trim)
        else {
            return false;
        };
        let mut ids = self
            .migrating
            .keys()
            .chain(self.pending.keys())
            .chain(self.boxed.keys())
            .chain(self.killing.keys())
            .chain(self.draining.keys());
        let known = ids.any(|id| {
            let p = format!("/aegis.slice/{QUARANTINE_SLICE}/{}", b_unit(id));
            path == p || path.starts_with(&format!("{p}/"))
        });
        // As the kernel's box hooks do: the cgroup or any above it.
        known
            || (!armed.is_empty()
                && std::iter::successors(Some(path), |p| p.rsplit_once('/').map(|(up, _)| up))
                    .take_while(|p| !p.is_empty())
                    .any(|p| {
                        (self.cgroup_id)(&format!("/sys/fs/cgroup{p}"))
                            .is_ok_and(|c| armed.contains(&c))
                    }))
    }

    fn box_settings(&self) -> Option<BoxSettings> {
        *self.boxing.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn box_dir(&self, id: &str) -> Result<PathBuf> {
        let d = self
            .store
            .dir_of(&IncidentId(id.into()))
            .context("the incident has no directory")?;
        Ok(d.join("box"))
    }

    /// The honeypot addresses boxes hold: migrating, waiting on a
    /// cutover, or cut over.
    pub(super) fn box_addrs(&self) -> Vec<Ipv4Addr> {
        let armed = self
            .pending
            .values()
            .chain(self.boxed.values())
            .chain(self.killing.values())
            .chain(self.draining.values());
        self.migrating
            .values()
            .map(|m| &m.job)
            .chain(armed.map(|a| &a.job))
            .filter_map(|j| j.addr)
            .collect()
    }

    /// Step 3 for a tree just held, `every_held` saying whether all of
    /// `all` is: None unless the filesystem mode is "overlay", else
    /// whether the tree is tried for a box, and the job if so.
    pub(super) fn box_plan(
        &self,
        id: &str,
        all: &[ProcKey],
        every_held: bool,
    ) -> Option<Result<Plan, String>> {
        let s = self.box_settings()?;
        Some(self.plan_box(id, s, all, every_held))
    }

    fn plan_box(
        &self,
        id: &str,
        s: BoxSettings,
        all: &[ProcKey],
        every_held: bool,
    ) -> Result<Plan, String> {
        let busy = self.migrating.len()
            + self.pending.len()
            + self.boxed.len()
            + self.killing.len()
            + self.draining.len();
        if busy >= s.max_incidents as usize {
            return Err(format!("{busy} boxes in use already ([box] max_incidents)"));
        }
        if !every_held {
            return Err("a process in the tree could not be held".into());
        }
        let hp = *self.honeypot.lock().unwrap_or_else(|e| e.into_inner());
        let addr = match hp {
            Some(h) => {
                let taken: Vec<Ipv4Addr> = self
                    .observing
                    .values()
                    .map(|o| o.addr)
                    .chain(
                        self.closed
                            .iter()
                            .filter(|(_, (_, t))| h.in_grace(*t))
                            .map(|(a, _)| *a),
                    )
                    .chain(self.box_addrs())
                    .collect();
                Some(pick_addr(&taken).ok_or("no honeypot address left")?)
            }
            None => None,
        };
        // A member that has exited since the pipeline named it isn't in
        // the tree any more: neither its size nor its place in the job.
        // The read counts only if the process is still there after it.
        // Gone only when /proc says so: a read aegisd can't make counts as
        // alive, and so refuses with this member named.
        let (mut rss, mut live) = (0u64, Vec::with_capacity(all.len()));
        for k in all {
            let read = (self.reads.rss)(k.tgid);
            if (self.reads.gone)(k.tgid, k.start_time_ns) {
                continue;
            }
            let b =
                read.ok_or_else(|| format!("the resident size of {} could not be read", k.tgid))?;
            rss = rss.saturating_add(b);
            live.push(*k);
        }
        if live.is_empty() {
            return Err("the tree has exited".into());
        }
        let all = &live[..];
        let rss_mb = rss.div_ceil(1 << 20);
        let avail = (self.reads.avail_mb)().ok_or("MemAvailable could not be read")?;
        let high = admit(rss_mb, s.max_memory_mb.into(), avail)?;
        // Free space is the helper's check: statfs would cost aegisd a
        // second SELinux permission (filesystem getattr). A tree short
        // of it is refused at stage check, at the floor.
        // criu dumps a tree, not a forest.
        let set: HashSet<u32> = all.iter().map(|k| k.tgid).collect();
        let roots: Vec<ProcKey> = all
            .iter()
            .filter(|k| (self.reads.ppid)(k.tgid).is_none_or(|p| !set.contains(&p)))
            .copied()
            .collect();
        let [root] = roots[..] else {
            return Err(format!("the tree has {} roots, not one", roots.len()));
        };
        let proc = |k: &ProcKey| Proc {
            tgid: k.tgid,
            start_time_ns: k.start_time_ns,
        };
        let baseline = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        let job = Job {
            op: JobOp::Migrate,
            incident: id.into(),
            root: proc(&root),
            procs: all.iter().map(proc).collect(),
            scope: q_unit(id),
            network: if addr.is_some() { "honeypot" } else { "drop" }.into(),
            addr,
            tcp_port: hp.map_or(0, |h| h.tcp_port),
            dns_port: hp.map_or(0, |h| h.dns_port),
            overlay_mb: s.overlay_mb,
            memory_high_mb: u32::try_from(high).unwrap_or(s.max_memory_mb),
            max_tasks: s.max_tasks,
            keep_images: s.keep_images,
            baseline_unix_ns: baseline,
        };
        Ok(Plan {
            job,
            found: format!("{rss_mb} MiB resident, memory.high {high} MiB"),
        })
    }

    /// Step 5, for a tree at the floor and recorded there: the job, then
    /// the helper, then a watcher. Any failure leaves it at the floor.
    pub(super) fn start_box(&mut self, id: &str, plan: Plan) {
        let q = q_unit(id);
        if !matches!(self.sys.is_populated(QUARANTINE_SLICE, &q), Ok(true)) {
            let why = anyhow!("the tree exited before the helper ran");
            return self.finish(id, vec![act("box", Some(&q), vec![], Err(why))], None);
        }
        let dir = match self.box_dir(id) {
            Ok(d) => d,
            Err(e) => return self.finish(id, vec![act("box", None, vec![], Err(e))], None),
        };
        let r = std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("creating {}", dir.display()))
            .and_then(|()| write_job(&dir, &plan.job));
        if let Err(e) = r {
            return self.finish(id, vec![act("box", None, vec![], Err(e))], None);
        }
        // Under way before the helper can run anything.
        self.migrating.insert(
            id.into(),
            Migration {
                job: plan.job,
                criu: None,
            },
        );
        self.migrations_mut().insert(id.into(), Default::default());
        if let Err(e) = self.helper.start(id).context("starting the helper") {
            self.end_migration(id);
            return self.finish(id, vec![act("box", None, vec![], Err(e))], None);
        }
        let Some(tx) = self.jobs.clone() else {
            return;
        };
        let (who, closing) = (id.to_string(), self.closing.clone());
        let spawned = std::thread::Builder::new()
            .name("aegis-box-watch".into())
            .spawn(move || watch(&dir, &who, &tx, &closing, HELPER_LIMIT));
        if let Err(e) = spawned {
            // Without a watcher nothing would hear the helper: stop it now.
            eprintln!("aegisd: {id}: starting the box watcher: {e}");
            self.box_result(id, true);
        }
    }

    /// The dump handshake: the helper has named criu and waits. Only
    /// with the tree's scope frozen are its holds put in the dump state
    /// for that criu, every member, and then the helper is told. Anything
    /// short of that tells it nothing, and it gives up without running
    /// criu.
    pub(super) fn arm_dump(&mut self, id: &str) {
        let Some(m) = self.migrating.get(id) else {
            return eprintln!("aegisd: {id}: criu named with no migration under way; not armed");
        };
        if m.criu.is_some() {
            return;
        }
        let keys = keys(&m.job);
        let r = self.dump_on(id, &keys);
        let mut a = match r {
            Ok(pid) => {
                if let Some(m) = self.migrating.get_mut(id) {
                    m.criu = Some(pid);
                }
                let mut a = act("dumping", None, tgids(&keys), Ok(None));
                a.detail = Some(format!("on, for criu {pid}"));
                a
            }
            Err(e) => act("dumping", None, tgids(&keys), Err(e)),
        };
        a.start_times = keys.iter().map(|k| k.start_time_ns).collect();
        self.finish(id, vec![a], None);
    }

    fn dump_on(&mut self, id: &str, keys: &[ProcKey]) -> Result<u32> {
        let dir = self.box_dir(id)?;
        let d = File::open(&dir).with_context(|| format!("opening {}", dir.display()))?;
        let pid: u32 = read_capped(d.as_fd(), CRIU_PID).map_err(|e| anyhow!(e))?;
        anyhow::ensure!(
            pid > 2 && pid != std::process::id(),
            "{CRIU_PID} names {pid}"
        );
        anyhow::ensure!(
            !dir.join(RESULT).exists(),
            "not armed: the helper has answered already"
        );
        let unit = format!("aegis-box@{id}.service");
        // The same process before and after the look at its cgroup: a pid
        // reused in between would name a stranger.
        let start = (self.reads.start)(pid).context("not armed: criu's start time")?;
        anyhow::ensure!(
            (self.reads.cgroup)(pid).is_some_and(|c| in_unit(&c, &unit)),
            "not armed: {CRIU_PID} names {pid}, which isn't in {unit}"
        );
        anyhow::ensure!(
            (self.reads.start)(pid) == Some(start),
            "not armed: {pid} isn't the process {CRIU_PID} named"
        );
        anyhow::ensure!(
            self.enforcing.load(Ordering::Relaxed) && self.box_settings().is_some(),
            "not armed: the box was switched off since the helper started"
        );
        let q = q_unit(id);
        anyhow::ensure!(
            matches!(self.sys.is_frozen(QUARANTINE_SLICE, &q), Ok(true)),
            "not armed: {q} isn't frozen"
        );
        let mut errs: Vec<String> = keys
            .iter()
            .filter_map(|k| self.holds.dumping(*k, Some(pid)).err())
            .map(|e| format!("{e:#}"))
            .collect();
        // From here criu may thaw -q: if aegisd dies, ExecStopPost must
        // freeze it and stop the helper. Unmarked when the migration ends.
        if errs.is_empty() {
            if let Err(e) = self.mark(&q) {
                errs.push(format!("{e:#}"));
            }
        }
        if errs.is_empty() {
            let told = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(dir.join(DUMP_ARMED))
                .and_then(|mut f| f.write_all(format!("{pid}\n").as_bytes()));
            // Unscored from before criu runs, which is once the helper
            // sees dump-armed.
            self.dumpers_mut().insert(pid, start);
            // The box scope exists by now (the helper builds it before
            // the dump) and the restore runs in it after: its id, and
            // the helper unit's, read at their exact paths.
            let read = |d: String| {
                (self.cgroup_id)(&d)
                    .map_err(|e| eprintln!("aegisd: {id}: {d}: {e}; its criu stays scored"))
                    .ok()
            };
            let cgs = crate::pipeline::BoxCgroups {
                helper: read(helper_cgroup(id)),
                b: read(cgroup_dir(&b_unit(id))),
                dumping: true,
            };
            if let Some(v) = self.migrations_mut().get_mut(id) {
                *v = cgs;
            }
            match told {
                Ok(()) => return Ok(pid),
                Err(e) => {
                    self.dumpers_mut().remove(&pid);
                    if let Some(v) = self.migrations_mut().get_mut(id) {
                        v.dumping = false;
                    }
                    errs.push(format!("{DUMP_ARMED}: {e}"));
                }
            }
        }
        // Every member back to plain, whichever failed.
        self.unmark(&q);
        for k in keys {
            let _ = self.holds.dumping(*k, None);
        }
        Err(anyhow!("not armed: {}", errs.join("; ")))
    }

    /// Takes the tree's holds out of the dump state, every member even
    /// past one that fails (a member that exited does). Recorded only if
    /// they were put in it.
    fn dump_off(&mut self, m: &Migration) -> Vec<ActionRecord> {
        let keys = keys(&m.job);
        let errs: Vec<String> = keys
            .iter()
            .filter_map(|k| self.holds.dumping(*k, None).err())
            .map(|e| format!("{e:#}"))
            .collect();
        if m.criu.is_none() {
            return Vec::new();
        }
        let r = if errs.is_empty() {
            Ok(None)
        } else {
            Err(anyhow!(errs.join("; ")))
        };
        let mut a = act("dumping", None, tgids(&keys), r);
        a.detail = Some("off".into());
        vec![a]
    }

    fn read_answer(&self, id: &str) -> Result<BoxResult, String> {
        let dir = self.box_dir(id).map_err(|e| format!("{e:#}"))?;
        let d = File::open(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        read_result(d.as_fd(), RESULT)
    }

    /// What the result can't prove: the box init it names is alive with
    /// that start time, in the -b scope, whose cgroup id is the one given.
    fn check_box(&self, id: &str, r: &BoxResult, dumped: bool) -> Result<(), String> {
        let b = b_unit(id);
        if !dumped {
            return Err("an ok answer, but no dump was armed".into());
        }
        if !(self.reads.alive)(r.init_pid, r.init_start_time_ns) {
            return Err(format!(
                "the box init {} isn't alive with the start time the result gives",
                r.init_pid
            ));
        }
        if !(self.reads.cgroup)(r.init_pid).is_some_and(|c| in_unit(&c, &b)) {
            return Err(format!("the box init {} isn't in {b}", r.init_pid));
        }
        let cg = (self.cgroup_id)(&cgroup_dir(&b)).map_err(|e| format!("{b}: {e}"))?;
        if cg != r.cgroup_id {
            return Err(format!(
                "{b}'s cgroup id is {cg}, the result says {}",
                r.cgroup_id
            ));
        }
        Ok(())
    }

    /// Why an ok result must not be armed: the incident was ended, or
    /// the box switched off, while the helper worked.
    fn box_ended(&self, id: &str) -> Option<&'static str> {
        if matches!(state(&self.actions(id)), Some("thaw" | "kill" | "expired")) {
            return Some("the incident was ended while the helper worked");
        }
        if !self.enforcing.load(Ordering::Relaxed) {
            return Some("aegisd is in audit mode now");
        }
        if self.box_settings().is_none() {
            return Some("quarantine.filesystem is no longer \"overlay\"");
        }
        None
    }

    /// The helper has answered, or not in time. An ok answer is checked
    /// and goes on to arm; anything else returns the tree to the floor.
    pub(super) fn box_result(&mut self, id: &str, timed_out: bool) {
        let Some(m) = self.end_migration(id) else {
            return eprintln!("aegisd: {id}: a box result with no migration under way; ignored");
        };
        let b = b_unit(id);
        // Once criu was let run, the original may carry its code.
        let untouched = m.criu.is_none();
        let mut floor = Vec::new();
        // A failure the helper reported itself: it has already taken its
        // box down, and kept criu's log if the dump failed.
        let mut told = false;
        let mut r = if timed_out {
            // criu may still be at work with the scope thawed: freeze
            // first, then stop the helper, whose stop kills criu.
            floor.extend(self.refreeze(id));
            floor.extend(self.stop_helper(id));
            let late = self.read_answer(id).ok();
            BoxResult {
                // A late ok was never checked: it vouches for nothing.
                resumable: late.map_or(untouched, |r| r.resumable && (untouched || !r.ok)),
                ..BoxResult::failure(
                    Stage::Timeout,
                    &format!(
                        "the helper didn't answer within {} s; stopped",
                        HELPER_LIMIT.as_secs()
                    ),
                )
            }
        } else {
            match self.read_answer(id) {
                Ok(r) => {
                    told = !r.ok;
                    r
                }
                Err(why) => BoxResult {
                    resumable: untouched,
                    ..BoxResult::failure(Stage::Verify, &format!("the helper's answer: {why}"))
                },
            }
        };
        if r.ok {
            if let Err(why) = self.check_box(id, &r, !untouched) {
                let mut ms = std::mem::take(&mut r.ms);
                ms.remove("verify");
                r = BoxResult {
                    resumable: untouched,
                    ms,
                    ..BoxResult::failure(Stage::Verify, &why)
                };
            }
        }
        let ended = self.box_ended(id);
        if r.ok && ended.is_none() {
            // The helper is done with -q; every other path unmarks it
            // only once its stop lands.
            self.unmark_q(id);
            let mut acts = self.dump_off(&m);
            acts.extend(stage_acts(&r, &b));
            return self.arm_and_cut(id, m.job, &r, acts);
        }
        if !timed_out {
            floor.extend(self.refreeze(id));
            floor.extend(self.stop_helper(id));
        }
        floor.extend(self.dump_off(&m));
        let keep = m.job.keep_images || told;
        floor.extend(self.take_down(id, &m.job, None, keep));
        floor.extend(stage_acts(&r, &b));
        if let (true, Some(why)) = (r.ok, ended) {
            let why = anyhow!("not armed: {why}");
            floor.push(act("box_arm", Some(&b), vec![], Err(why)));
        }
        self.finish(id, floor, None);
    }

    /// The tree's scope frozen again, if something thawed it.
    fn refreeze(&self, id: &str) -> Vec<ActionRecord> {
        let q = q_unit(id);
        let live = matches!(self.sys.is_populated(QUARANTINE_SLICE, &q), Ok(true));
        if live && !matches!(self.sys.is_frozen(QUARANTINE_SLICE, &q), Ok(true)) {
            vec![self.freeze(&q)]
        } else {
            Vec::new()
        }
    }

    /// Its failure is never a return to the floor (`box_live`), and the -q
    /// marker stays for ExecStopPost until a stop lands: criu may live on.
    /// A kill or release still unmarks it after (`unobserve`), even if
    /// the kill failed: ExecStopPost then won't stop a helper whose stop
    /// failed twice.
    fn stop_helper(&mut self, id: &str) -> Vec<ActionRecord> {
        let q = q_unit(id);
        match self.helper.stop(id) {
            Ok(()) => {
                self.unmark_q(id);
                Vec::new()
            }
            Err(e) => {
                let _ = self.mark(&q);
                vec![act(
                    "box_helper",
                    None,
                    vec![],
                    Err(e.context("stopping the helper")),
                )]
            }
        }
    }

    /// The -q marker off once the helper is done with it, unless the
    /// record of this incident couldn't be written: then it may lack that
    /// criu was let run, and the marker is the only proof a restart finds.
    fn unmark_q(&self, id: &str) {
        if !self.unsaved.contains_key(id) {
            self.unmark(&q_unit(id));
        }
    }

    /// Kills whatever is in the box, then has the helper take down what
    /// it built. The scope is disarmed and unmarked only once it is
    /// empty: a live box is never disarmed.
    fn take_down(
        &mut self,
        id: &str,
        job: &Job,
        armed: Option<u64>,
        keep_images: bool,
    ) -> Vec<ActionRecord> {
        let b = b_unit(id);
        let mut acts = Vec::new();
        let live = !matches!(self.sys.is_populated(QUARANTINE_SLICE, &b), Ok(false));
        let r = if live { Some(self.sys.kill(&b)) } else { None };
        let empty = self.wait_empty(&b);
        // Closed once nothing in the box can talk: the kill landed, or it
        // emptied (a kill fails on a scope that has just unloaded).
        if r.as_ref().is_none_or(Result::is_ok) || empty {
            acts.extend(self.honeypot_closed(id, "killed"));
        }
        if let Some(r) = r {
            let mut a = act("box_close", Some(&b), vec![], r.map(|()| None));
            // An emptied scope is unloaded, so the kill can fail for want
            // of anything left to kill.
            a.ok |= empty;
            a.detail = Some("killed".into());
            acts.push(a);
        }
        let job = Job {
            keep_images,
            ..job.clone()
        };
        if !empty {
            // Never disarmed, nor torn down, while it's populated: each
            // tick kills it again, and finishes the job once it's empty.
            let why = anyhow!("{b} still has processes; left armed, killed again each tick");
            acts.push(act("box_close", Some(&b), vec![], Err(why)));
            let cgroup_id = armed.unwrap_or(0);
            self.draining.insert(id.into(), Armed::new(job, cgroup_id));
            return acts;
        }
        acts.extend(self.box_emptied(id, &job, armed.unwrap_or(0)));
        acts
    }

    /// An empty box: disarmed (a `cgroup_id` of 0 was never armed),
    /// unmarked, and the helper asked to tear it down.
    fn box_emptied(&mut self, id: &str, job: &Job, cgroup_id: u64) -> Vec<ActionRecord> {
        let b = b_unit(id);
        let mut acts = Vec::new();
        if cgroup_id != 0 {
            if let Err(e) = self.boxes.disarm(cgroup_id) {
                acts.push(act("box_close", Some(&b), vec![], Err(e)));
            }
        }
        self.unmark(&b);
        let teardown = Job {
            op: JobOp::Teardown,
            ..job.clone()
        };
        let r = self
            .box_dir(id)
            .and_then(|d| write_job(&d, &teardown))
            .and_then(|()| self.helper.start(id).context("starting the helper"));
        if let Err(e) = r {
            let e = e.context("asking for the teardown");
            acts.push(act("box_close", Some(&b), vec![], Err(e)));
        }
        acts
    }

    /// The dumped originals still alive, by pid and start time.
    fn alive_originals(&self, job: &Job) -> Vec<ProcKey> {
        keys(job)
            .into_iter()
            .filter(|k| !(self.reads.gone)(k.tgid, k.start_time_ns))
            .collect()
    }

    /// Whether every dumped original is dead within the cutover wait.
    fn wait_dead(&self, job: &Job) -> bool {
        let until = Instant::now() + self.cutover_wait;
        loop {
            if self.alive_originals(job).is_empty() {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// SIGKILL to each of `alive` directly, by pid and start time, never
    /// through -q, which may hold a newcomer. A pid that's someone
    /// else's now is never signalled.
    /// A failure is recorded on the incident, and goes to telemetry, once
    /// per process and error; later ticks only log it.
    fn kill_alive(&mut self, id: &str, alive: &[ProcKey]) {
        let mut acts = Vec::new();
        for k in alive {
            let Err(e) = (self.reads.kill)(k.tgid, k.start_time_ns) else {
                continue;
            };
            eprintln!("aegisd: {id}: killing the original {}: {e}", k.tgid);
            let detail = format!("original {} not killed", k.tgid);
            let said = self.actions(id).iter().any(|a| {
                !a.ok && a.detail.as_deref() == Some(&detail) && a.error.as_deref() == Some(&e)
            });
            if !said {
                let mut a = act("box_cutover", None, vec![k.tgid], Err(anyhow!("{e}")));
                a.detail = Some(detail);
                acts.push(a);
            }
        }
        if !acts.is_empty() {
            self.finish(id, acts, None);
        }
    }

    /// Whether `unit` empties within the cutover wait.
    fn wait_empty(&self, unit: &str) -> bool {
        let until = Instant::now() + self.cutover_wait;
        loop {
            if matches!(self.sys.is_populated(QUARANTINE_SLICE, unit), Ok(false)) {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Steps 10 and 11 for a verified box: arm it, then send the
    /// original its kill. A failure to arm kills the box instead; a kill
    /// that hasn't landed leaves the copies stopped and armed, pending.
    fn arm_and_cut(&mut self, id: &str, job: Job, r: &BoxResult, mut acts: Vec<ActionRecord>) {
        let (q, b) = (q_unit(id), b_unit(id));
        let init = ProcKey {
            tgid: r.init_pid,
            start_time_ns: r.init_start_time_ns,
        };
        let armed = self.arm(id, r.cgroup_id, init);
        let failed = armed.is_err();
        acts.push(act(
            "box_arm",
            Some(&b),
            vec![r.init_pid],
            armed.map(|()| None),
        ));
        if failed {
            acts.extend(self.stop_helper(id));
            acts.extend(self.take_down(id, &job, Some(r.cgroup_id), job.keep_images));
            return self.finish(id, acts, None);
        }
        let armed = Armed::new(job, r.cgroup_id);
        // Something in the scope the dump never saw (a late newcomer)
        // would die with the original and have no copy: no cutover.
        // Unreadable counts as changed: the original is still at the floor.
        if let Ok(Some(why)) | Err(why) = self.tree_changed(id, &armed.job) {
            return self.abort_cutover(id, armed, why, CHANGED, acts);
        }
        // Nor if the original isn't frozen: it may have moved on since.
        if !matches!(self.sys.is_frozen(QUARANTINE_SLICE, &q), Ok(true)) {
            let why = format!("{q} wasn't frozen just before its kill");
            return self.abort_cutover(id, armed, why, THAWED, acts);
        }
        // On the record before the kill, so a restart from here on
        // knows the original may have been sent it (`kill_sent`). A record
        // that can't be written stops the cutover at the floor.
        self.finish(id, std::mem::take(&mut acts), None);
        if self.unsaved.contains_key(id) {
            let why = "the incident's record could not be written".to_string();
            return self.abort_cutover(id, armed, why, UNRECORDED, acts);
        }
        // From here the box is never killed because this kill hasn't
        // landed: it may have signalled part of the tree.
        let kill = self.sys.kill(&q);
        // The gate is every dumped process dead, wherever it is: an
        // empty -q proves nothing about one moved out of it.
        if self.wait_dead(&armed.job) {
            return self.cut_over(id, armed, acts);
        }
        let why = kill.err().unwrap_or_else(|| {
            anyhow!(
                "the original still has processes alive {:?} after its kill",
                self.cutover_wait
            )
        });
        let mut a = act("box_cutover", Some(&q), vec![], Err(why));
        a.detail = Some(PENDING.into());
        acts.push(a);
        self.pending.insert(id.into(), armed);
        self.finish(id, acts, None);
    }

    /// A cutover that must not happen: the tree back to the floor, frozen
    /// in its -q scope, and the box, whose copies never ran, taken down.
    fn abort_cutover(
        &mut self,
        id: &str,
        armed: Armed,
        why: String,
        detail: &str,
        mut acts: Vec<ActionRecord>,
    ) {
        let q = q_unit(id);
        acts.extend(self.refreeze(id));
        acts.extend(self.take_down(id, &armed.job, Some(armed.cgroup_id), armed.job.keep_images));
        let mut a = act("box_cutover", Some(&q), vec![], Err(anyhow!("{why}")));
        a.detail = Some(detail.into());
        acts.push(a);
        self.finish(id, acts, None);
    }

    /// Why the original's scope no longer matches what was dumped: a
    /// process in it the job doesn't name, or membership unreadable.
    /// Err when the scope's members can't be read (or it has gone).
    fn tree_changed(&self, id: &str, job: &Job) -> Result<Option<String>, String> {
        let q = q_unit(id);
        let Some(now) = (self.reads.members)(&cgroup_dir(&q)) else {
            return Err(format!("{q}'s processes could not be read"));
        };
        let dumped: HashSet<u32> = job.procs.iter().map(|p| p.tgid).collect();
        let new: Vec<String> = now
            .iter()
            .filter(|t| !dumped.contains(t))
            .map(u32::to_string)
            .collect();
        Ok(
            (!new.is_empty())
                .then(|| format!("{q} holds {} that the dump doesn't", new.join(", "))),
        )
    }

    /// Step 10: the scope in the box policy map, its stop marker, the box
    /// init a member of the incident, and the CPU quota. The copies are
    /// still stopped.
    fn arm(&mut self, id: &str, cgroup_id: u64, init: ProcKey) -> Result<()> {
        let b = b_unit(id);
        self.boxes.arm(cgroup_id)?;
        self.mark(&b)?;
        self.store
            .add_member(&IncidentId(id.into()), init)
            .context("adding the box init to the incident")?;
        self.joined
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((cgroup_id, id.into()));
        self.sys
            .set_cpu_quota(&b, self.limits.cpu_quota_percent)
            .context("setting the box's CPU quota")
    }

    /// The rest of step 11 once the original's scope is empty, and step
    /// 12: its drop rule and holds go, its images unless kept, and the
    /// copies are let run.
    fn cut_over(&mut self, id: &str, armed: Armed, mut acts: Vec<ActionRecord>) {
        let (q, b) = (q_unit(id), b_unit(id));
        // A newcomer that joined while the cutover waited is no original:
        // it stays in -q, held and frozen, behind -q's drop rule.
        let empty = matches!(self.sys.is_populated(QUARANTINE_SLICE, &q), Ok(false));
        let newcomers = if empty {
            Vec::new()
        } else {
            let dumped: HashSet<u32> = armed.job.procs.iter().map(|p| p.tgid).collect();
            (self.reads.members)(&cgroup_dir(&q))
                .unwrap_or_default()
                .into_iter()
                .filter(|t| !dumped.contains(t))
                .collect()
        };
        if empty {
            let prior = self.actions(id);
            let found = self.find_rules(&prior, &q);
            self.remove_rules(found, &q, &mut acts);
        }
        let keys = keys(&armed.job);
        let errs: Vec<String> = keys
            .iter()
            .filter_map(|k| self.holds.release(*k).err())
            .map(|e| format!("{e:#}"))
            .collect();
        let r = if errs.is_empty() {
            Ok(None)
        } else {
            Err(anyhow!(errs.join("; ")))
        };
        let mut a = act("unhold", None, tgids(&keys), r);
        a.start_times = keys.iter().map(|k| k.start_time_ns).collect();
        a.detail = Some("the originals, after cutover".into());
        acts.push(a);
        let mut cut = act("box_cutover", Some(&q), vec![], Ok(None));
        if !empty {
            let n: Vec<String> = newcomers.iter().map(u32::to_string).collect();
            cut.detail = Some(format!(
                "newcomers stay quarantined in {q}: {}",
                if n.is_empty() {
                    "unreadable".into()
                } else {
                    n.join(", ")
                }
            ));
        }
        acts.push(cut);
        if !armed.job.keep_images {
            // They hold the tree's whole memory and can't be restored now.
            let gone = self
                .box_dir(id)
                .map(|d| std::fs::remove_dir_all(d.join(IMAGES)));
            if let Ok(Err(e)) = gone {
                if e.kind() != std::io::ErrorKind::NotFound {
                    eprintln!("aegisd: {id}: deleting the dump images: {e}");
                }
            }
        }
        let mut armed = armed;
        // A restart, or the box switched off, while the cutover waited:
        // the copy is the process now, but it is never let run.
        match armed.stay.or_else(|| self.switched_off()) {
            Some(why) => {
                let c = self.close_acts(id, why);
                armed.must_freeze = (!c[0].ok).then_some(why);
                acts.extend(c);
            }
            None => {
                let r = self.sys.cont(&b);
                armed.opened = r.is_ok().then(Instant::now);
                let open = r.is_ok();
                acts.push(act("box_open", Some(&b), vec![], r.map(|()| None)));
                // Step 12 in honeypot mode: its sessions file from now on.
                if let Some(addr) = armed.job.addr.filter(|_| open) {
                    let mut a = act("honeypot_open", None, vec![], Ok(None));
                    a.detail = Some(addr.to_string());
                    acts.push(a);
                }
            }
        }
        self.boxed.insert(id.into(), armed);
        self.finish(id, acts, None);
    }

    /// On each tick, for each pending cutover: once every dumped original
    /// is dead the box opens; until then they get their kill again, by
    /// pid and start time. Never an abort: the originals are already
    /// dying, and the copy is all that will be left. A newcomer in -q
    /// stays there, held and frozen.
    pub(super) fn recheck_cutovers(&mut self) {
        let ids: Vec<String> = self.pending.keys().cloned().collect();
        for id in ids {
            let Some(job) = self.pending.get(&id).map(|a| a.job.clone()) else {
                continue;
            };
            let alive = self.alive_originals(&job);
            if alive.is_empty() {
                if let Some(a) = self.pending.remove(&id) {
                    self.cut_over(&id, a, Vec::new());
                }
            } else {
                self.kill_alive(&id, &alive);
            }
        }
    }

    /// On each tick, for each box taken down that wouldn't empty: kill it
    /// again, and once it's empty disarm it and have it torn down.
    pub(super) fn retry_drains(&mut self) {
        let ids: Vec<String> = self.draining.keys().cloned().collect();
        for id in ids {
            let b = b_unit(&id);
            if !matches!(self.sys.is_populated(QUARANTINE_SLICE, &b), Ok(false)) {
                if let Err(e) = self.sys.kill(&b) {
                    eprintln!("aegisd: {id}: killing {b} again: {e:#}");
                }
                continue;
            }
            let Some(a) = self.draining.remove(&id) else {
                continue;
            };
            let mut done = act("box_close", Some(&b), vec![], Ok(None));
            done.detail = Some("emptied".into());
            let mut acts = vec![done];
            acts.extend(self.honeypot_closed(&id, "killed"));
            acts.extend(self.box_emptied(&id, &a.job, a.cgroup_id));
            self.finish(&id, acts, None);
        }
    }

    /// On each tick, for each armed box an admin killed whose scopes
    /// haven't both emptied: the kill again, and once both are empty the
    /// box disarmed and taken down and the kill recorded.
    pub(super) fn retry_kills(&mut self) {
        let ids: Vec<String> = self.killing.keys().cloned().collect();
        for id in ids {
            let (q, b) = (q_unit(&id), b_unit(&id));
            let mut empty = true;
            for u in [&q, &b] {
                if !matches!(self.sys.is_populated(QUARANTINE_SLICE, u), Ok(false)) {
                    empty = false;
                    if let Err(e) = self.sys.kill(u) {
                        eprintln!("aegisd: {id}: killing {u} again: {e:#}");
                    }
                }
            }
            let job = self.killing.get(&id).map(|a| a.job.clone());
            let alive = job
                .as_ref()
                .map(|j| self.alive_originals(j))
                .unwrap_or_default();
            if !alive.is_empty() {
                empty = false;
                self.kill_alive(&id, &alive);
            }
            if !empty {
                continue;
            }
            let Some(a) = self.killing.remove(&id) else {
                continue;
            };
            let mut k = act("kill", Some(&q), vec![], Ok(None));
            k.detail = Some("both scopes empty, every original dead".into());
            let mut acts = vec![k];
            acts.extend(self.take_down(&id, &a.job, Some(a.cgroup_id), a.job.keep_images));
            self.finish(&id, acts, None);
        }
    }

    /// Why a release must be refused for the box's sake, if it must.
    pub(super) fn box_refusal(&self, id: &str, prior: &[ActionRecord]) -> Option<String> {
        // Once criu was let run the original may carry its code: wait for
        // the helper's word on that. Before, `release` ends the migration.
        if self.migrating.contains_key(id) {
            return Some(format!(
                "{id} is being moved into a box and criu has run on it; try again once \
                 that has ended, or kill it"
            ));
        }
        let kill_sent = self.pending.contains_key(id)
            || self.killing.contains_key(id)
            || prior.iter().any(|a| {
                a.kind == "box_cutover"
                    && (a.ok || matches!(a.detail.as_deref(), Some(PENDING | UNVERIFIED)))
            });
        if kill_sent {
            let q = q_unit(id);
            let left = if matches!(self.sys.is_populated(QUARANTINE_SLICE, &q), Ok(true)) {
                (self.reads.members)(&cgroup_dir(&q)).unwrap_or_default()
            } else {
                Vec::new()
            };
            if left.is_empty() {
                return Some(format!(
                    "{id}: its original was sent its kill at cutover, so there is no host \
                     process to release: kill it, then merge or discard its box's changes"
                ));
            }
            let n: Vec<String> = left.iter().map(u32::to_string).collect();
            return Some(format!(
                "{id}: its original was sent its kill at cutover; {q} still holds {}, which \
                 joined later and is frozen there. aegisctl incidents kill ends those and the \
                 box too; to end only them, run systemctl kill --signal=SIGKILL {q}",
                n.join(", ")
            ));
        }
        let parasite = prior
            .iter()
            .any(|a| a.kind.starts_with("box") && a.detail.as_deref() == Some(NOT_RESUMABLE));
        if parasite {
            return Some(format!(
                "{id}: criu was stopped partway, so the original may still hold its code \
                 and can't run again; kill it instead"
            ));
        }
        None
    }

    /// An admin's kill of an incident with an armed box: the box too.
    /// None without one; else what was done, and whether both scopes are
    /// empty. If not, the box stays armed and each tick tries again.
    pub(super) fn kill_armed(&mut self, id: &str) -> Option<(Vec<ActionRecord>, bool)> {
        let a = self
            .pending
            .remove(id)
            .or_else(|| self.boxed.remove(id))
            .or_else(|| self.killing.remove(id))
            .or_else(|| self.draining.remove(id))?;
        let (q, b) = (q_unit(id), b_unit(id));
        let mut acts = Vec::new();
        let mut killed = true;
        if !matches!(self.sys.is_populated(QUARANTINE_SLICE, &b), Ok(false)) {
            let r = self.sys.kill(&b);
            killed = r.is_ok();
            let mut k = act("box_close", Some(&b), vec![], r.map(|()| None));
            k.detail = Some("killed".into());
            acts.push(k);
        }
        // A box the kill didn't reach may still talk: its address stays
        // its own until a later kill lands or it empties (take_down, or
        // retry_drains on a later tick).
        if killed {
            acts.extend(self.honeypot_closed(id, "killed"));
        }
        // An original outside -q (one that left it) is killed by pid.
        let alive = self.alive_originals(&a.job);
        self.kill_alive(id, &alive);
        let done = self.wait_empty(&q) && self.wait_empty(&b) && self.wait_dead(&a.job);
        if done {
            acts.extend(self.take_down(id, &a.job, Some(a.cgroup_id), a.job.keep_images));
        } else {
            self.killing.insert(id.into(), a);
        }
        Some((acts, done))
    }
}

/// A box's life after it opens (§4.2 step 13, §4.5, §4.9, §4.10): frozen
/// at the end of its window, past its memory bound, or when the box is
/// switched off; never killed but by an admin; and, across a restart,
/// resolved by which processes are alive.
impl Enforcer {
    /// Why boxes must stop now: the box switched off by a reload, or
    /// aegisd back in audit mode.
    fn switched_off(&self) -> Option<&'static str> {
        if !self.enforcing.load(Ordering::Relaxed) {
            Some(AUDIT)
        } else if self.box_settings().is_none() {
            Some(MODE_CHANGED)
        } else {
            None
        }
    }

    /// The box's scope frozen, as a quarantined tree is. The record keeps
    /// the outcome in `box_close`, never a `freeze`, which would read as
    /// the original's.
    fn freeze_box(&self, id: &str) -> Result<()> {
        let a = self.freeze(&b_unit(id));
        if a.ok {
            Ok(())
        } else {
            Err(anyhow!(a.error.unwrap_or_default()))
        }
    }

    /// The incident's honeypot address freed, as an observation's is when
    /// it ends: once, and only if the record has it open, so nothing in
    /// drop mode or for a box that never opened.
    fn honeypot_closed(&mut self, id: &str, why: &str) -> Vec<ActionRecord> {
        let acts = self.actions(id);
        let Some(addr) = super::observing(&acts).then(|| open_addr(&acts)).flatten() else {
            return Vec::new();
        };
        if self.closed.get(&addr).is_some_and(|(i, _)| i == id) {
            return Vec::new();
        }
        self.closed.insert(addr, (id.into(), SystemTime::now()));
        let mut a = act("honeypot_close", None, vec![], Ok(None));
        a.detail = Some(why.into());
        vec![a]
    }

    /// Ends a box's run: its scope frozen, a `box_close` saying why, its
    /// stop marker gone once it is frozen. It stays armed, its overlay
    /// intact; nothing in it is killed.
    fn close_acts(&mut self, id: &str, why: &'static str) -> Vec<ActionRecord> {
        let b = b_unit(id);
        let r = self.freeze_box(id);
        let frozen = r.is_ok();
        let mut a = act("box_close", Some(&b), vec![], r.map(|()| None));
        a.detail = Some(why.into());
        let mut acts = vec![a];
        if frozen {
            self.unmark(&b);
            acts.extend(self.honeypot_closed(id, why));
        }
        acts
    }

    /// On each tick: migrations stopped and boxes frozen if the box was
    /// switched off; each running box frozen once its window has passed
    /// or its `memory.current` reaches `memory.high` and a quarter more.
    pub(super) fn tick_boxes(&mut self) {
        let off = self.switched_off();
        if let Some(why) = off {
            let ids: Vec<String> = self.migrating.keys().cloned().collect();
            for id in ids {
                let (mut acts, resumable) = self.stop_migration(&id);
                let mut a = act("box", None, vec![], Err(anyhow!("stopped: {why}")));
                if !resumable {
                    a.detail = Some(NOT_RESUMABLE.into());
                }
                acts.push(a);
                self.finish(&id, acts, None);
            }
        }
        self.refreeze_boxes();
        self.end_emptied_boxes();
        let window = self.box_settings().map(|s| s.window);
        let due: Vec<(String, &'static str)> = self
            .boxed
            .iter()
            .filter_map(|(id, a)| {
                let opened = a.opened?;
                let high = u64::from(a.job.memory_high_mb) << 20;
                let mem = || (self.reads.memory)(&cgroup_dir(&b_unit(id)));
                let why = off
                    .or_else(|| window.filter(|w| opened.elapsed() >= *w).map(|_| WINDOW))
                    .or_else(|| (high > 0 && mem()? >= high + high / 4).then_some(MEMORY))?;
                Some((id.clone(), why))
            })
            .collect();
        for (id, why) in due {
            if !self.boxed.contains_key(&id) {
                continue;
            }
            let acts = self.close_acts(&id, why);
            if acts[0].ok {
                if let Some(a) = self.boxed.get_mut(&id) {
                    a.opened = None;
                }
            } else {
                // Tried again next tick; on the record once.
                let said = self.actions(&id).last().is_some_and(|l| {
                    l.kind == "box_close" && !l.ok && l.detail.as_deref() == Some(why)
                });
                if said {
                    eprintln!("aegisd: {id}: freezing its box: {:?}", acts[0].error);
                    continue;
                }
            }
            eprintln!("aegisd: {id}: {why}; its box frozen");
            self.finish(&id, acts, None);
        }
    }

    /// On each tick: a box whose processes have all exited ends as one
    /// found that way at start does. Its address freed, it is disarmed
    /// and torn down, and its slot is free. Only a cut-over box: one
    /// being built, waiting on its cutover or being killed is elsewhere.
    fn end_emptied_boxes(&mut self) {
        let ids: Vec<String> = self
            .boxed
            .keys()
            .filter(|id| {
                matches!(
                    self.sys.is_populated(QUARANTINE_SLICE, &b_unit(id)),
                    Ok(false)
                )
            })
            .cloned()
            .collect();
        for id in ids {
            let Some(a) = self.boxed.remove(&id) else {
                continue;
            };
            let mut c = act("box_close", Some(&b_unit(&id)), vec![], Ok(None));
            c.detail = Some(GONE.into());
            let mut acts = vec![c];
            acts.extend(self.honeypot_closed(&id, GONE));
            acts.extend(self.box_emptied(&id, &a.job, a.cgroup_id));
            eprintln!("aegisd: {id}: every process in its box exited; the box is torn down");
            self.finish(&id, acts, None);
        }
    }

    /// Freezes a box `a` the last aegisd left, or marks it to be tried
    /// again every tick. A failure goes on the record once.
    fn keep_frozen(&mut self, id: &str, a: &mut Armed) -> Vec<ActionRecord> {
        let b = b_unit(id);
        let why = a.must_freeze.or(a.stay).unwrap_or(RESTARTED);
        match self.freeze_box(id) {
            Ok(()) => {
                self.unmark(&b);
                a.must_freeze = None;
                Vec::new()
            }
            Err(e) => {
                a.must_freeze = Some(why);
                let _ = self.mark(&b);
                let said = self
                    .actions(id)
                    .iter()
                    .rev()
                    .find(|x| x.kind == "box_close")
                    .is_some_and(|x| !x.ok && x.detail.as_deref() == Some(why));
                if said {
                    eprintln!("aegisd: {id}: freezing {b}: {e:#}");
                    return Vec::new();
                }
                let mut r = act("box_close", Some(&b), vec![], Err(e));
                r.detail = Some(why.into());
                vec![r]
            }
        }
    }

    /// On each tick: every box whose freeze failed, frozen again until it
    /// is; the record says so once it lands.
    fn refreeze_boxes(&mut self) {
        let ids: Vec<String> = self
            .pending
            .iter()
            .chain(self.boxed.iter())
            .filter(|(_, a)| a.must_freeze.is_some())
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            let pending = self.pending.contains_key(&id);
            let taken = if pending {
                self.pending.remove(&id)
            } else {
                self.boxed.remove(&id)
            };
            let Some(mut a) = taken else {
                continue;
            };
            let why = a.must_freeze.unwrap_or(RESTARTED);
            let mut acts = self.keep_frozen(&id, &mut a);
            if a.must_freeze.is_none() {
                let mut r = act("box_close", Some(&b_unit(&id)), vec![], Ok(None));
                r.detail = Some(why.into());
                acts.push(r);
                acts.extend(self.honeypot_closed(&id, why));
            }
            if pending {
                self.pending.insert(id.clone(), a);
            } else {
                self.boxed.insert(id.clone(), a);
            }
            if !acts.is_empty() {
                self.finish(&id, acts, None);
            }
        }
    }

    /// Ends a migration before the helper has answered: the tree's scope
    /// frozen, the helper stopped (which kills criu; its own stop handler
    /// freezes the scope too), the holds out of the dump state, and the
    /// box killed and taken down. The original stays at the floor. Also
    /// returns whether it may run again: only if criu was never let run,
    /// or the helper said it left the original as it was.
    pub(super) fn stop_migration(&mut self, id: &str) -> (Vec<ActionRecord>, bool) {
        let Some(m) = self.end_migration(id) else {
            return (Vec::new(), true);
        };
        let mut acts = self.refreeze(id);
        acts.extend(self.stop_helper(id));
        acts.extend(self.refreeze(id));
        let resumable =
            m.criu.is_none() || self.read_answer(id).is_ok_and(|r| !r.ok && r.resumable);
        acts.extend(self.dump_off(&m));
        acts.extend(self.take_down(id, &m.job, None, m.job.keep_images));
        (acts, resumable)
    }

    /// At shutdown: every migration's helper stopped and its tree frozen
    /// again, since the holds that kept criu to the dump end with aegisd.
    /// The rest is the next start's (`resume_boxes`).
    pub fn stop_at_exit(&mut self) {
        let ids: Vec<String> = self.migrating.keys().cloned().collect();
        for id in ids {
            let mut acts = self.refreeze(&id);
            if let Err(e) = self.helper.stop(&id) {
                eprintln!("aegisd: {id}: stopping the helper at shutdown: {e:#}");
            }
            self.migrations_mut().remove(&id);
            acts.extend(self.refreeze(&id));
            if !acts.is_empty() {
                self.finish(&id, acts, None);
            }
        }
    }

    /// The job a box was built with, for a restart or a kill after one:
    /// `box/job.json` as aegisd wrote it if it still reads, and the
    /// processes always from the record, which is what the gate trusts:
    /// the dumped set once criu was let run, else every held process.
    fn job_of(&self, id: &str, acts: &[ActionRecord]) -> Job {
        let dumped = acts.iter().find(|a| {
            a.ok && a.kind == "dumping" && a.detail.as_deref().is_some_and(|d| d.starts_with("on"))
        });
        let from: Vec<&ActionRecord> = match dumped {
            Some(d) => vec![d],
            None => acts.iter().filter(|a| a.kind == "hold").collect(),
        };
        let mut procs: Vec<Proc> = from
            .iter()
            .flat_map(|a| a.pids.iter().zip(&a.start_times))
            .map(|(&tgid, &start_time_ns)| Proc {
                tgid,
                start_time_ns,
            })
            .collect();
        procs.sort_by_key(|p| (p.tgid, p.start_time_ns));
        procs.dedup();
        let read = self
            .box_dir(id)
            .ok()
            .and_then(|d| File::open(d).ok())
            .and_then(|d| read_job(d.as_fd(), JOB).ok())
            .filter(|j| j.incident == id);
        let mut job = read.unwrap_or_else(|| Job {
            op: JobOp::Migrate,
            incident: id.into(),
            root: Proc {
                tgid: 0,
                start_time_ns: 0,
            },
            procs: Vec::new(),
            scope: q_unit(id),
            network: "drop".into(),
            addr: None,
            tcp_port: 0,
            dns_port: 0,
            overlay_mb: 0,
            memory_high_mb: 0,
            max_tasks: 0,
            // What can't be read isn't deleted.
            keep_images: true,
            baseline_unix_ns: 0,
        });
        job.op = JobOp::Migrate;
        if let Some(r) = procs.first() {
            job.root = *r;
        }
        job.procs = procs;
        job
    }

    /// At start, before anything else runs (§4.10): each box the last
    /// aegisd left, mid-migration or running, resolved by what is alive
    /// now, not by what was recorded. The record says one thing only:
    /// whether the original may have been sent its kill. Before that the
    /// box is killed and the original stays at the floor; after it the
    /// original is never let run and the copy is kept, frozen. A box is
    /// never thawed, continued or armed again here.
    pub fn resume_boxes(&mut self) {
        let all: Vec<String> = self.store.list().into_iter().map(|s| s.id).collect();
        // A box running when the host went down ended with it: its record
        // says so, or its timeline would stop at box_open.
        let earlier: Vec<&String> = all
            .iter()
            .filter(|id| self.earlier_boot(id) == Some(true))
            .collect();
        for id in earlier {
            if is_open(&self.actions(id)) {
                let mut a = act("box_close", Some(&b_unit(id)), vec![], Ok(None));
                a.detail = Some(REBOOTED.into());
                self.finish(id, vec![a], None);
            }
        }
        let ids: Vec<String> = all
            .into_iter()
            .filter(|id| self.earlier_boot(id) == Some(false))
            .collect();
        for id in ids {
            let prior = self.actions(&id);
            if !box_live(&prior) || matches!(state(&prior), Some("thaw" | "kill" | "expired")) {
                // Ended, but a box being emptied when aegisd stopped may
                // still hold processes, unarmed now: frozen, then killed
                // until it empties, as before.
                let b = b_unit(&id);
                let tried = prior.iter().any(|a| a.ok && a.kind == "box");
                if tried && !matches!(self.sys.is_populated(QUARANTINE_SLICE, &b), Ok(false)) {
                    if let Err(e) = self.freeze_box(&id) {
                        eprintln!("aegisd: {id}: freezing {b}: {e:#}");
                    }
                    let job = self.job_of(&id, &prior);
                    let acts = self.take_down(&id, &job, None, job.keep_images);
                    self.finish(&id, acts, None);
                }
                continue;
            }
            let job = self.job_of(&id, &prior);
            let b = b_unit(&id);
            let (sent, cut) = (kill_sent(&prior), was_cut_over(&prior));
            // The -q marker goes down before dump-armed, so a crash before
            // the record says "dumping" still counts as criu let run. Read
            // before the helper's stop takes the marker.
            let q_marked = self.marked(&q_unit(&id));
            let recorded = prior
                .iter()
                .any(|a| a.ok && a.kind == "dumping" && a.detail.as_deref() != Some("off"));
            if q_marked && !recorded {
                let mut a = act("dumping", None, vec![], Ok(None));
                a.detail = Some(DUMP_UNRECORDED.into());
                self.finish(&id, vec![a], None);
            }
            let mut acts = Vec::new();
            if !sent && !cut {
                // The helper may still be at work, criu with it.
                acts.extend(self.refreeze(&id));
                acts.extend(self.stop_helper(&id));
                acts.extend(self.refreeze(&id));
            }
            let alive = !cut && !self.alive_originals(&job).is_empty();
            let in_box = !matches!(self.sys.is_populated(QUARANTINE_SLICE, &b), Ok(false));
            let criu_ran = q_marked || recorded;
            match (alive, in_box) {
                // Rows 1 and 3: the original was never sent its kill, so
                // the box never ran: it goes, the original stays. Or the
                // kill was sent and the box has emptied since: what is left
                // of the original is all there is, and stays frozen.
                (true, _) if !sent => {
                    acts.extend(self.take_down(&id, &job, None, job.keep_images));
                    let why = anyhow!(
                        "aegisd restarted mid-migration; the box was taken down, the original \
                         stays quarantined"
                    );
                    let mut a = act("box", None, vec![], Err(why));
                    if criu_ran {
                        a.detail = Some(NOT_RESUMABLE.into());
                    }
                    acts.push(a);
                }
                (true, false) => {
                    acts.extend(self.take_down(&id, &job, None, job.keep_images));
                    let why = anyhow!(
                        "aegisd restarted with the original's kill sent and its box empty; what \
                         is left of the original stays quarantined"
                    );
                    let mut a = act("box", None, vec![], Err(why));
                    a.detail = Some(NOT_RESUMABLE.into());
                    acts.push(a);
                }
                // Row 5: nothing of the tree is left.
                (false, false) => {
                    acts.extend(self.take_down(&id, &job, None, job.keep_images));
                    let mut a = act("box_close", Some(&b), vec![], Ok(None));
                    a.detail = Some(GONE.into());
                    acts.push(a);
                }
                // Row 2: the kill was sent and an original lives. The copy
                // waits frozen; each tick kills the originals again by pid
                // and cuts over, never opening, once every one is dead.
                (true, true) => {
                    let mut a = Armed::new(job, 0);
                    a.stay = Some(RESTARTED);
                    acts.extend(self.keep_frozen(&id, &mut a));
                    let said = prior
                        .iter()
                        .any(|a| a.kind == "box_cutover" && a.detail.as_deref() == Some(PENDING));
                    if !said {
                        let mut c = act(
                            "box_cutover",
                            Some(&q_unit(&id)),
                            vec![],
                            Err(anyhow!(
                                "aegisd restarted with the original's kill sent and not landed; \
                                 the copy is frozen until it has"
                            )),
                        );
                        c.detail = Some(PENDING.into());
                        acts.push(c);
                    }
                    self.pending.insert(id.clone(), a);
                }
                // Row 4: the copy is the process. Frozen, recorded closed
                // if it was running, and kept for the admin.
                (false, true) => {
                    let mut a = Armed::new(job, 0);
                    a.stay = Some(RESTARTED);
                    if !sent && !cut {
                        // Never armed, the original never sent a kill, and
                        // yet it is gone: nothing vouches for this copy.
                        // Kept frozen with its images; the admin decides.
                        a.job.keep_images = true;
                        acts.extend(self.keep_frozen(&id, &mut a));
                        let said = prior.iter().any(|x| {
                            x.kind == "box_cutover" && x.detail.as_deref() == Some(UNVERIFIED)
                        });
                        if !said {
                            let why = anyhow!(
                                "aegisd restarted; the original died before its kill and the \
                                 copy in {b} was never checked; frozen, kill it to end it"
                            );
                            let mut c = act("box_cutover", Some(&q_unit(&id)), vec![], Err(why));
                            c.detail = Some(UNVERIFIED.into());
                            acts.push(c);
                        }
                    } else if !cut {
                        // Cut over now, closed: its originals are dead.
                        self.finish(&id, std::mem::take(&mut acts), None);
                        self.cut_over(&id, a, Vec::new());
                        continue;
                    } else if is_open(&prior) {
                        let c = self.close_acts(&id, RESTARTED);
                        if !c[0].ok {
                            a.must_freeze = Some(RESTARTED);
                        }
                        acts.extend(c);
                    } else {
                        acts.extend(self.keep_frozen(&id, &mut a));
                    }
                    self.boxed.insert(id.clone(), a);
                }
            }
            if !acts.is_empty() {
                self.finish(&id, acts, None);
            }
        }
    }

    /// A kill of an incident from an earlier boot that had a box: nothing
    /// of it runs, but its directory may still hold what the helper
    /// tidies (a mount, a loop device) if aegisd was restarted without a
    /// reboot. The teardown is asked for; the image stays.
    pub(super) fn kill_earlier_box(
        &mut self,
        id: &str,
        prior: &[ActionRecord],
    ) -> Vec<ActionRecord> {
        if !prior.iter().any(|a| a.ok && a.kind == "box") {
            return Vec::new();
        }
        let job = self.job_of(id, prior);
        // Without a reboot something may still run in it.
        if !matches!(
            self.sys.is_populated(QUARANTINE_SLICE, &b_unit(id)),
            Ok(false)
        ) {
            return self.take_down(id, &job, None, job.keep_images);
        }
        self.box_emptied(id, &job, 0)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;

    use aegis_proto::boxed::{BoxResult, JobOp, Stage};
    use anyhow::bail;

    use super::super::q_unit;
    use super::super::tests::{alive, fx, hp, k, ok, rules, run_reply, summary, take, Fx, CALLS};
    use super::*;
    use crate::ebpf::Holds;
    use crate::incident::IncidentId;

    /// The helper, recorded in CALLS as `helper start|stop <id>`.
    #[derive(Default)]
    pub(crate) struct FakeHelper {
        pub(crate) fail: bool,
    }
    impl Helper for FakeHelper {
        fn start(&mut self, id: &str) -> Result<()> {
            CALLS.with(|c| {
                c.borrow_mut()
                    .push(["helper", "start", id].map(String::from).into())
            });
            W.with(|w| {
                let mut w = w.borrow_mut();
                if let Some(m) = w.migrations.clone() {
                    w.shared_at_start.push(m.lock().unwrap().contains_key(id));
                }
            });
            if self.fail {
                bail!("systemctl start: exit Some(5): Unit aegis-box@{id}.service not found.")
            }
            // A teardown touches only the box: criu never runs.
            let job = W.with(|w| w.borrow().dir.join("job.json"));
            let teardown = std::fs::read(job)
                .ok()
                .and_then(|j| serde_json::from_slice::<Job>(&j).ok())
                .is_some_and(|j| j.op == JobOp::Teardown);
            if !teardown {
                W.with(|w| w.borrow_mut().helper_started = true);
            }
            Ok(())
        }
        fn stop(&mut self, id: &str) -> Result<()> {
            CALLS.with(|c| {
                c.borrow_mut()
                    .push(["helper", "stop", id].map(String::from).into())
            });
            let w0 = w();
            if let Some(d) = &w0.marks_dir {
                let q = d.join(q_unit(id)).exists();
                W.with(|w| w.borrow_mut().q_marked_at_stop.push(q));
            }
            if let Some(d) = &w0.incident_dir {
                let said = std::fs::read_dir(d)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .any(|e| {
                        std::fs::read_to_string(e.path()).is_ok_and(|t| t.contains(DUMP_UNRECORDED))
                    });
                W.with(|w| w.borrow_mut().unrecorded_at_stop.push(said));
            }
            if w0.fail_helper_stop {
                bail!("systemctl stop failed");
            }
            Ok(())
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Kill {
        Lands,
        /// Sent, but the scope stays populated.
        Slow,
        /// systemctl fails, having perhaps signalled part of the tree.
        Errs,
    }

    /// The host the fakes show: the two scopes, the box init, and what
    /// the helper and the kernel did.
    #[derive(Clone)]
    struct World {
        id: String,
        /// The incident's `box/`.
        dir: PathBuf,
        q_pop: bool,
        q_frozen: bool,
        b_pop: bool,
        helper_started: bool,
        kill: Kill,
        fail_quota: bool,
        fail_cont: bool,
        init_alive: bool,
        init_in_box: bool,
        /// Processes in the -q scope besides the dumped 10 and 11.
        extra: Vec<u32>,
        /// Processes running in the box, as the host sees them.
        boxed: Vec<u32>,
        /// criu.pid's process isn't in the helper's unit.
        criu_elsewhere: bool,
        /// The box's kill doesn't empty it.
        b_kill_slow: bool,
        /// Processes in a user scope named like a box's.
        lookalike: Vec<u32>,
        /// The dumped originals still alive.
        orig_alive: Vec<u32>,
        /// Originals moved out of -q before the kill: its kill misses them.
        leavers: Vec<u32>,
        /// An emptied -q keeps its cgroup (populated 0) instead of going.
        q_lingers: bool,
        /// Processes in a child cgroup of the box's scope.
        boxed_sub: Vec<u32>,
        /// criu's start time reads differently each time.
        start_moves: bool,
        reads_of_start: u64,
        /// Per process, MiB.
        rss: u64,
        avail: u64,
        b_frozen: bool,
        /// The copies were sent SIGCONT: they run unless frozen.
        b_cont: bool,
        /// systemctl fails to freeze the box.
        fail_b_freeze: bool,
        /// systemctl fails to stop the helper.
        fail_helper_stop: bool,
        /// Where the markers are, to note at each helper stop whether -q
        /// was marked.
        marks_dir: Option<std::path::PathBuf>,
        q_marked_at_stop: Vec<bool>,
        /// The incident's directory, to note at each helper stop whether
        /// the record already says criu may have run.
        incident_dir: Option<std::path::PathBuf>,
        unrecorded_at_stop: Vec<bool>,
        /// The box's `memory.current`, bytes.
        b_mem: u64,
        /// The pipeline's view of the migrations, to note whether this
        /// one was in it when the helper started, and to check it isn't
        /// when the copies get SIGCONT.
        migrations: Option<crate::pipeline::Migrations>,
        shared_at_start: Vec<bool>,
        /// `systemctl kill` of the box fails.
        fail_b_kill: bool,
        /// ... after its last process has gone.
        b_gone_on_kill: bool,
    }
    impl Default for World {
        fn default() -> Self {
            Self {
                id: String::new(),
                dir: PathBuf::new(),
                q_pop: true,
                q_frozen: true,
                b_pop: false,
                helper_started: false,
                kill: Kill::Lands,
                fail_quota: false,
                fail_cont: false,
                fail_helper_stop: false,
                marks_dir: None,
                q_marked_at_stop: Vec::new(),
                incident_dir: None,
                unrecorded_at_stop: Vec::new(),
                migrations: None,
                shared_at_start: Vec::new(),
                init_alive: true,
                init_in_box: true,
                extra: Vec::new(),
                boxed: Vec::new(),
                criu_elsewhere: false,
                b_kill_slow: false,
                lookalike: Vec::new(),
                start_moves: false,
                orig_alive: vec![10, 11],
                leavers: Vec::new(),
                q_lingers: false,
                boxed_sub: Vec::new(),
                reads_of_start: 0,
                rss: 50,
                avail: 4096,
                b_frozen: false,
                b_cont: false,
                fail_b_freeze: false,
                b_mem: 0,
                fail_b_kill: false,
                b_gone_on_kill: false,
            }
        }
    }
    thread_local! {
        static W: RefCell<World> = RefCell::new(World::default());
    }
    fn w() -> World {
        W.with(|w| w.borrow().clone())
    }
    fn set(f: impl FnOnce(&mut World)) {
        W.with(|w| f(&mut w.borrow_mut()));
    }

    pub(crate) fn reads() -> Reads {
        Reads {
            rss: |_| Some(w().rss << 20),
            avail_mb: || Some(w().avail),
            alive: |t, _| {
                let w = w();
                match t {
                    5001 => w.init_alive,
                    10 | 11 => w.orig_alive.contains(&t),
                    _ => true,
                }
            },
            cgroup: |t| {
                let w = w();
                let unit = match t {
                    5001 if !w.init_in_box => "other.scope".into(),
                    4321 if !w.criu_elsewhere => {
                        let s = format!("aegis-box@{}.service", w.id);
                        return Some(format!("0::/system.slice/system-aegis\\x2dbox.slice/{s}\n"));
                    }
                    4321 => "other.scope".into(),
                    t if w.boxed_sub.contains(&t) => format!("{}/sub", b_unit(&w.id)),
                    t if w.lookalike.contains(&t) => {
                        let s = b_unit("AEG-20261204-000000-0000000000000000");
                        return Some(format!("0::/user.slice/{s}\n"));
                    }
                    t if t == 5001 || w.boxed.contains(&t) => b_unit(&w.id),
                    _ => q_unit(&w.id),
                };
                Some(format!("0::/aegis.slice/aegis-quarantine.slice/{unit}\n"))
            },
            ppid: |t| Some(if t == 10 { 1 } else { 10 }),
            kill: |t, _| {
                CALLS.with(|c| c.borrow_mut().push(vec!["kill-pid".into(), t.to_string()]));
                match w().kill {
                    Kill::Lands => set(|w| w.orig_alive.retain(|p| *p != t)),
                    Kill::Slow => {}
                    Kill::Errs => return Err("pidfd_send_signal: Operation not permitted".into()),
                }
                Ok(true)
            },
            gone: |t, _| match t {
                10 | 11 => !w().orig_alive.contains(&t),
                _ => false,
            },
            // Once -q is empty systemd removes its cgroup: nothing to read.
            members: |_| {
                let w = w();
                let gone = !w.q_pop && !w.q_lingers;
                let left = |t: &u32| w.orig_alive.contains(t) && !w.leavers.contains(t);
                (!gone).then(|| {
                    let orig = [10, 11].into_iter().filter(left);
                    let all: Vec<u32> = orig.chain(w.extra.iter().copied()).collect();
                    if w.q_pop {
                        all
                    } else {
                        Vec::new()
                    }
                })
            },
            start: |t| {
                set(|w| w.reads_of_start += 1);
                let w = w();
                Some(u64::from(t) * 1000 + if w.start_moves { w.reads_of_start } else { 0 })
            },
            memory: |d| {
                assert!(d.ends_with("-b.scope"), "{d}");
                Some(w().b_mem)
            },
        }
    }

    /// systemctl, nft and busctl as `ok` has them, with the two scopes
    /// kept in `W`. It refuses, by panicking, what must never happen in
    /// any test: the copy let run while a dumped original is
    /// alive, and the original thawed once the helper started.
    fn world(prog: &str, a: &[String]) -> Result<String> {
        let w = w();
        let (q, b) = (q_unit(&w.id), b_unit(&w.id));
        let a2: Vec<&str> = a.iter().map(String::as_str).collect();
        match a2[..] {
            ["kill", "--signal=SIGCONT", u] | ["thaw", u] if u == b => {
                assert!(
                    w.orig_alive.is_empty(),
                    "never both: {b} let run while an original of {q} lives"
                );
                if let Some(m) = &w.migrations {
                    assert!(
                        !m.lock().unwrap().contains_key(&w.id),
                        "{b} let run while its criu is still unscored"
                    );
                }
            }
            ["thaw", u] if u == q => assert!(
                !w.helper_started,
                "never both: {q} thawed after the helper started"
            ),
            _ => {}
        }
        let r = ok(prog, a);
        match a2[..] {
            ["kill", "--signal=SIGKILL", u] if u == q => match w.kill {
                Kill::Lands => set(|w| {
                    let leavers = w.leavers.clone();
                    w.orig_alive.retain(|p| leavers.contains(p));
                    w.q_pop = !w.extra.is_empty();
                }),
                Kill::Slow => {}
                Kill::Errs => bail!("systemctl kill: exit Some(1): Access denied"),
            },
            ["kill", "--signal=SIGKILL", u] if u == b && w.fail_b_kill => {
                if w.b_gone_on_kill {
                    set(|w| w.b_pop = false);
                }
                bail!("systemctl kill: exit Some(1): Access denied")
            }
            ["kill", "--signal=SIGKILL", u] if u == b && !w.b_kill_slow => set(|w| w.b_pop = false),
            ["kill", "--signal=SIGCONT", u] if u == b && w.fail_cont => {
                bail!("systemctl kill: exit Some(1): Access denied")
            }
            ["set-property", "--runtime", u, ..] if u == b && w.fail_quota => {
                bail!("systemctl set-property: exit Some(1): Access denied")
            }
            ["freeze", u] if u == q => set(|w| w.q_frozen = true),
            ["freeze", u] if u == b && w.fail_b_freeze => {
                bail!("systemctl freeze: exit Some(1): Access denied")
            }
            ["freeze", u] if u == b => set(|w| w.b_frozen = true),
            ["kill", "--signal=SIGCONT", u] if u == b && !w.fail_cont => set(|w| w.b_cont = true),
            ["thaw", u] if u == b => set(|w| w.b_frozen = false),
            _ => {}
        }
        r
    }

    /// Each scope's `cgroup.events`; a scope with nothing in it is gone.
    fn events(path: &str) -> Result<String> {
        let w = w();
        // Another incident's scopes don't exist.
        if !path.contains(&w.id) {
            return Err(std::io::Error::from(std::io::ErrorKind::NotFound).into());
        }
        let (pop, frozen) = if path.contains("-b.scope") {
            (w.b_pop, w.b_pop && w.b_frozen)
        } else {
            (w.q_pop, w.q_pop && w.q_frozen)
        };
        let lingers = !path.contains("-b.scope") && w.q_lingers;
        if !pop && !lingers {
            return Err(std::io::Error::from(std::io::ErrorKind::NotFound).into());
        }
        Ok(format!(
            "populated {}\nfrozen {}\n",
            u8::from(pop),
            u8::from(frozen)
        ))
    }

    /// A slow kill lands at last: every original dies and -q empties.
    fn land() {
        set(|w| {
            w.orig_alive.clear();
            w.q_pop = !w.extra.is_empty();
        });
    }

    fn settings() -> BoxSettings {
        BoxSettings {
            max_incidents: 4,
            max_memory_mb: 1024,
            max_tasks: 256,
            keep_images: false,
            overlay_mb: 512,
            window: Duration::from_secs(3600),
        }
    }

    /// An enforcer in overlay mode over `world`, `network = "drop"`.
    fn bx(name: &str) -> Fx {
        let mut f = fx(name, world);
        from_fx(&mut f);
        f
    }

    fn from_fx(f: &mut Fx) {
        W.with(|x| {
            *x.borrow_mut() = World {
                id: f.id.clone(),
                dir: f.dir.join(&f.id).join("box"),
                ..World::default()
            }
        });
        f.e.sys = Systemd::with(world, alive).with_events(events);
        f.e.boxing = Arc::new(Mutex::new(Some(settings())));
        f.e.marks = Some(f.dir.join("observing"));
        // Only a box's own scope has the box's cgroup id.
        f.e.cgroup_id = |d| {
            let b = d.contains("/aegis-quarantine.slice/") && d.ends_with("-b.scope");
            Ok(if b { 99 } else { 7 })
        };
        f.e.boxes.on_change = Some(|cg, on| {
            let c = ["boxes", if on { "arm" } else { "disarm" }, &cg.to_string()];
            CALLS.with(|x| x.borrow_mut().push(c.map(String::from).into()));
        });
    }

    /// `bx` with `network = "honeypot"`.
    fn bx_hp(name: &str) -> Fx {
        let mut f = hp(name, world);
        from_fx(&mut f);
        f
    }

    fn dir(f: &Fx) -> PathBuf {
        f.dir.join(&f.id).join("box")
    }

    fn quarantine(f: &mut Fx) {
        f.e.run(EnforceJob::Quarantine {
            id: f.id.clone(),
            pids: vec![k(10), k(11)],
        });
    }

    /// The helper names criu, and aegisd is asked to arm the dump.
    fn arm(f: &mut Fx) {
        std::fs::write(dir(f).join("criu.pid"), "4321\n").unwrap();
        f.e.run(EnforceJob::DumpArm { id: f.id.clone() });
    }

    fn passed(stages: &[&str]) -> std::collections::BTreeMap<String, u64> {
        stages.iter().map(|s| (s.to_string(), 1)).collect()
    }

    fn ok_result() -> BoxResult {
        BoxResult {
            ok: true,
            init_pid: 5001,
            init_start_time_ns: 12,
            cgroup_id: 99,
            ms: passed(&["check", "build", "dump", "restore", "verify"]),
            resumable: true,
            ..BoxResult::default()
        }
    }

    /// The helper answers `r`; an ok answer means a box is running.
    fn answer(f: &mut Fx, r: &BoxResult) {
        if r.ok {
            set(|w| w.b_pop = true);
        }
        let body = serde_json::to_vec(r).unwrap();
        std::fs::write(dir(f).join("result.json"), body).unwrap();
        f.e.run(EnforceJob::BoxResult {
            id: f.id.clone(),
            timed_out: false,
        });
    }

    fn migrate(f: &mut Fx) {
        quarantine(f);
        arm(f);
        answer(f, &ok_result());
    }

    /// The recorded actions, a failed one marked with `!`.
    fn names(f: &Fx) -> Vec<String> {
        f.kinds()
            .into_iter()
            .map(|(k, ok)| if ok { k } else { format!("!{k}") })
            .collect()
    }

    fn act_of(f: &Fx, kind: &str) -> ActionRecord {
        f.incident()
            .actions
            .into_iter()
            .rev()
            .find(|a| a.kind == kind)
            .unwrap_or_else(|| panic!("no {kind} in {:?}", names(f)))
    }

    fn job(f: &Fx) -> Job {
        serde_json::from_slice(&std::fs::read(dir(f).join("job.json")).unwrap()).unwrap()
    }

    /// The calls as `prog-name verb target`, e.g. `systemctl kill <unit>`.
    fn calls(c: &[Vec<String>]) -> Vec<String> {
        c.iter()
            .map(|a| {
                let prog = a[0].rsplit('/').next().unwrap();
                let rest = a[1..]
                    .iter()
                    .filter(|x| !x.starts_with("--signal") || x.ends_with("CONT"));
                [prog.to_string()]
                    .into_iter()
                    .chain(rest.take(2).cloned())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect()
    }

    fn plain(h: &Holds) -> bool {
        h.dumper(10).is_none() && h.dumper(11).is_none()
    }

    /// The tree is where every failure leaves it: held plain, frozen in
    /// its scope with its drop rule, never sent a kill; nothing armed.
    fn at_the_floor(f: &Fx) {
        let q = q_unit(&f.id);
        assert!(plain(&f.e.holds), "{:?}", names(f));
        assert_eq!(f.e.holds.held(), 2);
        let w = w();
        assert!(w.q_pop && w.q_frozen);
        let cg = format!("aegis.slice/aegis-quarantine.slice/{q}");
        assert!(rules().unwrap().iter().any(|r| r.1 == cg));
        assert!(f.e.boxes.armed().is_empty());
        assert!(f.e.migrating.is_empty() && f.e.pending.is_empty() && f.e.boxed.is_empty());
        assert_eq!(summary(f).as_deref(), Some("quarantined"));
        assert!(!f.kinds().iter().any(|(k, ok)| k == "box_cutover" && *ok));
        assert!(!calls_seen_kill_q(f));
    }

    /// Whether the original's scope was ever sent its kill, by the record.
    fn calls_seen_kill_q(f: &Fx) -> bool {
        f.incident()
            .actions
            .iter()
            .any(|a| a.kind == "box_cutover" && a.detail.as_deref() == Some(PENDING))
    }

    #[test]
    fn the_box_gets_rss_plus_half_at_least_128_more_at_most_the_cap() {
        assert_eq!(box_high_mb(50, 1024), 178);
        assert_eq!(box_high_mb(500, 1024), 750);
        assert_eq!(box_high_mb(896, 1024), 1024);
    }

    #[test]
    fn a_tree_is_admitted_only_with_headroom_in_the_cap_and_on_the_host() {
        assert_eq!(admit(896, 1024, 1280), Ok(1024)); // 896 + 128 == 1024; 1024 + 256 == 1280
        assert!(admit(897, 1024, 4096).is_err()); // over the cap
        assert!(admit(896, 1024, 1279).is_err()); // host short by 1 MiB
    }

    #[test]
    fn the_watcher_says_when_criu_is_named_then_when_the_helper_answers() {
        let d = std::env::temp_dir().join(format!("aegis-watch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(8);
        let closing = Arc::new(AtomicBool::new(false));
        let (d2, c2) = (d.clone(), closing.clone());
        let t = std::thread::spawn(move || watch(&d2, "AEG-1", &tx, &c2, Duration::from_secs(5)));
        let next = || rx.recv_timeout(Duration::from_secs(3)).unwrap();
        std::fs::write(d.join("criu.pid"), "4321\n").unwrap();
        assert!(matches!(next(), EnforceJob::DumpArm { id } if id == "AEG-1"));
        std::fs::write(d.join("result.json"), "{}").unwrap();
        assert!(matches!(
            next(),
            EnforceJob::BoxResult { id, timed_out: false } if id == "AEG-1"
        ));
        t.join().unwrap();
        assert!(
            rx.try_recv().is_err(),
            "criu is named once, the answer sent once"
        );

        // Nothing written: a timeout.
        let (tx, rx) = std::sync::mpsc::sync_channel(8);
        let e = d.join("empty");
        std::fs::create_dir_all(&e).unwrap();
        let c3 = closing.clone();
        std::thread::spawn(move || watch(&e, "AEG-2", &tx, &c3, Duration::from_millis(250)));
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(3)).unwrap(),
            EnforceJob::BoxResult {
                timed_out: true,
                ..
            }
        ));
        // aegisd stopping: the watcher ends and says nothing.
        let (tx, rx) = std::sync::mpsc::sync_channel(8);
        closing.store(true, Ordering::Relaxed);
        let e = d.join("empty");
        let t =
            std::thread::spawn(move || watch(&e, "AEG-3", &tx, &closing, Duration::from_secs(60)));
        t.join().unwrap();
        assert!(rx.try_recv().is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Reads the box must never make under "refuse".
    fn untouchable() -> Reads {
        Reads {
            rss: |_| panic!("rss read"),
            avail_mb: || panic!("meminfo read"),
            alive: |_, _| panic!("liveness read"),
            cgroup: |_| None,
            ppid: |_| panic!("stat read"),
            members: |_| panic!("cgroup.procs read"),
            gone: |_, _| panic!("liveness read"),
            kill: |_, _| panic!("a kill"),
            start: |_| panic!("stat read"),
            memory: |_| panic!("memory.current read"),
        }
    }

    #[test]
    fn refuse_mode_never_touches_the_box() {
        let mut f = fx("box-refuse", ok);
        f.e.reads = untouchable();
        quarantine(&mut f);
        assert_eq!(names(&f), ["hold", "scope", "freeze", "nft_drop"]);
        assert!(!calls(&take()).iter().any(|c| c.starts_with("helper")));
        assert!(!f.dir.join(&f.id).join("box").exists());
        assert!(f.e.migrating.is_empty());
    }

    #[test]
    fn a_migration_runs_the_twelve_steps_in_order() {
        let mut f = bx("box-order");
        let (q, b) = (q_unit(&f.id), b_unit(&f.id));
        quarantine(&mut f);
        // Steps 1 to 4, recorded, then the job and the helper.
        assert_eq!(names(&f), ["hold", "box", "scope", "freeze", "nft_drop"]);
        assert_eq!(f.incident().verdict, "quarantined");
        assert_eq!(summary(&f).as_deref(), Some("quarantined"));
        let c = calls(&take());
        assert_eq!(
            c.last().unwrap(),
            &format!("helper start {}", f.id),
            "{c:?}"
        );
        let j = job(&f);
        assert_eq!(j.op, JobOp::Migrate);
        assert_eq!((j.root.tgid, j.procs.len()), (10, 2));
        assert_eq!(j.procs[1].start_time_ns, k(11).start_time_ns);
        assert_eq!(j.scope, q);
        // Two processes of 50 MiB: 100 + 128.
        assert_eq!((j.memory_high_mb, j.network.as_str()), (228, "drop"));
        assert!(plain(&f.e.holds), "the dump state waits for criu's pid");

        // Step 5's handshake: the holds name criu, then the helper is told.
        arm(&mut f);
        assert_eq!(f.e.holds.dumper(10), Some(4321));
        assert_eq!(f.e.holds.dumper(11), Some(4321));
        let armed = std::fs::read_to_string(dir(&f).join("dump-armed")).unwrap();
        assert_eq!(armed, "4321\n");
        take();

        // Steps 10 to 12 on an ok result.
        answer(&mut f, &ok_result());
        assert_eq!(
            names(&f)[5..],
            [
                "dumping",
                "dumping",
                "box_build",
                "box_dump",
                "box_restore",
                "box_verify",
                "box_arm",
                "nft_remove",
                "unhold",
                "box_cutover",
                "box_open"
            ]
        );
        assert_eq!(act_of(&f, "dumping").detail.as_deref(), Some("off"));
        assert_eq!(
            calls(&take()),
            [
                "boxes arm 99".to_string(),
                "systemctl set-property --runtime".to_string(),
                format!("systemctl kill {q}"),
                "nft -a list".into(),
                "nft delete rule".into(),
                "systemctl kill --signal=SIGCONT".to_string(),
            ]
        );
        assert!(plain(&f.e.holds));
        assert_eq!(f.e.holds.held(), 0, "the originals are unheld");
        assert_eq!(f.e.boxes.armed(), [99]);
        assert!(f.dir.join("observing").join(&b).exists(), "the -b marker");
        let tree = f.incident().process_tree;
        assert!(
            tree.iter().any(|p| p.tgid == 5001),
            "the box init is a member"
        );
        assert_eq!(
            *f.e.joined.lock().unwrap(),
            [(99, f.id.clone())],
            "and the pipeline is told its cgroup"
        );
        assert!(rules().unwrap().is_empty(), "the drop rule is gone");
        assert_eq!(summary(&f).as_deref(), Some("boxed"));
        assert!(f.e.boxed.contains_key(&f.id));
        assert!(f.e.migrating.is_empty() && f.e.pending.is_empty());
    }

    #[test]
    fn the_floor_is_reached_and_recorded_before_the_helper_starts() {
        let mut f = bx("box-floor");
        f.e.helper = Box::new(FakeHelper { fail: true });
        quarantine(&mut f);
        let c = calls(&take());
        let at = |p: &str| c.iter().position(|x| x.starts_with(p)).unwrap();
        assert!(at("systemctl freeze") < at("helper start"), "{c:?}");
        assert!(at("nft --echo") < at("helper start"), "{c:?}");
        assert_eq!(
            names(&f),
            ["hold", "box", "scope", "freeze", "nft_drop", "!box"]
        );
        let why = act_of(&f, "box").error.unwrap();
        assert!(why.contains("starting the helper"), "{why}");
        // The verdict was on the record before the helper was asked.
        let t = f.e.store.timeline(&IncidentId(f.id.clone())).unwrap();
        let line = |want: &dyn Fn(&serde_json::Value) -> bool| {
            t.iter()
                .position(|l| l["actions"].as_array().is_some_and(|a| a.iter().any(want)))
                .unwrap()
        };
        let floor = line(&|a| a["kind"] == "nft_drop");
        let start = line(&|a| a["kind"] == "box" && a["ok"] == false);
        assert!(floor < start);
        assert_eq!(t[floor]["verdict"], "quarantined");
        at_the_floor(&f);
    }

    /// `f`'s tree wasn't tried for a box, says why, and got v0.3.
    fn refused(f: &Fx, why: &str) {
        let a = act_of(f, "box");
        assert!(!a.ok);
        let e = a.error.unwrap();
        assert!(e.contains(why), "{e}");
        assert!(f.log().contains(why));
        assert!(!calls(&take()).iter().any(|c| c.starts_with("helper")));
        assert!(f.e.migrating.is_empty());
        let observed = f.kinds().iter().any(|k| k.0 == "honeypot_open");
        let want = if observed { "observing" } else { "quarantined" };
        assert_eq!(summary(f).as_deref(), Some(want));
    }

    #[test]
    fn a_tree_that_fails_the_plan_gets_v03_behaviour_and_says_why() {
        let mut f = bx("box-plan-max");
        f.e.boxing.lock().unwrap().as_mut().unwrap().max_incidents = 1;
        let other = Armed::new(job_for("AEG-other"), 98);
        f.e.boxed.insert("AEG-other".into(), other);
        quarantine(&mut f);
        refused(&f, "max_incidents");
        assert!(f.kinds().contains(&("freeze".into(), true)));

        let mut f = bx("box-plan-unheld");
        f.e.children = |p| if p.tgid == 10 { vec![k(12)] } else { vec![] };
        quarantine(&mut f);
        refused(&f, "could not be held");

        let mut f = bx("box-plan-big");
        set(|w| w.rss = 500);
        quarantine(&mut f);
        refused(&f, "max_memory_mb");

        let mut f = bx("box-plan-host");
        set(|w| w.avail = 300);
        quarantine(&mut f);
        refused(&f, "available");

        // Honeypot mode: no address for the box, and none to observe on.
        let mut f = bx_hp("box-plan-addr");
        let now = std::time::SystemTime::now();
        for c in 0..=255u8 {
            for d in 1..=254u8 {
                let a = Ipv4Addr::new(127, 77, c, d);
                f.e.closed.insert(a, ("AEG-old".into(), now));
            }
        }
        quarantine(&mut f);
        refused(&f, "no honeypot address left");
        assert!(f.kinds().contains(&("freeze".into(), true)));

        // Honeypot mode, a tree too big for a box: observed as in v0.3.
        let mut f = bx_hp("box-plan-hp");
        set(|w| {
            w.rss = 500;
            w.q_frozen = false;
        });
        quarantine(&mut f);
        refused(&f, "max_memory_mb");
        assert!(f.kinds().contains(&("honeypot_open".into(), true)));
        assert!(!f.kinds().iter().any(|k| k.0 == "freeze"));
    }

    #[test]
    fn a_member_gone_before_the_plan_is_left_out_of_the_box() {
        // The pipeline named a process that exited before the plan: its
        // statm is gone, and so is it from the tree.
        let mut f = bx("box-plan-gone");
        f.e.reads.rss = |t| (t != 12).then_some(50 << 20);
        f.e.reads.gone = |t, _| t == 12;
        f.e.run(EnforceJob::Quarantine {
            id: f.id.clone(),
            pids: vec![k(10), k(11), k(12)],
        });
        let a = act_of(&f, "box");
        assert!(a.ok, "{:?}", a.error);
        let j = job(&f);
        let procs: Vec<u32> = j.procs.iter().map(|p| p.tgid).collect();
        assert_eq!(
            (j.root.tgid, procs, j.memory_high_mb),
            (10, vec![10, 11], 228)
        );

        // One still there that can't be read is refused, and named.
        let mut f = bx("box-plan-unread");
        f.e.reads.rss = |t| (t != 11).then_some(50 << 20);
        quarantine(&mut f);
        refused(&f, "the resident size of 11 could not be read");
    }

    fn job_for(id: &str) -> Job {
        Job {
            op: JobOp::Migrate,
            incident: id.into(),
            root: aegis_proto::boxed::Proc {
                tgid: 10,
                start_time_ns: 110,
            },
            procs: vec![],
            scope: q_unit(id),
            network: "drop".into(),
            addr: None,
            tcp_port: 0,
            dns_port: 0,
            overlay_mb: 512,
            memory_high_mb: 178,
            max_tasks: 256,
            keep_images: false,
            baseline_unix_ns: 1,
        }
    }

    #[test]
    fn a_failure_at_each_helper_stage_returns_to_the_floor() {
        let all = ["check", "build", "dump", "restore", "verify"];
        for (i, stage) in [
            Stage::Check,
            Stage::Build,
            Stage::Dump,
            Stage::Restore,
            Stage::Verify,
        ]
        .into_iter()
        .enumerate()
        {
            let mut f = bx(&format!("box-fail-{i}"));
            quarantine(&mut f);
            if i >= 2 {
                arm(&mut f);
            }
            take();
            let r = BoxResult {
                resumable: true,
                ms: passed(&all[..i]),
                ..BoxResult::failure(stage, "criu said no")
            };
            answer(&mut f, &r);
            let c = calls(&take());
            assert_eq!(
                c,
                [
                    format!("helper stop {}", f.id),
                    format!("helper start {}", f.id)
                ],
                "{stage:?}"
            );
            assert_eq!(job(&f).op, JobOp::Teardown, "{stage:?}");
            let n = names(&f);
            let failed = format!("!box_{}", all[i]);
            assert_eq!(n.last(), Some(&failed), "{n:?}");
            for s in all.iter().take(i).skip(1) {
                assert!(n.contains(&format!("box_{s}")), "{stage:?}: {n:?}");
            }
            assert!(f.log().contains("criu said no"));
            at_the_floor(&f);
        }
    }

    #[test]
    fn a_helper_that_never_answers_times_out_to_the_floor() {
        let mut f = bx("box-timeout");
        let b = b_unit(&f.id);
        quarantine(&mut f);
        arm(&mut f);
        // The helper got as far as a box.
        set(|w| w.b_pop = true);
        take();
        f.e.run(EnforceJob::BoxResult {
            id: f.id.clone(),
            timed_out: true,
        });
        let c = calls(&take());
        assert_eq!(
            c,
            [
                format!("helper stop {}", f.id),
                format!("systemctl kill {b}"),
                format!("helper start {}", f.id),
            ]
        );
        assert!(!w().b_pop);
        assert_eq!(names(&f).last().map(String::as_str), Some("!box_timeout"));
        at_the_floor(&f);
        // Nobody can say what criu left in the original.
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Release { id, reply });
        assert!(r.unwrap_err().contains("can't run again"));
    }

    #[test]
    fn a_hostile_result_is_a_failure_at_the_floor() {
        type Case = (&'static str, fn(&Fx), &'static str);
        let cases: [Case; 7] = [
            (
                "big",
                |f| write_result(f, &vec![b' '; 70_000]),
                "larger than",
            ),
            (
                "link",
                |f| {
                    let real = f.dir.join("elsewhere.json");
                    std::fs::write(&real, serde_json::to_vec(&ok_result()).unwrap()).unwrap();
                    std::os::unix::fs::symlink(real, dir(f).join("result.json")).unwrap();
                },
                "result.json",
            ),
            ("json", |f| write_result(f, b"{\"ok\":tr"), "result.json"),
            (
                "cg0",
                |f| {
                    write_ok(
                        f,
                        BoxResult {
                            cgroup_id: 0,
                            ..ok_result()
                        },
                    )
                },
                "without the box",
            ),
            (
                "dead",
                |f| {
                    set(|w| w.init_alive = false);
                    write_ok(f, ok_result());
                },
                "isn't alive",
            ),
            (
                "outside",
                |f| {
                    set(|w| w.init_in_box = false);
                    write_ok(f, ok_result());
                },
                "isn't in",
            ),
            (
                "other-cg",
                |f| {
                    write_ok(
                        f,
                        BoxResult {
                            cgroup_id: 98,
                            ..ok_result()
                        },
                    )
                },
                "cgroup id",
            ),
        ];
        for (name, setup, why) in cases {
            let mut f = bx(&format!("box-hostile-{name}"));
            quarantine(&mut f);
            arm(&mut f);
            set(|w| w.b_pop = true);
            setup(&f);
            take();
            f.e.run(EnforceJob::BoxResult {
                id: f.id.clone(),
                timed_out: false,
            });
            let a = act_of(&f, "box_verify");
            assert!(!a.ok, "{name}");
            assert!(
                a.error.as_deref().unwrap_or("").contains(why),
                "{name}: {a:?}"
            );
            let c = calls(&take());
            assert!(
                c.contains(&format!("systemctl kill {}", b_unit(&f.id))),
                "{name}: {c:?}"
            );
            assert!(!c.iter().any(|c| c.starts_with("boxes arm")), "{name}");
            at_the_floor(&f);
        }
    }

    fn write_result(f: &Fx, body: &[u8]) {
        std::fs::write(dir(f).join("result.json"), body).unwrap();
    }
    fn write_ok(f: &Fx, r: BoxResult) {
        write_result(f, &serde_json::to_vec(&r).unwrap());
    }

    #[test]
    fn an_arm_failure_kills_the_box_and_keeps_the_original() {
        let mut f = bx("box-arm-fail");
        let (q, b) = (q_unit(&f.id), b_unit(&f.id));
        set(|w| w.fail_quota = true);
        quarantine(&mut f);
        arm(&mut f);
        take();
        answer(&mut f, &ok_result());
        let c = calls(&take());
        assert_eq!(
            c,
            [
                "boxes arm 99".to_string(),
                "systemctl set-property --runtime".into(),
                format!("helper stop {}", f.id),
                format!("systemctl kill {b}"),
                "boxes disarm 99".into(),
                format!("helper start {}", f.id),
            ]
        );
        assert!(!c.contains(&format!("systemctl kill {q}")));
        assert!(!act_of(&f, "box_arm").ok);
        assert!(!f.dir.join("observing").join(&b).exists());
        at_the_floor(&f);
    }

    #[test]
    fn a_cutover_whose_kill_is_slow_keeps_the_copies_stopped_and_never_kills_the_box() {
        for (i, kill) in [Kill::Slow, Kill::Errs].into_iter().enumerate() {
            let mut f = bx(&format!("box-slow-{i}"));
            let (q, b) = (q_unit(&f.id), b_unit(&f.id));
            set(|w| w.kill = kill);
            quarantine(&mut f);
            arm(&mut f);
            take();
            answer(&mut f, &ok_result());
            let c = calls(&take());
            assert_eq!(
                c.last(),
                Some(&format!("systemctl kill {q}")),
                "{kill:?}: {c:?}"
            );
            assert!(!c.iter().any(|c| c.contains(&b) && c.contains("kill")));
            assert!(!c.iter().any(|c| c.contains("disarm") || c.contains("thaw")));
            assert!(!c.iter().any(|c| c.contains("SIGCONT")));
            let a = act_of(&f, "box_cutover");
            assert!(!a.ok);
            assert_eq!(
                a.detail.as_deref(),
                Some("kill sent, original not yet gone")
            );
            assert_eq!(
                names(&f)
                    .iter()
                    .filter(|n| n.contains("box_cutover"))
                    .count(),
                1
            );
            assert!(f.log().contains(a.error.as_deref().unwrap()));
            // The original keeps its rule and its holds; the copies stay armed.
            let cg = format!("aegis.slice/aegis-quarantine.slice/{q}");
            assert!(rules().unwrap().iter().any(|r| r.1 == cg));
            assert_eq!(f.e.holds.held(), 2);
            assert_eq!(f.e.boxes.armed(), [99]);
            assert!(f.e.pending.contains_key(&f.id));
            assert_eq!(summary(&f).as_deref(), Some("quarantined"));
        }
    }

    #[test]
    fn a_pending_cutover_is_rechecked_each_tick_and_opens_once_q_is_empty() {
        let mut f = bx("box-pending");
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        let n = names(&f).len();
        take();
        for _ in 0..3 {
            f.e.run(EnforceJob::Reassert);
        }
        let c = calls(&take());
        for t in ["kill-pid 10", "kill-pid 11"] {
            assert_eq!(c.iter().filter(|c| *c == t).count(), 3, "{c:?}");
        }
        let q = q_unit(&f.id);
        assert!(
            !c.iter().any(|c| c.contains(&q) || c.contains("SIGCONT")),
            "nothing to -q, nothing to the box: {c:?}"
        );
        assert_eq!(names(&f).len(), n, "no second record");
        land();
        f.e.run(EnforceJob::Reassert);
        assert_eq!(
            names(&f)[n..],
            ["nft_remove", "unhold", "box_cutover", "box_open"]
        );
        assert!(calls(&take()).contains(&"systemctl kill --signal=SIGCONT".to_string()));
        assert_eq!(summary(&f).as_deref(), Some("boxed"));
        assert!(f.e.pending.is_empty() && f.e.boxed.contains_key(&f.id));
        assert_eq!(f.e.holds.held(), 0);
    }

    #[test]
    fn a_pending_cutover_can_be_killed_but_not_released() {
        let mut f = bx("box-pending-kill");
        let (q, b) = (q_unit(&f.id), b_unit(&f.id));
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        take();
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Release { id, reply });
        assert!(r.unwrap_err().contains("sent its kill"));
        assert!(take().is_empty(), "a refused release does nothing");
        set(|w| w.kill = Kill::Lands);
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        let c = calls(&take());
        assert!(c.contains(&format!("systemctl kill {q}")), "{c:?}");
        assert!(c.contains(&format!("systemctl kill {b}")), "{c:?}");
        assert!(c.contains(&"boxes disarm 99".to_string()), "{c:?}");
        assert!(c.contains(&format!("helper start {}", f.id)), "{c:?}");
        assert_eq!(job(&f).op, JobOp::Teardown);
        assert_eq!(summary(&f).as_deref(), Some("killed"));
        assert!(f.e.pending.is_empty() && f.e.boxes.armed().is_empty());
        assert!(!f.dir.join("observing").join(&b).exists());
    }

    #[test]
    fn never_both() {
        // The fake refuses it: a check that the check works.
        let f = bx("box-never");
        let b = b_unit(&f.id);
        let cont = ["kill", "--signal=SIGCONT", &b].map(String::from);
        assert!(std::panic::catch_unwind(|| world("/usr/bin/systemctl", &cont)).is_err());
        set(|w| w.helper_started = true);
        let thaw = ["thaw".to_string(), q_unit(&f.id)];
        assert!(std::panic::catch_unwind(|| world("/usr/bin/systemctl", &thaw)).is_err());
        // And every path through a migration keeps to it.
        let paths: [fn(&mut Fx); 5] = [
            migrate,
            |f| {
                set(|w| w.kill = Kill::Slow);
                migrate(f);
                f.e.run(EnforceJob::Reassert);
                land();
                f.e.run(EnforceJob::Reassert);
            },
            |f| {
                quarantine(f);
                arm(f);
                answer(f, &BoxResult::failure(Stage::Restore, "x"));
            },
            |f| {
                set(|w| w.fail_quota = true);
                migrate(f);
            },
            |f| {
                quarantine(f);
                arm(f);
                f.e.run(EnforceJob::BoxResult {
                    id: f.id.clone(),
                    timed_out: true,
                });
            },
        ];
        for (i, p) in paths.into_iter().enumerate() {
            let mut f = bx(&format!("box-never-{i}"));
            p(&mut f);
        }
    }

    #[test]
    fn a_failed_open_leaves_the_copy_stopped_and_contained() {
        let mut f = bx("box-open-fail");
        let b = b_unit(&f.id);
        set(|w| w.fail_cont = true);
        migrate(&mut f);
        assert_eq!(names(&f).last().map(String::as_str), Some("!box_open"));
        assert_eq!(summary(&f).as_deref(), Some("quarantined"));
        assert_eq!(f.e.boxes.armed(), [99]);
        assert!(f.dir.join("observing").join(&b).exists());
        take();
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        assert!(calls(&take()).contains(&format!("systemctl kill {b}")));
        assert_eq!(summary(&f).as_deref(), Some("killed"));
        assert!(f.e.boxes.armed().is_empty());
    }

    #[test]
    fn the_original_is_never_observed_under_overlay() {
        let mut f = bx_hp("box-hp-never-observed");
        set(|w| w.q_frozen = false);
        quarantine(&mut f);
        let c = calls(&take());
        assert!(
            !c.iter()
                .any(|c| c.starts_with("guard") || c.starts_with("listen")),
            "{c:?}"
        );
        assert!(!f.kinds().iter().any(|k| k.0 == "honeypot_open"));
        assert!(f.kinds().contains(&("freeze".into(), true)));
        assert!(f.e.observing.is_empty());
        assert_eq!(rules().unwrap().len(), 1, "only the drop rule");
        let j = job(&f);
        assert_eq!(j.network, "honeypot");
        assert!(j.addr.is_some());
    }

    #[test]
    fn a_tree_that_exited_before_the_helper_ran_ends_cleanly() {
        let mut f = bx("box-gone");
        set(|w| w.q_pop = false);
        quarantine(&mut f);
        assert!(!calls(&take()).iter().any(|c| c.starts_with("helper")));
        let a = act_of(&f, "box");
        assert!(!a.ok);
        assert!(a.error.unwrap().contains("exited"));
        assert!(f.e.migrating.is_empty());
        assert!(!dir(&f).join("job.json").exists());
    }

    #[test]
    fn a_newcomer_after_the_dump_stops_the_cutover_and_every_process_lives() {
        let mut f = bx("box-newcomer-mid");
        let (q, b) = (q_unit(&f.id), b_unit(&f.id));
        quarantine(&mut f);
        arm(&mut f);
        take();
        // Mid-migration, after the dump: into the frozen -q scope.
        f.e.run(EnforceJob::Quarantine {
            id: f.id.clone(),
            pids: vec![k(12)],
        });
        set(|w| w.extra = vec![12]);
        assert_eq!(act_of(&f, "attach").unit.as_deref(), Some(q.as_str()));
        answer(&mut f, &ok_result());
        let c = calls(&take());
        assert!(!c.contains(&format!("systemctl kill {q}")), "{c:?}");
        assert!(!c.iter().any(|c| c.contains("SIGCONT")), "{c:?}");
        assert!(c.contains(&format!("systemctl kill {b}")), "{c:?}");
        assert!(c.contains(&format!("helper start {}", f.id)), "{c:?}");
        assert_eq!(job(&f).op, JobOp::Teardown);
        let a = act_of(&f, "box_cutover");
        assert!(!a.ok);
        assert_eq!(a.detail.as_deref(), Some("tree changed during migration"));
        assert!(a.error.as_deref().unwrap().contains("12"), "{a:?}");
        assert!(f.log().contains("tree changed") || f.log().contains("12"));
        // Every original and the newcomer: held, frozen, cut off.
        let w = w();
        assert!(w.q_pop && w.q_frozen && !w.b_pop);
        assert_eq!(f.e.holds.held(), 3);
        assert!(plain(&f.e.holds));
        assert!(f.e.boxes.armed().is_empty());
        assert!(f.e.pending.is_empty() && f.e.boxed.is_empty());
        let cg = format!("aegis.slice/aegis-quarantine.slice/{q}");
        assert!(rules().unwrap().iter().any(|r| r.1 == cg));
        assert_eq!(summary(&f).as_deref(), Some("quarantined"));
        // Unreadable membership counts as changed.
        let mut f = bx("box-newcomer-unread");
        f.e.reads.members = |_| None;
        migrate(&mut f);
        assert!(!act_of(&f, "box_cutover").ok);
        at_the_floor(&f);
    }

    #[test]
    fn a_newcomer_to_a_migrating_or_boxed_incident_is_held_and_frozen_never_boxed() {
        let mut f = bx("box-newcomer");
        let q = q_unit(&f.id);
        quarantine(&mut f);
        take();
        f.e.run(EnforceJob::Quarantine {
            id: f.id.clone(),
            pids: vec![k(12)],
        });
        // Mid-migration: into the frozen -q scope with the tree.
        assert_eq!(names(&f)[5..], ["hold", "attach"]);
        assert_eq!(act_of(&f, "attach").unit.as_deref(), Some(q.as_str()));
        assert!(!calls(&take()).iter().any(|c| c.starts_with("helper")));
        // It left before the cutover looked (a late Fork job for a short
        // child): nothing the dump lacks is in the scope.
        arm(&mut f);
        answer(&mut f, &ok_result());
        assert_eq!(summary(&f).as_deref(), Some("boxed"));
        let n = names(&f).len();
        set(|w| {
            w.q_pop = true;
            w.q_frozen = false;
        });
        take();
        f.e.run(EnforceJob::Quarantine {
            id: f.id.clone(),
            pids: vec![k(13)],
        });
        // After cutover: a fresh -q scope, frozen and cut off.
        assert_eq!(names(&f)[n..], ["hold", "scope", "freeze", "nft_drop"]);
        let c = calls(&take());
        assert!(!c.iter().any(|c| c.starts_with("helper")), "{c:?}");
        assert!(f.e.holds.start_time(13).unwrap().is_some());
        assert_eq!(names(&f).iter().filter(|n| *n == "box").count(), 1);
    }

    #[test]
    fn images_are_deleted_after_cutover_unless_kept() {
        for keep in [false, true] {
            let mut f = bx(&format!("box-images-{keep}"));
            f.e.boxing.lock().unwrap().as_mut().unwrap().keep_images = keep;
            quarantine(&mut f);
            assert_eq!(job(&f).keep_images, keep);
            std::fs::create_dir(dir(&f).join("criu")).unwrap();
            std::fs::write(dir(&f).join("criu/pages-1.img"), "x").unwrap();
            arm(&mut f);
            answer(&mut f, &ok_result());
            assert_eq!(summary(&f).as_deref(), Some("boxed"));
            assert_eq!(dir(&f).join("criu").exists(), keep);
        }
    }

    #[test]
    fn a_failure_that_is_not_resumable_can_be_killed_but_never_released() {
        let mut f = bx("box-not-resumable");
        quarantine(&mut f);
        arm(&mut f);
        answer(
            &mut f,
            &BoxResult::failure(Stage::Dump, "criu killed at its deadline"),
        );
        let a = act_of(&f, "box_dump");
        assert_eq!(a.detail.as_deref(), Some("not resumable"));
        at_the_floor(&f);
        take();
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Release { id, reply });
        assert!(r.unwrap_err().contains("can't run again"));
        assert!(take().is_empty());
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        assert_eq!(summary(&f).as_deref(), Some("killed"));
    }

    #[test]
    fn the_dump_is_armed_only_with_q_frozen_for_every_member_and_names_criu() {
        // The scope thawed behind aegisd's back: no dump state.
        let mut f = bx("box-arm-thawed");
        quarantine(&mut f);
        set(|w| w.q_frozen = false);
        arm(&mut f);
        assert!(!dir(&f).join("dump-armed").exists());
        assert!(plain(&f.e.holds));
        assert!(!act_of(&f, "dumping").ok);

        // criu.pid a link: never read.
        let mut f = bx("box-arm-link");
        quarantine(&mut f);
        std::fs::write(f.dir.join("pid"), "4321\n").unwrap();
        std::os::unix::fs::symlink(f.dir.join("pid"), dir(&f).join("criu.pid")).unwrap();
        f.e.run(EnforceJob::DumpArm { id: f.id.clone() });
        assert!(!dir(&f).join("dump-armed").exists());
        assert!(plain(&f.e.holds));

        // A reload to "refuse" since the helper started.
        let mut f = bx("box-arm-refuse");
        quarantine(&mut f);
        *f.e.boxing.lock().unwrap() = None;
        arm(&mut f);
        assert!(!dir(&f).join("dump-armed").exists());
        assert!(plain(&f.e.holds));

        // No migration under way.
        let mut f = bx("box-arm-none");
        std::fs::create_dir_all(dir(&f)).unwrap();
        arm(&mut f);
        assert!(!dir(&f).join("dump-armed").exists());
    }

    #[test]
    fn the_dump_state_is_cleared_on_every_result_and_past_a_member_that_exited() {
        let mut f = bx("box-clear");
        quarantine(&mut f);
        arm(&mut f);
        // 10 exited: its hold went with it.
        f.e.holds.release(k(10)).unwrap();
        answer(&mut f, &BoxResult::failure(Stage::Restore, "x"));
        assert!(plain(&f.e.holds));
        let a = act_of(&f, "dumping");
        assert!(!a.ok);
        assert!(a.error.unwrap().contains("dumping 10"));
    }

    #[test]
    fn an_ok_result_after_the_tree_was_ended_is_never_opened() {
        // Killed mid-migration.
        let mut f = bx("box-ended-kill");
        let b = b_unit(&f.id);
        quarantine(&mut f);
        arm(&mut f);
        set(|w| w.b_pop = true);
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        assert!(calls(&take()).contains(&format!("systemctl kill {b}")));
        answer(&mut f, &ok_result());
        let c = calls(&take());
        assert!(!c
            .iter()
            .any(|c| c.contains("SIGCONT") || c.starts_with("boxes arm")));
        assert_eq!(summary(&f).as_deref(), Some("killed"));
        assert!(plain(&f.e.holds));

        // A reload to "refuse", or to audit mode.
        for (i, audit) in [false, true].into_iter().enumerate() {
            let mut f = bx(&format!("box-ended-reload-{i}"));
            quarantine(&mut f);
            arm(&mut f);
            if audit {
                f.e.enforcing.store(false, Ordering::Relaxed);
            } else {
                *f.e.boxing.lock().unwrap() = None;
            }
            answer(&mut f, &ok_result());
            assert!(!act_of(&f, "box_arm").ok);
            assert!(!w().b_pop);
            at_the_floor(&f);
        }
    }

    #[test]
    fn a_boxed_process_is_never_moved_by_a_new_verdict() {
        let mut f = bx("box-boxed-pid");
        migrate(&mut f);
        set(|w| w.boxed = vec![5002]);
        let n = names(&f).len();
        take();
        f.e.run(EnforceJob::Quarantine {
            id: f.id.clone(),
            pids: vec![k(5002)],
        });
        f.e.run(EnforceJob::Throttle {
            id: f.id.clone(),
            pids: vec![k(5002)],
        });
        assert!(take().is_empty(), "nothing run for a process in a box");
        assert_eq!(names(&f).len(), n);
        assert_eq!(f.e.holds.start_time(5002).unwrap(), None);
        assert_eq!(summary(&f).as_deref(), Some("boxed"));
    }

    #[test]
    fn a_kill_waits_for_both_scopes_and_is_retried_each_tick() {
        let mut f = bx("box-kill-slow");
        let (q, b) = (q_unit(&f.id), b_unit(&f.id));
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        take();
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply });
        assert!(r.unwrap_err().contains("every 10 s"));
        let c = calls(&take());
        assert!(c.contains(&format!("systemctl kill {q}")), "{c:?}");
        assert!(c.contains(&format!("systemctl kill {b}")), "{c:?}");
        assert!(!c.iter().any(|c| c.contains("disarm")), "{c:?}");
        assert_ne!(summary(&f).as_deref(), Some("killed"));
        assert_eq!(f.e.boxes.armed(), [99]);
        // Not refused: the kill isn't done.
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply });
        assert!(!r.unwrap_err().contains("already killed"));
        take();
        f.e.run(EnforceJob::Reassert);
        assert!(calls(&take()).contains(&format!("systemctl kill {q}")));
        assert_ne!(summary(&f).as_deref(), Some("killed"));
        land();
        f.e.run(EnforceJob::Reassert);
        let c = calls(&take());
        assert!(c.contains(&"boxes disarm 99".to_string()), "{c:?}");
        assert!(c.contains(&format!("helper start {}", f.id)), "{c:?}");
        assert_eq!(summary(&f).as_deref(), Some("killed"));
        assert!(f.e.killing.is_empty() && f.e.boxes.armed().is_empty());
    }

    /// Quarantined, dumped, then a newcomer in -q: the cutover aborted.
    fn changed(f: &mut Fx) {
        quarantine(f);
        arm(f);
        f.e.run(EnforceJob::Quarantine {
            id: f.id.clone(),
            pids: vec![k(12)],
        });
        set(|w| w.extra = vec![12]);
        answer(f, &ok_result());
    }

    #[test]
    fn after_a_changed_tree_abort_release_works_normally() {
        let mut f = bx("box-changed-release");
        changed(&mut f);
        assert_eq!(act_of(&f, "box_cutover").detail.as_deref(), Some(CHANGED));
        assert!(f.e.migrating.is_empty());
        // The migration is over: a thaw is the admin's release now.
        set(|w| w.helper_started = false);
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Release { id, reply });
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(summary(&f).as_deref(), Some("released"));
    }

    #[test]
    fn a_newcomer_while_pending_never_aborts_and_stays_quarantined() {
        let mut f = bx("box-pending-newcomer");
        let (q, b) = (q_unit(&f.id), b_unit(&f.id));
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        f.e.run(EnforceJob::Quarantine {
            id: f.id.clone(),
            pids: vec![k(12)],
        });
        assert_eq!(act_of(&f, "attach").unit.as_deref(), Some(q.as_str()));
        set(|w| w.extra = vec![12]);
        take();
        f.e.run(EnforceJob::Reassert);
        let c = calls(&take());
        // The originals are already dying: no abort, the box untouched,
        // and the kill again goes to them alone, never to -q.
        assert!(!c.contains(&format!("systemctl kill {q}")), "{c:?}");
        assert!(!c.iter().any(|c| c.contains(&b)), "{c:?}");
        assert!(c.contains(&"kill-pid 10".to_string()), "{c:?}");
        assert!(f.e.pending.contains_key(&f.id));
        assert_eq!(f.e.boxes.armed(), [99]);
        // The originals die: the box opens, the newcomer stays frozen in
        // -q behind its drop rule.
        land();
        f.e.run(EnforceJob::Reassert);
        assert_eq!(summary(&f).as_deref(), Some("boxed"));
        let a = act_of(&f, "box_cutover");
        assert!(a.ok);
        assert!(a.detail.as_deref().unwrap_or("").contains("12"), "{a:?}");
        assert!(w().b_pop && w().q_pop && w().q_frozen);
        let cg = format!("aegis.slice/aegis-quarantine.slice/{q}");
        assert!(rules().unwrap().iter().any(|r| r.1 == cg), "drop rule kept");
        assert!(f.e.holds.start_time(12).unwrap().is_some());
        assert_eq!(f.e.holds.start_time(10).unwrap(), None);
    }

    #[test]
    fn an_original_that_left_q_keeps_the_cutover_pending_until_it_dies() {
        let mut f = bx("box-leaver");
        set(|w| w.leavers = vec![11]);
        migrate(&mut f);
        // -q emptied, but 11 lives elsewhere: no cutover.
        assert_eq!(act_of(&f, "box_cutover").detail.as_deref(), Some(PENDING));
        assert!(f.e.pending.contains_key(&f.id));
        take();
        f.e.run(EnforceJob::Reassert);
        let c = calls(&take());
        assert_eq!(c, ["kill-pid 11"], "the leaver alone, by pid");
        assert!(w().orig_alive.is_empty());
        f.e.run(EnforceJob::Reassert);
        assert_eq!(summary(&f).as_deref(), Some("boxed"));
        assert!(rules().unwrap().is_empty(), "-q empty: its rule goes");
    }

    #[test]
    fn a_q_scope_that_empties_but_lingers_still_opens_the_box() {
        let mut f = bx("box-lingers");
        set(|w| {
            w.kill = Kill::Slow;
            w.q_lingers = true;
        });
        migrate(&mut f);
        land();
        f.e.run(EnforceJob::Reassert);
        assert_eq!(summary(&f).as_deref(), Some("boxed"));
        assert!(w().b_pop);
    }

    #[test]
    fn a_never_armed_box_that_drains_is_torn_down_without_a_disarm() {
        let mut f = bx("box-drain-unarmed");
        set(|w| w.b_kill_slow = true);
        quarantine(&mut f);
        arm(&mut f);
        set(|w| w.b_pop = true);
        write_result(&f, b"{");
        f.e.run(EnforceJob::BoxResult {
            id: f.id.clone(),
            timed_out: false,
        });
        assert!(f.e.draining.get(&f.id).is_some_and(|a| a.cgroup_id == 0));
        set(|w| w.b_pop = false);
        take();
        f.e.run(EnforceJob::Reassert);
        let c = calls(&take());
        assert!(!c.iter().any(|c| c.starts_with("boxes")), "{c:?}");
        assert!(c.contains(&format!("helper start {}", f.id)), "{c:?}");
        assert!(f.e.draining.is_empty());
    }

    #[test]
    fn a_child_cgroup_of_an_armed_box_counts_as_boxed() {
        let mut f = bx("box-child-cgroup");
        migrate(&mut f);
        // As after a restart: the box is armed, but nothing names it.
        f.e.boxed.clear();
        set(|w| w.boxed_sub = vec![5004]);
        let n = names(&f).len();
        f.e.run(EnforceJob::Quarantine {
            id: f.id.clone(),
            pids: vec![k(5004)],
        });
        assert_eq!(names(&f).len(), n);
        assert_eq!(f.e.holds.start_time(5004).unwrap(), None);
    }

    #[test]
    fn only_the_criu_of_a_live_migration_goes_unscored() {
        let mut f = bx("box-dumpers");
        quarantine(&mut f);
        assert!(f.e.dumpers.lock().unwrap().is_empty());
        arm(&mut f);
        assert_eq!(
            f.e.dumpers.lock().unwrap().get(&4321).copied(),
            Some(4_321_000)
        );
        answer(&mut f, &ok_result());
        assert!(
            f.e.dumpers.lock().unwrap().is_empty(),
            "gone with the migration"
        );
        // A failed one too.
        let mut f = bx("box-dumpers-fail");
        quarantine(&mut f);
        arm(&mut f);
        answer(&mut f, &BoxResult::failure(Stage::Restore, "x"));
        assert!(f.e.dumpers.lock().unwrap().is_empty());
    }

    #[test]
    fn the_pipeline_sees_each_migration_from_the_helpers_start_to_each_end() {
        let on = |f: &Fx| f.e.migrations.lock().unwrap().contains_key(&f.id);
        let started = |name: &str| {
            let mut f = bx(name);
            assert!(!on(&f));
            quarantine(&mut f);
            assert!(on(&f), "{name}: added when the helper starts");
            f
        };
        // Answered, ok and failed.
        let mut f = started("box-mig-ok");
        arm(&mut f);
        answer(&mut f, &ok_result());
        assert!(!on(&f));
        let mut f = started("box-mig-fail");
        arm(&mut f);
        answer(&mut f, &BoxResult::failure(Stage::Restore, "x"));
        assert!(!on(&f));
        // Timed out.
        let mut f = started("box-mig-timeout");
        f.e.run(EnforceJob::BoxResult {
            id: f.id.clone(),
            timed_out: true,
        });
        assert!(!on(&f));
        // Stopped: the box switched off.
        let mut f = started("box-mig-stop");
        *f.e.boxing.lock().unwrap() = None;
        f.e.run(EnforceJob::Reassert);
        assert!(!on(&f));
        // Killed.
        let mut f = started("box-mig-kill");
        arm(&mut f);
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        assert!(!on(&f));
        // Released, before criu was let run.
        let mut f = started("box-mig-release");
        set(|w| w.helper_started = false);
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Release { id, reply }).unwrap();
        assert!(!on(&f));
        // aegisd stopping.
        let mut f = started("box-mig-exit");
        arm(&mut f);
        f.e.stop_at_exit();
        assert!(!on(&f));
    }

    #[test]
    fn a_migration_is_shared_before_its_helper_starts_and_until_its_copies_run() {
        let mut f = bx("box-mig-order");
        set(|w| w.migrations = Some(f.e.migrations.clone()));
        quarantine(&mut f);
        assert_eq!(w().shared_at_start, [true]);
        assert_eq!(f.e.migrations.lock().unwrap()[&f.id], Default::default());
        // At the arm, the helper unit's and the box scope's cgroup ids,
        // read at their own paths (the fake gives 99 to -b scopes only).
        arm(&mut f);
        assert_eq!(
            f.e.migrations.lock().unwrap()[&f.id],
            crate::pipeline::BoxCgroups {
                helper: Some(7),
                b: Some(99),
                dumping: true,
            }
        );
        // The world asserts it is gone by the SIGCONT.
        answer(&mut f, &ok_result());
        assert!(w().b_cont);
        assert!(f.e.migrations.lock().unwrap().is_empty());
        // A helper that fails to start takes it out again.
        let mut f = bx("box-mig-fail-start");
        set(|w| w.migrations = Some(f.e.migrations.clone()));
        f.e.helper = Box::new(FakeHelper { fail: true });
        quarantine(&mut f);
        assert_eq!(w().shared_at_start, [true]);
        assert!(f.e.migrations.lock().unwrap().is_empty());
        assert!(f.e.migrating.is_empty());
    }

    #[test]
    fn a_cgroup_id_that_cant_be_read_is_left_unknown_and_the_dump_still_armed() {
        let mut f = bx("box-mig-unread");
        f.e.cgroup_id = |d| {
            if d.ends_with(".service") {
                Err(std::io::Error::other("gone"))
            } else {
                Ok(99)
            }
        };
        quarantine(&mut f);
        arm(&mut f);
        assert_eq!(
            f.e.migrations.lock().unwrap()[&f.id],
            crate::pipeline::BoxCgroups {
                helper: None,
                b: Some(99),
                dumping: true,
            }
        );
        assert!(f.e.migrating[&f.id].criu.is_some());
    }

    #[test]
    fn a_timeout_before_criu_started_leaves_the_original_resumable() {
        let mut f = bx("box-timeout-early");
        quarantine(&mut f);
        f.e.run(EnforceJob::BoxResult {
            id: f.id.clone(),
            timed_out: true,
        });
        let a = act_of(&f, "box_timeout");
        assert_eq!(a.detail, None);
        assert!(f.e.migrating.is_empty());
        set(|w| w.helper_started = false);
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Release { id, reply });
        assert!(r.is_ok(), "{r:?}");
    }

    #[test]
    fn an_ok_result_is_resumable_only_if_criu_never_ran() {
        // Fails aegisd's own check after criu ran: never let run again.
        let mut f = bx("box-check-after-criu");
        quarantine(&mut f);
        arm(&mut f);
        set(|w| w.init_alive = false);
        answer(
            &mut f,
            &BoxResult {
                resumable: true,
                ..ok_result()
            },
        );
        let a = act_of(&f, "box_verify");
        assert_eq!(a.detail.as_deref(), Some(NOT_RESUMABLE), "{a:?}");
        // An ok with no dump ever armed: refused, and the original was
        // never touched.
        let mut f = bx("box-ok-unarmed");
        quarantine(&mut f);
        answer(&mut f, &ok_result());
        let a = act_of(&f, "box_verify");
        assert!(!a.ok);
        assert!(
            a.error.as_deref().unwrap().contains("no dump was armed"),
            "{a:?}"
        );
        assert_eq!(a.detail, None);
        at_the_floor(&f);
    }

    #[test]
    fn criu_pid_is_accepted_only_from_the_helpers_unit_before_its_answer() {
        let mut f = bx("box-criu-elsewhere");
        quarantine(&mut f);
        set(|w| w.criu_elsewhere = true);
        arm(&mut f);
        assert!(!dir(&f).join("dump-armed").exists());
        assert!(plain(&f.e.holds));
        let mut f = bx("box-criu-late");
        quarantine(&mut f);
        std::fs::write(dir(&f).join("result.json"), "{}").unwrap();
        arm(&mut f);
        assert!(!dir(&f).join("dump-armed").exists());
        assert!(plain(&f.e.holds));
    }

    #[test]
    fn a_thawed_original_at_cutover_aborts_to_the_floor() {
        let mut f = bx("box-thawed-cutover");
        let (q, b) = (q_unit(&f.id), b_unit(&f.id));
        quarantine(&mut f);
        arm(&mut f);
        set(|w| w.q_frozen = false);
        take();
        answer(&mut f, &ok_result());
        let c = calls(&take());
        assert!(!c.contains(&format!("systemctl kill {q}")), "{c:?}");
        assert!(c.contains(&format!("systemctl freeze {q}")), "{c:?}");
        assert!(c.contains(&format!("systemctl kill {b}")), "{c:?}");
        let a = act_of(&f, "box_cutover");
        assert!(!a.ok);
        assert_eq!(a.detail.as_deref(), Some(THAWED));
        at_the_floor(&f);
    }

    #[test]
    fn a_pending_cutover_whose_scope_vanished_opens_the_box() {
        let mut f = bx("box-pending-vanished");
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        // The kill lands between ticks; systemd removes the empty scope.
        land();
        take();
        f.e.run(EnforceJob::Reassert);
        assert_eq!(names(&f).last().map(String::as_str), Some("box_open"));
        assert!(calls(&take()).contains(&"systemctl kill --signal=SIGCONT".to_string()));
        assert!(w().b_pop, "the copy is alive");
        assert_eq!(f.e.boxes.armed(), [99]);
        assert_eq!(summary(&f).as_deref(), Some("boxed"));
    }

    #[test]
    fn unreadable_members_while_pending_wait_for_the_next_tick() {
        let mut f = bx("box-pending-unread");
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        f.e.reads.members = |_| None;
        let n = names(&f).len();
        take();
        f.e.run(EnforceJob::Reassert);
        let c = calls(&take());
        assert!(!c.iter().any(|c| c.contains("-b.scope")), "{c:?}");
        assert_eq!(names(&f).len(), n);
        assert!(f.e.pending.contains_key(&f.id));
        assert!(w().b_pop);
    }

    #[test]
    fn a_scope_that_only_looks_like_a_box_is_still_quarantined() {
        let mut f = bx("box-lookalike");
        migrate(&mut f);
        set(|w| w.lookalike = vec![5003]);
        f.e.run(EnforceJob::Quarantine {
            id: f.id.clone(),
            pids: vec![k(5003)],
        });
        assert!(f.e.holds.start_time(5003).unwrap().is_some());
        assert!(names(&f).ends_with(&[
            "hold".to_string(),
            "scope".into(),
            "freeze".into(),
            "nft_drop".into()
        ]));
    }

    #[test]
    fn a_box_that_wont_empty_is_never_disarmed_and_is_killed_again_each_tick() {
        let mut f = bx("box-drain");
        let b = b_unit(&f.id);
        set(|w| {
            w.fail_quota = true;
            w.b_kill_slow = true;
        });
        quarantine(&mut f);
        arm(&mut f);
        take();
        answer(&mut f, &ok_result());
        let c = calls(&take());
        assert!(c.contains(&format!("systemctl kill {b}")), "{c:?}");
        assert!(!c.iter().any(|c| c.contains("disarm")), "{c:?}");
        assert!(
            !c.iter().any(|c| c.starts_with("helper start")),
            "no teardown yet: {c:?}"
        );
        assert_eq!(f.e.boxes.armed(), [99]);
        f.e.run(EnforceJob::Reassert);
        let c = calls(&take());
        assert!(c.contains(&format!("systemctl kill {b}")), "{c:?}");
        assert!(!c.iter().any(|c| c.contains("disarm")), "{c:?}");
        assert_eq!(f.e.boxes.armed(), [99]);
        // An admin's kill finds it too, and once it empties it's gone.
        set(|w| w.b_kill_slow = false);
        let id = f.id.clone();
        let _ = run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply });
        let c = calls(&take());
        assert!(c.contains(&format!("systemctl kill {b}")), "{c:?}");
        assert!(c.contains(&"boxes disarm 99".to_string()), "{c:?}");
        assert!(c.contains(&format!("helper start {}", f.id)), "{c:?}");
        assert!(f.e.boxes.armed().is_empty());
        assert_eq!(summary(&f).as_deref(), Some("killed"));
    }

    #[test]
    fn a_drained_box_is_taken_down_on_the_tick_it_empties() {
        let mut f = bx("box-drain-tick");
        set(|w| {
            w.fail_quota = true;
            w.b_kill_slow = true;
        });
        quarantine(&mut f);
        arm(&mut f);
        answer(&mut f, &ok_result());
        set(|w| w.b_pop = false);
        take();
        f.e.run(EnforceJob::Reassert);
        let c = calls(&take());
        assert!(c.contains(&"boxes disarm 99".to_string()), "{c:?}");
        assert!(c.contains(&format!("helper start {}", f.id)), "{c:?}");
        assert!(f.e.boxes.armed().is_empty());
        assert_eq!(job(&f).op, JobOp::Teardown);
    }

    #[test]
    fn a_late_ok_after_a_timeout_is_not_trusted_as_resumable() {
        let mut f = bx("box-late-ok");
        quarantine(&mut f);
        arm(&mut f);
        write_ok(
            &f,
            BoxResult {
                resumable: true,
                ..ok_result()
            },
        );
        f.e.run(EnforceJob::BoxResult {
            id: f.id.clone(),
            timed_out: true,
        });
        let a = act_of(&f, "box_timeout");
        assert_eq!(a.detail.as_deref(), Some(NOT_RESUMABLE), "{a:?}");
    }

    #[test]
    fn criu_must_be_the_same_process_before_and_after_its_unit_is_checked() {
        let mut f = bx("box-criu-moves");
        quarantine(&mut f);
        set(|w| w.start_moves = true);
        arm(&mut f);
        assert!(!dir(&f).join("dump-armed").exists());
        assert!(plain(&f.e.holds));
    }

    fn proc_fixture(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("aegis-gone-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A /proc/<pid> with `state` and start tick 500, and threads.
    fn fake_pid(proc: &Path, pid: u32, state: &str, threads: &[&str]) {
        let stat = |s: &str| format!("{pid} (x) {s} 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 500 0 0");
        let p = proc.join(pid.to_string());
        std::fs::create_dir_all(p.join("task")).unwrap();
        std::fs::write(p.join("stat"), stat(state)).unwrap();
        for (i, t) in threads.iter().enumerate() {
            let td = p
                .join("task")
                .join((u32::try_from(i).unwrap() + pid).to_string());
            std::fs::create_dir_all(&td).unwrap();
            std::fs::write(td.join("stat"), stat(t)).unwrap();
        }
    }

    fn at_500(stat: &str, start: u64) -> Option<bool> {
        crate::pipeline::parse_stat(stat, 100).map(|(_, ns)| ns == start)
    }

    #[test]
    fn an_original_is_gone_only_when_proc_says_so() {
        let p = proc_fixture("cases");
        let start = 5_000_000_000; // 500 ticks at 100 Hz
        let gone = |pid| gone_in(&p, pid, start, at_500);
        // Absent.
        assert!(gone(100));
        // Running, or sleeping with a zombie thread.
        fake_pid(&p, 101, "S", &["S"]);
        assert!(!gone(101));
        // Its pid reused by a later process.
        fake_pid(&p, 102, "S", &["S"]);
        assert!(gone_in(&p, 102, start + 1_000_000_000, at_500));
        // A zombie with every thread dead.
        fake_pid(&p, 103, "Z", &["Z", "X"]);
        assert!(gone(103));
        // A zombie leader with a thread still running is alive.
        fake_pid(&p, 104, "Z", &["Z", "R"]);
        assert!(!gone(104));
        // Unreadable or unparseable: alive.
        std::fs::create_dir_all(p.join("105/stat")).unwrap();
        assert!(!gone(105));
        std::fs::create_dir_all(p.join("106")).unwrap();
        std::fs::write(p.join("106/stat"), "garbage").unwrap();
        assert!(!gone(106));
        // A zombie whose threads can't be listed: alive.
        std::fs::create_dir_all(p.join("107")).unwrap();
        std::fs::write(
            p.join("107/stat"),
            "107 (x) Z 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 500 0 0",
        )
        .unwrap();
        std::fs::write(p.join("107/task"), "").unwrap();
        assert!(!gone(107));
        let _ = std::fs::remove_dir_all(&p);
    }

    #[test]
    fn killed_counts_only_once_every_original_is_dead() {
        let mut f = bx("box-kill-leaver");
        set(|w| {
            w.kill = Kill::Slow;
            w.leavers = vec![11];
        });
        migrate(&mut f);
        take();
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply });
        assert!(r.is_err(), "the originals still live");
        assert!(
            calls(&take()).contains(&"kill-pid 11".to_string()),
            "the leaver, by pid"
        );
        assert_ne!(summary(&f).as_deref(), Some("killed"));
        // q's kill lands, the leaver lives on: still not killed.
        set(|w| w.q_pop = false);
        set(|w| w.orig_alive.retain(|p| *p == 11));
        f.e.run(EnforceJob::Reassert);
        assert_ne!(summary(&f).as_deref(), Some("killed"));
        set(|w| w.kill = Kill::Lands);
        f.e.run(EnforceJob::Reassert);
        f.e.run(EnforceJob::Reassert);
        assert!(w().orig_alive.is_empty());
        assert_eq!(summary(&f).as_deref(), Some("killed"));
    }

    #[test]
    fn release_says_what_a_newcomer_left_in_q_is_and_how_to_end_it() {
        let mut f = bx("box-newcomer-release");
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        f.e.run(EnforceJob::Quarantine {
            id: f.id.clone(),
            pids: vec![k(12)],
        });
        set(|w| w.extra = vec![12]);
        land();
        f.e.run(EnforceJob::Reassert);
        assert_eq!(summary(&f).as_deref(), Some("boxed"));
        let id = f.id.clone();
        let e = run_reply(&mut f.e, |reply| EnforceJob::Release { id, reply }).unwrap_err();
        assert!(e.contains("12") && e.contains("systemctl kill"), "{e}");
    }

    thread_local! {
        static SIGNALLED: RefCell<u32> = const { RefCell::new(0) };
    }

    fn null_fd(_: u32) -> std::io::Result<std::os::fd::OwnedFd> {
        Ok(std::fs::File::open("/dev/null")?.into())
    }
    fn signal_counted(_: &std::os::fd::OwnedFd) -> std::io::Result<()> {
        SIGNALLED.with(|s| *s.borrow_mut() += 1);
        Ok(())
    }
    fn signals() -> u32 {
        SIGNALLED.with(|s| s.take())
    }

    #[test]
    fn a_reused_pid_is_never_signalled() {
        signals();
        // Its start time differs, read twice: not ours, never signalled.
        let r = kill_checked(10, 110, &null_fd, &|_, _| Some(false), &signal_counted);
        assert_eq!((r, signals()), (Ok(false), 0));
        // Ours: signalled once.
        let r = kill_checked(10, 110, &null_fd, &|_, _| Some(true), &signal_counted);
        assert_eq!((r, signals()), (Ok(true), 1));
        // A mismatch the second read doesn't repeat: ours after all.
        let reads = std::cell::Cell::new(0);
        let flaky = |_: u32, _: u64| {
            reads.set(reads.get() + 1);
            Some(reads.get() > 1)
        };
        let r = kill_checked(10, 110, &null_fd, &flaky, &signal_counted);
        assert_eq!((r, signals()), (Ok(true), 1));
        // Can't tell: not signalled, and an error to try again.
        let r = kill_checked(10, 110, &null_fd, &|_, _| None, &signal_counted);
        assert!(r.is_err());
        assert_eq!(signals(), 0);
        // No such process: gone.
        let esrch = |_: u32| Err(std::io::Error::from_raw_os_error(libc::ESRCH));
        let r = kill_checked(10, 110, &esrch, &|_, _| Some(true), &signal_counted);
        assert_eq!((r, signals()), (Ok(false), 0));
    }

    thread_local! {
        static STEPS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    }

    fn steps() -> Vec<&'static str> {
        STEPS.with(|s| s.take())
    }

    #[test]
    fn the_pidfd_is_held_before_the_check_and_the_check_before_the_signal() {
        steps();
        let open = |_: u32| {
            STEPS.with(|s| s.borrow_mut().push("open"));
            null_fd(0)
        };
        let same = |_: u32, _: u64| {
            STEPS.with(|s| s.borrow_mut().push("read"));
            Some(true)
        };
        let signal = |_: &std::os::fd::OwnedFd| {
            STEPS.with(|s| s.borrow_mut().push("signal"));
            Ok(())
        };
        assert_eq!(kill_checked(10, 110, &open, &same, &signal), Ok(true));
        assert_eq!(steps(), ["open", "read", "signal"]);
        // Gone between the check and the signal: nothing to kill.
        let esrch = |_: &std::os::fd::OwnedFd| Err(std::io::Error::from_raw_os_error(libc::ESRCH));
        assert_eq!(
            kill_checked(10, 110, &null_fd, &|_, _| Some(true), &esrch),
            Ok(false)
        );
        // An open that fails for another reason: an error, nothing signalled.
        let eperm = |_: u32| Err(std::io::Error::from_raw_os_error(libc::EPERM));
        signals();
        assert!(kill_checked(10, 110, &eperm, &|_, _| Some(true), &signal_counted).is_err());
        assert_eq!(signals(), 0);
    }

    #[test]
    fn a_real_child_is_killed_by_pid_and_a_reused_pid_is_not() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = crate::pipeline::proc_stat(pid).unwrap().1;
        // Another process's start time at this pid: never signalled.
        assert_eq!(kill_original(pid, start + 5_000_000_000), Ok(false));
        assert!(child.try_wait().unwrap().is_none(), "still running");
        assert_eq!(kill_original(pid, start), Ok(true));
        let st = child.wait().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(st.signal(), Some(libc::SIGKILL));
        // Reaped: gone.
        assert_eq!(kill_original(pid, start), Ok(false));
    }

    #[test]
    fn a_failed_kill_of_an_original_is_recorded_once() {
        let mut f = bx("box-kill-error");
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        set(|w| w.kill = Kill::Errs);
        f.e.run(EnforceJob::Reassert);
        f.e.run(EnforceJob::Reassert);
        let failed: Vec<_> = f
            .incident()
            .actions
            .into_iter()
            .filter(|a| a.detail.as_deref() == Some("original 10 not killed"))
            .collect();
        assert_eq!(failed.len(), 1, "once, however many ticks");
        assert!(!failed[0].ok);
        assert!(f.log().contains("Operation not permitted"));
        assert!(f.e.pending.contains_key(&f.id));
    }

    #[test]
    fn the_arm_is_on_the_record_before_the_original_is_sent_its_kill() {
        // A restart reads the record to learn whether the kill may have
        // been sent: the arm must be written before it.
        let f = opened("box-arm-first");
        let t = f.e.store.timeline(&IncidentId(f.id.clone())).unwrap();
        let line = |kind: &str| {
            t.iter()
                .position(|l| {
                    l["actions"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|a| a["kind"] == kind))
                })
                .unwrap()
        };
        assert!(line("box_arm") < line("box_cutover"));
    }

    /// A box running, opened with the window and memory as `migrate`
    /// leaves them.
    fn opened(name: &str) -> Fx {
        let mut f = bx(name);
        migrate(&mut f);
        assert_eq!(summary(&f).as_deref(), Some("boxed"));
        take();
        f
    }

    /// No kill of anything, by any route.
    fn no_kill(c: &[String]) {
        assert!(
            !c.iter()
                .any(|c| c.contains("kill") && !c.contains("SIGCONT")),
            "{c:?}"
        );
    }

    #[test]
    fn expiry_freezes_the_box_and_never_kills() {
        for honeypot in [false, true] {
            let mut f = if honeypot {
                let mut f = bx_hp("box-expiry-hp");
                migrate(&mut f);
                take();
                f
            } else {
                opened("box-expiry")
            };
            let b = b_unit(&f.id);
            let n = names(&f).len();
            f.e.run(EnforceJob::Reassert);
            assert_eq!(names(&f).len(), n, "inside its window: nothing");
            f.e.boxing.lock().unwrap().as_mut().unwrap().window = Duration::ZERO;
            take();
            f.e.run(EnforceJob::Reassert);
            let c = calls(&take());
            assert!(c.contains(&format!("systemctl freeze {b}")), "{c:?}");
            no_kill(&c);
            assert!(!c.iter().any(|c| c.contains("disarm")), "{c:?}");
            let a = act_of(&f, "box_close");
            assert!(a.ok);
            assert_eq!(a.detail.as_deref(), Some("window ended"));
            let hp = f.kinds().iter().any(|k| k.0 == "honeypot_close");
            assert_eq!(hp, honeypot);
            assert!(w().b_frozen && w().b_pop);
            assert_eq!(summary(&f).as_deref(), Some("quarantined"));
            assert!(
                !f.dir.join("observing").join(&b).exists(),
                "unmarked once frozen"
            );
            assert_eq!(f.e.boxes.armed(), [99], "still armed");
            // Once.
            let n = names(&f).len();
            f.e.run(EnforceJob::Reassert);
            assert_eq!(names(&f).len(), n);
        }
    }

    #[test]
    fn a_box_whose_processes_all_exit_is_closed_and_torn_down_at_the_next_tick() {
        for honeypot in [false, true] {
            let mut f = if honeypot {
                let mut f = bx_hp("box-exited-hp");
                migrate(&mut f);
                take();
                f
            } else {
                opened("box-exited")
            };
            let n = names(&f).len();
            f.e.run(EnforceJob::Reassert);
            assert_eq!(names(&f).len(), n, "still populated: nothing");
            set(|w| w.b_pop = false);
            f.e.run(EnforceJob::Reassert);
            let c = calls(&take());
            assert!(c.contains(&"boxes disarm 99".to_string()), "{c:?}");
            assert!(c.contains(&format!("helper start {}", f.id)), "{c:?}");
            no_kill(&c);
            assert_eq!(job(&f).op, JobOp::Teardown);
            let a = act_of(&f, "box_close");
            assert!(a.ok);
            assert_eq!(a.detail.as_deref(), Some(GONE));
            if honeypot {
                assert_eq!(act_of(&f, "honeypot_close").detail.as_deref(), Some(GONE));
            }
            assert!(f.e.boxed.is_empty(), "its slot is free");
            assert!(f.e.boxes.armed().is_empty());
            assert_eq!(summary(&f).as_deref(), Some("quarantined"));
            // Once.
            let n = names(&f).len();
            f.e.run(EnforceJob::Reassert);
            assert_eq!(names(&f).len(), n);
        }
    }

    #[test]
    fn an_empty_box_scope_is_never_ended_while_it_is_built_awaits_cutover_or_is_killed() {
        // Being built: the helper hasn't answered, nothing in the box yet.
        let mut f = bx("box-empty-migrating");
        quarantine(&mut f);
        arm(&mut f);
        f.e.run(EnforceJob::Reassert);
        assert!(!f.kinds().iter().any(|k| k.0 == "box_close"));
        assert!(f.e.migrating.contains_key(&f.id));
        // Waiting on its cutover.
        let mut f = bx("box-empty-pending");
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        set(|w| w.b_pop = false);
        f.e.run(EnforceJob::Reassert);
        assert!(!f.kinds().iter().any(|k| k.0 == "box_close"));
        assert!(f.e.pending.contains_key(&f.id));
        // Being killed: the kill path's own words, never "gone".
        let mut f = opened("box-empty-killing");
        set(|w| w.b_kill_slow = true);
        let id = f.id.clone();
        let _ = run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply });
        assert!(f.e.killing.contains_key(&f.id));
        set(|w| w.b_pop = false);
        f.e.run(EnforceJob::Reassert);
        assert!(!f
            .incident()
            .actions
            .iter()
            .any(|a| a.kind == "box_close" && a.detail.as_deref() == Some(GONE)));
    }

    #[test]
    fn a_box_past_high_plus_a_quarter_is_frozen_early() {
        let mut f = opened("box-memory");
        let b = b_unit(&f.id);
        // memory.high is 228 MiB: two processes of 50, and 128.
        let high: u64 = 228 << 20;
        set(|w| w.b_mem = high + high / 4 - 1);
        let n = names(&f).len();
        f.e.run(EnforceJob::Reassert);
        assert_eq!(names(&f).len(), n);
        assert!(!w().b_frozen);
        set(|w| w.b_mem = high + high / 4);
        f.e.run(EnforceJob::Reassert);
        let c = calls(&take());
        assert!(c.contains(&format!("systemctl freeze {b}")), "{c:?}");
        no_kill(&c);
        let a = act_of(&f, "box_close");
        assert_eq!((a.ok, a.detail.as_deref()), (true, Some("memory bound")));
        assert_eq!(summary(&f).as_deref(), Some("quarantined"));
        assert!(f.e.boxed[&f.id].opened.is_none());
    }

    #[test]
    fn release_of_a_boxed_incident_is_refused_with_the_reason() {
        let mut f = opened("box-release-boxed");
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Release { id, reply });
        let e = r.unwrap_err();
        assert!(e.contains("no host process to release"), "{e}");
        assert!(e.contains("kill it, then merge or discard"), "{e}");
        assert!(take().is_empty());
        assert_eq!(summary(&f).as_deref(), Some("boxed"));
    }

    #[test]
    fn kill_of_a_boxed_incident_kills_the_scope_then_tears_down() {
        let mut f = bx_hp("box-kill-boxed");
        migrate(&mut f);
        let b = b_unit(&f.id);
        std::fs::write(dir(&f).join("upper.img"), "image").unwrap();
        take();
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        let c = calls(&take());
        let at = |p: &str| {
            c.iter()
                .position(|x| x == p)
                .unwrap_or_else(|| panic!("{p}: {c:?}"))
        };
        assert!(at(&format!("systemctl kill {b}")) < at("boxes disarm 99"));
        assert!(at("boxes disarm 99") < at(&format!("helper start {}", f.id)));
        assert_eq!(job(&f).op, JobOp::Teardown);
        let hp = act_of(&f, "honeypot_close");
        assert_eq!(hp.detail.as_deref(), Some("killed"));
        assert!(!f.dir.join("observing").join(&b).exists());
        assert_eq!(std::fs::read(dir(&f).join("upper.img")).unwrap(), b"image");
        assert_eq!(summary(&f).as_deref(), Some("killed"));
        assert!(f.e.boxed.is_empty() && f.e.boxes.armed().is_empty());
    }

    #[test]
    fn kill_of_a_box_from_an_earlier_boot_records_it_ended() {
        let mut f = opened("box-kill-oldboot");
        f.e.store = Arc::new(
            crate::incident::IncidentStore::open_at(&f.dir, Some("later".into()), 0).unwrap(),
        );
        f.e.boxed.clear();
        set(|w| w.b_pop = false);
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply });
        assert!(r.unwrap().contains("earlier boot"));
        assert_eq!(
            calls(&take()),
            [format!("helper start {}", f.id)],
            "nothing to kill; the teardown asked for"
        );
        assert_eq!(job(&f).op, JobOp::Teardown);
        assert_eq!(f.kinds().last().unwrap(), &("expired".into(), true));
        // No reboot, only a new boot id: something still runs in the box.
        let mut f = opened("box-kill-oldboot-live");
        let b = b_unit(&f.id);
        f.e.store = Arc::new(
            crate::incident::IncidentStore::open_at(&f.dir, Some("later".into()), 0).unwrap(),
        );
        f.e.boxed.clear();
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        let c = calls(&take());
        assert!(c.contains(&format!("systemctl kill {b}")), "{c:?}");
        assert!(!w().b_pop);
    }

    #[test]
    fn a_box_open_at_a_reboot_is_closed_at_the_next_start() {
        let mut f = opened("box-reboot");
        let b = b_unit(&f.id);
        f.e.store = Arc::new(
            crate::incident::IncidentStore::open_at(&f.dir, Some("later".into()), 0).unwrap(),
        );
        // A reboot: nothing in memory, nothing in the kernel, nothing alive.
        f.e.boxed.clear();
        f.e.holds = Holds::default();
        set(|w| {
            w.b_pop = false;
            w.orig_alive.clear();
        });
        take();
        f.e.resume_boxes();
        assert!(calls(&take()).is_empty(), "nothing is left to act on");
        let last = f.incident().actions.last().cloned().unwrap();
        assert_eq!(
            (last.kind.as_str(), last.ok, last.detail.as_deref()),
            ("box_close", true, Some("host rebooted"))
        );
        assert_eq!(last.unit.as_deref(), Some(b.as_str()));
        assert!(!is_open(&f.incident().actions));
        assert_eq!(summary(&f).as_deref(), Some("expired"));
        // Said once: a second start finds it closed and adds nothing.
        let n = f.incident().actions.len();
        f.e.resume_boxes();
        assert_eq!(f.incident().actions.len(), n);
    }

    #[test]
    fn kill_mid_migration_stops_the_helper_then_kills_both_scopes() {
        let mut f = bx("box-kill-mid");
        let (q, b) = (q_unit(&f.id), b_unit(&f.id));
        quarantine(&mut f);
        arm(&mut f);
        // The copies restored, stopped, not yet answered for.
        set(|w| w.b_pop = true);
        take();
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        let c = calls(&take());
        let at = |p: &str| {
            c.iter()
                .position(|x| x == p)
                .unwrap_or_else(|| panic!("{p}: {c:?}"))
        };
        assert!(at(&format!("helper stop {}", f.id)) < at(&format!("systemctl kill {b}")));
        assert!(at(&format!("systemctl kill {b}")) < at(&format!("systemctl kill {q}")));
        assert!(!c
            .iter()
            .any(|c| c.contains("SIGCONT") || c.starts_with("boxes arm")));
        assert!(f.e.migrating.is_empty() && plain(&f.e.holds));
        assert_eq!(summary(&f).as_deref(), Some("killed"));
        // The helper's late answer arms nothing.
        answer(&mut f, &ok_result());
        assert!(!calls(&take()).iter().any(|c| c.starts_with("boxes arm")));
        assert_eq!(summary(&f).as_deref(), Some("killed"));
    }

    #[test]
    fn release_mid_migration_abandons_the_box_and_releases_the_original() {
        // criu never let run: the box goes, then a v0.3 release.
        let mut f = bx("box-release-mid");
        let (q, b) = (q_unit(&f.id), b_unit(&f.id));
        quarantine(&mut f);
        set(|w| {
            w.b_pop = true;
            // Stopped before criu was let near the tree.
            w.helper_started = false;
        });

        take();
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Release { id, reply });
        assert!(r.is_ok(), "{r:?}");
        let c = calls(&take());
        let at = |p: &str| {
            c.iter()
                .position(|x| x == p)
                .unwrap_or_else(|| panic!("{p}: {c:?}"))
        };
        assert!(at(&format!("helper stop {}", f.id)) < at(&format!("systemctl kill {b}")));
        assert!(at(&format!("systemctl kill {b}")) < at(&format!("systemctl thaw {q}")));
        assert!(!w().b_pop && f.e.migrating.is_empty());
        assert_eq!(summary(&f).as_deref(), Some("released"));

        // criu let run: refused, nothing done; kill only.
        let mut f = bx("box-release-mid-criu");
        quarantine(&mut f);
        arm(&mut f);
        take();
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Release { id, reply });
        assert!(r.unwrap_err().contains("criu has run"));
        assert!(take().is_empty());
        assert!(f.e.migrating.contains_key(&f.id));
    }

    #[test]
    fn a_reload_to_refuse_mid_migration_returns_to_the_floor() {
        for audit in [false, true] {
            let mut f = bx(&format!("box-reload-mid-{audit}"));
            let b = b_unit(&f.id);
            quarantine(&mut f);
            arm(&mut f);
            set(|w| w.b_pop = true);
            if audit {
                f.e.enforcing.store(false, Ordering::Relaxed);
            } else {
                *f.e.boxing.lock().unwrap() = None;
            }
            take();
            f.e.run(EnforceJob::Reassert);
            let c = calls(&take());
            let at = |p: &str| {
                c.iter()
                    .position(|x| x == p)
                    .unwrap_or_else(|| panic!("{p}: {c:?}"))
            };
            assert!(at(&format!("helper stop {}", f.id)) < at(&format!("systemctl kill {b}")));
            let a = act_of(&f, "box");
            assert!(!a.ok);
            let why = if audit {
                "audit mode"
            } else {
                "filesystem mode changed"
            };
            assert!(a.error.unwrap().contains(why));
            assert_eq!(
                a.detail.as_deref(),
                Some(NOT_RESUMABLE),
                "criu ran, no word"
            );
            assert!(!f.dir.join("observing").join(q_unit(&f.id)).exists());
            at_the_floor(&f);
        }
    }

    #[test]
    fn a_reload_to_refuse_or_audit_freezes_running_boxes_at_the_next_tick() {
        for audit in [false, true] {
            let mut f = opened(&format!("box-reload-boxed-{audit}"));
            let b = b_unit(&f.id);
            if audit {
                f.e.enforcing.store(false, Ordering::Relaxed);
            } else {
                *f.e.boxing.lock().unwrap() = None;
            }
            f.e.run(EnforceJob::Reassert);
            let c = calls(&take());
            assert!(c.contains(&format!("systemctl freeze {b}")), "{c:?}");
            no_kill(&c);
            let why = if audit {
                "audit mode"
            } else {
                "filesystem mode changed"
            };
            assert_eq!(act_of(&f, "box_close").detail.as_deref(), Some(why));
            assert_eq!(summary(&f).as_deref(), Some("quarantined"));
        }
        // A pending cutover that lands after the reload never opens.
        let mut f = bx("box-reload-pending");
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        *f.e.boxing.lock().unwrap() = None;
        land();
        f.e.run(EnforceJob::Reassert);
        assert!(!w().b_cont && w().b_frozen);
        assert!(act_of(&f, "box_cutover").ok);
        assert_eq!(
            act_of(&f, "box_close").detail.as_deref(),
            Some("filesystem mode changed")
        );
    }

    #[test]
    fn sigterm_freezes_marked_b_scopes_too() {
        let f = bx("box-sigterm-marks");
        let d = f.dir.join("marks");
        std::fs::create_dir_all(&d).unwrap();
        let (q, b) = (q_unit(&f.id), b_unit(&f.id));
        for n in [
            q.as_str(),
            b.as_str(),
            "aegis-incident-x.scope",
            "other-b.scope",
        ] {
            std::fs::write(d.join(n), "").unwrap();
        }
        take();
        assert!(super::super::freeze_marked(&d, &Systemd::with(ok, alive)).is_empty());
        let c = calls(&take());
        // Every marked scope frozen first; then the helper of the -q.
        let mut froze = c[..2].to_vec();
        froze.sort();
        assert_eq!(
            froze,
            [
                format!("systemctl freeze {b}"),
                format!("systemctl freeze {q}")
            ]
        );
        assert_eq!(
            c[2..],
            [format!("systemctl stop aegis-box@{}.service", f.id)]
        );
    }

    #[test]
    fn sigterm_mid_migration_stops_the_helper_and_keeps_the_original() {
        let mut f = bx("box-sigterm-mid");
        let q = q_unit(&f.id);
        quarantine(&mut f);
        arm(&mut f);
        // criu's --freeze-cgroup thaws the scope while it dumps.
        set(|w| w.q_frozen = false);
        let n = names(&f).len();
        take();
        f.e.stop_at_exit();
        let c = calls(&take());
        assert_eq!(
            c[..2],
            [
                format!("systemctl freeze {q}"),
                format!("helper stop {}", f.id)
            ]
        );
        assert!(w().q_frozen && w().q_pop);
        no_kill(&c);
        // Nothing that would end the box on the record: the next start
        // resolves it.
        assert!(
            names(&f)[n..].iter().all(|k| k == "freeze"),
            "{:?}",
            names(&f)
        );
        assert!(box_live(&f.incident().actions));
    }

    /// A new aegisd over what the last one left: nothing in memory, the
    /// holds and the box policy gone with it. Start-up's calls, which
    /// never thaw, continue or arm a box.
    fn restart(f: &mut Fx) -> Vec<String> {
        f.e.migrating.clear();
        f.e.pending.clear();
        f.e.boxed.clear();
        f.e.killing.clear();
        f.e.draining.clear();
        f.e.holds = Holds::default();
        for c in f.e.boxes.armed() {
            f.e.boxes.disarm(c).unwrap();
        }
        take();
        f.e.resume_boxes();
        let c = calls(&take());
        assert!(
            !c.iter()
                .any(|c| c.contains("thaw") || c.contains("SIGCONT") || c.starts_with("boxes arm")),
            "start-up let a box run: {c:?}"
        );
        sound(f);
        c
    }

    /// Never both running, never neither alive, and never a box running
    /// that isn't armed.
    fn sound(f: &Fx) {
        let w = w();
        let orig = !w.orig_alive.is_empty();
        let copy_runs = w.b_pop && w.b_cont && !w.b_frozen;
        assert!(!(orig && copy_runs), "both run");
        assert!(orig || w.b_pop, "neither is alive");
        assert!(
            !(copy_runs && f.e.boxes.armed().is_empty()),
            "a box runs unarmed"
        );
    }

    /// Start-up a second time adds nothing.
    fn settled(f: &mut Fx) {
        let n = names(f).len();
        restart(f);
        assert_eq!(names(f).len(), n, "{:?}", &names(f)[n..]);
    }

    #[test]
    fn start_resolves_a_half_done_migration_by_which_scope_is_populated() {
        // Steps 5 and 6: the helper started, nothing dumped, no box yet.
        // Row 3: the helper stopped, teardown, the original at the floor.
        let mut f = bx("box-start-5");
        quarantine(&mut f);
        let c = restart(&mut f);
        assert_eq!(c[0], format!("helper stop {}", f.id), "{c:?}");
        assert!(c.contains(&format!("helper start {}", f.id)), "{c:?}");
        assert_eq!(job(&f).op, JobOp::Teardown);
        let a = act_of(&f, "box");
        assert!(!a.ok && a.detail.is_none(), "{a:?}");
        assert!(w().q_pop && w().q_frozen && !w().b_pop);
        assert_eq!(summary(&f).as_deref(), Some("quarantined"));
        settled(&mut f);

        // Step 7: criu let run, no box yet. Row 3, and the original may
        // carry criu's code: kill only.
        let mut f = bx("box-start-7");
        quarantine(&mut f);
        arm(&mut f);
        restart(&mut f);
        assert_eq!(act_of(&f, "box").detail.as_deref(), Some(NOT_RESUMABLE));
        assert!(w().q_pop && !w().b_pop);
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Release { id, reply });
        assert!(r.unwrap_err().contains("can't run again"));
        settled(&mut f);

        // Steps 8 to 10: copies restored, maybe armed in the kernel and
        // marked, the arm not recorded. Row 1: the box killed, the
        // original kept.
        let mut f = bx("box-start-8");
        let (q, b) = (q_unit(&f.id), b_unit(&f.id));
        quarantine(&mut f);
        arm(&mut f);
        set(|w| w.b_pop = true);
        std::fs::create_dir_all(f.dir.join("observing")).unwrap();
        std::fs::write(f.dir.join("observing").join(&b), "").unwrap();
        let c = restart(&mut f);
        let at = |p: &str| {
            c.iter()
                .position(|x| x == p)
                .unwrap_or_else(|| panic!("{p}: {c:?}"))
        };
        assert!(at(&format!("helper stop {}", f.id)) < at(&format!("systemctl kill {b}")));
        assert!(!c.contains(&format!("systemctl kill {q}")), "{c:?}");
        assert!(!w().b_pop && w().q_pop && w().q_frozen);
        assert!(!f.dir.join("observing").join(&b).exists());
        assert_eq!(act_of(&f, "box").detail.as_deref(), Some(NOT_RESUMABLE));
        settled(&mut f);

        // Step 11, the arm recorded and the kill perhaps sent (cut off
        // before its outcome was): row 2. Nothing killed at start; the
        // copy frozen; each tick kills the originals by pid, and the
        // cutover closes the box, never opening it.
        let mut f = bx("box-start-11");
        let (q, b) = (q_unit(&f.id), b_unit(&f.id));
        quarantine(&mut f);
        arm(&mut f);
        set(|w| w.b_pop = true);
        let id = f.id.clone();
        f.e.finish(
            &id,
            vec![act("box_arm", Some(&b), vec![5001], Ok(None))],
            None,
        );
        let c = restart(&mut f);
        assert_eq!(c[0], format!("systemctl freeze {b}"), "{c:?}");
        no_kill(&c);
        assert!(!c.iter().any(|c| c.starts_with("helper")), "{c:?}");
        assert!(w().b_frozen && w().q_pop);
        assert_eq!(act_of(&f, "box_cutover").detail.as_deref(), Some(PENDING));
        assert!(f.e.pending.contains_key(&f.id));
        take();
        f.e.run(EnforceJob::Reassert);
        let c = calls(&take());
        assert!(c.contains(&"kill-pid 10".to_string()), "{c:?}");
        assert!(!c.contains(&format!("systemctl kill {b}")), "{c:?}");
        set(|w| w.q_pop = false);
        f.e.run(EnforceJob::Reassert);
        assert!(act_of(&f, "box_cutover").ok);
        assert!(!f.kinds().iter().any(|k| k.0 == "box_open"));
        assert_eq!(
            act_of(&f, "box_close").detail.as_deref(),
            Some("aegisd restarted")
        );
        assert!(w().b_frozen && !w().b_cont);
        assert!(f.e.boxed.contains_key(&f.id));
        let _ = q;
        settled(&mut f);

        // Step 11, recorded pending, and the kill landed while aegisd was
        // away: row 4 by way of the cutover, closed.
        let mut f = bx("box-start-11-landed");
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        land();
        restart(&mut f);
        assert!(act_of(&f, "box_cutover").ok);
        assert_eq!(
            act_of(&f, "box_close").detail.as_deref(),
            Some("aegisd restarted")
        );
        assert!(w().b_frozen && !w().b_cont);
        assert_eq!(f.e.holds.held(), 0);
        settled(&mut f);

        // Step 11 recorded pending, the kill still not landed: row 2.
        let mut f = bx("box-start-11-pending");
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        let n = names(&f).len();
        restart(&mut f);
        assert!(
            names(&f)[n..].is_empty(),
            "already on the record as pending"
        );
        assert!(f.e.pending.contains_key(&f.id) && w().b_frozen);

        // Step 12: open and running. Row 4: frozen, closed, kept; and an
        // admin's kill reaches it.
        let mut f = opened("box-start-12");
        let b = b_unit(&f.id);
        let c = restart(&mut f);
        assert_eq!(c, [format!("systemctl freeze {b}")]);
        let a = act_of(&f, "box_close");
        assert_eq!(
            (a.ok, a.detail.as_deref()),
            (true, Some("aegisd restarted"))
        );
        assert_eq!(summary(&f).as_deref(), Some("quarantined"));
        settled(&mut f);
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Release { id, reply });
        assert!(r.unwrap_err().contains("no host process"));
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        let c = calls(&take());
        assert!(c.contains(&format!("systemctl kill {b}")), "{c:?}");
        assert!(c.contains(&format!("helper start {}", f.id)), "{c:?}");
        assert!(
            !c.iter().any(|c| c.starts_with("boxes")),
            "nothing armed to disarm"
        );
        assert_eq!(summary(&f).as_deref(), Some("killed"));
        assert!(!w().b_pop);

        // Row 5: the copy exited while aegisd was away, the original long
        // gone: recorded, torn down, once.
        let mut f = opened("box-start-gone");
        set(|w| w.b_pop = false);
        let c = restart_unsound(&mut f);
        assert_eq!(c, [format!("helper start {}", f.id)]);
        assert_eq!(act_of(&f, "box_close").detail.as_deref(), Some("gone"));
        let n = names(&f).len();
        restart_unsound(&mut f);
        assert_eq!(names(&f).len(), n);

        // The kill sent, the original alive, the box emptied: what is
        // left of the original is all there is, frozen at the floor.
        let mut f = bx("box-start-empty-box");
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        set(|w| w.b_pop = false);
        let c = restart(&mut f);
        no_kill(&c);
        assert_eq!(act_of(&f, "box").detail.as_deref(), Some(NOT_RESUMABLE));
        assert!(w().q_pop && w().q_frozen);
        assert!(f.e.pending.is_empty());
    }

    /// `restart` where nothing of the tree is left to keep alive.
    fn restart_unsound(f: &mut Fx) -> Vec<String> {
        f.e.migrating.clear();
        f.e.pending.clear();
        f.e.boxed.clear();
        f.e.killing.clear();
        f.e.draining.clear();
        f.e.holds = Holds::default();
        for c in f.e.boxes.armed() {
            f.e.boxes.disarm(c).unwrap();
        }
        take();
        f.e.resume_boxes();
        let c = calls(&take());
        assert!(!c
            .iter()
            .any(|c| c.contains("thaw") || c.contains("SIGCONT")));
        c
    }

    #[test]
    fn start_never_thaws_or_continues_a_box() {
        // Every state a box can be left in, start-up run over each: the
        // check is in `restart`.
        let states: [fn(&mut Fx); 6] = [
            quarantine,
            |f| {
                quarantine(f);
                arm(f);
                set(|w| w.b_pop = true);
            },
            |f| {
                set(|w| w.kill = Kill::Slow);
                migrate(f);
            },
            migrate,
            |f| {
                migrate(f);
                f.e.boxing.lock().unwrap().as_mut().unwrap().window = Duration::ZERO;
                f.e.run(EnforceJob::Reassert);
            },
            |f| {
                set(|w| w.fail_cont = true);
                migrate(f);
            },
        ];
        for (i, s) in states.into_iter().enumerate() {
            let mut f = bx(&format!("box-start-never-{i}"));
            s(&mut f);
            restart(&mut f);
            restart(&mut f);
        }
    }

    #[test]
    fn a_failed_freeze_at_start_is_retried_each_tick_and_recorded_once() {
        let mut f = opened("box-start-freeze-fails");
        let b = b_unit(&f.id);
        set(|w| w.fail_b_freeze = true);
        restart_unsound(&mut f);
        let a = act_of(&f, "box_close");
        assert!(!a.ok, "{a:?}");
        assert_eq!(a.detail.as_deref(), Some("aegisd restarted"));
        assert!(f.e.boxed[&f.id].must_freeze.is_some());
        assert!(
            f.dir.join("observing").join(&b).exists(),
            "kept for ExecStopPost"
        );
        let n = names(&f).len();
        for _ in 0..2 {
            f.e.run(EnforceJob::Reassert);
            assert!(calls(&take()).contains(&format!("systemctl freeze {b}")));
        }
        assert_eq!(names(&f).len(), n, "once on the record");
        set(|w| w.fail_b_freeze = false);
        f.e.run(EnforceJob::Reassert);
        let a = act_of(&f, "box_close");
        assert!(a.ok && w().b_frozen);
        assert!(f.e.boxed[&f.id].must_freeze.is_none());
        assert!(!f.dir.join("observing").join(&b).exists());
        sound(&f);
        // A pending box too.
        let mut f = bx("box-start-freeze-fails-pending");
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        set(|w| w.fail_b_freeze = true);
        restart(&mut f);
        assert!(f.e.pending[&f.id].must_freeze.is_some());
        set(|w| w.fail_b_freeze = false);
        f.e.run(EnforceJob::Reassert);
        assert!(w().b_frozen && f.e.pending[&f.id].must_freeze.is_none());
    }

    #[test]
    fn a_box_draining_across_a_restart_is_frozen_and_killed_until_empty() {
        let mut f = bx("box-drain-restart");
        let b = b_unit(&f.id);
        set(|w| w.b_kill_slow = true);
        quarantine(&mut f);
        arm(&mut f);
        set(|w| w.b_pop = true);
        write_result(&f, b"{");
        f.e.run(EnforceJob::BoxResult {
            id: f.id.clone(),
            timed_out: false,
        });
        assert!(f.e.draining.contains_key(&f.id));
        let c = restart(&mut f);
        let at = |p: &str| {
            c.iter()
                .position(|x| x == p)
                .unwrap_or_else(|| panic!("{p}: {c:?}"))
        };
        assert!(at(&format!("systemctl freeze {b}")) < at(&format!("systemctl kill {b}")));
        assert!(f.e.draining.contains_key(&f.id), "killed again each tick");
        set(|w| w.b_pop = false);
        f.e.run(EnforceJob::Reassert);
        assert!(calls(&take()).contains(&format!("helper start {}", f.id)));
        assert!(f.e.draining.is_empty());
        settled(&mut f);
    }

    #[test]
    fn a_dumping_tree_is_marked_for_execstoppost_until_its_migration_ends() {
        let mut f = bx("box-mark-q");
        let m = f.dir.join("observing").join(q_unit(&f.id));
        quarantine(&mut f);
        assert!(!m.exists());
        arm(&mut f);
        assert!(m.exists(), "criu may thaw it from here");
        answer(&mut f, &BoxResult::failure(Stage::Dump, "x"));
        assert!(!m.exists());
        // Stopped mid-way, by a kill.
        let mut f = bx("box-mark-q-kill");
        let m = f.dir.join("observing").join(q_unit(&f.id));
        quarantine(&mut f);
        arm(&mut f);
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        assert!(!m.exists());
        // Never armed: never marked.
        let mut f = bx("box-mark-q-thawed");
        quarantine(&mut f);
        set(|w| w.q_frozen = false);
        arm(&mut f);
        assert!(!f.dir.join("observing").join(q_unit(&f.id)).exists());
    }

    #[test]
    fn a_box_whose_original_died_unasked_is_kept_frozen_and_unverified() {
        let mut f = bx("box-start-unverified");
        let b = b_unit(&f.id);
        quarantine(&mut f);
        arm(&mut f);
        std::fs::create_dir_all(dir(&f).join("criu")).unwrap();
        set(|w| {
            w.b_pop = true;
            w.orig_alive.clear();
            w.q_pop = false;
        });
        let c = restart(&mut f);
        assert!(c.contains(&format!("systemctl freeze {b}")), "{c:?}");
        no_kill(&c);
        let a = act_of(&f, "box_cutover");
        assert!(!a.ok);
        assert_eq!(a.detail.as_deref(), Some(UNVERIFIED));
        assert!(!f
            .kinds()
            .iter()
            .any(|k| k.0 == "box_open" || (k.0 == "box_cutover" && k.1)));
        assert!(dir(&f).join("criu").exists(), "images kept");
        assert!(f.e.boxed.contains_key(&f.id) && w().b_frozen);
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Release { id, reply });
        assert!(r.unwrap_err().contains("no host process"));
        settled(&mut f);
        take();
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        assert!(calls(&take()).contains(&format!("systemctl kill {b}")));
        assert!(dir(&f).join("criu").exists(), "still kept after the kill");
    }

    #[test]
    fn start_drops_box_markers_of_empty_scopes_only() {
        let mut f = opened("box-start-markers");
        let m = f.dir.join("observing");
        let gone = b_unit("AEG-20261204-000000-00000000000000aa");
        std::fs::write(m.join(&gone), "").unwrap();
        std::fs::write(m.join(q_unit(&f.id)), "").unwrap();
        set(|w| w.fail_b_freeze = true);
        restart_unsound(&mut f);
        f.e.close_observing();
        assert!(m.join(b_unit(&f.id)).exists(), "unfrozen: kept");
        assert!(!m.join(&gone).exists());
        assert!(!m.join(q_unit(&f.id)).exists());
    }

    #[test]
    fn an_unreadable_boot_id_is_never_read_as_an_earlier_boot() {
        let mut f = opened("box-boot-unknown");
        let b = b_unit(&f.id);
        f.e.store = Arc::new(crate::incident::IncidentStore::open_at(&f.dir, None, 0).unwrap());
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply });
        assert!(!r.unwrap().contains("earlier boot"));
        assert!(calls(&take()).contains(&format!("systemctl kill {b}")));
    }
    #[test]
    fn a_crash_between_dump_armed_and_its_record_still_counts_criu_as_run() {
        let mut f = bx("box-start-unrecorded-dump");
        quarantine(&mut f);
        // Marked and told, then aegisd died before "dumping" went down.
        std::fs::create_dir_all(f.dir.join("observing")).unwrap();
        std::fs::write(f.dir.join("observing").join(q_unit(&f.id)), "").unwrap();
        restart(&mut f);
        assert_eq!(act_of(&f, "box").detail.as_deref(), Some(NOT_RESUMABLE));
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Release { id, reply });
        assert!(r.unwrap_err().contains("can't run again"));
    }

    #[test]
    fn a_helper_that_wont_stop_never_ends_an_unverified_box() {
        let mut f = bx("box-start-unverified-stop-fails");
        let (q, b) = (q_unit(&f.id), b_unit(&f.id));
        let m = f.dir.join("observing");
        quarantine(&mut f);
        arm(&mut f);
        set(|w| {
            w.b_pop = true;
            w.orig_alive.clear();
            w.q_pop = false;
            w.fail_helper_stop = true;
        });
        restart(&mut f);
        let a = act_of(&f, "box_helper");
        assert!(!a.ok, "{a:?}");
        assert_eq!(
            act_of(&f, "box_cutover").detail.as_deref(),
            Some(UNVERIFIED)
        );
        assert!(box_live(&f.incident().actions));
        f.e.close_observing();
        assert!(m.join(&q).exists(), "ExecStopPost still stops the helper");
        // The next start keeps the only copy, frozen.
        let c = restart(&mut f);
        assert!(!c.contains(&format!("systemctl kill {b}")), "{c:?}");
        assert!(f.e.boxed.contains_key(&f.id) && w().b_frozen);
        // Once a stop lands, the marker goes.
        set(|w| w.fail_helper_stop = false);
        restart(&mut f);
        f.e.close_observing();
        assert!(!m.join(&q).exists());
    }

    #[test]
    fn a_never_armed_box_whose_freeze_fails_at_start_is_marked() {
        let mut f = bx("box-start-unverified-freeze-fails");
        let b = b_unit(&f.id);
        quarantine(&mut f);
        arm(&mut f);
        set(|w| {
            w.b_pop = true;
            w.orig_alive.clear();
            w.q_pop = false;
            w.fail_b_freeze = true;
        });
        restart_unsound(&mut f);
        assert!(
            f.dir.join("observing").join(&b).exists(),
            "kept for ExecStopPost"
        );
    }

    #[test]
    fn a_retried_freeze_keeps_the_reason_it_was_owed() {
        let mut f = opened("box-refreeze-reason");
        set(|w| w.fail_b_freeze = true);
        let mut a = f.e.boxed.remove(&f.id).unwrap();
        a.must_freeze = Some("window ended");
        a.stay = None;
        f.e.boxed.insert(f.id.clone(), a);
        f.e.run(EnforceJob::Reassert);
        let a = act_of(&f, "box_close");
        assert!(!a.ok);
        assert_eq!(a.detail.as_deref(), Some("window ended"));
    }
    #[test]
    fn what_the_q_marker_proves_is_recorded_before_the_stop_takes_it() {
        let mut f = bx("box-start-unrecorded-dump-kept");
        quarantine(&mut f);
        std::fs::create_dir_all(f.dir.join("observing")).unwrap();
        std::fs::write(f.dir.join("observing").join(q_unit(&f.id)), "").unwrap();
        let d = f.e.store.dir_of(&IncidentId(f.id.clone())).unwrap();
        set(|w| w.incident_dir = Some(d.clone()));
        restart(&mut f);
        assert_eq!(
            w().unrecorded_at_stop,
            [true],
            "on the record before the stop"
        );
        let a = act_of(&f, "dumping");
        assert!(a.ok, "{a:?}");
        assert_eq!(a.detail.as_deref(), Some(DUMP_UNRECORDED));
    }

    /// Every write to the record fails from here, and its box directory
    /// still works: a directory where incident.json was.
    fn disk_full(f: &Fx) {
        let d = f.e.store.dir_of(&IncidentId(f.id.clone())).unwrap();
        let j = d.join("incident.json");
        std::fs::remove_file(&j).unwrap();
        std::fs::create_dir_all(j.join("full")).unwrap();
    }

    #[test]
    fn a_reload_to_overlay_keeps_the_box_off_while_the_store_is_elsewhere() {
        let mut c = Config::default();
        c.quarantine.filesystem = crate::config::FilesystemMode::Overlay;
        let mut told = false;
        // The store aegisd opened at start is still where it was.
        let elsewhere = Path::new("/srv/incidents");
        assert!(BoxSettings::on_reload(&c, elsewhere, &mut told).is_none());
        assert!(told, "said once that it takes a restart");
        assert!(BoxSettings::on_reload(&c, elsewhere, &mut told).is_none());
        // Opened at the default, the reload applies as ever.
        let mut told = false;
        let at = Path::new(aegis_proto::INCIDENTS);
        assert!(BoxSettings::on_reload(&c, at, &mut told).is_some());
        assert!(!told);
        c.quarantine.filesystem = crate::config::FilesystemMode::Refuse;
        assert!(BoxSettings::on_reload(&c, elsewhere, &mut told).is_none());
        assert!(!told, "nothing to say without a box");
    }

    #[test]
    fn a_q_marker_whose_proof_is_unsaved_outlives_the_start_up_stop() {
        let mut f = bx("box-start-unsaved-q-kept");
        quarantine(&mut f);
        let m = f.dir.join("observing");
        std::fs::create_dir_all(&m).unwrap();
        std::fs::write(m.join(q_unit(&f.id)), "").unwrap();
        disk_full(&f);
        restart(&mut f);
        assert!(f.e.unsaved.contains_key(&f.id), "the write failed");
        assert!(
            m.join(q_unit(&f.id)).exists(),
            "the only proof criu may have run went with the stop"
        );
        f.e.close_observing();
        assert!(m.join(q_unit(&f.id)).exists(), "close_observing took it");
    }

    #[test]
    fn a_q_marker_whose_dump_is_unsaved_outlives_the_helper_stop() {
        let mut f = bx("box-arm-unsaved-q-kept");
        quarantine(&mut f);
        disk_full(&f);
        arm(&mut f);
        let m = f.dir.join("observing").join(q_unit(&f.id));
        assert!(m.exists(), "marked for the dump");
        assert!(f.e.unsaved.contains_key(&f.id), "the write failed");
        let mut r = BoxResult::failure(Stage::Dump, "criu: exit 1");
        r.resumable = false;
        answer(&mut f, &r);
        assert!(
            m.exists(),
            "the only proof criu may have run went with the stop"
        );
    }

    #[test]
    fn a_timed_out_helper_keeps_q_marked_while_it_is_stopped() {
        let mut f = bx("box-timeout-marked");
        quarantine(&mut f);
        arm(&mut f);
        let d = f.dir.join("observing");
        set(|w| w.marks_dir = Some(d.clone()));
        f.e.run(EnforceJob::BoxResult {
            id: f.id.clone(),
            timed_out: true,
        });
        assert_eq!(w().q_marked_at_stop, [true]);
        assert!(!d.join(q_unit(&f.id)).exists(), "gone once the stop landed");
    }

    #[test]
    fn a_kept_q_marker_goes_once_its_incident_has_ended() {
        let mut f = bx("box-q-marker-ended");
        let q = q_unit(&f.id);
        let m = f.dir.join("observing");
        quarantine(&mut f);
        arm(&mut f);
        set(|w| {
            w.b_pop = true;
            w.orig_alive.clear();
            w.q_pop = false;
            w.fail_helper_stop = true;
        });
        restart(&mut f);
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        std::fs::write(m.join(&q), "").unwrap();
        f.e.close_observing();
        assert!(!m.join(&q).exists());
    }

    /// How many of `kind` the incident records.
    fn count(f: &Fx, kind: &str) -> usize {
        f.kinds().iter().filter(|k| k.0 == kind).count()
    }

    #[test]
    fn a_boxed_tree_in_honeypot_mode_opens_and_closes_its_address() {
        // Opened at step 12, with the address, once the box runs.
        let mut f = bx_hp("box-hp-open");
        migrate(&mut f);
        let addr = job(&f).addr.unwrap();
        let o = act_of(&f, "honeypot_open");
        assert!(o.ok);
        assert_eq!(o.detail, Some(addr.to_string()));
        let n = names(&f);
        let at = |k: &str| n.iter().position(|x| x == k).unwrap();
        assert!(at("box_open") < at("honeypot_open"), "{n:?}");
        assert_eq!(summary(&f).as_deref(), Some("boxed"));
        assert_ne!(f.e.plan("AEG-next").unwrap().1, addr);
        // Closed at expiry, once; then in its grace, as v0.3's are.
        f.e.boxing.lock().unwrap().as_mut().unwrap().window = Duration::ZERO;
        f.e.run(EnforceJob::Reassert);
        let c = act_of(&f, "honeypot_close");
        assert_eq!((c.ok, c.detail.as_deref()), (true, Some("window ended")));
        assert_eq!(f.e.closed[&addr].0, f.id);
        assert_ne!(f.e.plan("AEG-next").unwrap().1, addr);
        // A kill after that closes nothing again.
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        assert_eq!(count(&f, "honeypot_close"), 1);
        // Past the grace, the address is anyone's.
        let long_ago = std::time::SystemTime::now() - Duration::from_secs(361);
        f.e.closed.get_mut(&addr).unwrap().1 = long_ago;
        f.e.run(EnforceJob::Reassert);
        assert_eq!(f.e.plan("AEG-next").unwrap().1, addr);

        // Closed at kill, once, while it runs.
        let mut f = bx_hp("box-hp-kill");
        migrate(&mut f);
        let addr = job(&f).addr.unwrap();
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        let c = act_of(&f, "honeypot_close");
        assert_eq!((c.ok, c.detail.as_deref()), (true, Some("killed")));
        assert_eq!(count(&f, "honeypot_close"), 1);
        assert_eq!(f.e.closed[&addr].0, f.id);

        // A box that never ran never opened its address.
        let mut f = bx_hp("box-hp-never-open");
        quarantine(&mut f);
        arm(&mut f);
        answer(&mut f, &BoxResult::failure(Stage::Verify, "no"));
        assert_eq!(
            (count(&f, "honeypot_open"), count(&f, "honeypot_close")),
            (0, 0)
        );

        // Drop mode records neither.
        let mut f = opened("box-drop-no-hp");
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        assert_eq!(
            (count(&f, "honeypot_open"), count(&f, "honeypot_close")),
            (0, 0)
        );
    }

    #[test]
    fn a_running_boxs_sessions_file_into_its_incident() {
        let mut f = bx_hp("box-hp-filing");
        let sp = f.dir.join("spool");
        std::fs::create_dir(&sp).unwrap();
        crate::spool::tests::own(&sp);
        f.e.spool = Some(sp.clone());
        migrate(&mut f);
        let addr = job(&f).addr.unwrap().to_string();
        let id = crate::spool::tests::ID;
        let s = crate::spool::tests::fake(&sp, &addr, id, &[]);
        f.e.run(EnforceJob::Reassert);
        assert!(!s.exists());
        let home = f.dir.join(&f.id).join("honeypot").join(id);
        assert!(home.join("session.json").exists());
        assert_eq!(f.e.filing.filed.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn box_addresses_and_observed_addresses_never_collide() {
        use super::super::honeypot::Observed;
        let mut f = bx_hp("box-hp-collide");
        let first = Ipv4Addr::new(127, 77, 0, 1);
        f.e.observing.insert(
            "AEG-observed".into(),
            Observed {
                addr: first,
                cgroup_id: 1,
                opened: Instant::now(),
                tcp: 2580,
                dns: 2553,
            },
        );
        migrate(&mut f);
        let boxed = job(&f).addr.unwrap();
        assert_ne!(boxed, first);
        let next = f.e.plan("AEG-new").unwrap().1;
        assert!(next != first && next != boxed, "{next}");
    }

    #[test]
    fn a_missing_aegis_hp_namespace_fails_the_build_stage() {
        let mut f = bx_hp("box-hp-no-netns");
        quarantine(&mut f);
        let addr = job(&f).addr.unwrap();
        take();
        let why = "the aegis-hp network namespace is missing (/run/netns/aegis-hp): \
                   enable aegis-honeypot-netns.service";
        let r = BoxResult {
            resumable: true,
            ms: passed(&["check"]),
            ..BoxResult::failure(Stage::Build, why)
        };
        answer(&mut f, &r);
        assert_eq!(names(&f).last().map(String::as_str), Some("!box_build"));
        assert!(f.log().contains("aegis-honeypot-netns.service"));
        at_the_floor(&f);
        assert_eq!(count(&f, "honeypot_open"), 0);
        assert!(!f.e.box_addrs().contains(&addr));
    }

    #[test]
    fn a_box_whose_kill_failed_keeps_its_address_open() {
        let mut f = bx_hp("box-hp-kill-fails");
        migrate(&mut f);
        let addr = job(&f).addr.unwrap();
        set(|w| w.fail_b_kill = true);
        let id = f.id.clone();
        let _ = run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply });
        assert_eq!(count(&f, "honeypot_close"), 0, "{:?}", names(&f));
        assert!(!f.e.closed.contains_key(&addr));
        // Once a later kill lands and the box empties, it closes, once:
        // a tick to kill it again, the next to find it empty.
        set(|w| w.fail_b_kill = false);
        f.e.run(EnforceJob::Reassert);
        f.e.run(EnforceJob::Reassert);
        let c = act_of(&f, "honeypot_close");
        assert_eq!((c.ok, c.detail.as_deref()), (true, Some("killed")));
        assert_eq!(count(&f, "honeypot_close"), 1);
        assert_eq!(f.e.closed[&addr].0, f.id);
    }

    #[test]
    fn a_box_that_empties_as_its_kill_fails_closes_its_address() {
        let mut f = bx_hp("box-hp-takedown-empties");
        migrate(&mut f);
        let addr = job(&f).addr.unwrap();
        // The last process goes, then the kill fails on the unloaded unit.
        set(|w| {
            w.fail_b_kill = true;
            w.b_gone_on_kill = true;
        });
        let id = f.id.clone();
        let j = job(&f);
        let acts = f.e.take_down(&id, &j, None, false);
        let close = acts.iter().find(|a| a.kind == "honeypot_close");
        assert_eq!(close.and_then(|a| a.detail.as_deref()), Some("killed"));
        assert_eq!(f.e.closed[&addr].0, id);
        // A kill that fails with the box still full closes nothing.
        let mut f = bx_hp("box-hp-takedown-full");
        migrate(&mut f);
        set(|w| w.fail_b_kill = true);
        let id = f.id.clone();
        let j = job(&f);
        let acts = f.e.take_down(&id, &j, None, false);
        assert!(!acts.iter().any(|a| a.kind == "honeypot_close"));
        // It empties on a later tick: closed then, once.
        f.e.finish(&id, acts, None);
        assert!(f.e.draining.contains_key(&id));
        set(|w| {
            w.fail_b_kill = false;
            w.b_pop = false;
        });
        f.e.run(EnforceJob::Reassert);
        assert!(f.e.draining.is_empty());
        let n = f.kinds().iter().filter(|k| k.0 == "honeypot_close").count();
        assert_eq!(n, 1);
        f.e.run(EnforceJob::Reassert);
        let n = f.kinds().iter().filter(|k| k.0 == "honeypot_close").count();
        assert_eq!(n, 1, "once");
    }
}
