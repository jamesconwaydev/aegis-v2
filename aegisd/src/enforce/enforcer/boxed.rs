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

use aegis_proto::boxed::{read_capped, read_result, BoxResult, Job, JobOp, Proc, Stage};
use anyhow::{anyhow, Context, Result};

use super::honeypot::{cgroup_dir, pick_addr};
use super::{act, q_unit, state, tgids, EnforceJob, Enforcer, QUARANTINE_SLICE};
use crate::config::{Config, FilesystemMode};
use crate::enforce::nft::Nft;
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
/// The detail on a cutover refused because the scope holds a process
/// the dump doesn't.
const CHANGED: &str = "tree changed during migration";
/// The detail on a cutover refused because the original's scope wasn't
/// frozen just before its kill.
const THAWED: &str = "original not frozen at cutover";
/// The detail when a pending cutover's kill waits because -k holds a
/// process that isn't the original.
const HELD_BACK: &str = "kill held back: a process in -k isn't the original";
/// The detail on a cutover whose kill hasn't landed yet.
const PENDING: &str = "kill sent, original not yet gone";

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
}

/// What the enforcer needs from main for the box: the settings, which a
/// reload replaces, and the helper.
pub struct BoxParts {
    pub settings: Arc<Mutex<Option<BoxSettings>>>,
    pub helper: Box<dyn Helper>,
    /// Shared with the pipeline: the criu each armed dump names.
    pub dumpers: crate::pipeline::Dumpers,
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

/// The scope a pending cutover moves live originals into to kill them
/// by pid and start time.
pub(super) fn k_unit(id: &str) -> String {
    format!("aegis-incident-{id}-k.scope")
}

/// The box's scope.
pub fn b_unit(id: &str) -> String {
    format!("aegis-incident-{id}-b.scope")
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
    /// A process's start time, in the probe's clock as /proc gives it.
    pub start: fn(u32) -> Option<u64>,
    /// Every tgid with a process or thread in a cgroup directory or
    /// below it; None if any of it can't be read.
    pub members: fn(&str) -> Option<Vec<u32>>,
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
            start: |t| crate::pipeline::proc_stat(t).map(|s| s.1),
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
    match matches(&stat, start) {
        Some(true) => {}
        Some(false) => return true,
        None => return false,
    }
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
pub(super) struct Armed {
    pub(super) job: Job,
    pub(super) cgroup_id: u64,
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
        let rss: u64 = all
            .iter()
            .map(|k| (self.reads.rss)(k.tgid))
            .sum::<Option<u64>>()
            .ok_or("the tree's resident size could not be read")?;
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
            .and_then(|()| write_job(&dir, &plan.job))
            .and_then(|()| self.helper.start(id).context("starting the helper"));
        if let Err(e) = r {
            return self.finish(id, vec![act("box", None, vec![], Err(e))], None);
        }
        self.migrating.insert(
            id.into(),
            Migration {
                job: plan.job,
                criu: None,
            },
        );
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
            match told {
                Ok(()) => return Ok(pid),
                Err(e) => {
                    self.dumpers_mut().remove(&pid);
                    errs.push(format!("{DUMP_ARMED}: {e}"));
                }
            }
        }
        // Every member back to plain, whichever failed.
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
        let Some(m) = self.migrating.remove(id) else {
            return eprintln!("aegisd: {id}: a box result with no migration under way; ignored");
        };
        let b = b_unit(id);
        if let Some(c) = m.criu {
            self.dumpers_mut().remove(&c);
        }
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

    fn stop_helper(&mut self, id: &str) -> Vec<ActionRecord> {
        match self.helper.stop(id) {
            Ok(()) => Vec::new(),
            Err(e) => vec![act(
                "box",
                None,
                vec![],
                Err(e.context("stopping the helper")),
            )],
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
            self.draining.insert(id.into(), Armed { job, cgroup_id });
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

    /// Kills `alive` by pid and start time, never by -q, which may hold
    /// a newcomer: they're moved into a scope of their own (systemd moves
    /// only a pid whose start time still matches), which is frozen and
    /// cut off before anything else, and then killed. A failed kill leaves
    /// them frozen there. Everyone in it is checked once more just before
    /// the kill: a stranger (a pid reused since) holds the kill back this
    /// tick, recorded once. A record to add, if any.
    fn kill_originals(&mut self, id: &str, alive: &[ProcKey]) -> Option<ActionRecord> {
        let k = k_unit(id);
        let exists = (self.cgroup_id)(&cgroup_dir(&k)).is_ok();
        let moved = if exists {
            self.sys.attach(&k, alive).map(drop)
        } else {
            self.sys.start_scope(&k, QUARANTINE_SLICE, alive, None)
        };
        if let Err(e) = moved {
            eprintln!("aegisd: {id}: moving the original into {k} to kill it: {e:#}");
        }
        let frozen =
            self.freeze(&k).ok && matches!(self.sys.is_frozen(QUARANTINE_SLICE, &k), Ok(true));
        if !frozen {
            eprintln!("aegisd: {id}: {k} isn't frozen; its kill waits for the next tick");
            return None;
        }
        if !self.k_rules.contains_key(id) {
            let a = self.add_drop(&k);
            match a.nft_handle {
                Some(h) if a.ok => {
                    self.k_rules.insert(id.into(), h);
                }
                _ => {
                    eprintln!(
                        "aegisd: {id}: {k}'s drop rule: {}",
                        a.error.unwrap_or_default()
                    );
                    return None;
                }
            }
        }
        let ours: std::collections::HashMap<u32, u64> =
            alive.iter().map(|p| (p.tgid, p.start_time_ns)).collect();
        let strangers: Vec<String> = match (self.reads.members)(&cgroup_dir(&k)) {
            None => vec!["unreadable".into()],
            Some(m) => m
                .into_iter()
                .filter(|t| ours.get(t).is_none_or(|s| (self.reads.gone)(*t, *s)))
                .map(|t| t.to_string())
                .collect(),
        };
        if !strangers.is_empty() {
            let why = format!("{k} holds {}, not the original", strangers.join(", "));
            eprintln!("aegisd: {id}: kill held back: {why}");
            let said = self
                .actions(id)
                .iter()
                .any(|a| a.detail.as_deref() == Some(HELD_BACK));
            if said {
                return None;
            }
            let mut a = act("box_cutover", Some(&k), vec![], Err(anyhow!("{why}")));
            a.detail = Some(HELD_BACK.into());
            return Some(a);
        }
        if let Err(e) = self.sys.kill(&k) {
            eprintln!("aegisd: {id}: killing {k}: {e:#}");
        }
        None
    }

    /// Once no original is left: the -k scope stopped and its drop rule
    /// removed, by the handle it was added with, only if nft still shows
    /// that handle for it.
    fn clear_k(&mut self, id: &str) {
        let k = k_unit(id);
        if let Some(h) = self.k_rules.remove(id) {
            let cg = Nft::scope_cgroup(QUARANTINE_SLICE, &k);
            if let Ok(Some(l)) = self.nft.list() {
                if Nft::handles(&l, &cg).contains(&h) || Nft::unresolved(&l).contains(&h) {
                    let chain = Nft::chain_of(&l, h).to_string();
                    if let Err(e) = self.nft.remove(&chain, h) {
                        eprintln!("aegisd: {id}: removing {k}'s drop rule: {e:#}");
                    }
                }
            }
        }
        if (self.cgroup_id)(&cgroup_dir(&k)).is_ok() {
            if let Err(e) = self.sys.stop_unit(&k) {
                eprintln!("aegisd: {id}: stopping {k}: {e:#}");
            }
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
        let armed = Armed {
            job,
            cgroup_id: r.cgroup_id,
        };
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
        self.sys
            .set_cpu_quota(&b, self.limits.cpu_quota_percent)
            .context("setting the box's CPU quota")
    }

    /// The rest of step 11 once the original's scope is empty, and step
    /// 12: its drop rule and holds go, its images unless kept, and the
    /// copies are let run.
    fn cut_over(&mut self, id: &str, armed: Armed, mut acts: Vec<ActionRecord>) {
        let (q, b) = (q_unit(id), b_unit(id));
        self.clear_k(id);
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
        acts.push(act(
            "box_open",
            Some(&b),
            vec![],
            self.sys.cont(&b).map(|()| None),
        ));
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
            } else if let Some(a) = self.kill_originals(&id, &alive) {
                self.finish(&id, vec![a], None);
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
                if let Some(a) = self.kill_originals(&id, &alive) {
                    self.finish(&id, vec![a], None);
                }
            }
            if !empty {
                continue;
            }
            let Some(a) = self.killing.remove(&id) else {
                continue;
            };
            self.clear_k(&id);
            let mut k = act("kill", Some(&q), vec![], Ok(None));
            k.detail = Some("both scopes empty, every original dead".into());
            let mut acts = vec![k];
            acts.extend(self.take_down(&id, &a.job, Some(a.cgroup_id), a.job.keep_images));
            self.finish(&id, acts, None);
        }
    }

    /// Why a release must be refused for the box's sake, if it must.
    pub(super) fn box_refusal(&self, id: &str, prior: &[ActionRecord]) -> Option<String> {
        if self.migrating.contains_key(id) {
            return Some(format!(
                "{id} is being moved into a box; try again once that has ended"
            ));
        }
        let kill_sent = self.pending.contains_key(id)
            || self.killing.contains_key(id)
            || prior
                .iter()
                .any(|a| a.kind == "box_cutover" && (a.ok || a.detail.as_deref() == Some(PENDING)));
        if kill_sent {
            let q = q_unit(id);
            let left = if matches!(self.sys.is_populated(QUARANTINE_SLICE, &q), Ok(true)) {
                (self.reads.members)(&cgroup_dir(&q)).unwrap_or_default()
            } else {
                Vec::new()
            };
            if left.is_empty() {
                return Some(format!(
                    "{id}: its original was sent its kill at cutover, so there is nothing on \
                     the host to release; kill it instead"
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
            .any(|a| a.kind.starts_with("box_") && a.detail.as_deref() == Some(NOT_RESUMABLE));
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
        if !matches!(self.sys.is_populated(QUARANTINE_SLICE, &b), Ok(false)) {
            let r = self.sys.kill(&b);
            let mut k = act("box_close", Some(&b), vec![], r.map(|()| None));
            k.detail = Some("killed".into());
            acts.push(k);
        }
        let done = self.wait_empty(&q) && self.wait_empty(&b) && self.wait_dead(&a.job);
        if done {
            self.clear_k(id);
            acts.extend(self.take_down(id, &a.job, Some(a.cgroup_id), a.job.keep_images));
        } else {
            self.killing.insert(id.into(), a);
        }
        Some((acts, done))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;

    use aegis_proto::boxed::{BoxResult, JobOp, Stage};
    use anyhow::bail;

    use super::super::tests::{alive, fx, hp, k, ok, rules, run_reply, summary, take, Fx, CALLS};
    use super::super::{q_unit, Reply};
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
            if self.fail {
                bail!("systemctl start: exit Some(5): Unit aegis-box@{id}.service not found.")
            }
            W.with(|w| w.borrow_mut().helper_started = true);
            Ok(())
        }
        fn stop(&mut self, id: &str) -> Result<()> {
            CALLS.with(|c| {
                c.borrow_mut()
                    .push(["helper", "stop", id].map(String::from).into())
            });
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
        /// Moved into the -k scope.
        in_k: Vec<u32>,
        k_present: bool,
        k_frozen: bool,
        /// Processes in -k that are no original (a reused pid).
        k_stranger: Vec<u32>,
        /// criu's start time reads differently each time.
        start_moves: bool,
        reads_of_start: u64,
        /// Per process, MiB.
        rss: u64,
        avail: u64,
    }
    impl Default for World {
        fn default() -> Self {
            Self {
                id: String::new(),
                q_pop: true,
                q_frozen: true,
                b_pop: false,
                helper_started: false,
                kill: Kill::Lands,
                fail_quota: false,
                fail_cont: false,
                init_alive: true,
                init_in_box: true,
                extra: Vec::new(),
                boxed: Vec::new(),
                criu_elsewhere: false,
                b_kill_slow: false,
                lookalike: Vec::new(),
                start_moves: false,
                orig_alive: vec![10, 11],
                in_k: Vec::new(),
                k_present: false,
                k_frozen: false,
                k_stranger: Vec::new(),
                leavers: Vec::new(),
                q_lingers: false,
                boxed_sub: Vec::new(),
                reads_of_start: 0,
                rss: 50,
                avail: 4096,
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
            gone: |t, _| match t {
                10 | 11 => !w().orig_alive.contains(&t),
                _ => false,
            },
            // Once -q is empty systemd removes its cgroup: nothing to read.
            members: |d| {
                if d.ends_with("-k.scope") {
                    let w = w();
                    let live = w.in_k.iter().filter(|t| w.orig_alive.contains(t));
                    return w
                        .k_present
                        .then(|| live.chain(&w.k_stranger).copied().collect());
                }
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
        }
    }

    /// systemctl, nft and busctl as `ok` has them, with the two scopes
    /// kept in `W`. It refuses, by panicking, what must never happen in
    /// any test: the copy let run while a dumped original is
    /// alive, and the original thawed once the helper started.
    fn world(prog: &str, a: &[String]) -> Result<String> {
        let w = w();
        if prog.ends_with("busctl") {
            let kk = k_unit(&w.id);
            let pids = |from: usize| -> Vec<u32> {
                a[from + 1..]
                    .iter()
                    .filter_map(|x| x.parse().ok())
                    .collect()
            };
            if a.iter().any(|x| x == "StartTransientUnit") && a.contains(&kk) {
                if w.k_present {
                    bail!("busctl: Unit {kk} already exists.");
                }
                let at = a.iter().position(|x| x == "au").unwrap();
                let n: usize = a[at + 1].parse().unwrap();
                let moved: Vec<u32> = a[at + 2..at + 2 + n]
                    .iter()
                    .map(|x| x.parse().unwrap())
                    .collect();
                set(|w| {
                    w.k_present = true;
                    // A new scope starts thawed.
                    w.k_frozen = false;
                    w.in_k = moved;
                });
            } else if a.iter().any(|x| x == "AttachProcessesToUnit") && a.contains(&kk) {
                let at = a.iter().position(|x| x == "ssau").unwrap() + 3;
                let moved = pids(at);
                set(|w| w.in_k.extend(moved));
            }
        }
        let (q, b) = (q_unit(&w.id), b_unit(&w.id));
        let a2: Vec<&str> = a.iter().map(String::as_str).collect();
        match a2[..] {
            ["kill", "--signal=SIGCONT", u] | ["thaw", u] if u == b => {
                assert!(
                    w.orig_alive.is_empty(),
                    "never both: {b} let run while an original of {q} lives"
                )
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
            ["kill", "--signal=SIGKILL", u] if u == k_unit(&w.id) => {
                assert!(w.k_frozen, "an original in {u} was killed unfrozen");
                match w.kill {
                    Kill::Lands => set(|w| {
                        let k = w.in_k.clone();
                        w.orig_alive.retain(|p| !k.contains(p));
                    }),
                    Kill::Slow => {}
                    Kill::Errs => bail!("systemctl kill: exit Some(1): Access denied"),
                }
            }
            ["freeze", u] if u == k_unit(&w.id) => set(|w| w.k_frozen = true),
            ["stop", u] if u == k_unit(&w.id) => set(|w| {
                w.k_present = false;
                w.in_k.clear();
            }),
            ["kill", "--signal=SIGKILL", u] if u == b && !w.b_kill_slow => set(|w| w.b_pop = false),
            ["kill", "--signal=SIGCONT", u] if u == b && w.fail_cont => {
                bail!("systemctl kill: exit Some(1): Access denied")
            }
            ["set-property", "--runtime", u, ..] if u == b && w.fail_quota => {
                bail!("systemctl set-property: exit Some(1): Access denied")
            }
            ["freeze", u] if u == q => set(|w| w.q_frozen = true),
            _ => {}
        }
        r
    }

    /// Each scope's `cgroup.events`; a scope with nothing in it is gone.
    fn events(path: &str) -> Result<String> {
        let w = w();
        let (pop, frozen) = if path.contains("-b.scope") {
            (w.b_pop, false)
        } else {
            (w.q_pop, w.q_pop && w.q_frozen)
        };
        if path.contains("-k.scope") {
            let live = w.in_k.iter().any(|t| w.orig_alive.contains(t)) || !w.k_stranger.is_empty();
            if !w.k_present {
                return Err(std::io::Error::from(std::io::ErrorKind::NotFound).into());
            }
            return Ok(format!(
                "populated {}\nfrozen {}\n",
                u8::from(live),
                u8::from(w.k_frozen)
            ));
        }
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
                ..World::default()
            }
        });
        f.e.sys = Systemd::with(world, alive).with_events(events);
        f.e.boxing = Arc::new(Mutex::new(Some(settings())));
        f.e.marks = Some(f.dir.join("observing"));
        // Only a box's own scope has the box's cgroup id.
        f.e.cgroup_id = |d| {
            if d.ends_with("-k.scope") && !w().k_present {
                return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
            }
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
            start: |_| panic!("stat read"),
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
        let other = Armed {
            job: job_for("AEG-other"),
            cgroup_id: 98,
        };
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
        let kill = format!("systemctl kill {}", k_unit(&f.id));
        assert_eq!(c.iter().filter(|c| **c == kill).count(), 3, "{c:?}");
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
        let id = f.id.clone();
        run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply }).unwrap();
        take();
        answer(&mut f, &ok_result());
        let c = calls(&take());
        assert!(c.contains(&format!("systemctl kill {b}")), "{c:?}");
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
    fn release_waits_for_a_migration_to_end() {
        let mut f = bx("box-release-mid");
        quarantine(&mut f);
        take();
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply: Option<Reply>| EnforceJob::Release {
            id,
            reply,
        });
        assert!(r.unwrap_err().contains("being moved into a box"));
        assert!(take().is_empty());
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
        assert!(
            c.contains(&format!("systemctl kill {}", k_unit(&f.id))),
            "{c:?}"
        );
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
        assert!(c.iter().any(|c| c.starts_with("busctl call")), "{c:?}");
        assert!(
            c.contains(&format!("systemctl kill {}", k_unit(&f.id))),
            "{c:?}"
        );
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
        // Nothing but, at most, the kill held back once.
        let more: Vec<String> = names(&f)[n..].to_vec();
        assert!(more.iter().all(|m| m == "!box_cutover"), "{more:?}");
        assert!(more.len() <= 1);
        assert_ne!(act_of(&f, "box_cutover").detail.as_deref(), Some(CHANGED));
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
    fn the_k_scope_is_frozen_and_cut_off_before_its_kill_and_stays_so_if_it_fails() {
        let mut f = bx("box-k-frozen");
        let kk = k_unit(&f.id);
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        take();
        f.e.run(EnforceJob::Reassert);
        let c = take();
        let at = |p: &dyn Fn(&Vec<String>) -> bool| c.iter().position(p).unwrap();
        let start = at(&|a| a.iter().any(|x| x == "StartTransientUnit") && a.contains(&kk));
        let freeze = at(&|a| a.len() > 2 && a[1] == "freeze" && a[2] == kk);
        let rule = at(&|a| a[0].ends_with("nft") && a.iter().any(|x| x.ends_with(&kk)));
        let kill = at(&|a| a.len() > 3 && a[1] == "kill" && a[3] == kk);
        assert!(start < freeze && freeze < rule && rule < kill, "{c:?}");
        // The next tick finds -k there and moves into it; its kill fails.
        set(|w| w.kill = Kill::Errs);
        f.e.run(EnforceJob::Reassert);
        let c = take();
        assert!(
            c.iter()
                .any(|a| a.iter().any(|x| x == "AttachProcessesToUnit") && a.contains(&kk)),
            "{c:?}"
        );
        let w = w();
        assert!(w.k_frozen && !w.orig_alive.is_empty());
        let cg = format!("aegis.slice/aegis-quarantine.slice/{kk}");
        assert!(rules().unwrap().iter().any(|r| r.1 == cg), "-k is cut off");
        assert!(f.e.pending.contains_key(&f.id));
    }

    #[test]
    fn a_stranger_in_k_is_never_killed() {
        let mut f = bx("box-k-stranger");
        let kk = k_unit(&f.id);
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        f.e.run(EnforceJob::Reassert);
        set(|w| w.k_stranger = vec![777]);
        take();
        f.e.run(EnforceJob::Reassert);
        f.e.run(EnforceJob::Reassert);
        let c = calls(&take());
        assert!(!c.contains(&format!("systemctl kill {kk}")), "{c:?}");
        let held: Vec<_> = f
            .incident()
            .actions
            .into_iter()
            .filter(|a| a.detail.as_deref().is_some_and(|d| d.contains("held back")))
            .collect();
        assert_eq!(held.len(), 1, "recorded once");
        set(|w| w.k_stranger.clear());
        f.e.run(EnforceJob::Reassert);
        assert!(calls(&take()).contains(&format!("systemctl kill {kk}")));
    }

    #[test]
    fn killed_counts_only_once_every_original_is_dead_and_k_is_cleaned_up() {
        let mut f = bx("box-kill-leaver");
        let kk = k_unit(&f.id);
        set(|w| {
            w.kill = Kill::Slow;
            w.leavers = vec![11];
        });
        migrate(&mut f);
        set(|w| w.kill = Kill::Lands);
        let id = f.id.clone();
        let r = run_reply(&mut f.e, |reply| EnforceJob::Kill { id, reply });
        assert!(r.is_err(), "11 still lives");
        assert_ne!(summary(&f).as_deref(), Some("killed"));
        take();
        f.e.run(EnforceJob::Reassert);
        f.e.run(EnforceJob::Reassert);
        assert!(w().orig_alive.is_empty());
        assert_eq!(summary(&f).as_deref(), Some("killed"));
        let c = calls(&take());
        assert!(c.contains(&format!("systemctl stop {kk}")), "{c:?}");
        let cg = format!("aegis.slice/aegis-quarantine.slice/{kk}");
        assert!(
            !rules().unwrap().iter().any(|r| r.1 == cg),
            "-k's rule gone"
        );
    }

    #[test]
    fn the_k_scope_goes_once_the_box_opens() {
        let mut f = bx("box-k-cleanup");
        let kk = k_unit(&f.id);
        set(|w| w.kill = Kill::Slow);
        migrate(&mut f);
        set(|w| w.kill = Kill::Lands);
        f.e.run(EnforceJob::Reassert);
        take();
        f.e.run(EnforceJob::Reassert);
        assert_eq!(summary(&f).as_deref(), Some("boxed"));
        let c = calls(&take());
        assert!(c.contains(&format!("systemctl stop {kk}")), "{c:?}");
        let cg = format!("aegis.slice/aegis-quarantine.slice/{kk}");
        assert!(!rules().unwrap().iter().any(|r| r.1 == cg));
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
}
