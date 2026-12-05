// SPDX-License-Identifier: MIT OR Apache-2.0
//! One probe event at a time: process table, scoring, incidents and
//! telemetry.
//!
//! The loop owns this and drives it synchronously. Two things it must
//! not do inline leave through a side door:
//!
//! - **Verification** (rpm + SHA-256) runs on the caller's blocking
//!   pool. `handle` queues jobs in `to_verify`; the verdict comes back
//!   through `verified`.
//! - **Incident writes** (fsync) go to a writer thread over a bounded
//!   channel. Telemetry stays here, so a slow disk never holds up a
//!   record.
//! - **Enforcement** (enforce mode) is queued in `to_enforce` for the
//!   caller to hand to the enforcer thread.
//!
//! Only executables an allowlist entry or a pin names are verified: for
//! any other a verdict changes nothing, so it stays Unverified at no
//! cost.
//!
//! Scoring a process waits for its verification. A fresh exec is
//! Unverified for the moment it takes the verdict to return, and an
//! allowlisted binary (runc's memfd self-clone, systemd's unit memfds,
//! gdb attaching) would score in that gap. So a signal whose verdict is
//! still in flight is deferred and scored when the verdict lands, or
//! after `DEFER_DEADLINE` as Unverified.
//!
//! Inside an open incident, a decision is recorded and sent to
//! telemetry only when it says something new: the tier rose, a process
//! showed a signal kind it hadn't before, or a minute has passed since
//! the incident last spoke. The rest are counted in `incident_suppressed`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_common::{Event, EventKind, EXEC_MEMFD, PATH_TRUNCATED};

use crate::config::{Config, FilesystemMode, Mode};
use crate::enforce::enforcer::{target_set, EnforceJob};
use crate::incident::{new_incident_id, verdict, IncidentStore};
use crate::proctable::{env_taint, ProcInfo, ProcKey, ProcTable, UNREADABLE};
use crate::scoring::{
    signals_for, DaemonClassifier, Decision, ScanDetector, Scorer, Signal, SignalKind, Tier, KINDS,
};
use crate::telemetry::{now_ns, Sinks, TelemetryRecord};
use crate::verify::{Verification, RPM_TIMEOUT};

/// What a verdict is about: the exe path, which names the file for rpm
/// and the pins, and the (dev, ino) the process actually ran. Two
/// processes showing the same path can run different files (one in a
/// chroot, say), so they never share a verdict. These are also the jobs
/// in `to_verify`.
pub type ExeKey = (PathBuf, (u64, u64));

/// A decision and the tree to record it against, sent to the writer.
/// The id is the one the loop assigned when it opened the incident; the
/// flag says the process runs in that incident's box.
pub type RecordJob = (Decision, Vec<ProcInfo>, Mode, String, bool);

/// How long a signal waits for its verdict before it scores Unverified.
/// A verification is at worst two rpm calls at their timeout plus a
/// hash, so this leaves room for the hash on top.
const DEFER_DEADLINE: Duration = Duration::from_secs(6);
const _: () = assert!(DEFER_DEADLINE.as_secs() > 2 * RPM_TIMEOUT.as_secs());
/// Per process, pending deferred signals; past this they score at once.
const MAX_DEFERRED_PER_PROC: usize = 64;
/// Deferred signals across every process; past this they score at once.
const MAX_DEFERRED: usize = 8192;
/// How long an environment answer may take before it counts as
/// unreadable: the kernel's ExecEnv (lost if the ring buffer was full),
/// or a /proc read, which a process can make block for good.
const ENV_DEADLINE: Duration = Duration::from_secs(1);
/// Environment answers awaited; past this a process is tainted at once.
const MAX_ENV_READS: usize = 256;
/// Inside an incident, the longest it stays quiet while decisions keep
/// coming that add nothing new.
const HEARTBEAT_NS: u64 = 60 * 1_000_000_000;
/// Executables being verified at once; past this an exec stays Unverified.
const MAX_PENDING: usize = 1024;
/// Processes waiting on one path's verdict (forks pile up here).
const MAX_WAITERS: usize = 1024;

/// Where incidents are recorded. The daemon sends jobs to a writer
/// thread; tests record inline.
pub struct Incidents {
    pub store: Arc<IncidentStore>,
    pub tx: Option<SyncSender<RecordJob>>,
    /// `record` calls that failed, shared with the writer thread.
    pub errors: Arc<AtomicU64>,
}

impl Incidents {
    #[cfg(test)]
    pub fn inline(store: IncidentStore) -> Self {
        Self {
            store: Arc::new(store),
            tx: None,
            errors: Arc::new(AtomicU64::new(0)),
        }
    }
}

/// A signal held back until what its trust depends on is known: the
/// gate process's verdict, and the environment of the processes whose
/// allowlist entries it could earn.
struct Deferred {
    /// True when the verdict belongs to the parent (a TmpExec is judged
    /// by its parent), false when it belongs to the subject itself.
    gate_is_parent: bool,
    subject: ProcInfo,
    ancestors: Vec<ProcInfo>,
    signal: Signal,
    target: Option<PathBuf>,
    /// For an exec, the process as the new image: what it is recorded as
    /// in an incident, while `subject` stays the image that did the exec.
    image: Option<ProcInfo>,
    ts_ns: u64,
    deadline: Instant,
    waits_exe: Option<ExeKey>,
    waits_env: Vec<ProcKey>,
}

/// An awaited environment answer, and for a /proc read the job the
/// caller runs off the loop: the process, the image (dev, ino) the
/// answer must be about, and the request's sequence number. A re-exec
/// of the same file keeps the key and the image, so only the number
/// tells a superseded answer from the current.
pub type EnvJob = (ProcKey, (u64, u64), u64);

#[cfg(test)]
type EnvBytes = Vec<u8>;

/// Reads an environment: tgid, start time, the image it must still be.
pub type EnvReader = fn(u32, u64, (u64, u64)) -> Option<Vec<u8>>;

/// What an open incident has already said, so a repeat isn't said again.
#[derive(Default)]
struct Spoken {
    tier: Option<Tier>,
    /// Per member, the signal kinds already recorded, one bit per kind.
    seen: HashMap<ProcKey, u8>,
    last_ns: Option<u64>,
}

fn bit(k: SignalKind) -> u8 {
    1 << k as u8
}

/// How long after a throttle or quarantine is asked for a forked child
/// still gets a job of its own. A job can wait up to `INCIDENT_WAIT` for
/// its record, then behind others in the queue; aegisd already gives a
/// release or kill 30 s to come back. By then the tree has been moved
/// and walked, and a child forked inside the scope is born there.
const FORK_WINDOW: Duration = Duration::from_secs(30);

struct Enforced {
    tier: Tier,
    /// Live processes the jobs covered.
    covered: HashSet<ProcKey>,
    /// When the tier was asked for.
    at: Instant,
    /// An admin asked for a release or kill.
    ended: bool,
}

/// tgid to start time (ns, as `proc_stat` gives it) of each criu a live
/// migration has armed a dump for.
pub type Dumpers = Arc<std::sync::Mutex<HashMap<u32, u64>>>;

/// The migrations under way, by incident id, with the kernel cgroup ids
/// of their helper unit and box scope as the enforcer learns them.
pub type Migrations = Arc<std::sync::Mutex<HashMap<String, BoxCgroups>>>;

/// Each box the enforcer arms: its `-b` scope's kernel cgroup id and
/// its incident. Whatever runs in that cgroup belongs to the incident,
/// whoever its parents: the copies' parent, the restore's criu, exits.
pub type Joined = Arc<std::sync::Mutex<Vec<(u64, String)>>>;

/// A migration's kernel cgroup ids, None until read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BoxCgroups {
    pub helper: Option<u64>,
    pub b: Option<u64>,
    /// The tree's dump is armed: criu's parasite runs in its members.
    pub dumping: bool,
}

/// The criu the box helper runs.
const CRIU: &str = "/usr/sbin/criu";
/// The box helper.
const HELPER_EXE: &str = "/usr/libexec/aegis-v2/aegis-box";

/// The executables worth verifying: those the allowlist names, and criu,
/// whose verdict decides whether a migration's criu goes unscored.
pub fn verify_paths(cfg: &Config) -> BTreeSet<PathBuf> {
    let mut v = cfg.allowlist.verify_paths();
    // Only with the box on: with filesystem = "refuse" no new path is read.
    if cfg.quarantine.filesystem == FilesystemMode::Overlay {
        v.insert(CRIU.into());
    }
    v
}

pub struct Pipeline {
    pub table: ProcTable,
    scorer: Scorer,
    scan: ScanDetector,
    daemons: Box<dyn DaemonClassifier>,
    incidents: Incidents,
    /// Shared with the enforcer, which reports its failures here too.
    pub sinks: Arc<Sinks>,
    mode: Mode,
    /// `mode` for the enforcer thread, so a job queued before a reload
    /// to audit is dropped rather than run.
    pub enforcing: Arc<std::sync::atomic::AtomicBool>,
    /// The criu processes dumping a tree for a migration under way, by
    /// tgid, with their start time from /proc: the enforcer adds one when
    /// it arms a dump and removes it when the helper answers. Nothing
    /// they do is scored.
    pub dumpers: Dumpers,
    /// The migrations under way, which the enforcer keeps in step with
    /// its own. A verified criu exec'd in the helper's unit or the box's
    /// scope of one of these is the helper's: nothing it does is scored.
    pub migrations: Migrations,
    /// The kernel cgroup id of incident `id`'s helper unit, for a
    /// migration whose helper id the enforcer hasn't read yet.
    pub helper_cgroup: fn(&str) -> Option<u64>,
    /// Verifications in flight, by what is being verified: who is
    /// waiting, and the exe each had when it asked.
    pending: HashMap<ExeKey, Vec<(ProcKey, PathBuf)>>,
    /// Signals waiting, by id, and the ids waiting on each verdict and
    /// on each process's environment. An index may hold ids already gone.
    deferred: HashMap<u64, Deferred>,
    next_id: u64,
    by_exe: HashMap<ExeKey, Vec<u64>>,
    by_env: HashMap<ProcKey, Vec<u64>>,
    /// Signals in `deferred`, per subject process.
    held: HashMap<ProcKey, usize>,
    /// Environment answers awaited: the image each is about, when it
    /// stops waiting and counts as unreadable, and whether the answer is
    /// a /proc read (else the kernel's ExecEnv).
    env_reads: HashMap<ProcKey, (EnvJob, Instant, bool)>,
    env_seq: u64,
    /// Environment reads for the caller to run.
    pub to_read_env: Vec<EnvJob>,
    /// Tests: answer every environment read at once, as an instant
    /// worker would.
    #[cfg(test)]
    env_auto: Option<fn(ProcKey) -> Option<EnvBytes>>,
    /// The executables worth verifying: `verify_paths`.
    verify_paths: BTreeSet<PathBuf>,
    /// Per incident id, what it has recorded so far.
    // One entry per incident for the daemon's life, like the
    // store's own map; evict both together if that ever matters.
    spoken: HashMap<String, Spoken>,
    /// Per incident id, what enforcement was last asked for: each kind
    /// is sent once, and after that only a newcomer gets a job of its
    /// own.
    // Kept for the daemon's life, like `spoken`; the covered sets lose
    // each process as it exits.
    enforced: HashMap<String, Enforced>,
    /// Enforcement for the caller to queue (enforce mode only).
    pub to_enforce: Vec<EnforceJob>,
    /// Incident membership on the loop, by a local group number: the
    /// same grouping rule the store applies, kept here so the incident
    /// score can be computed without waiting on the writer thread.
    groups: HashMap<ProcKey, String>,
    /// Shared with the enforcer: boxes it armed, not yet in `boxes`.
    pub joined: Joined,
    /// Each armed box's cgroup id, with its incident.
    boxes: HashMap<u64, String>,
    /// Exited processes whose deferred signals are still waiting. Their
    /// scorer and group state is kept until those are scored.
    exited: Vec<ProcKey>,
    writer_gone_logged: bool,
    /// Verifications for the caller to run. Each key is queued once while
    /// in flight.
    pub to_verify: Vec<ExeKey>,
    pub events_total: u64,
    pub incident_dropped: u64,
    pub verify_skipped: u64,
    pub deferred_overflow: u64,
    /// Signals not scored as a migration's own criu's.
    pub criu_unscored: u64,
    /// Incident decisions not recorded, as they added nothing new.
    pub incident_suppressed: u64,
    debug: bool,
}

impl Pipeline {
    pub fn new(
        cfg: &Config,
        incidents: Incidents,
        sinks: Sinks,
        daemons: Box<dyn DaemonClassifier>,
        debug: bool,
    ) -> Self {
        let groups = incidents.store.memberships().into_iter().collect();
        Self {
            table: ProcTable::new(),
            scorer: Scorer::new(cfg),
            scan: ScanDetector::new(cfg.scoring.scan.clone()),
            daemons,
            incidents,
            sinks: Arc::new(sinks),
            mode: cfg.general.mode,
            enforcing: Arc::new((cfg.general.mode == Mode::Enforce).into()),
            dumpers: Dumpers::default(),
            migrations: Migrations::default(),
            helper_cgroup: crate::enforce::enforcer::helper_cgroup_id,
            pending: HashMap::new(),
            deferred: HashMap::new(),
            next_id: 0,
            by_exe: HashMap::new(),
            by_env: HashMap::new(),
            held: HashMap::new(),
            env_reads: HashMap::new(),
            env_seq: 0,
            to_read_env: Vec::new(),
            #[cfg(test)]
            env_auto: None,
            verify_paths: verify_paths(cfg),
            spoken: HashMap::new(),
            enforced: HashMap::new(),
            to_enforce: Vec::new(),
            // Seeded once from what the store loaded, so an incident opened
            // before a restart keeps its members. After this the store is
            // never asked: its lock must stay off the event loop's path.
            groups,
            joined: Joined::default(),
            boxes: HashMap::new(),
            exited: Vec::new(),
            writer_gone_logged: false,
            to_verify: Vec::new(),
            events_total: 0,
            incident_dropped: 0,
            verify_skipped: 0,
            deferred_overflow: 0,
            criu_unscored: 0,
            incident_suppressed: 0,
            debug,
        }
    }

    pub fn store(&self) -> &Arc<IncidentStore> {
        &self.incidents.store
    }

    pub fn incident_errors(&self) -> u64 {
        self.incidents.errors.load(Ordering::Relaxed)
    }

    /// Takes a reloaded config. Scores and scan windows carry over.
    pub fn set_config(&mut self, cfg: &Config) {
        self.scorer.set_config(cfg);
        self.scan.set_config(cfg.scoring.scan.clone());
        self.mode = cfg.general.mode;
        self.enforcing
            .store(self.mode == Mode::Enforce, Ordering::Relaxed);
        self.verify_paths = verify_paths(cfg);
    }

    /// Pins may have changed on reload, so a `Pinned` verdict no longer
    /// means what it did. Re-verify every process that held one.
    pub fn reverify_pinned(&mut self) {
        for key in self.table.pinned_keys() {
            self.table.set_verification(&key, Verification::Unverified);
            self.request_verification(key);
        }
    }

    pub fn handle(&mut self, ev: &Event) {
        self.events_total += 1;
        let key = ProcKey {
            tgid: ev.tgid,
            start_time_ns: ev.start_time_ns,
        };
        let kind = EventKind::try_from(ev.kind).ok();
        if kind != Some(EventKind::Exit) && self.table.ensure(ev) && kind != Some(EventKind::Exec) {
            // Found late, with its exe read from /proc: verify that. It
            // predates us, so no ExecEnv will come: read /proc for that
            // too. Unless this is the ExecEnv, which `apply` takes below.
            self.request_verification(key);
            if kind != Some(EventKind::ExecEnv) {
                self.request_env(key, true);
            }
        }
        let mut sigs = signals_for(ev, &self.table, &*self.daemons);
        if kind == Some(EventKind::Connect) {
            sigs.extend(self.scan.on_connect(ev));
        }
        // For an exec, the target is the new image; the subject stays the
        // pre-exec binary (allowlists judge what did the exec).
        let target = (kind == Some(EventKind::Exec)).then(|| exec_path(ev));
        let image = match kind {
            Some(EventKind::Exec) if !sigs.is_empty() => self.table.get(&key).map(|p| {
                let mut p = p.clone();
                p.apply_exec(ev);
                p
            }),
            _ => None,
        };
        for sig in sigs {
            self.consider(key, sig, target.clone(), image.clone(), ev.ts_ns);
        }
        match kind {
            Some(EventKind::Exit) => self.forget(&key),
            Some(EventKind::Fork) => {
                let child = ProcKey {
                    tgid: ev.child_tgid,
                    start_time_ns: ev.child_start_time_ns,
                };
                self.scorer.on_fork(&key, &child, ev.ts_ns);
                self.enforce_fork(key, child);
                // A child forked while its parent's exe is being verified
                // shares the image, so it waits on the same verdict.
                for w in self.pending.values_mut() {
                    if w.len() >= MAX_WAITERS {
                        continue;
                    }
                    if let Some(exe) = w.iter().find(|(k, _)| *k == key).map(|(_, e)| e.clone()) {
                        w.push((child, exe));
                    }
                }
            }
            _ => {}
        }
        self.table.apply(ev);
        match kind {
            Some(EventKind::Exec) => {
                // A memfd has no path to open, and a truncated path is not
                // the file.
                if ev.flags & (EXEC_MEMFD | PATH_TRUNCATED) == 0 {
                    self.request_verification(key);
                }
                // The kernel's verdict follows in this exec's ExecEnv.
                self.request_env(key, false);
            }
            // `apply` has put the kernel's verdict on the table.
            Some(EventKind::ExecEnv) if self.env_reads.contains_key(&key) => {
                let taint = self.table.get(&key).and_then(|p| p.env_taint);
                self.env_resolve(&key, taint);
            }
            // The child has its parent's environment, but if that is still
            // awaited, the child needs its own answer, from the same place.
            Some(EventKind::Fork) if self.env_reads.contains_key(&key) => {
                let from_proc = self.env_reads[&key].2;
                self.request_env(
                    ProcKey {
                        tgid: ev.child_tgid,
                        start_time_ns: ev.child_start_time_ns,
                    },
                    from_proc,
                );
            }
            _ => {}
        }
    }

    /// Waits for this process's environment, if anything it could be
    /// trusted for depends on it: an allowlisted or pinned exe, or an
    /// excluded SELinux domain. Until the answer lands it is tainted.
    ///
    /// The answer is the kernel's ExecEnv for an exec we saw, or with
    /// `from_proc` a /proc read queued in `to_read_env`, for a process
    /// that started before us.
    fn request_env(&mut self, key: ProcKey, from_proc: bool) {
        let Some(p) = self.table.get(&key) else {
            return;
        };
        let wants = p
            .exe
            .as_ref()
            .is_some_and(|e| self.verify_paths.contains(e))
            || self.scorer.selinux_excluded(p);
        if !wants {
            return;
        }
        let Some(image) = p.exe_id else {
            self.table.set_env(&key, Some(UNREADABLE), false);
            return;
        };
        // An older read for this process was about an image it no longer
        // runs; whatever waited on it can't be told now.
        if self.env_reads.contains_key(&key) {
            self.env_resolve(&key, Some(UNREADABLE));
        }
        if self.env_reads.len() >= MAX_ENV_READS {
            self.table.set_env(&key, Some(UNREADABLE), false);
            return;
        }
        self.table.set_env(&key, None, true);
        let job = (key, image, self.env_seq);
        self.env_seq += 1;
        self.env_reads
            .insert(key, (job, Instant::now() + ENV_DEADLINE, from_proc));
        #[cfg(test)]
        if let Some(f) = self.env_auto {
            self.env_read(job, f(key));
            return;
        }
        if from_proc {
            self.to_read_env.push(job);
        }
    }

    /// The answer to a job queued in `to_read_env`: the environment, or
    /// None if it couldn't be read. Ignored if that read was superseded
    /// or timed out. Also how a wait past its deadline is given up.
    pub fn env_read(&mut self, job: EnvJob, env: Option<Vec<u8>>) {
        let (key, image, _) = job;
        if self.env_reads.get(&key).map(|r| r.0) != Some(job) {
            return;
        }
        let taint = env_taint(env.as_deref());
        if self
            .table
            .get(&key)
            .is_some_and(|p| p.exe_id == Some(image))
        {
            self.table.set_env(&key, taint, false);
        }
        self.env_resolve(&key, taint);
    }

    /// `key`'s environment is settled as `taint`: put it on every
    /// signal waiting for it, and score those with nothing left to wait on.
    fn env_resolve(&mut self, key: &ProcKey, taint: Option<&'static str>) {
        self.env_reads.remove(key);
        for id in self.by_env.remove(key).unwrap_or_default() {
            let Some(d) = self.deferred.get_mut(&id) else {
                continue;
            };
            for p in std::iter::once(&mut d.subject).chain(d.ancestors.first_mut()) {
                if p.key == *key {
                    p.env_taint = taint;
                    p.env_pending = false;
                }
            }
            d.waits_env.retain(|k| k != key);
            self.try_release(id);
        }
        self.reap_exited();
    }

    /// Scores deferred signal `id` if it no longer waits on anything.
    fn try_release(&mut self, id: u64) {
        let ready = self
            .deferred
            .get(&id)
            .is_some_and(|d| d.waits_exe.is_none() && d.waits_env.is_empty());
        if !ready {
            return;
        }
        let d = self.deferred.remove(&id).unwrap();
        self.release(&d.subject.key);
        self.score(
            &d.subject,
            &d.ancestors,
            d.signal,
            d.target.as_deref(),
            d.image.as_ref(),
            d.ts_ns,
        );
    }

    /// Scores a signal now, or defers it if the verdict it needs is still
    /// in flight.
    fn consider(
        &mut self,
        key: ProcKey,
        sig: Signal,
        target: Option<PathBuf>,
        image: Option<ProcInfo>,
        ts_ns: u64,
    ) {
        let Some(subject) = self.table.get(&key).cloned() else {
            return;
        };
        let ancestors: Vec<ProcInfo> = self.table.parent_chain(&key).into_iter().cloned().collect();

        // Which process's verdict gates this signal, and its verify path.
        let gate_is_parent = matches!(sig, Signal::TmpExec);
        let gated = if gate_is_parent {
            ancestors.first()
        } else {
            Some(&subject)
        };
        let waits_exe = gated
            .and_then(|p| Some((p.exe.clone()?, p.exe_id?)))
            .filter(|g| self.pending.contains_key(g));
        // Whose environment the modifiers depend on: the subject's (its own
        // lists, its SELinux domain) and, for a tmp exec, the parent's.
        let waits_env: Vec<ProcKey> = std::iter::once(&subject)
            .chain(ancestors.first().filter(|_| gate_is_parent))
            .filter(|p| p.env_pending)
            .map(|p| p.key)
            .collect();

        if waits_exe.is_some() || !waits_env.is_empty() {
            let held = self.held.get(&key).copied().unwrap_or(0);
            if held >= MAX_DEFERRED_PER_PROC || self.deferred.len() >= MAX_DEFERRED {
                self.deferred_overflow += 1;
            } else {
                let id = self.next_id;
                self.next_id += 1;
                *self.held.entry(key).or_default() += 1;
                if let Some(g) = &waits_exe {
                    self.by_exe.entry(g.clone()).or_default().push(id);
                }
                for k in &waits_env {
                    self.by_env.entry(*k).or_default().push(id);
                }
                self.deferred.insert(
                    id,
                    Deferred {
                        gate_is_parent,
                        subject,
                        ancestors,
                        signal: sig,
                        target,
                        image,
                        ts_ns,
                        deadline: Instant::now() + DEFER_DEADLINE,
                        waits_exe,
                        waits_env,
                    },
                );
                return;
            }
        }
        self.score(
            &subject,
            &ancestors,
            sig,
            target.as_deref(),
            image.as_ref(),
            ts_ns,
        );
    }

    fn request_verification(&mut self, key: ProcKey) {
        let Some((exe, id)) = self
            .table
            .get(&key)
            .and_then(|p| Some((p.exe.clone()?, p.exe_id?)))
        else {
            return;
        };
        // Not named by any allowlist or pin: no verdict would change its
        // score, so no rpm call and no hash.
        if exe.as_os_str().is_empty() || !self.verify_paths.contains(&exe) {
            return;
        }
        let path = (exe.clone(), id);
        if let Some(waiting) = self.pending.get_mut(&path) {
            if waiting.len() < MAX_WAITERS {
                waiting.push((key, exe));
            }
            return;
        }
        if self.pending.len() >= MAX_PENDING {
            // Backlog full: leave it Unverified, which scores nothing off.
            self.verify_skipped += 1;
            return;
        }
        self.pending.insert(path.clone(), vec![(key, exe)]);
        self.to_verify.push(path);
    }

    /// The verdict for a job queued in `to_verify`. Applied to every
    /// waiting process that still runs the exe it asked about, then any
    /// signal that was waiting on this key is scored.
    pub fn verified(&mut self, path: &ExeKey, v: Verification) {
        for (k, _) in self.pending.remove(path).unwrap_or_default() {
            // Only if it still runs this very file: same path is not
            // enough, a chroot can show another inode under it.
            let runs = self
                .table
                .get(&k)
                .is_some_and(|p| p.exe.as_ref() == Some(&path.0) && p.exe_id == Some(path.1));
            if runs {
                self.table.set_verification(&k, v.clone());
            }
        }
        for id in self.by_exe.remove(path).unwrap_or_default() {
            let Some(d) = self.deferred.get_mut(&id) else {
                continue;
            };
            // The gate's verdict is known now; put it on the snapshot.
            let gated = if d.gate_is_parent {
                d.ancestors.first_mut()
            } else {
                Some(&mut d.subject)
            };
            if let Some(p) = gated {
                p.verification = v.clone();
            }
            d.waits_exe = None;
            self.try_release(id);
        }
        self.reap_exited();
    }

    /// Scores every signal whose deadline has passed, as Unverified or
    /// tainted for whatever it still waited on, and gives up on
    /// environment reads past theirs. The caller runs this on a timer.
    pub fn flush_expired(&mut self, cutoff: Instant) {
        let late: Vec<ProcKey> = self
            .env_reads
            .iter()
            .filter(|(_, (_, at, _))| *at <= cutoff)
            .map(|(k, _)| *k)
            .collect();
        for k in late {
            let job = self.env_reads[&k].0;
            self.env_read(job, None);
        }
        let mut expired: Vec<(u64, u64)> = self
            .deferred
            .iter()
            .filter(|(_, d)| d.deadline <= cutoff)
            .map(|(id, d)| (d.ts_ns, *id))
            .collect();
        // In the order they happened, whatever each waited on.
        expired.sort();
        for (_, id) in expired {
            let d = self.deferred.remove(&id).unwrap();
            self.release(&d.subject.key);
            self.score(
                &d.subject,
                &d.ancestors,
                d.signal,
                d.target.as_deref(),
                d.image.as_ref(),
                d.ts_ns,
            );
        }
        self.reap_exited();
    }

    /// One of `key`'s deferred signals has left the queue.
    fn release(&mut self, key: &ProcKey) {
        if let Some(n) = self.held.get_mut(key) {
            *n -= 1;
            if *n == 0 {
                self.held.remove(key);
            }
        }
    }

    /// Drops a process from the scorer, scan detector and every queue.
    ///
    /// Deferred signals are kept: their snapshots don't need the table,
    /// and a payload that exits before its verdict must still be scored.
    /// Until they are, the process's scorer and group state stays too.
    fn forget(&mut self, key: &ProcKey) {
        for w in self.pending.values_mut() {
            w.retain(|(k, _)| k != key);
        }
        self.pending.retain(|_, w| !w.is_empty());
        if self.held.contains_key(key) {
            if !self.exited.contains(key) {
                self.exited.push(*key);
            }
            return;
        }
        self.drop_state(key);
    }

    fn drop_state(&mut self, key: &ProcKey) {
        self.scorer.on_exit(key);
        self.scan.on_exit(key);
        if let Some(g) = self.groups.remove(key) {
            if let Some(s) = self.spoken.get_mut(&g) {
                s.seen.remove(key);
            }
        }
        for e in self.enforced.values_mut() {
            e.covered.remove(key);
        }
    }

    /// An admin asked to release or kill incident `id`: its forks get no
    /// more jobs.
    pub fn enforcement_ended(&mut self, id: &str) {
        if let Some(e) = self.enforced.get_mut(id) {
            e.ended = true;
        }
    }

    /// Finishes forgetting exited processes once nothing of theirs is
    /// deferred any more.
    fn reap_exited(&mut self) {
        let done: Vec<ProcKey> = self
            .exited
            .iter()
            .copied()
            .filter(|k| !self.held.contains_key(k))
            .collect();
        self.exited.retain(|k| !done.contains(k));
        for k in done {
            self.drop_state(&k);
        }
    }

    /// Scores every deferred signal now, as Unverified where its verdict
    /// hasn't come. For shutdown, so nothing held back is lost.
    pub fn flush_all(&mut self) {
        self.flush_expired(Instant::now() + Duration::from_secs(365 * 86400));
    }

    /// Removes processes the kernel has reaped that we missed the exit
    /// for (a dropped Exit event, say). The caller runs this on a timer.
    pub fn sweep(&mut self) {
        for key in self.table.sweep() {
            self.forget(&key);
        }
    }

    /// Whether `k` is the criu of a live migration. /proc gives its start
    /// time to the clock tick, so two ticks at 100 Hz either way match.
    fn dumping(&self, k: ProcKey) -> bool {
        const SLACK_NS: u64 = 20_000_000;
        self.dumpers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&k.tgid)
            .is_some_and(|s| s.abs_diff(k.start_time_ns) <= SLACK_NS)
    }

    /// Whether `p` is the helper's criu for a migration under way: a
    /// process that itself exec'd the verified, untainted criu in the
    /// helper's unit (`criu check`, the dump) or the box's scope (the
    /// restore), going
    /// by the cgroup id the kernel gave at exec, and whose parent is the
    /// helper in its unit (the restore's parent is a fork of the helper
    /// that never exec'd, so it keeps the helper's). The parent's exe is
    /// only a path; its cgroup id is what proves it. Not its forks, which
    /// become the copies, nor a copy let run early that execs criu: its
    /// parent is criu or a copy, in -b. Needs no live process, so a
    /// signal scored late is judged the same.
    // Root that puts itself in one of those very cgroups and execs the
    // host's criu passes too. Accepted: root can already do worse.
    // A signal scored once the migration has ended (a late verdict, a
    // backlog) is scored as any other and may open an incident on criu:
    // that fails closed.
    fn box_criu(&self, p: &ProcInfo, parent: Option<&ProcInfo>) -> bool {
        let trusted = matches!(
            p.verification,
            Verification::RpmOwned { .. } | Verification::Pinned
        );
        if !p.execd || p.exe.as_deref() != Some(Path::new(CRIU)) || !trusted || p.taint().is_some()
        {
            return false;
        }
        let Some(parent) = parent.filter(|a| a.exe.as_deref() == Some(Path::new(HELPER_EXE)))
        else {
            return false;
        };
        self.migrations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter_mut()
            .any(|(id, m)| {
                // The helper's `criu check` runs before the dump is armed,
                // which is when the enforcer reads the unit's id.
                if m.helper.is_none() {
                    m.helper = (self.helper_cgroup)(id);
                }
                m.helper == Some(parent.cgroup_id)
                    && (m.helper == Some(p.cgroup_id) || m.b == Some(p.cgroup_id))
            })
    }

    /// Whether `sig` is criu's parasite in a member of an incident whose
    /// dump is armed: it makes a memfd inside each task it dumps. Only
    /// memfd_create, and only while that dump is armed; the tree itself
    /// is frozen and ptrace-stopped meanwhile.
    fn parasite(&self, subject: &ProcInfo, ancestors: &[ProcInfo], sig: &Signal) -> bool {
        if *sig != Signal::MemfdCreate {
            return false;
        }
        let Some(g) = self
            .groups
            .get(&subject.key)
            .or_else(|| ancestors.iter().find_map(|p| self.groups.get(&p.key)))
        else {
            return false;
        };
        self.migrations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(g)
            .is_some_and(|m| m.dumping)
    }

    fn score(
        &mut self,
        subject: &ProcInfo,
        ancestors: &[ProcInfo],
        sig: Signal,
        target: Option<&Path>,
        image: Option<&ProcInfo>,
        ts_ns: u64,
    ) {
        // The criu a migration armed seizes the quarantined tree and
        // makes memfds for its parasite: none of that is the tree's
        // doing, nor an attack.
        if self.dumping(subject.key) {
            return;
        }
        // The same for the helper's other criu: the restore ptraces the
        // copies it makes and makes memfds for them too. And for the
        // parasite the dump's criu runs inside each member of the tree.
        if self.box_criu(subject, ancestors.first()) || self.parasite(subject, ancestors, &sig) {
            self.criu_unscored += 1;
            if self.debug {
                eprintln!(
                    "aegisd: debug: tgid {} criu of a migration: {} not scored",
                    subject.key.tgid,
                    sig.name()
                );
            }
            return;
        }
        let refs: Vec<&ProcInfo> = ancestors.iter().collect();
        let mut d = self.scorer.observe(subject, &refs, sig, target, ts_ns);
        // pid 1 and 2 (kthreadd) are never incident subjects or members,
        // and never drag a child's incident into a kernel-rooted group.
        if matches!(subject.key.tgid, 1 | 2) {
            return;
        }
        // The incident this process belongs to: its own, else its nearest
        // ancestor's. An incident is opened only by a process that reaches
        // Throttle on its own score (inherited kinds included); a tree in
        // which no single process does opens none.
        let joined = std::mem::take(&mut *self.joined.lock().unwrap_or_else(|e| e.into_inner()));
        self.boxes.extend(joined);
        // Its own, then its box's, then its nearest ancestor's.
        let group = self
            .groups
            .get(&subject.key)
            .or_else(|| self.boxes.get(&subject.cgroup_id))
            .cloned()
            .or_else(|| {
                ancestors
                    .iter()
                    .find_map(|p| self.groups.get(&p.key).cloned())
            });
        if group.is_none() && verdict(d.tier).is_none() {
            self.debug_log(subject, &d);
            return;
        }
        // The loop names a new incident itself, so the first telemetry
        // record already carries the id the writer will create.
        let g = group.unwrap_or_else(|| loop {
            let id = new_incident_id();
            if !self.groups.values().any(|v| *v == id) {
                break id;
            }
        });
        self.groups.insert(subject.key, g.clone());
        // Once an incident exists its tier follows the incident score: per
        // kind, the strongest live member's component, summed. A chain
        // split across processes (scan in the shell, ptrace in a child)
        // is judged as one. Evidence stays per process.
        let inc = self.incident_score(&g, ts_ns);
        if inc > d.score {
            d.score = inc;
            d.tier = self.scorer.tier(inc);
        }
        self.debug_log(subject, &d);
        let Some(verdict) = verdict(d.tier) else {
            return;
        };
        if !self.worth_saying(&g, subject.key, &d, ts_ns) {
            self.incident_suppressed += 1;
            return;
        }
        let tree: Vec<ProcInfo> = std::iter::once(image.unwrap_or(subject).clone())
            .chain(ancestors.iter().cloned())
            .filter(|p| !matches!(p.key.tgid, 1 | 2))
            .collect();
        let in_box = self.boxes.get(&subject.cgroup_id) == Some(&g);
        // Dropped (writer queue full): nothing counts as said, so the
        // next decision tries again, telemetry included.
        if !self.record(&d, tree, &g, in_box) {
            return;
        }
        self.said(&g, subject.key, &d, ts_ns);
        // A box is its own containment: what runs in it is never moved
        // to a new scope, and by the time a job ran it may have exited,
        // with nothing left in /proc to say it was boxed.
        if self.mode == Mode::Enforce && !in_box {
            self.enforce(&g, subject.key, d.tier);
        }
        let incident = g;
        self.sinks.emit(&TelemetryRecord {
            ts_unix_ns: now_ns(),
            incident,
            tier: d.tier,
            verdict,
            score: d.score,
            mode: self.mode,
            tgid: subject.key.tgid,
            comm: subject.comm.clone(),
            exe: subject
                .exe
                .as_ref()
                .map(|e| e.as_os_str().as_encoded_bytes().to_vec()),
            target: target.map(|t| t.as_os_str().as_encoded_bytes().to_vec()),
            reasons: d.evidence.iter().map(|e| e.reason.clone()).collect(),
        });
    }

    /// Queues enforcement for incident `g`, now at `tier` after `key`'s
    /// decision: the whole tree the first time it reaches each tier, and
    /// once quarantined, any process the quarantine didn't cover.
    fn enforce(&mut self, g: &str, key: ProcKey, tier: Tier) {
        let me = std::process::id();
        if let Some(Enforced {
            tier: Tier::Quarantine,
            covered,
            ..
        }) = self.enforced.get_mut(g)
        {
            if covered.contains(&key) {
                return;
            }
            let pids: Vec<ProcKey> = target_set(&self.table, &[key], me)
                .into_iter()
                .filter(|k| !covered.contains(k))
                .collect();
            if !pids.is_empty() {
                // Covered before the job reaches the queue, so a
                // dropped newcomer job (counted) is never retried.
                covered.extend(&pids);
                self.to_enforce
                    .push(EnforceJob::Quarantine { id: g.into(), pids });
            }
            return;
        }
        if tier == Tier::Log || self.enforced.get(g).is_some_and(|e| e.tier >= tier) {
            return;
        }
        let members: Vec<ProcKey> = self
            .groups
            .iter()
            .filter(|(_, v)| *v == g)
            .map(|(k, _)| *k)
            .collect();
        let pids = target_set(&self.table, &members, me);
        if pids.is_empty() {
            return;
        }
        self.enforced.insert(
            g.into(),
            Enforced {
                tier,
                covered: pids.iter().copied().collect(),
                at: Instant::now(),
                ended: false,
            },
        );
        let id = g.into();
        self.to_enforce.push(match tier {
            Tier::Quarantine => EnforceJob::Quarantine { id, pids },
            _ => EnforceJob::Throttle { id, pids },
        });
    }

    /// A child of a process already throttled or quarantined joins it at
    /// once, scored or not: a quiet worker forked before the hold must
    /// not stay behind in the old cgroup. Only within `FORK_WINDOW` of
    /// the decision, and never once an admin ended the incident.
    // Scans `enforced` per fork in enforce mode; index covered keys
    // by incident if that ever shows up in a profile.
    fn enforce_fork(&mut self, parent: ProcKey, child: ProcKey) {
        if self.mode != Mode::Enforce
            || matches!(child.tgid, 1 | 2)
            || child.tgid == std::process::id()
        {
            return;
        }
        for (g, e) in &mut self.enforced {
            if e.covered.contains(&parent) {
                if !e.ended && e.at.elapsed() < FORK_WINDOW && e.covered.insert(child) {
                    self.to_enforce.push(EnforceJob::Fork {
                        id: g.clone(),
                        tier: e.tier,
                        pid: child,
                    });
                }
                return;
            }
        }
    }

    /// Whether incident `g` should record this decision: its first, a
    /// tier rise, this process showing this signal kind for the first
    /// time, or a heartbeat since the incident last recorded.
    fn worth_saying(&self, g: &str, key: ProcKey, d: &Decision, ts_ns: u64) -> bool {
        let Some(s) = self.spoken.get(g) else {
            return true;
        };
        let Some(last) = s.last_ns else {
            return true;
        };
        let rose = s.tier.is_none_or(|t| d.tier > t);
        let seen = s.seen.get(&key).copied().unwrap_or(0);
        let new = d
            .evidence
            .last()
            .is_some_and(|e| seen & bit(SignalKind::of(&e.signal)) == 0);
        let beat = ts_ns.saturating_sub(last) >= HEARTBEAT_NS;
        rose || new || beat
    }

    /// Notes what a recorded decision said: its tier, the time, and every
    /// signal kind it carries for this process.
    fn said(&mut self, g: &str, key: ProcKey, d: &Decision, ts_ns: u64) {
        let s = self.spoken.entry(g.to_string()).or_default();
        s.tier = s.tier.max(Some(d.tier));
        s.last_ns = Some(s.last_ns.unwrap_or(0).max(ts_ns));
        let seen = s.seen.entry(key).or_default();
        for e in &d.evidence {
            *seen |= bit(SignalKind::of(&e.signal));
        }
    }

    /// Incident `g`'s score now and its root process's name, for a
    /// record about a job that never ran. Before the writer thread has
    /// recorded the incident, the root is `first`: a job's first process
    /// is the top of its tree.
    pub fn about(&self, g: &str, first: Option<ProcKey>) -> (f64, String) {
        let comm = self
            .incidents
            .store
            .get(&crate::incident::IncidentId(g.into()))
            .map(|i| i.root.comm)
            .or_else(|| {
                first
                    .and_then(|k| self.table.get(&k))
                    .map(|p| p.comm.clone())
            })
            .unwrap_or_default();
        (self.incident_score(g, 0), comm)
    }

    /// Sum over kinds of the max decayed component across the live
    /// members of group `g`.
    // Scans every member of every group; index by group if
    // incidents ever hold thousands of processes.
    fn incident_score(&self, g: &str, now_ns: u64) -> f64 {
        let members: Vec<&ProcKey> = self
            .groups
            .iter()
            .filter(|(_, v)| *v == g)
            .map(|(k, _)| k)
            .collect();
        // Decay everyone to the same instant, the latest any member has
        // been scored at, so an older event for one member doesn't leave
        // another's components looking fresher than they are.
        let at = members
            .iter()
            .map(|k| self.scorer.last_ts(k))
            .fold(now_ns, u64::max);
        let mut best = [0.0f64; KINDS];
        for k in members {
            for (b, c) in best.iter_mut().zip(self.scorer.components(k, at)) {
                *b = b.max(c);
            }
        }
        best.iter().sum()
    }

    fn debug_log(&self, subject: &ProcInfo, d: &Decision) {
        if self.debug {
            let last = d.evidence.last().map_or("", |e| e.reason.as_str());
            eprintln!(
                "aegisd: debug: tgid {} comm {} score {:.1} tier {:?}: {last}",
                subject.key.tgid, subject.comm, d.score, d.tier
            );
        }
    }

    /// Sends the decision to be recorded; false if it was dropped.
    fn record(&mut self, d: &Decision, tree: Vec<ProcInfo>, id: &str, in_box: bool) -> bool {
        match &self.incidents.tx {
            Some(tx) => match tx.try_send((d.clone(), tree, self.mode, id.to_string(), in_box)) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    self.incident_dropped += 1;
                    false
                }
                Err(TrySendError::Disconnected(_)) => {
                    self.incident_dropped += 1;
                    if !self.writer_gone_logged {
                        self.writer_gone_logged = true;
                        eprintln!(
                            "aegisd: error: incident writer thread is gone; \
                                 incidents are no longer recorded"
                        );
                    }
                    false
                }
            },
            None => match self
                .incidents
                .store
                .record_as(d, &tree, self.mode, Some(id), in_box)
            {
                Ok(_) => true,
                Err(e) => {
                    self.incidents.errors.fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "aegisd: recording incident for tgid {} failed: {e:#}",
                        d.key.tgid
                    );
                    false
                }
            },
        }
    }
}

/// Runs environment reads on their own threads, at most `max` at once. A
/// read can block for good (a FUSE-backed environment), so a stuck
/// thread is simply left behind; past the cap a job fails at once, and
/// the pipeline's deadline covers any answer that never comes. Either
/// way the process counts as tainted.
pub struct EnvReaders {
    inflight: Arc<std::sync::atomic::AtomicUsize>,
    max: usize,
    reader: EnvReader,
}

impl EnvReaders {
    pub fn new() -> Self {
        Self::with(crate::proctable::read_environ, 16)
    }

    pub fn with(reader: EnvReader, max: usize) -> Self {
        Self {
            inflight: Arc::default(),
            max,
            reader,
        }
    }

    /// Reads `job` off the caller's thread; `done` gets the answer.
    pub fn spawn(&self, job: EnvJob, done: impl FnOnce(EnvJob, Option<Vec<u8>>) + Send + 'static) {
        if self.inflight.fetch_add(1, Ordering::SeqCst) >= self.max {
            self.inflight.fetch_sub(1, Ordering::SeqCst);
            done(job, None);
            return;
        }
        let (n, read) = (self.inflight.clone(), self.reader);
        let r = std::thread::Builder::new()
            .name("aegis-env".into())
            .spawn(move || {
                let env = read(job.0.tgid, job.0.start_time_ns, job.1);
                n.fetch_sub(1, Ordering::SeqCst);
                done(job, env);
            });
        if r.is_err() {
            // No answer will come; the deadline taints it.
            self.inflight.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// The exec'd file from the event, by its exact path bytes.
fn exec_path(ev: &Event) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let n = (ev.path_len as usize).min(ev.path.len());
    PathBuf::from(std::ffi::OsStr::from_bytes(&ev.path[..n]))
}

/// Whether /proc says `tgid` is still the process that started at
/// `start_time_ns`. Guards every /proc read against pid reuse.
///
/// The probe's start time is `CLOCK_MONOTONIC`; `/proc/<pid>/stat`
/// field 22 is in clock ticks from boot, i.e. `CLOCK_BOOTTIME`. The two
/// differ by the time the host spent suspended, which
/// `boottime_offset_ns` corrects for.
pub fn proc_start_matches(tgid: u32, start_time_ns: u64) -> bool {
    let Some(got) = proc_start_ns(tgid) else {
        return false;
    };
    // The probe's start is CLOCK_MONOTONIC; /proc's is CLOCK_BOOTTIME,
    // which also counts time suspended. Shift by the current gap so a
    // host that has slept still matches its live processes. One clock
    // tick of slack, since the stat value is quantised to ticks.
    let want = start_time_ns.saturating_add(boottime_offset_ns());
    let tick = 1_000_000_000 / clk_tck();
    got.abs_diff(want) <= tick
}

/// A process's parent tgid and start time, in the probe's clock, from
/// one read of /proc. The start time is good to the clock tick, which
/// `proc_start_matches` allows for; a hold, which the kernel matches to
/// the nanosecond, needs the probe's own value.
pub fn proc_stat(tgid: u32) -> Option<(u32, u64)> {
    let (ppid, start) = read_stat(tgid)?;
    Some((ppid, start.saturating_sub(boottime_offset_ns())))
}

/// CLOCK_BOOTTIME minus CLOCK_MONOTONIC, now: the time spent suspended
/// since boot. Read fresh each call (two vDSO reads), so a suspend after
/// startup is accounted for too.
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

fn clk_tck() -> u64 {
    // SAFETY: sysconf takes a constant and only reads a value.
    let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if v > 0 {
        v as u64
    } else {
        100
    }
}

/// Process start time from `/proc/<tgid>/stat` field 22, in ns.
fn proc_start_ns(tgid: u32) -> Option<u64> {
    read_stat(tgid).map(|s| s.1)
}

/// Fields 4 (ppid) and 22 (starttime, in ns) of `/proc/<tgid>/stat`.
fn read_stat(tgid: u32) -> Option<(u32, u64)> {
    parse_stat(
        &std::fs::read_to_string(format!("/proc/{tgid}/stat")).ok()?,
        clk_tck(),
    )
}

/// Whether `/proc/<tgid>/stat` text is the process that started at
/// `start_time_ns` (the probe's clock), as `proc_start_matches` judges;
/// None if the text doesn't parse.
pub fn stat_matches(stat: &str, start_time_ns: u64) -> Option<bool> {
    let (_, got) = parse_stat(stat, clk_tck())?;
    let want = start_time_ns.saturating_add(boottime_offset_ns());
    Some(got.abs_diff(want) <= 1_000_000_000 / clk_tck())
}

/// `read_stat` on the file's text, with `hz` clock ticks a second.
pub fn parse_stat(stat: &str, hz: u64) -> Option<(u32, u64)> {
    // comm (field 2) is parenthesised and may hold spaces or ')': the
    // fields after it start at the last ')'.
    let rest: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
    // After comm: state is field 3, so ppid is the 2nd and starttime
    // (field 22) the 20th.
    let ppid = rest.get(1)?.parse().ok()?;
    let ticks: u64 = rest.get(19)?.parse().ok()?;
    // In u128: at 100 ticks a second, ticks * 10^9 passes u64::MAX once
    // a host has been up 5.8 years.
    let ns = (u128::from(ticks) * 1_000_000_000).checked_div(u128::from(hz))?;
    Some((ppid, u64::try_from(ns).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_common::{ENV_LOADER_VAR, ENV_TRUNCATED, ENV_UNREADABLE, EXEC_FROM_TMP};

    #[test]
    fn stat_start_time_survives_years_of_uptime() {
        // Started 6.3 years after boot, at 100 ticks a second.
        let line = "7 (a b) c) S 1 7 7 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 \
                    20000000000 0 0";
        assert_eq!(parse_stat(line, 100), Some((1, 200_000_000_000_000_000)));
        // The input the proc_parsers fuzz target found: field 22 is
        // u64::MAX, which no u64 of nanoseconds can hold.
        let fuzzed = b"1234 (bash) S 1 1234 1234 34816 1234 4194-60 1043 0 0 0 1 0 0 0  \
                       \0\0\0\0\0\0\0 51278 8355840 1172 18446744073709551615 1 1 0 0 0 0 \
                       65536 3670020 LD_AUDIT=1 1 0 0 17 3 0 0 0 0 0 0 0 0 0 0$0 0\xff0 ";
        assert_eq!(parse_stat(&String::from_utf8_lossy(fuzzed), 49), None);
    }

    #[test]
    fn stat_with_no_tick_rate_is_unknown() {
        let line = "7 (a) S 1 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0";
        assert_eq!(parse_stat(line, 0), None);
    }

    struct Pid1;
    impl DaemonClassifier for Pid1 {
        fn is_system_daemon(&self, tgid: u32) -> bool {
            tgid == 1
        }
    }

    fn exe_key(p: &str) -> ExeKey {
        (p.into(), (0, 0))
    }

    fn lookups(jobs: &[ExeKey]) -> Vec<PathBuf> {
        jobs.iter().map(|j| j.0.clone()).collect()
    }

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn pipeline(name: &str) -> (Pipeline, Dir) {
        pipeline_with(name, |_| Sinks::none())
    }

    fn pipeline_with(name: &str, sinks: impl FnOnce(&Path) -> Sinks) -> (Pipeline, Dir) {
        let d = std::env::temp_dir().join(format!("aegis-pipe-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let sinks = sinks(&d.with_extension("jsonl"));
        let store =
            IncidentStore::open_at(&d, Some("boot".into()), now_ns() / 1_000_000_000).unwrap();
        let mut cfg = Config::default();
        cfg.allowlist.memfd_callers = vec!["/usr/bin/runc".into()];
        // Only allowlisted paths are verified. These tests watch
        // verification of a few more, so list them where they forgive
        // nothing here: a scanner needs root at a terminal, and no test
        // process has a terminal.
        cfg.allowlist.scan_binaries = [
            "/usr/bin/bash",
            "/usr/bin/x",
            "/usr/bin/y",
            "/usr/bin/python3",
        ]
        .into_iter()
        .map(PathBuf::from)
        .chain((0..MAX_PENDING + 3).map(|i| format!("/usr/bin/x{i}").into()))
        .chain(std::env::current_exe().ok())
        .collect();
        let mut p = Pipeline::new(&cfg, Incidents::inline(store), sinks, Box::new(Pid1), false);
        // No real processes behind these tgids: give each a clean
        // environment.
        p.env_auto = Some(|_| Some(b"PATH=/usr/bin\0".to_vec()));
        p.table.host_pidns = |_| true;
        p.helper_cgroup = |_| None;
        (p, Dir(d))
    }

    fn ev(kind: EventKind, tgid: u32) -> Event {
        // SAFETY: Event is plain old data; all-zero is valid.
        let mut e: Event = unsafe { std::mem::zeroed() };
        e.kind = kind as u32;
        e.tgid = tgid;
        e.start_time_ns = u64::from(tgid);
        e.ts_ns = 1_000_000_000;
        e
    }

    fn exec(tgid: u32, path: &str, flags: u32) -> Event {
        let mut e = ev(EventKind::Exec, tgid);
        e.path[..path.len()].copy_from_slice(path.as_bytes());
        e.path_len = path.len() as u32;
        e.flags = flags;
        e
    }

    fn exec_env(tgid: u32, flags: u32) -> Event {
        let mut e = ev(EventKind::ExecEnv, tgid);
        e.flags = flags;
        e
    }

    fn fork(parent: u32, child: u32) -> Event {
        let mut e = ev(EventKind::Fork, parent);
        e.child_tgid = child;
        e.child_start_time_ns = u64::from(child);
        e
    }

    fn key(tgid: u32) -> ProcKey {
        ProcKey {
            tgid,
            start_time_ns: u64::from(tgid),
        }
    }

    fn paths(p: &[&str]) -> Vec<PathBuf> {
        p.iter().map(PathBuf::from).collect()
    }

    fn rpm(pkg: &str) -> Verification {
        Verification::RpmOwned {
            package: pkg.into(),
        }
    }

    /// bash forks pid 60, which execs /usr/bin/runc; runc creates a memfd
    /// and execs it, as on every container start. The memfd events arrive
    /// before runc's verdict does, so the signals are deferred.
    fn runc_self_clone(p: &mut Pipeline, runc_verdict: Option<Verification>) {
        runc_self_clone_env(p, runc_verdict, None);
    }

    /// The same flow, with the kernel's environment verdict for runc's
    /// exec, if `env` is given, landing right behind it as it does live.
    fn runc_self_clone_env(p: &mut Pipeline, runc_verdict: Option<Verification>, env: Option<u32>) {
        p.handle(&exec(50, "/usr/bin/bash", 0));
        assert_eq!(
            lookups(&std::mem::take(&mut p.to_verify)),
            paths(&["/usr/bin/bash"])
        );
        p.verified(&exe_key("/usr/bin/bash"), rpm("bash"));
        p.handle(&fork(50, 60));
        p.handle(&exec(60, "/usr/bin/runc", 0));
        if let Some(flags) = env {
            p.handle(&exec_env(60, flags));
        }
        assert_eq!(
            lookups(&std::mem::take(&mut p.to_verify)),
            paths(&["/usr/bin/runc"])
        );
        // runc's verdict is NOT back yet: the memfd signals must defer.
        p.handle(&ev(EventKind::MemfdCreate, 60));
        p.handle(&exec(
            60,
            "/memfd:runc_cloned (deleted)",
            EXEC_MEMFD | EXEC_FROM_TMP,
        ));
        assert!(p.to_verify.is_empty(), "a memfd is not verified");
        assert_eq!(p.deferred.len(), 2, "memfd_create and memfd exec deferred");
        let flushed = runc_verdict.is_none();
        if let Some(v) = runc_verdict {
            p.verified(&exe_key("/usr/bin/runc"), v);
        } else {
            // Verdict never comes: the deadline fires them as Unverified.
            p.flush_expired(Instant::now() + DEFER_DEADLINE + Duration::from_secs(1));
        }
        // Without an environment verdict the signals still wait for one.
        if p.env_auto.is_some() || env.is_some() || flushed {
            assert_eq!(p.deferred.len(), 0);
        }
    }

    #[test]
    fn verified_runc_memfd_self_clone_is_not_an_incident() {
        let (mut p, _d) = pipeline("runc");
        runc_self_clone(&mut p, Some(rpm("runc")));
        assert_eq!(p.store().open_count(), 0);
        // The exec did land: the table now shows the memfd image.
        let after = p.table.get(&key(60)).unwrap();
        assert_eq!(
            after.exe.as_deref(),
            Some(Path::new("/memfd:runc_cloned (deleted)"))
        );
    }

    #[test]
    fn the_criu_of_a_live_migration_is_not_scored_and_no_other_is() {
        // tgid 60 plays criu: a memfd, then an exec of it, scores 85.
        let (mut p, _d) = pipeline("dumper");
        p.dumpers
            .lock()
            .unwrap()
            .insert(60, key(60).start_time_ns + 3_000_000);
        runc_self_clone(&mut p, None);
        assert_eq!(p.store().open_count(), 0);
        // The same tgid started at another time is another process.
        let (mut p, _d) = pipeline("dumper-reused");
        p.dumpers
            .lock()
            .unwrap()
            .insert(60, key(60).start_time_ns + 500_000_000);
        runc_self_clone(&mut p, None);
        assert_eq!(p.store().open_count(), 1);
    }

    /// Kernel cgroup ids for the box tests: m1's helper unit and box
    /// scope, which the enforcer has shared; sshd's unit; m2's helper
    /// unit, m2 not migrating; a lookalike `.../aegis-incident-m1-b.scope`
    /// made somewhere else.
    const HELPER: u64 = 7;
    const BOX: u64 = 99;
    const SSHD: u64 = 5;
    const M2: u64 = 8;
    const LOOKALIKE: u64 = 123;

    /// A pipeline with migration m1 under way.
    fn box_pipeline(name: &str) -> (Pipeline, Dir) {
        let (mut p, d) = pipeline(name);
        p.verify_paths.insert(CRIU.into());
        p.migrations.lock().unwrap().insert(
            "m1".into(),
            BoxCgroups {
                helper: Some(HELPER),
                b: Some(BOX),
                dumping: false,
            },
        );
        (p, d)
    }

    /// 50 execs `parent` in `parent_cg` and forks `tgid`, which execs
    /// `exe` in `cg`.
    fn exec_under(p: &mut Pipeline, parent: (&str, u64), tgid: u32, exe: &str, cg: u64) {
        let mut e = exec(50, parent.0, 0);
        e.cgroup_id = parent.1;
        p.handle(&e);
        p.verified(&exe_key(parent.0), rpm("x"));
        p.handle(&fork(50, tgid));
        let mut e = exec(tgid, exe, 0);
        e.cgroup_id = cg;
        p.handle(&e);
    }

    /// The helper, in its unit, forks `tgid`, which execs `exe` in `cg`:
    /// the shape of the dump (`cg` the unit) and the restore (-b).
    fn exec_in(p: &mut Pipeline, tgid: u32, exe: &str, cg: u64) {
        exec_under(p, (HELPER_EXE, HELPER), tgid, exe, cg);
    }

    /// Two memfds and an attach to pid 1, as the box's criu restore
    /// makes: 65 if scored.
    fn restore_signals(p: &mut Pipeline, tgid: u32) {
        p.handle(&ev(EventKind::MemfdCreate, tgid));
        p.handle(&ev(EventKind::MemfdCreate, tgid));
        p.handle(&ptrace_pid1(tgid));
    }

    /// `tgid` execs `exe` in `cg`, verified as `v`, then does what the
    /// restore does.
    fn criu_restore(p: &mut Pipeline, tgid: u32, exe: &str, cg: u64, v: Verification) {
        exec_in(p, tgid, exe, cg);
        p.verified(&exe_key(exe), v);
        p.to_verify.clear();
        restore_signals(p, tgid);
        assert_eq!(p.deferred.len(), 0);
    }

    fn unscored(p: &Pipeline, tgid: u32) -> bool {
        p.store().open_count() == 0
            && p.scorer
                .components(&key(tgid), 1_000_000_000)
                .iter()
                .all(|c| *c == 0.0)
    }

    fn score_of(p: &Pipeline, tgid: u32) -> f64 {
        p.scorer.components(&key(tgid), 1_000_000_000).iter().sum()
    }

    #[test]
    fn criu_is_verified_though_no_allowlist_names_it() {
        let mut cfg = Config::default();
        assert!(
            !verify_paths(&cfg).contains(Path::new(CRIU)),
            "refuse reads no new path"
        );
        cfg.quarantine.filesystem = FilesystemMode::Overlay;
        assert!(verify_paths(&cfg).contains(Path::new(CRIU)));
        let (mut p, _d) = pipeline("criu-verified");
        p.verify_paths.insert(CRIU.into());
        p.handle(&exec(70, CRIU, 0));
        assert_eq!(lookups(&p.to_verify), paths(&[CRIU]));
    }

    #[test]
    fn the_helpers_criu_during_its_migration_is_not_scored() {
        // The restore, in the box's scope, and criu in the helper's unit;
        // by rpm or by a pin.
        for (i, (cg, v)) in [
            (BOX, rpm("criu")),
            (HELPER, rpm("criu")),
            (BOX, Verification::Pinned),
        ]
        .into_iter()
        .enumerate()
        {
            let (mut p, _d) = box_pipeline(&format!("box-criu-{i}"));
            criu_restore(&mut p, 71, CRIU, cg, v);
            assert!(unscored(&p, 71), "{cg}: {:?}", p.store().list());
            assert_eq!(p.criu_unscored, 3);
        }
    }

    #[test]
    fn the_helpers_criu_check_before_the_dump_is_armed_is_not_scored() {
        // The helper's checks run `criu check` before it names the dump's
        // criu: the migration is under way, its cgroup ids not yet read.
        // criu probes memfds and attaches to a child of its own: 65.
        let (mut p, _d) = box_pipeline("box-criu-check");
        p.migrations
            .lock()
            .unwrap()
            .insert("m1".into(), BoxCgroups::default());
        p.helper_cgroup = |id| (id == "m1").then_some(HELPER);
        criu_restore(&mut p, 71, CRIU, HELPER, rpm("criu"));
        assert!(unscored(&p, 71), "{:?}", p.store().list());
        assert_eq!(p.migrations.lock().unwrap()["m1"].helper, Some(HELPER));
        // criu's fork is scored as ever.
        p.handle(&fork(71, 90));
        restore_signals(&mut p, 90);
        assert_eq!(score_of(&p, 90), 65.0);

        // A unit whose id can't be read proves nothing.
        let (mut p, _d) = box_pipeline("box-criu-check-unread");
        p.migrations
            .lock()
            .unwrap()
            .insert("m1".into(), BoxCgroups::default());
        p.helper_cgroup = |_| None;
        criu_restore(&mut p, 71, CRIU, HELPER, rpm("criu"));
        assert_eq!(score_of(&p, 71), 65.0);
    }

    #[test]
    fn criu_s_parasite_in_a_tree_being_dumped_is_not_scored() {
        for armed in [false, true] {
            let (mut p, _d) = pipeline(&format!("box-parasite-{armed}"));
            p.handle(&exec(60, "/tmp/x", 0));
            p.handle(&ev(EventKind::MemfdCreate, 60));
            p.handle(&exec(60, "/memfd:x (deleted)", EXEC_MEMFD | EXEC_FROM_TMP));
            p.handle(&fork(60, 61));
            p.handle(&exec(80, "/tmp/y", 0));
            let g = p.groups[&key(60)].clone();
            let cgs = BoxCgroups {
                dumping: armed,
                ..BoxCgroups::default()
            };
            p.migrations.lock().unwrap().insert(g, cgs);
            let before = (score_of(&p, 60), score_of(&p, 61));
            // Each member's memfd: the parasite's only while the dump is
            // armed, the tree's own before.
            p.handle(&ev(EventKind::MemfdCreate, 60));
            p.handle(&ev(EventKind::MemfdCreate, 61));
            let n = if armed { 2 } else { 0 };
            assert_eq!(p.criu_unscored, n, "armed {armed}");
            if armed {
                assert_eq!((score_of(&p, 60), score_of(&p, 61)), before);
            }
            // A stranger's memfd and a member's other signals score as ever.
            p.handle(&ev(EventKind::MemfdCreate, 80));
            p.handle(&ptrace_pid1(61));
            assert_eq!(p.criu_unscored, n);
            assert!(score_of(&p, 80) > 0.0);
            // Once the dump is off, a member's memfd is the tree's again.
            p.migrations.lock().unwrap().clear();
            p.handle(&ev(EventKind::MemfdCreate, 61));
            assert_eq!(p.criu_unscored, n);
        }
    }

    #[test]
    fn the_helpers_criu_is_scored_once_the_migration_ends() {
        let (mut p, _d) = box_pipeline("box-criu-ended");
        criu_restore(&mut p, 71, CRIU, BOX, rpm("criu"));
        assert!(unscored(&p, 71));
        p.migrations.lock().unwrap().clear();
        p.handle(&ev(EventKind::MemfdCreate, 71));
        p.handle(&ptrace_pid1(71));
        let l = p.store().list();
        assert_eq!((l.len(), l[0].max_score), (1, 65.0), "{l:?}");
    }

    #[test]
    fn a_deferred_signal_of_the_helpers_criu_is_judged_after_it_exits() {
        // The verdict lands only after criu has gone: nothing to read in
        // /proc, and the cgroup id from its exec still decides.
        let (mut p, _d) = box_pipeline("box-criu-deferred");
        exec_in(&mut p, 71, CRIU, BOX);
        restore_signals(&mut p, 71);
        assert_eq!(p.deferred.len(), 3);
        p.handle(&ev(EventKind::Exit, 71));
        p.verified(&exe_key(CRIU), rpm("criu"));
        assert_eq!(p.deferred.len(), 0);
        assert_eq!((p.store().open_count(), p.criu_unscored), (0, 3));
    }

    #[test]
    fn a_fork_of_the_helpers_criu_is_scored_during_the_migration() {
        // criu's forks become the copies: same image, same verdict, same
        // cgroup, but they never exec'd criu themselves.
        let (mut p, _d) = box_pipeline("box-criu-copy");
        criu_restore(&mut p, 71, CRIU, BOX, rpm("criu"));
        p.handle(&fork(71, 90));
        restore_signals(&mut p, 90);
        assert_eq!(score_of(&p, 71), 0.0);
        assert_eq!(score_of(&p, 90), 65.0);
        assert_eq!(p.store().open_count(), 1);
    }

    #[test]
    fn only_a_criu_the_helper_started_from_its_unit_goes_unscored() {
        // A copy let run early (a SIGCONT from outside) that execs criu
        // in -b: a fresh exec, verified, in the box's cgroup.
        let (mut p, _d) = box_pipeline("box-copy-execs-criu");
        criu_restore(&mut p, 71, CRIU, BOX, rpm("criu"));
        p.handle(&fork(71, 90));
        let mut e = exec(90, CRIU, 0);
        e.cgroup_id = BOX;
        p.handle(&e);
        p.verified(&exe_key(CRIU), rpm("criu"));
        restore_signals(&mut p, 90);
        assert_eq!(score_of(&p, 71), 0.0);
        assert_eq!(score_of(&p, 90), 65.0);
        // The parent: the helper's exe in -b, another exe in the helper's
        // unit, none known at all.
        for (i, parent) in [(HELPER_EXE, BOX), ("/usr/bin/bash", HELPER)]
            .into_iter()
            .enumerate()
        {
            let (mut p, _d) = box_pipeline(&format!("box-criu-parent-{i}"));
            exec_under(&mut p, parent, 71, CRIU, BOX);
            p.verified(&exe_key(CRIU), rpm("criu"));
            restore_signals(&mut p, 71);
            assert_eq!(score_of(&p, 71), 65.0, "{parent:?}");
        }
        let (mut p, _d) = box_pipeline("box-criu-orphan");
        let mut e = exec(71, CRIU, 0);
        e.cgroup_id = BOX;
        p.handle(&e);
        p.verified(&exe_key(CRIU), rpm("criu"));
        restore_signals(&mut p, 71);
        assert_eq!(score_of(&p, 71), 65.0);
    }

    #[test]
    fn only_a_verified_untainted_criu_in_a_migrations_cgroup_goes_unscored() {
        let scored = |name: &str, exe: &str, cg: u64, v: Verification| {
            let (mut p, _d) = box_pipeline(name);
            criu_restore(&mut p, 71, exe, cg, v);
            let l = p.store().list();
            assert_eq!(l.len(), 1, "{name}: {l:?}");
            assert_eq!(l[0].max_score, 65.0, "{name}");
        };
        // Another exe in the helper's unit and in the box's scope.
        scored("box-not-criu", "/usr/bin/x", HELPER, rpm("x"));
        scored("box-not-criu-b", "/usr/bin/x", BOX, rpm("x"));
        // criu elsewhere: another unit, the unit of an id not migrating,
        // a cgroup at a lookalike path, no cgroup id at all.
        scored("box-criu-sshd", CRIU, SSHD, rpm("criu"));
        scored("box-criu-m2", CRIU, M2, rpm("criu"));
        scored("box-criu-lookalike", CRIU, LOOKALIKE, rpm("criu"));
        scored("box-criu-no-cg", CRIU, 0, rpm("criu"));
        // A criu unproven: no verdict, or another file.
        scored("box-criu-unverified", CRIU, BOX, Verification::Unverified);
        scored("box-criu-modified", CRIU, BOX, Verification::Modified);
        // A criu with a loader variable in its environment.
        let (mut p, _d) = box_pipeline("box-criu-preload");
        exec_in(&mut p, 71, CRIU, BOX);
        p.handle(&exec_env(71, ENV_LOADER_VAR));
        p.verified(&exe_key(CRIU), rpm("criu"));
        restore_signals(&mut p, 71);
        assert_eq!(score_of(&p, 71), 65.0);
        // A criu something else has attached to.
        let (mut p, _d) = box_pipeline("box-criu-traced");
        exec_in(&mut p, 71, CRIU, BOX);
        p.verified(&exe_key(CRIU), rpm("criu"));
        let mut a = ev(EventKind::Ptrace, 95);
        a.ptrace_request = 16;
        a.target_tgid = 71;
        p.handle(&a);
        restore_signals(&mut p, 71);
        assert_eq!(score_of(&p, 71), 65.0);
    }

    #[test]
    fn unverified_memfd_self_clone_is_quarantined_after_the_deadline() {
        let (mut p, _d) = pipeline("fake-runc");
        runc_self_clone(&mut p, None);
        let l = p.store().list();
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].verdict, "would_quarantine");
        assert_eq!((l[0].max_score, l[0].root_tgid), (85.0, 60));
    }

    #[test]
    fn about_gives_the_incident_score_and_root_name() {
        let (mut p, _d) = pipeline("about");
        runc_self_clone(&mut p, None);
        let id = p.store().list()[0].id.clone();
        let (score, comm) = p.about(&id, None);
        assert!(score >= 85.0, "{score}");
        let root = p
            .store()
            .get(&crate::incident::IncidentId(id))
            .unwrap()
            .root;
        assert_eq!(comm, root.comm);
        // Not recorded yet: the job's first process names it.
        let first = p.table.get(&key(60)).unwrap().comm.clone();
        assert_eq!(p.about("AEG-unrecorded", Some(key(60))).1, first);
        assert_eq!(p.about("AEG-unrecorded", None), (0.0, String::new()));
    }

    #[test]
    fn a_payload_that_exits_before_its_verdict_is_still_scored() {
        let (mut p, _d) = pipeline("exit-early");
        p.handle(&exec(60, "/usr/bin/runc", 0));
        p.to_verify.clear();
        p.handle(&ev(EventKind::MemfdCreate, 60));
        p.handle(&exec(60, "/memfd:x (deleted)", EXEC_MEMFD | EXEC_FROM_TMP));
        assert_eq!(p.deferred.len(), 2);
        // Gone before the verdict: its signals must not go with it.
        p.handle(&ev(EventKind::Exit, 60));
        assert!(p.table.get(&key(60)).is_none());
        assert_eq!(p.deferred.len(), 2);
        p.flush_expired(Instant::now() + DEFER_DEADLINE + Duration::from_secs(1));
        let l = p.store().list();
        assert_eq!(l.len(), 1);
        assert_eq!(
            (l[0].verdict.as_str(), l[0].max_score),
            ("would_quarantine", 85.0)
        );
        // Scored, then forgotten: no state is left behind for the dead key.
        assert!(p.exited.is_empty());
        assert!(!p.groups.contains_key(&key(60)));
        assert_eq!(p.scorer.last_ts(&key(60)), 0);
    }

    #[test]
    fn shutdown_flush_scores_whatever_is_still_deferred() {
        let (mut p, _d) = pipeline("flush-all");
        p.handle(&exec(60, "/usr/bin/runc", 0));
        p.to_verify.clear();
        p.handle(&ev(EventKind::MemfdCreate, 60));
        p.handle(&exec(60, "/memfd:x (deleted)", EXEC_MEMFD | EXEC_FROM_TMP));
        p.flush_all();
        assert_eq!(p.deferred.len(), 0);
        assert_eq!(p.store().open_count(), 1);
    }

    #[test]
    fn a_verdict_that_lands_in_time_forgives_the_memfd_clone() {
        // The same as the verified case, but proving the verdict path (not
        // the deadline) is what cleared it: nothing is ever expired.
        let (mut p, _d) = pipeline("intime");
        p.handle(&exec(60, "/usr/bin/runc", 0));
        p.to_verify.clear();
        p.handle(&ev(EventKind::MemfdCreate, 60));
        assert_eq!(p.deferred.len(), 1);
        p.verified(&exe_key("/usr/bin/runc"), rpm("runc"));
        assert_eq!(p.store().open_count(), 0);
    }

    #[test]
    fn a_preloaded_runc_is_quarantined_even_once_verified() {
        let (mut p, _d) = pipeline("preload");
        p.env_auto = Some(|_| Some(b"LD_PRELOAD=/tmp/evil.so\0".to_vec()));
        runc_self_clone(&mut p, Some(rpm("runc")));
        let l = p.store().list();
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].verdict, "would_quarantine");
        let inc = p
            .store()
            .get(&crate::incident::IncidentId(l[0].id.clone()))
            .unwrap();
        assert!(
            inc.evidence.iter().any(|e| e
                .reason
                .ends_with("allowlist withheld: LD_PRELOAD, LD_AUDIT or LD_LIBRARY_PATH is set")),
            "{:?}",
            inc.evidence
        );
        // Recorded as the memfd it runs now, which nothing can verify.
        assert_eq!(
            inc.root.exe.as_deref(),
            Some("/memfd:runc_cloned (deleted)")
        );
        assert_eq!(inc.root.verification, "unverified");
    }

    fn evidence(p: &Pipeline) -> Vec<String> {
        let l = p.store().list();
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].verdict, "would_quarantine");
        let inc = p
            .store()
            .get(&crate::incident::IncidentId(l[0].id.clone()))
            .unwrap();
        inc.evidence.iter().map(|e| e.reason.clone()).collect()
    }

    #[test]
    fn preload_flag_on_exec_env_withholds_allowlist() {
        let (mut p, _d) = pipeline("exec-env-preload");
        p.env_auto = None;
        runc_self_clone_env(&mut p, Some(rpm("runc")), Some(ENV_LOADER_VAR));
        let ev = evidence(&p);
        assert!(
            ev.iter().any(|r| r
                .ends_with("allowlist withheld: LD_PRELOAD, LD_AUDIT or LD_LIBRARY_PATH is set")),
            "{ev:?}"
        );
    }

    #[test]
    fn clean_exec_env_forgives_verified_runc() {
        let (mut p, _d) = pipeline("exec-env-clean");
        p.env_auto = None;
        runc_self_clone_env(&mut p, Some(rpm("runc")), Some(0));
        assert_eq!(p.store().open_count(), 0);
    }

    #[test]
    fn missing_exec_env_fails_closed_at_deadline() {
        let (mut p, _d) = pipeline("exec-env-missing");
        p.env_auto = None;
        runc_self_clone_env(&mut p, Some(rpm("runc")), None);
        assert_eq!(p.deferred.len(), 2, "still waiting for the environment");
        p.flush_all();
        let ev = evidence(&p);
        assert!(ev.iter().any(|r| r.contains("could not be read")), "{ev:?}");
    }

    #[test]
    fn a_truncated_or_unreadable_exec_env_fails_closed() {
        for flags in [ENV_TRUNCATED, ENV_UNREADABLE] {
            let (mut p, _d) = pipeline(&format!("exec-env-{flags}"));
            p.env_auto = None;
            runc_self_clone_env(&mut p, Some(rpm("runc")), Some(flags));
            let ev = evidence(&p);
            assert!(ev.iter().any(|r| r.contains("could not be read")), "{ev:?}");
        }
    }

    #[test]
    fn live_exec_never_reads_proc_env() {
        let (mut p, _d) = pipeline("exec-env-noproc");
        p.env_auto = None;
        p.handle(&exec(60, "/usr/bin/runc", 0));
        assert!(p.table.get(&key(60)).unwrap().env_pending);
        p.handle(&exec_env(60, 0));
        assert!(p.to_read_env.is_empty());
        let me = p.table.get(&key(60)).unwrap();
        assert!(!me.env_pending);
        assert_eq!(me.taint(), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn late_found_process_still_reads_proc_env() {
        // This test process stands in for one that predates the daemon:
        // its exe is on the verify list, and no ExecEnv will come for it.
        let (mut p, _d) = pipeline("late-env");
        p.env_auto = None;
        let me = std::process::id();
        let mut e = ev(EventKind::MemfdCreate, me);
        e.start_time_ns = proc_start_ns(me).unwrap();
        p.handle(&e);
        let jobs = std::mem::take(&mut p.to_read_env);
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].0.tgid, me);
    }

    #[test]
    fn signals_wait_for_the_kernels_environment_verdict() {
        let (mut p, _d) = pipeline("env-async");
        p.env_auto = None;
        p.handle(&exec(60, "/usr/bin/runc", 0));
        assert!(p.table.get(&key(60)).unwrap().env_pending);
        p.verified(&exe_key("/usr/bin/runc"), rpm("runc"));
        p.handle(&ev(EventKind::MemfdCreate, 60));
        assert_eq!(p.deferred.len(), 1, "waits for the environment");
        p.handle(&exec_env(60, 0));
        assert_eq!(p.deferred.len(), 0);
        p.handle(&exec(60, "/memfd:x (deleted)", EXEC_MEMFD | EXEC_FROM_TMP));
        assert_eq!(p.store().open_count(), 0);
    }

    #[test]
    fn an_environment_verdict_that_never_comes_taints_after_its_deadline() {
        let (mut p, _d) = pipeline("env-stuck");
        p.env_auto = None;
        p.handle(&exec(60, "/usr/bin/runc", 0));
        p.verified(&exe_key("/usr/bin/runc"), rpm("runc"));
        p.handle(&ev(EventKind::MemfdCreate, 60));
        p.handle(&exec(60, "/memfd:x (deleted)", EXEC_MEMFD | EXEC_FROM_TMP));
        assert_eq!(p.deferred.len(), 2);
        // Not yet: the loop doesn't wait, it just hasn't heard.
        p.flush_expired(Instant::now());
        assert_eq!(p.deferred.len(), 2);
        p.flush_expired(Instant::now() + ENV_DEADLINE + Duration::from_millis(1));
        assert_eq!(p.deferred.len(), 0);
        let l = p.store().list();
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].verdict, "would_quarantine");
        // A late answer changes nothing.
        p.handle(&exec_env(60, 0));
        assert_eq!(p.store().list()[0].verdict, "would_quarantine");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_superseded_proc_read_for_the_same_image_is_ignored() {
        let (mut p, _d) = pipeline("env-seq");
        p.env_auto = None;
        let me = std::process::id();
        let st = proc_start_ns(me).unwrap();
        let mut e = ev(EventKind::MemfdCreate, me);
        e.start_time_ns = st;
        p.handle(&e);
        let old = std::mem::take(&mut p.to_read_env)[0];
        // It re-execs the very same file: same key, same image, and the
        // kernel answers for the new image instead.
        let exe = std::env::current_exe().unwrap();
        let md = std::fs::metadata(&exe).unwrap();
        let mut x = exec(me, exe.to_str().unwrap(), 0);
        x.start_time_ns = st;
        x.exe_ino = std::os::unix::fs::MetadataExt::ino(&md);
        let dev = std::os::unix::fs::MetadataExt::dev(&md);
        x.exe_dev = (libc::major(dev) << 20) | libc::minor(dev);
        p.handle(&x);
        assert!(p.to_read_env.is_empty());
        let k = old.0;
        assert_eq!(p.env_reads[&k].0 .1, old.1, "same image");
        // The old read lands late, and clean. It must not count.
        p.env_read(old, Some(b"PATH=/usr/bin\0".to_vec()));
        assert!(p.table.get(&k).unwrap().env_pending);
        // The kernel's does.
        let mut v = exec_env(me, 0);
        v.start_time_ns = st;
        p.handle(&v);
        assert_eq!(p.table.get(&k).unwrap().taint(), None);
    }

    #[test]
    fn a_reader_that_blocks_forever_never_blocks_the_caller() {
        fn stuck(_: u32, _: u64, _: (u64, u64)) -> Option<Vec<u8>> {
            loop {
                std::thread::park();
            }
        }
        let r = EnvReaders::with(stuck, 2);
        let (tx, rx) = std::sync::mpsc::channel();
        let t = Instant::now();
        for i in 0..4 {
            let tx = tx.clone();
            r.spawn((key(i), (0, 0), 0), move |j, env| {
                let _ = tx.send((j.0.tgid, env));
            });
        }
        assert!(t.elapsed() < Duration::from_secs(1));
        // Two threads are stuck; the two past the cap fail at once.
        let mut got: Vec<_> = rx.try_iter().collect();
        got.sort();
        assert_eq!(got, [(2, None), (3, None)]);
    }

    #[test]
    fn a_ptraced_runc_is_quarantined_even_once_verified() {
        let (mut p, _d) = pipeline("traced");
        p.handle(&exec(60, "/usr/bin/runc", 0));
        p.verified(&exe_key("/usr/bin/runc"), rpm("runc"));
        let mut a = ev(EventKind::Ptrace, 99);
        a.ptrace_request = 0x4206;
        a.target_tgid = 60;
        p.handle(&a);
        p.handle(&ev(EventKind::MemfdCreate, 60));
        p.handle(&exec(60, "/memfd:x (deleted)", EXEC_MEMFD | EXEC_FROM_TMP));
        let l = p.store().list();
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].verdict, "would_quarantine");
    }

    #[test]
    fn only_allowlisted_executables_are_verified() {
        let (mut p, _d) = pipeline("not-listed");
        p.handle(&exec(60, "/usr/bin/zzz", 0));
        assert!(p.to_verify.is_empty());
        assert!(p.pending.is_empty());
        // Nothing to wait for, so nothing is deferred either.
        p.handle(&ev(EventKind::MemfdCreate, 60));
        assert_eq!(p.deferred.len(), 0);
        p.handle(&exec(61, "/usr/bin/runc", 0));
        assert_eq!(lookups(&p.to_verify), paths(&["/usr/bin/runc"]));
    }

    #[test]
    fn the_deadline_outlasts_a_slow_verification() {
        let (mut p, _d) = pipeline("slow");
        p.handle(&exec(60, "/usr/bin/runc", 0));
        p.handle(&ev(EventKind::MemfdCreate, 60));
        // Two rpm calls at their timeout: still waiting.
        p.flush_expired(Instant::now() + 2 * RPM_TIMEOUT);
        assert_eq!(p.deferred.len(), 1);
        p.verified(&exe_key("/usr/bin/runc"), rpm("runc"));
        assert_eq!(p.deferred.len(), 0);
        assert_eq!(p.store().open_count(), 0);
    }

    #[test]
    fn deferred_queue_has_a_global_cap() {
        let (mut p, _d) = pipeline("global-cap");
        let procs = MAX_DEFERRED / MAX_DEFERRED_PER_PROC + 2;
        for t in 0..procs as u32 {
            p.handle(&exec(10_000 + t, "/usr/bin/x", 0));
            for _ in 0..MAX_DEFERRED_PER_PROC {
                p.handle(&ev(EventKind::MemfdCreate, 10_000 + t));
            }
        }
        assert_eq!(p.deferred.len(), MAX_DEFERRED);
        assert_eq!(
            p.deferred_overflow as usize,
            procs * MAX_DEFERRED_PER_PROC - MAX_DEFERRED
        );
        assert_eq!(p.held.values().sum::<usize>(), MAX_DEFERRED);
        p.verified(&exe_key("/usr/bin/x"), rpm("x"));
        assert_eq!(p.deferred.len(), 0);
        assert!(p.held.is_empty() && p.deferred.is_empty());
    }

    fn timeline_len(p: &Pipeline) -> usize {
        let l = p.store().list();
        assert_eq!(l.len(), 1, "{l:?}");
        p.store()
            .timeline(&crate::incident::IncidentId(l[0].id.clone()))
            .unwrap()
            .len()
    }

    #[test]
    fn an_open_incident_records_only_what_is_new() {
        let (mut p, d) = pipeline_with("quiet", Sinks::jsonl_at);
        let at = |mut e: Event, secs: u64| {
            e.ts_ns = secs * 1_000_000_000;
            e
        };
        let mx = || exec(60, "/memfd:x (deleted)", EXEC_MEMFD | EXEC_FROM_TMP);
        // Unverified memfd exec: 85, an incident at quarantine at once.
        p.handle(&exec(60, "/tmp/x", 0));
        p.handle(&at(ev(EventKind::MemfdCreate, 60), 1));
        p.handle(&at(mx(), 1));
        assert_eq!(timeline_len(&p), 1);
        // A thousand more of the same add nothing, though the tier stays
        // up: each memfd exec tops its kind back up to 65.
        for i in 0..1000 {
            p.handle(&at(mx(), 2 + i / 100));
        }
        assert_eq!(timeline_len(&p), 1);
        assert_eq!(p.incident_suppressed, 1000);
        // A process in the tree showing a kind for the first time is news.
        p.handle(&fork(60, 61));
        p.handle(&at(ev(EventKind::MemfdCreate, 61), 20));
        assert_eq!(timeline_len(&p), 2);
        // A minute after that, one heartbeat, then quiet again.
        p.handle(&at(mx(), 81));
        p.handle(&at(mx(), 82));
        assert_eq!(timeline_len(&p), 3);
        assert_eq!(p.incident_suppressed, 1001);
        // Telemetry follows the records one for one.
        let log = d.0.with_extension("jsonl");
        let n = std::fs::read_to_string(&log).unwrap().lines().count();
        let _ = std::fs::remove_file(&log);
        assert_eq!(n, 3);
    }

    #[test]
    fn a_decision_dropped_on_a_full_queue_is_not_taken_as_said() {
        let (mut p, _d) = pipeline("full");
        // A writer queue with room for one.
        let (tx, rx) = std::sync::mpsc::sync_channel::<RecordJob>(1);
        p.incidents.tx = Some(tx);
        let mx = || exec(60, "/memfd:x (deleted)", EXEC_MEMFD | EXEC_FROM_TMP);
        p.handle(&exec(60, "/tmp/x", 0));
        p.handle(&ev(EventKind::MemfdCreate, 60));
        // The opening record takes the one slot; nothing drains it.
        p.handle(&mx());
        // A new process with a new kind: news, but the queue is full.
        p.handle(&fork(60, 61));
        p.handle(&ev(EventKind::MemfdCreate, 61));
        assert_eq!(p.incident_dropped, 1);
        assert_eq!(p.incident_suppressed, 0);
        // Room again: the same news is still news, and gets through.
        assert_eq!(rx.try_iter().count(), 1, "the opening record");
        p.handle(&ev(EventKind::MemfdCreate, 61));
        assert_eq!(rx.try_iter().count(), 1);
        assert_eq!(p.incident_suppressed, 0);
        // Said now, so a repeat is not.
        p.handle(&ev(EventKind::MemfdCreate, 61));
        assert_eq!(p.incident_suppressed, 1);
    }

    #[test]
    fn an_exited_member_leaves_nothing_in_the_incident_state() {
        let (mut p, _d) = pipeline("prune");
        let mx = || exec(60, "/memfd:x (deleted)", EXEC_MEMFD | EXEC_FROM_TMP);
        p.handle(&exec(60, "/tmp/x", 0));
        p.handle(&ev(EventKind::MemfdCreate, 60));
        p.handle(&mx());
        p.handle(&fork(60, 61));
        p.handle(&ev(EventKind::MemfdCreate, 61));
        let g = p.groups[&key(61)].clone();
        assert!(p.spoken[&g].seen.contains_key(&key(61)));
        p.handle(&ev(EventKind::Exit, 61));
        assert!(!p.spoken[&g].seen.contains_key(&key(61)));
        assert!(p.spoken[&g].seen.contains_key(&key(60)));
    }

    #[test]
    fn what_runs_in_a_box_scores_into_its_incident() {
        let (mut p, _d) = pipeline("joined");
        p.handle(&exec(60, "/tmp/x", 0));
        p.handle(&ev(EventKind::MemfdCreate, 60));
        p.handle(&exec(60, "/memfd:x (deleted)", EXEC_MEMFD | EXEC_FROM_TMP));
        let g = p.groups[&key(60)].clone();
        // A copy in the box's cgroup, its parent (the restore's criu)
        // gone, whose own score alone would open nothing.
        let mut e = exec(70, "/usr/sbin/criu", 0);
        e.cgroup_id = 777;
        p.handle(&e);
        p.handle(&fork(70, 71));
        p.handle(&ev(EventKind::Exit, 70));
        p.joined.lock().unwrap().push((777, g.clone()));
        p.handle(&ev(EventKind::MemfdCreate, 71));
        assert_eq!(p.groups.get(&key(71)), Some(&g));
        assert!(p.joined.lock().unwrap().is_empty());
        // Filed into that incident, not a new one.
        assert_eq!(p.store().list().len(), 1);
        let id = crate::incident::IncidentId(g);
        let tl = p.store().timeline(&id).unwrap();
        assert!(tl.iter().any(|l| l["tgid"] == 71), "{tl:?}");
        // Another cgroup is no member.
        p.handle(&exec(80, "/usr/sbin/other", 0));
        p.handle(&ev(EventKind::MemfdCreate, 80));
        assert!(!p.groups.contains_key(&key(80)));
    }

    #[test]
    fn a_box_member_is_scored_but_never_given_a_scope_job() {
        let (mut p, _d) = pipeline("joined-enforce");
        p.mode = Mode::Enforce;
        p.handle(&exec(60, "/tmp/x", 0));
        p.handle(&ev(EventKind::MemfdCreate, 60));
        p.handle(&exec(60, "/memfd:x (deleted)", EXEC_MEMFD | EXEC_FROM_TMP));
        let g = p.groups[&key(60)].clone();
        assert!(!p.to_enforce.is_empty(), "the tree itself is quarantined");
        p.to_enforce.clear();
        let mut e = exec(70, "/usr/sbin/criu", 0);
        e.cgroup_id = 777;
        p.handle(&e);
        p.handle(&fork(70, 71));
        p.handle(&ev(EventKind::Exit, 70));
        p.joined.lock().unwrap().push((777, g.clone()));
        // It scores and is recorded, then exits before any job could run:
        // nothing may have asked for it to be moved.
        p.handle(&ev(EventKind::MemfdCreate, 71));
        p.handle(&ev(EventKind::Exit, 71));
        let id = crate::incident::IncidentId(g);
        assert!(p
            .store()
            .timeline(&id)
            .unwrap()
            .iter()
            .any(|l| l["tgid"] == 71));
        assert!(p.to_enforce.is_empty(), "{:?}", p.to_enforce.len());
    }

    #[test]
    fn a_rising_tier_is_always_recorded() {
        let (mut p, _d) = pipeline("rise");
        // Shell at 65 (throttle), then a ptrace in the same process: 110.
        split_chain(&mut p, 80, 81, 80);
        let tl = p
            .store()
            .timeline(&crate::incident::IncidentId(p.store().list()[0].id.clone()))
            .unwrap();
        let tiers: Vec<&str> = tl.iter().map(|l| l["tier"].as_str().unwrap()).collect();
        // The shell's scan opens it; the child's first tmp exec is news;
        // its ptrace lifts the incident to quarantine.
        assert_eq!(tiers, ["throttle", "throttle", "quarantine"], "{tl:?}");
        // Each line carries only the evidence that is new with it.
        assert!(tl
            .iter()
            .all(|l| l["evidence"].as_array().unwrap().len() == 1));
    }

    #[test]
    fn deferred_queue_overflow_scores_at_once_and_counts() {
        let (mut p, _d) = pipeline("overflow");
        p.handle(&exec(90, "/usr/bin/x", 0));
        p.to_verify.clear();
        for _ in 0..MAX_DEFERRED_PER_PROC + 5 {
            p.handle(&ev(EventKind::MemfdCreate, 90));
        }
        assert_eq!(p.deferred.len(), MAX_DEFERRED_PER_PROC);
        assert_eq!(p.deferred_overflow, 5);
    }

    fn connect(tgid: u32, port: u16) -> Event {
        let mut e = ev(EventKind::Connect, tgid);
        e.family = 2;
        e.daddr[..4].copy_from_slice(&[127, 0, 0, 1]);
        e.dport = port;
        e.ret = -111;
        e
    }

    fn ptrace_pid1(tgid: u32) -> Event {
        let mut e = ev(EventKind::Ptrace, tgid);
        e.ptrace_request = 16;
        e.target_tgid = 1;
        e
    }

    /// A shell `parent` (exec'd from /tmp by verified bash 79) and a child
    /// `child` that execs /tmp/st and attaches to pid 1. The child forks
    /// from `child_parent` before the shell scans, so it never inherits
    /// the scan: no single process reaches quarantine.
    fn split_chain(p: &mut Pipeline, parent: u32, child: u32, child_parent: u32) {
        p.handle(&exec(79, "/usr/bin/bash", 0));
        p.verified(&exe_key("/usr/bin/bash"), rpm("bash"));
        p.handle(&fork(79, parent));
        p.handle(&exec(parent, "/tmp/xsh", EXEC_FROM_TMP));
        p.verified(&exe_key("/tmp/xsh"), Verification::Unverified);
        p.handle(&fork(child_parent, child));
        for port in 0..20 {
            p.handle(&connect(parent, 40000 + port));
        }
        p.handle(&exec(child, "/tmp/st", EXEC_FROM_TMP));
        p.verified(&exe_key("/tmp/st"), Verification::Unverified);
        p.handle(&ptrace_pid1(child));
        p.to_verify.clear();
        assert_eq!(p.deferred.len(), 0);
    }

    #[test]
    fn chain_split_across_processes_is_judged_as_one_incident() {
        let (mut p, _d) = pipeline("split");
        // Shell: tmp exec 25 + scan 40 = 65. Child: tmp exec 25 (inherited
        // from the shell before its scan) + ptrace 45 = 70. Incident: the
        // strongest of each kind, 25 + 40 + 45 = 110.
        split_chain(&mut p, 80, 81, 80);
        let l = p.store().list();
        assert_eq!(l.len(), 1, "{l:?}");
        assert_eq!(l[0].verdict, "would_quarantine");
        assert_eq!(l[0].max_score, 110.0);
        // Evidence keeps per-process attribution: the ptrace is the child's.
        let inc = p
            .store()
            .get(&crate::incident::IncidentId(l[0].id.clone()))
            .unwrap();
        let tgids: Vec<u32> = inc.process_tree.iter().map(|m| m.tgid).collect();
        assert_eq!(tgids, [80, 81]);
    }

    #[test]
    fn member_joining_at_its_exec_is_recorded_as_the_new_image() {
        let (mut p, _d) = pipeline("image");
        // The child joins on the tmp exec of /tmp/st. Its member entry is
        // the image it runs from then on, not the shell it was forked as.
        split_chain(&mut p, 80, 81, 80);
        let l = p.store().list();
        let inc = p
            .store()
            .get(&crate::incident::IncidentId(l[0].id.clone()))
            .unwrap();
        let exes: Vec<_> = inc
            .process_tree
            .iter()
            .map(|m| m.exe.as_deref().unwrap())
            .collect();
        assert_eq!(exes, ["/tmp/xsh", "/tmp/st"]);
        // Evidence names its signal by the stable weight key, and the
        // detail a variant carries goes in the reason.
        let ev: Vec<_> = inc
            .evidence
            .iter()
            .map(|e| (e.signal.as_str(), e.reason.as_str()))
            .collect();
        assert_eq!(
            ev,
            [
                ("tmp_exec", "exec from a temp directory (/tmp/xsh)"),
                ("egress_scan", "egress scan (10 distinct targets)"),
                ("tmp_exec", "exec from a temp directory (/tmp/st)"),
                (
                    "ptrace_system_daemon",
                    "ptrace attach to a system daemon (pid 1)"
                ),
            ]
        );
    }

    #[test]
    fn first_telemetry_record_names_the_incident_dir() {
        // A real writer channel, drained only after the events: telemetry
        // is emitted before any incident directory exists, as in the daemon.
        let (mut p, d) = pipeline_with("tel", Sinks::jsonl_at);
        let (tx, rx) = std::sync::mpsc::sync_channel::<RecordJob>(256);
        p.incidents.tx = Some(tx);
        split_chain(&mut p, 80, 81, 80);
        for (dec, tree, mode, id, in_box) in rx.try_iter() {
            p.store()
                .record_as(&dec, &tree, mode, Some(&id), in_box)
                .unwrap();
        }
        let log = d.0.with_extension("jsonl");
        let text = std::fs::read_to_string(&log).unwrap();
        let _ = std::fs::remove_file(&log);
        let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        let id = first["incident"].as_str().unwrap();
        assert!(!id.is_empty(), "{first}");
        assert!(d.0.join(id).join("incident.json").exists(), "{id}");
        // Every record of this one incident carries the same id.
        for l in text.lines() {
            let r: serde_json::Value = serde_json::from_str(l).unwrap();
            assert_eq!(r["incident"], id);
        }
    }

    fn tgids(pids: &[ProcKey]) -> Vec<u32> {
        pids.iter().map(|k| k.tgid).collect()
    }

    #[test]
    fn audit_mode_emits_no_enforce_jobs() {
        let (mut p, _d) = pipeline("enf-audit");
        split_chain(&mut p, 80, 81, 80);
        assert!(p.to_enforce.is_empty());
    }

    #[test]
    fn enforce_mode_emits_throttle_then_quarantine_once() {
        let (mut p, _d) = pipeline("enf-on");
        p.mode = Mode::Enforce;
        split_chain(&mut p, 80, 81, 80);
        let id = p.store().list()[0].id.clone();
        // bash 79, the shell's parent, is never in either set.
        match &p.to_enforce[..] {
            [EnforceJob::Throttle { id: a, pids: t }, EnforceJob::Quarantine { id: b, pids: q }] => {
                assert_eq!((a, b), (&id, &id));
                assert_eq!(tgids(t), [80, 81]);
                assert_eq!(tgids(q), [80, 81]);
            }
            j => panic!("{j:?}"),
        }
    }

    #[test]
    fn newcomer_to_a_quarantined_incident_gets_its_own_job() {
        let (mut p, _d) = pipeline("enf-new");
        p.mode = Mode::Enforce;
        split_chain(&mut p, 80, 81, 80);
        p.to_enforce.clear();
        // Already covered: a member scoring again sends nothing.
        p.handle(&ptrace_pid1(81));
        assert!(p.to_enforce.is_empty());
        // Past the fork window, so the fork alone sends nothing.
        let at = Instant::now() - FORK_WINDOW;
        p.enforced.values_mut().for_each(|e| e.at = at);
        p.handle(&fork(80, 90));
        assert!(p.to_enforce.is_empty());
        p.handle(&exec(90, "/tmp/z", EXEC_FROM_TMP));
        p.verified(&exe_key("/tmp/z"), Verification::Unverified);
        match &p.to_enforce[..] {
            [EnforceJob::Quarantine { pids, .. }] => assert_eq!(tgids(pids), [90]),
            j => panic!("{j:?}"),
        }
    }

    #[test]
    fn a_quiet_child_of_an_enforced_tree_gets_a_job_at_its_fork() {
        let (mut p, _d) = pipeline("enf-fork");
        p.mode = Mode::Enforce;
        split_chain(&mut p, 80, 81, 80);
        p.to_enforce.clear();
        // Never scores: forked between the decision and the hold.
        p.handle(&fork(81, 91));
        p.handle(&fork(91, 92));
        // An unrelated fork, and a repeat, send nothing.
        p.handle(&fork(79, 93));
        p.handle(&fork(81, 91));
        match &p.to_enforce[..] {
            [EnforceJob::Fork {
                tier: Tier::Quarantine,
                pid: a,
                ..
            }, EnforceJob::Fork {
                tier: Tier::Quarantine,
                pid: b,
                ..
            }] => {
                assert_eq!((a.tgid, b.tgid), (91, 92));
            }
            j => panic!("{j:?}"),
        }
    }

    fn throttled(p: &mut Pipeline, id: &str, tgid: u32) {
        p.enforced.insert(
            id.into(),
            Enforced {
                tier: Tier::Throttle,
                covered: [key(tgid)].into(),
                at: Instant::now(),
                ended: false,
            },
        );
    }

    #[test]
    fn a_forking_throttled_tree_stays_bounded() {
        let (mut p, _d) = pipeline("enf-fork-many");
        p.mode = Mode::Enforce;
        throttled(&mut p, "AEG-t", 80);
        // aegisd never acts on itself, so its own pid (the test's, which
        // can fall in this range) is skipped.
        let me = std::process::id();
        for c in (1000..).filter(|&c| c != me).take(1000) {
            p.handle(&fork(80, c));
            p.handle(&ev(EventKind::Exit, c));
        }
        // Each child had its job; the exited ones are no longer kept.
        assert_eq!(p.to_enforce.len(), 1000);
        assert_eq!(p.enforced["AEG-t"].covered.len(), 1);
        // Past the window, or once an admin ended it: no more jobs.
        p.to_enforce.clear();
        p.enforced.get_mut("AEG-t").unwrap().at = Instant::now() - FORK_WINDOW;
        p.handle(&fork(80, 2000));
        throttled(&mut p, "AEG-u", 81);
        p.enforcement_ended("AEG-u");
        p.handle(&fork(81, 2001));
        assert!(p.to_enforce.is_empty());
        assert_eq!(p.enforced["AEG-t"].covered.len(), 1);
    }

    #[test]
    fn a_child_of_a_throttled_tree_is_throttled_too() {
        let (mut p, _d) = pipeline("enf-fork-t");
        p.mode = Mode::Enforce;
        throttled(&mut p, "AEG-t", 80);
        p.handle(&fork(80, 90));
        match &p.to_enforce[..] {
            [EnforceJob::Fork {
                id,
                tier: Tier::Throttle,
                pid,
            }] => {
                assert_eq!((id.as_str(), pid.tgid), ("AEG-t", 90));
            }
            j => panic!("{j:?}"),
        }
        // Audit mode queues nothing.
        p.to_enforce.clear();
        p.mode = Mode::Audit;
        p.handle(&fork(80, 94));
        assert!(p.to_enforce.is_empty());
    }

    #[test]
    fn unrelated_incidents_do_not_aggregate() {
        let (mut p, _d) = pipeline("unrelated");
        // The child forks from bash, not the shell: two separate trees.
        split_chain(&mut p, 80, 81, 79);
        let mut l = p.store().list();
        l.sort_by_key(|i| i.root_tgid);
        assert_eq!(l.len(), 2, "{l:?}");
        assert_eq!(
            (l[0].root_tgid, l[0].verdict.as_str()),
            (80, "would_throttle")
        );
        assert_eq!(
            (l[1].root_tgid, l[1].verdict.as_str()),
            (81, "would_throttle")
        );
        assert_eq!((l[0].max_score, l[1].max_score), (65.0, 70.0));
    }

    #[test]
    fn pid_1_is_never_an_incident_member() {
        let (mut p, _d) = pipeline("pid1");
        p.handle(&fork(1, 85));
        p.handle(&exec(85, "/tmp/x", EXEC_FROM_TMP));
        p.verified(&exe_key("/tmp/x"), Verification::Unverified);
        p.handle(&ptrace_pid1(85));
        let l = p.store().list();
        assert_eq!(l.len(), 1);
        let inc = p
            .store()
            .get(&crate::incident::IncidentId(l[0].id.clone()))
            .unwrap();
        assert!(inc.process_tree.iter().all(|m| !matches!(m.tgid, 1 | 2)));
        assert!(p.groups.keys().all(|k| !matches!(k.tgid, 1 | 2)));
    }

    #[test]
    fn verification_is_deduped_and_lands_when_done() {
        let (mut p, _d) = pipeline("dedupe");
        p.handle(&exec(70, "/usr/bin/x", 0));
        p.handle(&fork(70, 71));
        p.handle(&exec(72, "/usr/bin/x", 0));
        // Pid 73 moved on to another binary before the verdict came back.
        p.handle(&exec(73, "/usr/bin/x", 0));
        p.handle(&exec(73, "/usr/bin/y", 0));
        assert_eq!(lookups(&p.to_verify), paths(&["/usr/bin/x", "/usr/bin/y"]));
        assert_eq!(
            p.table.get(&key(70)).unwrap().verification,
            Verification::Unverified
        );
        p.verified(&exe_key("/usr/bin/x"), rpm("x"));
        for t in [70, 71, 72] {
            assert_eq!(p.table.get(&key(t)).unwrap().verification, rpm("x"), "{t}");
        }
        assert_eq!(
            p.table.get(&key(73)).unwrap().verification,
            Verification::Unverified
        );
        // Done means done: the next exec of x asks again (the Verifier caches).
        p.handle(&exec(74, "/usr/bin/x", 0));
        assert_eq!(
            p.to_verify.last().map(|j| j.0.as_path()),
            Some(Path::new("/usr/bin/x"))
        );
    }

    #[test]
    fn pending_cap_skips_and_counts() {
        let (mut p, _d) = pipeline("cap");
        for i in 0..MAX_PENDING + 3 {
            let path = format!("/usr/bin/x{i}");
            p.handle(&exec(1000 + i as u32, &path, 0));
        }
        assert_eq!(p.pending.len(), MAX_PENDING);
        assert_eq!(p.verify_skipped, 3);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn late_found_process_takes_its_exe_from_proc_and_is_verified() {
        let (mut p, _d) = pipeline("late");
        let me = std::process::id();
        let st = proc_start_ns(me).unwrap();
        let mut e = ev(EventKind::MemfdCreate, me);
        e.start_time_ns = st;
        p.handle(&e);
        let exe = std::env::current_exe().unwrap();
        let k = ProcKey {
            tgid: me,
            start_time_ns: st,
        };
        assert_eq!(p.table.get(&k).unwrap().exe.as_ref(), Some(&exe));
        assert_eq!(
            lookups(&std::mem::take(&mut p.to_verify)),
            std::slice::from_ref(&exe)
        );
    }

    #[test]
    fn incident_write_failure_is_counted_not_fatal() {
        let (mut p, d) = pipeline("fail");
        std::fs::remove_dir_all(&d.0).unwrap();
        runc_self_clone(&mut p, None);
        assert!(p.incident_errors() >= 1);
        assert_eq!(p.store().open_count(), 0);
        // And the pipeline keeps going.
        p.handle(&ev(EventKind::Exit, 60));
        assert!(p.table.get(&key(60)).is_none());
    }

    #[test]
    fn same_path_different_inode_is_verified_separately() {
        let (mut p, _d) = pipeline("inode");
        p.handle(&exec(80, "/usr/bin/python3", 0));
        // A second process shows the same path but runs another file.
        let mut e = exec(81, "/usr/bin/python3", 0);
        e.exe_ino = 81;
        p.handle(&e);
        assert_eq!(p.to_verify.len(), 2, "no shared verdict across inodes");
        p.verified(&exe_key("/usr/bin/python3"), rpm("python3"));
        assert_eq!(p.table.get(&key(80)).unwrap().verification, rpm("python3"));
        assert_eq!(
            p.table.get(&key(81)).unwrap().verification,
            Verification::Unverified
        );
    }

    #[test]
    fn a_verdict_lands_only_on_the_inode_it_was_for() {
        // Pid 90 runs the host's x (inode 1), then a chroot's x (inode 2).
        // Whichever verdict lands last, the host's must not stick to it.
        for host_last in [true, false] {
            let (mut p, _d) = pipeline(if host_last { "inode-a" } else { "inode-b" });
            let mut a = exec(90, "/usr/bin/x", 0);
            a.exe_ino = 1;
            p.handle(&a);
            let mut b = exec(90, "/usr/bin/x", 0);
            b.exe_ino = 2;
            p.handle(&b);
            let (ka, kb) = (
                (PathBuf::from("/usr/bin/x"), (0, 1)),
                (PathBuf::from("/usr/bin/x"), (0, 2)),
            );
            if host_last {
                p.verified(&kb, Verification::Unverified);
                p.verified(&ka, rpm("x"));
            } else {
                p.verified(&ka, rpm("x"));
                p.verified(&kb, Verification::Unverified);
            }
            assert_eq!(
                p.table.get(&key(90)).unwrap().verification,
                Verification::Unverified,
                "host_last={host_last}"
            );
        }
    }
}
