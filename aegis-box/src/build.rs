// SPDX-License-Identifier: MIT OR Apache-2.0
//! One job, start to end (design §4.1, §4.2 steps 6 to 9, §4.5). A
//! migrate checks everything before it creates anything. Then it builds:
//! the image, in the host's mount namespace; then the box init, started
//! in the -b scope, which makes the box's mount tree from the tree's own
//! and becomes PID 1 of the box. Then criu dumps the tree, restores it in
//! the box, stopped, and the helper checks the copies. Any failure takes
//! down what was built and leaves the tree as it was, frozen in its -q
//! scope.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aegis_proto::boxed::{read_job, BoxResult, Job, JobOp, Seeded, Stage};

use crate::check::Tree;
use crate::mounts::{self, Mount, Planned};
use crate::BOX_TMPFS_MB;
use crate::{
    criu, ends, image, net, run_prog, scope, seed, teardown, verify, ExternalEnd, Refusal,
};

/// Overlay mount flags: `nodev` only. Not `nosuid`: setuid programs in
/// the box behave as they did on the host.
pub const OVERLAY_FLAGS: libc::c_ulong = libc::MS_NODEV;
/// Overlay options: the upper layer holds only whole files, plain
/// directories, opaque markers and whiteouts.
pub const OVERLAY_OPTS: &str = "redirect_dir=off,metacopy=off,index=off";

/// runc's default masked paths: files get `/dev/null`, directories an
/// empty read-only tmpfs.
pub const MASKED: [&str; 12] = [
    "/proc/acpi",
    "/proc/asound",
    "/proc/interrupts",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/proc/sched_debug",
    "/proc/scsi",
    "/sys/firmware",
    "/sys/devices/virtual/powercap",
];
/// runc's default read-only paths.
pub const READ_ONLY: [&str; 5] = [
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
];
/// Hidden in the box under an empty read-only tmpfs: Aegis's own state,
/// where every incident's dump images and evidence live, its config
/// (telemetry tokens, a webhook URL), and the honeypot's (the CA key,
/// other incidents' captured sessions). The box needs none of them: the
/// CA is read from the host and copied in before these are hidden.
pub const HIDDEN: [&str; 3] = [
    "/var/lib/aegis-v2",
    "/etc/aegis-v2",
    "/var/lib/aegis-honeypot",
];
/// What the box's `/dev` holds. `ptmx` is a link to the box's own
/// devpts, never the host's node.
pub const DEV_SET: [&str; 7] = ["null", "zero", "full", "random", "urandom", "tty", "ptmx"];

/// Present from the end of the check until the result is in place:
/// the one sign a build of this run's is in progress. It holds the stage
/// the run is in.
pub const BUILDING: &str = "building";
/// The dump handshake with aegisd (design §4.3): the helper writes
/// criu's PID here before criu runs, and starts criu only once aegisd
/// has put the tree's holds in the dump state naming that PID and says
/// so with `DUMP_ARMED`.
pub const CRIU_PID: &str = "criu.pid";
pub const DUMP_ARMED: &str = "dump-armed";
/// How long aegisd has to arm the dump.
pub const ARM_LIMIT: Duration = Duration::from_secs(10);
/// How long criu has for the dump, and for the restore.
const DUMP_LIMIT: Duration = Duration::from_secs(40);
const RESTORE_LIMIT: Duration = Duration::from_secs(40);
/// Owner and mode of every node in the box's `/dev`.
pub const DEV_UID: u32 = 0;
pub const DEV_GID: u32 = 0;
pub const DEV_MODE: u32 = 0o666;
/// `F_SEAL_EXEC` (Linux 6.3): the mode can't change.
const F_SEAL_EXEC: libc::c_int = 0x20;

/// Where the box init builds the new root before it pivots into it.
const STAGE: &str = "/mnt";

/// The flags and data that mount an overlay on the lower directory open
/// as `lower_fd`, with `u/<n>` and `w/<n>` of the image at `/mnt/upper`.
pub fn overlay(lower_fd: RawFd, n: u32) -> (libc::c_ulong, String) {
    (
        OVERLAY_FLAGS,
        format!(
            "lowerdir=/proc/self/fd/{lower_fd},upperdir={STAGE}/upper/u/{n},\
             workdir={STAGE}/upper/w/{n},{OVERLAY_OPTS}"
        ),
    )
}

/// What the build needs from the host. `System` is the real one.
pub trait Host {
    fn leftover(&mut self, dir: &Path, id: &str) -> Option<String>;
    /// Honeypot mode: what an earlier attempt left in `aegis-hp`.
    fn net_leftover(&mut self, id: &str) -> Option<String>;
    fn qualify(&mut self, job: &Job) -> Result<Tree, Refusal>;
    fn free_space_ok(&mut self, dir: &Path, rss: u64, cap_mb: u32) -> bool;
    fn criu_ok(&mut self) -> Result<(), String>;
    fn host_mounts(&mut self) -> Result<Vec<Mount>, String>;
    fn create_image(&mut self, dir: &Path, mb: u32) -> Result<(), String>;
    /// Starts the box init, which builds the box and, given `ca`, seeds
    /// the CA into it.
    fn start_box(
        &mut self,
        dir: &Path,
        id: &str,
        job: &Job,
        tree: &Tree,
        plan: &[(Mount, Planned)],
        ca: Option<&(seed::Ca, Seeded)>,
    ) -> Result<Started, String>;
    /// Honeypot mode: the honeypot's CA and where it goes in the box; or
    /// None, said why, if it can't be had.
    fn ca(&mut self) -> Option<(seed::Ca, Seeded)>;
    /// Honeypot mode: the box's link to the honeypot in `aegis-hp`.
    fn network(&mut self, id: &str, job: &Job, s: &Started) -> Result<(), String>;
    /// The sha256 of process `tgid`'s executable, in hex.
    fn exe_sha256(&mut self, tgid: u32) -> Result<String, String>;
    /// Dumps the frozen tree into `box/criu/`; on any outcome its scope is
    /// frozen again first.
    fn dump(&mut self, dir: &Path, job: &Job, tree: &Tree) -> Result<(), String>;
    /// Restores it in the box, stopped.
    fn restore(&mut self, dir: &Path) -> Result<(), String>;
    /// Checks the copies, and the originals again.
    fn verify(&mut self, id: &str, tree: &Tree, s: &Started) -> Result<(), String>;
    /// Freezes the tree's -q scope again.
    fn refreeze(&mut self, id: &str) -> Result<(), String>;
    /// Whether the originals may run again.
    fn resumable(&mut self) -> bool;
    /// Kills the criu named in `box/criu.pid`, if it still runs and is
    /// criu, freezing the tree's scope first.
    fn stop_criu(&mut self, dir: &Path, id: &str) -> Result<(), String>;
    fn teardown(&mut self, dir: &Path, id: &str, keep_images: bool) -> Vec<String>;
}

/// A box whose init is running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Started {
    pub init_pid: u32,
    pub init_start_time_ns: u64,
    pub cgroup_id: u64,
}

/// Runs the job in `incidents/<id>/box/job.json`. A migrate writes
/// `result.json`; a teardown leaves the records as they are. Returns the
/// exit code: 0 once a result is written, whatever it says, so the
/// unit's stop backstop runs only when the helper never answered.
pub fn run_job(incidents: &Path, id: &str, host: &mut dyn Host) -> i32 {
    let dir = incidents.join(id).join("box");
    let d = match File::open(&dir) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("aegis-box: {}: {e}", dir.display());
            return 1;
        }
    };
    let job = match read_job(d.as_fd(), "job.json") {
        Ok(j) => j,
        Err(e) => return finish(&dir, &untouched(Stage::Check, &e)),
    };
    if job.incident != id {
        let r = untouched(Stage::Check, "the job is for another incident");
        return finish(&dir, &r);
    }
    match job.op {
        JobOp::Migrate => {
            // Before criu can exist: the unit's stop reaches this process
            // alone (KillMode=process), and is taken at the next safe point.
            block_term();
            let (r, marked) = migrate(&dir, id, &job, host);
            let code = finish(&dir, &r);
            // Only once the result is in place: until then a stop cleans up.
            if marked && code == 0 {
                if let Err(e) = std::fs::remove_file(dir.join(BUILDING)) {
                    eprintln!("aegis-box: {BUILDING}: {e}");
                }
            }
            code
        }
        JobOp::Teardown => {
            let failed = host.teardown(&dir, id, job.keep_images);
            for f in &failed {
                eprintln!("aegis-box: teardown: {f}");
            }
            i32::from(!failed.is_empty())
        }
    }
}

/// Writes the result, unless one is there already: that one may describe
/// a live box, and a later run never speaks over it.
fn finish(dir: &Path, r: &BoxResult) -> i32 {
    if dir.join("result.json").exists() {
        eprintln!(
            "aegis-box: result.json is there already; not writing over it: {}",
            r.error.as_deref().unwrap_or("ok")
        );
        return 1;
    }
    if let Err(e) = write_json(dir, "result.json", serde_json::to_vec(r)) {
        eprintln!("aegis-box: {e}");
        return 1;
    }
    if let Some(e) = &r.error {
        eprintln!("aegis-box: {e}");
    }
    0
}

/// The unit's `ExecStopPost`: when the helper stopped in the middle of a
/// build (timed out, killed, or unable to answer), take down what it
/// built and say so in the result. It acts only on this run's
/// `building` marker, never on a box an earlier run built and answered
/// for. `service_result` is systemd's `$SERVICE_RESULT`.
pub fn stop_job(incidents: &Path, id: &str, service_result: &str, host: &mut dyn Host) -> i32 {
    let dir = incidents.join(id).join("box");
    let marker = dir.join(BUILDING);
    if service_result == "success" || !marker.exists() {
        return 0;
    }
    // A marker only ever exists with no result from an earlier run, so a
    // result here is this run's answer: it got that far.
    if dir.join("result.json").exists() {
        return i32::from(std::fs::remove_file(&marker).is_err());
    }
    let stage = match std::fs::read_to_string(&marker)
        .unwrap_or_default()
        .as_str()
    {
        "dump" => Stage::Dump,
        "restore" => Stage::Restore,
        "verify" => Stage::Verify,
        _ => Stage::Build,
    };
    let mut left = Vec::new();
    // The helper died with criu dumping, the tree's scope thawed: freeze
    // it, then kill criu, as the helper would have.
    let dumping = dir.join(CRIU_PID).exists();
    if dumping {
        left.extend(host.stop_criu(&dir, id).err());
    }
    left.extend(host.refreeze(id).err());
    left.extend(cleanup(&dir, id, host, false));
    let r = BoxResult {
        // Once the dump began, nobody can say what criu left behind.
        resumable: stage == Stage::Build && !dumping,
        ..BoxResult::failure(stage, &format!("the helper stopped ({service_result})"))
    };
    match write_json(&dir, "result.json", serde_json::to_vec(&r)) {
        Ok(()) => {
            let _ = std::fs::remove_file(&marker);
        }
        Err(e) => eprintln!("aegis-box: {e}"),
    }
    for f in &left {
        eprintln!("aegis-box: stop: {f}");
    }
    i32::from(!left.is_empty())
}

/// A failure before criu was let near the tree: it may run again.
fn untouched(stage: Stage, e: &str) -> BoxResult {
    BoxResult {
        resumable: true,
        ..BoxResult::failure(stage, e)
    }
}

/// Writes `name` in `dir` whole or not at all: a temporary file, synced,
/// renamed over it.
fn write_json(dir: &Path, name: &str, body: serde_json::Result<Vec<u8>>) -> Result<(), String> {
    let tmp = dir.join(format!(".{name}.tmp"));
    let body = body.map_err(|e| format!("{name}: {e}"))?;
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| format!("{name}: {e}"))?;
    f.write_all(&body)
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::rename(&tmp, dir.join(name)))
        .and_then(|()| File::open(dir)?.sync_all())
        .map_err(|e| format!("{name}: {e}"))
}

fn ms_since(t: Instant) -> u64 {
    u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX)
}

type Checked = (Tree, Vec<(Mount, Planned)>, Vec<Mount>, String);

/// Every check, before anything is created.
fn check(dir: &Path, id: &str, job: &Job, host: &mut dyn Host) -> Result<Checked, String> {
    if let Some(what) = host.leftover(dir, id) {
        return Err(format!("{what} is left from an earlier attempt"));
    }
    // Drop mode doesn't depend on aegis-hp, so it isn't looked at.
    if net::honeypot(job)?.is_some() {
        if let Some(what) = host.net_leftover(id) {
            return Err(format!("{what} is left from an earlier attempt"));
        }
    }
    let tree = host.qualify(job).map_err(|r| r.to_string())?;
    // Its stand-in would be the file opened in the box, which has no such
    // mount; only a sandboxed unit's tree has one, and those aren't boxed.
    if tree
        .external
        .iter()
        .any(|e| matches!(e, ExternalEnd::File { .. }))
    {
        return Err("the tree has a file open on a mount its namespace doesn't have".into());
    }
    let sha = host.exe_sha256(tree.root.tgid)?;
    let plan = mounts::plan(&tree.mounts, &tree.used_mounts).map_err(|r| r.to_string())?;
    if !host.free_space_ok(dir, tree.rss_bytes, job.overlay_mb) {
        return Err("there isn't room for the image, the dump and 1 GiB to spare".into());
    }
    host.criu_ok()?;
    let host_mounts = host.host_mounts()?;
    Ok((tree, plan, host_mounts, sha))
}

fn migrate(dir: &Path, id: &str, job: &Job, host: &mut dyn Host) -> (BoxResult, bool) {
    let t0 = Instant::now();
    let (tree, plan, host_mounts, sha) = match check(dir, id, job, host) {
        Ok(c) => c,
        Err(e) => return (untouched(Stage::Check, &e), false),
    };
    // The marker, before anything is made; only this run can have made it.
    let made = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(BUILDING));
    if let Err(e) = made {
        return (untouched(Stage::Check, &format!("{BUILDING}: {e}")), false);
    }
    (
        build_and_answer(dir, id, job, &tree, &plan, &host_mounts, &sha, host, t0),
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_and_answer(
    dir: &Path,
    id: &str,
    job: &Job,
    tree: &Tree,
    plan: &[(Mount, Planned)],
    host_mounts: &[Mount],
    sha: &str,
    host: &mut dyn Host,
    t0: Instant,
) -> BoxResult {
    let mut ms = BTreeMap::from([("check".to_string(), ms_since(t0))]);
    match steps(dir, id, job, tree, plan, host_mounts, host, &mut ms) {
        // The copies are stopped in the box, and the originals frozen.
        Ok(s) => BoxResult {
            ok: true,
            stage: None,
            error: None,
            init_pid: s.init_pid,
            init_start_time_ns: s.init_start_time_ns,
            cgroup_id: s.cgroup_id,
            root_exe_sha256: Some(sha.to_string()),
            ms,
            resumable: host.resumable(),
        },
        Err((stage, e)) => {
            let mut left = Vec::new();
            let mut resumable = true;
            if stage != Stage::Build {
                left.extend(host.refreeze(id).err());
                resumable = host.resumable();
            }
            // The box init dies with its scope, and every copy with it.
            left.extend(cleanup(dir, id, host, stage == Stage::Dump));
            let e = if left.is_empty() {
                e
            } else {
                format!("{e}; left behind: {}", left.join("; "))
            };
            BoxResult {
                resumable,
                ..BoxResult::failure(stage, &e)
            }
        }
    }
}

/// Build, dump, restore and verify, each timed into `ms`; the stage
/// that failed and why.
#[allow(clippy::too_many_arguments)]
fn steps(
    dir: &Path,
    id: &str,
    job: &Job,
    tree: &Tree,
    plan: &[(Mount, Planned)],
    host_mounts: &[Mount],
    host: &mut dyn Host,
    ms: &mut BTreeMap<String, u64>,
) -> Result<Started, (Stage, String)> {
    let t = Instant::now();
    let s = build(dir, id, job, tree, plan, host_mounts, host).map_err(|e| (Stage::Build, e))?;
    ms.insert("build".into(), ms_since(t));
    for (stage, name) in [
        (Stage::Dump, "dump"),
        (Stage::Restore, "restore"),
        (Stage::Verify, "verify"),
    ] {
        mark(dir, name);
        if term_pending() {
            return Err((stage, "the helper was stopped".into()));
        }
        let t = Instant::now();
        match stage {
            Stage::Dump => host.dump(dir, job, tree),
            Stage::Restore => host.restore(dir),
            _ => host.verify(id, tree, &s),
        }
        .map_err(|e| (stage, e))?;
        ms.insert(name.into(), ms_since(t));
    }
    Ok(s)
}

/// Records the stage in the marker, for the stop backstop's result.
fn mark(dir: &Path, stage: &str) {
    let f = OpenOptions::new()
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(BUILDING));
    if let Err(e) = f.and_then(|mut f| f.write_all(stage.as_bytes())) {
        eprintln!("aegis-box: {BUILDING}: {e}");
    }
}

fn build(
    dir: &Path,
    id: &str,
    job: &Job,
    tree: &Tree,
    plan: &[(Mount, Planned)],
    host_mounts: &[Mount],
    host: &mut dyn Host,
) -> Result<Started, String> {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir.join("criu"))
        .map_err(|e| format!("criu/: {e}"))?;
    host.create_image(dir, job.overlay_mb)?;
    write_json(
        dir,
        "mounts.json",
        serde_json::to_vec(&mounts::record(plan, host_mounts)),
    )?;
    let hp = matches!(net::honeypot(job), Ok(Some(_)));
    let ca = if hp { host.ca() } else { None };
    if hp {
        // Before anything is written: what diff hides and merge skips.
        let s = ca.as_ref().map(|c| c.1.clone()).unwrap_or_default();
        write_json(dir, "seeded.json", serde_json::to_vec(&s))?;
    }
    let s = host.start_box(dir, id, job, tree, plan, ca.as_ref())?;
    if hp {
        host.network(id, job, &s)?;
    }
    Ok(s)
}

/// After a failure: the teardown, and the image and records too, since
/// they hold nothing anyone asked for. `job.json` and the result stay,
/// and with `keep_log` criu's dump log.
fn cleanup(dir: &Path, id: &str, host: &mut dyn Host, keep_log: bool) -> Vec<String> {
    let mut failed = host.teardown(dir, id, keep_log);
    let gone = |r: std::io::Result<()>| match r {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Some(e),
        _ => None,
    };
    if keep_log {
        let images = std::fs::read_dir(dir.join("criu")).into_iter().flatten();
        for e in images.filter_map(Result::ok) {
            if e.file_name() != "dump.log" {
                if let Some(err) = gone(std::fs::remove_file(e.path())) {
                    failed.push(format!("criu/{}: {err}", e.file_name().to_string_lossy()));
                }
            }
        }
    }
    for f in [
        "upper.img",
        "mounts.json",
        "seeded.json",
        CRIU_PID,
        DUMP_ARMED,
    ] {
        if let Some(e) = gone(std::fs::remove_file(dir.join(f))) {
            failed.push(format!("{f}: {e}"));
        }
    }
    if let Some(e) = gone(std::fs::remove_dir(dir.join("upper"))) {
        failed.push(format!("upper/: {e}"));
    }
    failed
}

/// Something left by an earlier attempt or boot, under sysfs at `sys`
/// and in the mount table `mountinfo`.
pub(crate) fn leftover_in(dir: &Path, id: &str, sys: &Path, mountinfo: &str) -> Option<String> {
    let mut extra: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n != "job.json")
                .collect()
        })
        .unwrap_or_default();
    extra.sort();
    if let Some(n) = extra.first() {
        return Some(format!("box/{n}"));
    }
    // An unreadable table counts as a mount: fail closed.
    if teardown::mounted(mountinfo, &dir.join("upper")).unwrap_or(true) {
        return Some("a mount on box/upper".into());
    }
    if teardown::scope_cgroup(sys, id).exists() {
        return Some(scope::name(id));
    }
    let v = net::veth_name(id);
    if sys.join("class/net").join(&v).exists() {
        return Some(format!("veth {v}"));
    }
    teardown::loops(sys, &dir.join("upper.img"))
        .first()
        .map(|l| format!("loop device {l}"))
}

/// The host as it is.
#[derive(Default)]
pub struct System {
    /// The box's restore, waiting to be told to start.
    ctl: Option<BoxCtl>,
    /// Each original's start time in ticks, read before the dump.
    before: Option<verify::Snapshot>,
    /// criu was killed during the dump.
    killed: bool,
    /// criu's executable, by device and inode, as opened for the restore.
    criu_id: Option<(u64, u64)>,
}

/// The helper's ends of the pipes to the restore waiting in the box.
struct BoxCtl {
    criu_id: (u64, u64),
    go: File,
    log: File,
    status: File,
}

impl Host for System {
    fn leftover(&mut self, dir: &Path, id: &str) -> Option<String> {
        match std::fs::read_to_string("/proc/self/mountinfo") {
            Ok(info) => leftover_in(dir, id, Path::new("/sys"), &info),
            Err(e) => Some(format!("an unreadable mount table ({e})")),
        }
    }

    fn qualify(&mut self, job: &Job) -> Result<Tree, Refusal> {
        // job.scope is checked to be this incident's -q scope.
        let events = Path::new(scope::SLICE_CGROUP)
            .join(&job.scope)
            .join("cgroup.events");
        let frozen =
            std::fs::read_to_string(events).is_ok_and(|e| e.lines().any(|l| l == "frozen 1"));
        crate::check::qualify(Path::new("/proc"), job, frozen)
    }

    fn free_space_ok(&mut self, dir: &Path, rss: u64, cap_mb: u32) -> bool {
        image::free_space_ok(dir, rss, cap_mb)
    }

    fn criu_ok(&mut self) -> Result<(), String> {
        run_prog("criu", &["check".into()]).map(drop)
    }

    fn host_mounts(&mut self) -> Result<Vec<Mount>, String> {
        let info = std::fs::read_to_string("/proc/self/mountinfo")
            .map_err(|e| format!("mountinfo: {e}"))?;
        mounts::parse(&info)
    }

    fn create_image(&mut self, dir: &Path, mb: u32) -> Result<(), String> {
        image::create(dir, mb)
    }

    fn start_box(
        &mut self,
        dir: &Path,
        id: &str,
        job: &Job,
        tree: &Tree,
        plan: &[(Mount, Planned)],
        ca: Option<&(seed::Ca, Seeded)>,
    ) -> Result<Started, String> {
        let (s, ctl) = start_box(dir, id, job, tree, plan, ca)?;
        self.criu_id = Some(ctl.criu_id);
        self.ctl = Some(ctl);
        Ok(s)
    }

    fn ca(&mut self) -> Option<(seed::Ca, Seeded)> {
        // The tree's mount namespace is the host's: the box's view of
        // /etc is this one, overlaid.
        let r = seed::read(Path::new(seed::CA_PEM)).and_then(|ca| {
            let s = seed::plan(&open_dir(Path::new("/"))?, &ca);
            Ok((ca, s))
        });
        r.map_err(|e| eprintln!("aegis-box: the honeypot's CA isn't trusted in the box: {e}"))
            .ok()
    }

    fn net_leftover(&mut self, id: &str) -> Option<String> {
        net::leftover(Path::new(net::NETNS_PATH), id)
    }

    fn network(&mut self, id: &str, job: &Job, s: &Started) -> Result<(), String> {
        net::setup(
            Path::new(net::NETNS_PATH),
            id,
            s.init_pid,
            s.init_start_time_ns,
            job,
        )
    }

    fn exe_sha256(&mut self, tgid: u32) -> Result<String, String> {
        use sha2::{Digest, Sha256};
        let what = |e: std::io::Error| format!("process {tgid}'s executable: {e}");
        let mut f = File::open(format!("/proc/{tgid}/exe")).map_err(what)?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 16];
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => h.update(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(what(e)),
            }
        }
        Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
    }

    fn dump(&mut self, dir: &Path, job: &Job, tree: &Tree) -> Result<(), String> {
        let q = q_cgroup(&job.incident);
        if !frozen(&q) {
            return Err("the tree's scope isn't frozen; criu wasn't started".into());
        }
        let tgids: Vec<u32> = tree.procs.iter().map(|p| p.tgid).collect();
        let before = verify::snapshot(Path::new("/proc"), &tgids)?;
        let before = self.before.insert(before);
        let (log, r) = run_dump(dir, tree, &q, &mut self.killed);
        for f in [CRIU_PID, DUMP_ARMED] {
            let _ = std::fs::remove_file(dir.join(f));
        }
        write_log(dir, "dump.log", &log)?;
        r?;
        criu::seal_images(&dir.join("criu"))?;
        let events = std::fs::read_to_string(q.join("cgroup.events")).unwrap_or_default();
        verify::originals(Path::new("/proc"), before, &events)
    }

    fn restore(&mut self, dir: &Path) -> Result<(), String> {
        let BoxCtl {
            criu_id: _,
            mut go,
            log,
            mut status,
        } = self
            .ctl
            .take()
            .ok_or("there is no restore waiting in the box")?;
        go.write_all(&[1])
            .map_err(|e| format!("the restore in the box: {e}"))?;
        drop(go);
        let mut out = Vec::new();
        let done = pump(&log, status.as_raw_fd(), &mut out, RESTORE_LIMIT, || {
            ready(&status)
        });
        let code = read_until(&mut status, Duration::from_secs(5));
        rest(&log, &mut out);
        write_log(dir, "restore.log", &out)?;
        // criu writes its restore statistics there too.
        criu::seal_images(&dir.join("criu"))?;
        match done {
            Pumped::Done => {}
            // The box, criu with it, goes in the cleanup.
            Pumped::Stopped => return Err("the helper was stopped".into()),
            Pumped::Late => {
                return Err(format!(
                    "criu restore didn't finish within {} s",
                    RESTORE_LIMIT.as_secs()
                ))
            }
        }
        match code.as_deref().map(str::trim) {
            Ok("0") => Ok(()),
            Ok(c) => Err(format!("criu restore exited {c}: {}", errors(&out))),
            Err(e) => Err(format!("the restore in the box: {e}")),
        }
    }

    fn verify(&mut self, id: &str, tree: &Tree, s: &Started) -> Result<(), String> {
        let cg = scope::cgroup(id);
        let t0 = Instant::now();
        // criu's last processes take a moment to leave once it has answered.
        let criu = self.criu_id.ok_or("criu's identity isn't known")?;
        while let Err(e) = verify::check(Path::new("/proc"), tree, s.init_pid, &cg, criu) {
            if t0.elapsed() > Duration::from_secs(3) {
                return Err(e);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let q = q_cgroup(id);
        let events = std::fs::read_to_string(q.join("cgroup.events")).unwrap_or_default();
        let before = self.before.as_ref().ok_or("nothing was dumped")?;
        verify::originals(Path::new("/proc"), before, &events)
    }

    fn refreeze(&mut self, id: &str) -> Result<(), String> {
        refreeze(&q_cgroup(id))
    }

    fn resumable(&mut self) -> bool {
        verify::resumable(Path::new("/proc"), self.before.as_ref(), self.killed)
    }

    fn stop_criu(&mut self, dir: &Path, id: &str) -> Result<(), String> {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join(CRIU_PID))
            .map_err(|e| format!("{CRIU_PID}: {e}"))?;
        let mut text = String::new();
        f.take(32)
            .read_to_string(&mut text)
            .map_err(|e| format!("{CRIU_PID}: {e}"))?;
        let pid: libc::pid_t = text
            .trim()
            .parse()
            .map_err(|_| format!("{CRIU_PID}: no PID"))?;
        // SAFETY: a pidfd for a process we don't own; ours or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as RawFd;
        if fd < 0 {
            // It has gone already.
            return Ok(());
        }
        // SAFETY: a fresh descriptor nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // A PID used again is somebody else, never killed for criu.
        let criu = verify::file_id(Path::new(criu::CRIU));
        if criu.is_none() || verify::file_id(Path::new(&format!("/proc/{pid}/exe"))) != criu {
            return Ok(());
        }
        let q = q_cgroup(id);
        let froze = halt(&mut || refreeze(&q), &mut || {
            // SAFETY: a signal through a pidfd we own.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    libc::SIGKILL,
                    0,
                    0,
                )
            };
        });
        let mut p = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one pollfd we own; readable once the process has exited.
        if unsafe { libc::poll(&mut p, 1, 5000) } <= 0 {
            return Err(format!("criu {pid} hasn't gone"));
        }
        froze.and(refreeze(&q))
    }

    fn teardown(&mut self, dir: &Path, id: &str, keep_images: bool) -> Vec<String> {
        teardown::run(dir, id, keep_images)
    }
}

/// The tree's -q scope's cgroup.
fn q_cgroup(id: &str) -> PathBuf {
    Path::new(scope::SLICE_CGROUP).join(format!("aegis-incident-{id}-q.scope"))
}

fn frozen(cg: &Path) -> bool {
    std::fs::read_to_string(cg.join("cgroup.events"))
        .is_ok_and(|e| e.lines().any(|l| l == "frozen 1"))
}

/// Freezes the cgroup `cg` again, whatever criu left it as, and waits
/// until the kernel says it is. A scope that has gone holds nothing.
fn refreeze(cg: &Path) -> Result<(), String> {
    if !cg.exists() {
        return Ok(());
    }
    std::fs::write(cg.join("cgroup.freeze"), "1")
        .map_err(|e| format!("freeze {}: {e}", cg.display()))?;
    let t0 = Instant::now();
    while !frozen(cg) {
        if t0.elapsed() > Duration::from_secs(5) {
            return Err(format!("{} isn't frozen again", cg.display()));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

/// Writes one of criu's logs into `box/criu/`, root's and 0600.
fn write_log(dir: &Path, name: &str, log: &[u8]) -> Result<(), String> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join("criu").join(name))
        .and_then(|mut f| f.write_all(log))
        .map_err(|e| format!("criu/{name}: {e}"))
}

/// criu's first few error lines, for the result, or its last line.
fn errors(log: &[u8]) -> String {
    let log = String::from_utf8_lossy(log);
    let e: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("Error"))
        .take(3)
        .collect();
    if e.is_empty() {
        // An option criu refused, say: its last line.
        let last = log.lines().rev().find(|l| !l.trim().is_empty());
        last.unwrap_or("nothing in its log").into()
    } else {
        e.join("; ")
    }
}

/// Whether `f` has something to read, or its writer has gone.
fn ready(f: &File) -> bool {
    let mut p = libc::pollfd {
        fd: f.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one pollfd we own.
    unsafe { libc::poll(&mut p, 1, 0) > 0 }
}

/// Reads what is waiting in `log` into `out`; false at its end.
fn take(log: &File, out: &mut Vec<u8>) -> bool {
    let mut buf = [0u8; 65536];
    loop {
        // SAFETY: a read into a buffer we own, from a descriptor we own.
        let n = unsafe { libc::read(log.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        match n {
            0 => return false,
            n if n > 0 => out.extend_from_slice(&buf[..n as usize]),
            _ => return std::io::Error::last_os_error().raw_os_error() != Some(libc::EBADF),
        }
        if !ready(log) {
            return true;
        }
    }
}

/// How a wait on criu ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pumped {
    Done,
    /// The limit passed first.
    Late,
    /// The unit is being stopped.
    Stopped,
}

/// Collects `log` into `out` until `done` says so, woken by `log` or by
/// `wake` (criu's pidfd, or the restore's status pipe). criu writes more
/// than a pipe holds, so it is read as it comes or criu would stall.
fn pump(
    log: &File,
    wake: RawFd,
    out: &mut Vec<u8>,
    limit: Duration,
    mut done: impl FnMut() -> bool,
) -> Pumped {
    let t0 = Instant::now();
    loop {
        let mut p = [log.as_raw_fd(), wake].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        // SAFETY: pollfds we own, with their count.
        if unsafe { libc::poll(p.as_mut_ptr(), 2, 100) } > 0 && p[0].revents != 0 {
            take(log, out);
        }
        if done() {
            return Pumped::Done;
        }
        if term_pending() {
            return Pumped::Stopped;
        }
        if t0.elapsed() > limit {
            return Pumped::Late;
        }
    }
}

fn term_set() -> libc::sigset_t {
    // SAFETY: sigemptyset and sigaddset fill a set we own.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        set
    }
}

/// Holds SIGTERM pending instead of dying of it, so a stop is answered by
/// freezing the tree first.
pub(crate) fn block_term() {
    let set = term_set();
    // SAFETY: changes this thread's mask; the helper has only one.
    unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
}

/// Whether a SIGTERM is waiting.
pub(crate) fn term_pending() -> bool {
    // SAFETY: sigpending fills a set we own; sigismember reads it.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigpending(&mut set) == 0 && libc::sigismember(&set, libc::SIGTERM) == 1
    }
}

/// Before an exec: nothing the helper blocked stays blocked.
fn unblock_all() {
    // SAFETY: an empty set we own, for this thread's mask.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::pthread_sigmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
    }
}

/// criu hung or the helper is being stopped: freeze the tree's scope and
/// wait for the kernel to say so, and only then kill criu, so the tree
/// never runs on its own, parasite and all, when criu lets go of it.
/// criu is killed even if the freeze can't be confirmed.
fn halt(
    freeze: &mut dyn FnMut() -> Result<(), String>,
    kill: &mut dyn FnMut(),
) -> Result<(), String> {
    let r = freeze();
    kill();
    r
}

/// The rest of `log`, until its end or a second has passed: once criu
/// has gone, a moment more for anything still writing.
fn rest(log: &File, out: &mut Vec<u8>) {
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(1) {
        if ready(log) {
            if !take(log, out) {
                return;
            }
        } else {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Our child `pid`'s exit code if it has exited.
fn try_reap(pid: libc::pid_t) -> Option<i32> {
    let mut st = 0;
    // SAFETY: waits for our own child without blocking; st is ours.
    if unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) } != pid {
        return None;
    }
    Some(if libc::WIFEXITED(st) {
        libc::WEXITSTATUS(st)
    } else {
        128 + libc::WTERMSIG(st)
    })
}

/// The handshake and `criu dump`: criu's log, and how it went. The -q
/// scope `q` is frozen again the moment criu has exited, before anything
/// else; criu thaws it for the dump and leaves it thawed when it fails.
/// `killed` says whether criu had to be killed.
fn run_dump(dir: &Path, tree: &Tree, q: &Path, killed: &mut bool) -> (Vec<u8>, Result<(), String>) {
    let mut log = Vec::new();
    let prep = || -> Result<_, String> {
        let open = |p: &Path| File::open(p).map_err(|e| format!("{}: {e}", p.display()));
        let root = tree.root.tgid;
        let mut ns = Vec::new();
        for (kind, flag) in [
            ("cgroup", libc::CLONE_NEWCGROUP),
            ("ipc", libc::CLONE_NEWIPC),
            ("uts", libc::CLONE_NEWUTS),
            ("net", libc::CLONE_NEWNET),
            ("mnt", libc::CLONE_NEWNS),
        ] {
            ns.push((open(Path::new(&format!("/proc/{root}/ns/{kind}")))?, flag));
        }
        let mnt = ns
            .last()
            .and_then(|(f, _)| f.metadata().ok())
            .map(|m| m.ino());
        if mnt != Some(tree.mnt_ns) {
            return Err("the tree's mount namespace isn't the one checked".into());
        }
        let exe = open(Path::new(criu::CRIU))?;
        let images = open(&dir.join("criu"))?;
        let cg = open(q)?;
        let null = open(Path::new("/dev/null"))?;
        let argv = criu::dump_argv(root, &fdpath_of(&images), &fdpath_of(&cg), &tree.external);
        let argv: Vec<CString> = argv.iter().map(|a| cstr(a)).collect::<Result<_, _>>()?;
        Ok((ns, exe, images, cg, null, argv))
    };
    let (ns, exe, images, cg, null, argv) = match prep() {
        Ok(p) => p,
        Err(e) => return (log, Err(e)),
    };
    let (go_r, mut go_w) = match pipe() {
        Ok(p) => p,
        Err(e) => return (log, Err(e)),
    };
    let (log_r, log_w) = match pipe() {
        Ok(p) => p,
        Err(e) => return (log, Err(e)),
    };
    // SAFETY: aegis-box runs a single thread, so the child may allocate.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return (log, Err(errno("fork")));
    }
    if pid == 0 {
        drop((go_w, log_r));
        let keep = [images.as_raw_fd(), cg.as_raw_fd()];
        dump_child(go_r, &ns, &exe, &keep, &null, &log_w, &argv);
    }
    drop((go_r, log_w, ns, exe, images, cg, null));
    let stop = |pid| {
        // SAFETY: our own child, blocked before criu ever ran.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        reap(pid);
    };
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(CRIU_PID))
        .and_then(|mut f| f.write_all(format!("{pid}\n").as_bytes()));
    if let Err(e) = written {
        stop(pid);
        return (log, Err(format!("{CRIU_PID}: {e}; criu wasn't started")));
    }
    let t0 = Instant::now();
    while !armed(dir, pid) {
        if t0.elapsed() > ARM_LIMIT {
            stop(pid);
            return (
                log,
                Err(format!(
                    "aegisd didn't arm the dump within {} s; criu wasn't started",
                    ARM_LIMIT.as_secs()
                )),
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // SAFETY: a pidfd for our own unreaped child; the result is ours or -1.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as RawFd;
    if pidfd < 0 {
        stop(pid);
        return (log, Err(errno("pidfd_open")));
    }
    // SAFETY: a fresh descriptor nothing else owns.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
    if let Err(e) = go_w.write_all(&[1]) {
        stop(pid);
        return (log, Err(format!("start criu: {e}")));
    }
    drop(go_w);
    let mut code = None;
    let done = pump(&log_r, pidfd.as_raw_fd(), &mut log, DUMP_LIMIT, || {
        code = try_reap(pid);
        code.is_some()
    });
    let refrozen = if done == Pumped::Done {
        refreeze(q)
    } else {
        *killed = true;
        halt(&mut || refreeze(q), &mut || {
            // SAFETY: our own unreaped child, criu.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            reap(pid);
        })
    };
    rest(&log_r, &mut log);
    let r = match (done, code) {
        (Pumped::Stopped, _) => Err("the helper was stopped during the dump".into()),
        (Pumped::Late, _) | (_, None) => Err(format!(
            "criu dump didn't finish within {} s",
            DUMP_LIMIT.as_secs()
        )),
        (_, Some(0)) => Ok(()),
        (_, Some(c)) => Err(format!("criu dump exited {c}: {}", errors(&log))),
    };
    (log, r.and(refrozen))
}

fn fdpath_of(f: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()))
}

/// Whether aegisd has said the tree's holds are in the dump state for
/// criu `pid`: `DUMP_ARMED` is root's and names that PID.
fn armed(dir: &Path, pid: libc::pid_t) -> bool {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(DUMP_ARMED));
    let Ok(f) = f else { return false };
    if !f.metadata().is_ok_and(|m| m.is_file() && m.uid() == 0) {
        return false;
    }
    let mut s = String::new();
    f.take(32).read_to_string(&mut s).is_ok() && s.trim() == pid.to_string()
}

/// Clears close-on-exec on `fd`, so criu inherits it.
fn inherit(fd: RawFd) {
    // SAFETY: fcntl on a descriptor we own.
    unsafe { libc::fcntl(fd, libc::F_SETFD, 0) };
}

/// The child that becomes criu dump: it waits for the go, enters the
/// tree's namespaces and execs criu by descriptor, keeping its PID, which
/// is the one the tree's holds name. Never returns.
fn dump_child(
    go: File,
    ns: &[(File, libc::c_int)],
    exe: &File,
    keep: &[RawFd],
    null: &File,
    log: &File,
    argv: &[CString],
) -> ! {
    let mut b = [0u8; 1];
    if (&go).read(&mut b).ok() != Some(1) {
        // SAFETY: ends the child; criu was never started.
        unsafe { libc::_exit(1) }
    }
    for (f, flag) in ns {
        // SAFETY: a namespace descriptor we own.
        if unsafe { libc::setns(f.as_raw_fd(), *flag) } != 0 {
            let _ = (&*log).write_all(errno("Error: setns into the tree's namespaces").as_bytes());
            // SAFETY: as above.
            unsafe { libc::_exit(126) }
        }
    }
    exec_criu(exe, keep, null, log, argv)
}

/// Runs criu from `exe` with `argv`, stdin `/dev/null` and its log
/// (stdout and stderr) on `log`, inheriting `keep`. Never returns.
fn exec_criu(exe: &File, keep: &[RawFd], null: &File, log: &File, argv: &[CString]) -> ! {
    // SAFETY: dup2 and fcntl on descriptors we own; then an exec with
    // null-terminated argv and envp that outlive it.
    unblock_all();
    unsafe {
        libc::dup2(null.as_raw_fd(), 0);
        libc::dup2(log.as_raw_fd(), 1);
        libc::dup2(log.as_raw_fd(), 2);
        for &f in keep {
            inherit(f);
        }
        let mut a: Vec<*const libc::c_char> = argv.iter().map(|c| c.as_ptr()).collect();
        a.push(std::ptr::null());
        let envp = [c"PATH=/usr/sbin:/usr/bin".as_ptr(), std::ptr::null()];
        libc::execveat(
            exe.as_raw_fd(),
            c"".as_ptr(),
            a.as_ptr().cast(),
            envp.as_ptr().cast(),
            libc::AT_EMPTY_PATH,
        );
        libc::_exit(127)
    }
}

fn errno(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

fn cpath(p: &Path) -> Result<CString, String> {
    CString::new(p.as_os_str().as_encoded_bytes()).map_err(|_| format!("{p:?}: a NUL in a path"))
}

fn cstr(s: &str) -> Result<CString, String> {
    CString::new(s).map_err(|_| format!("{s:?}: a NUL in a name"))
}

fn pipe() -> Result<(File, File), String> {
    let mut fds = [0; 2];
    // SAFETY: pipe2 writes two descriptors into fds, which we then own.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(errno("pipe"));
    }
    // SAFETY: both are fresh descriptors nothing else owns.
    Ok(unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) })
}

fn reap(pid: libc::pid_t) -> i32 {
    let mut st = 0;
    // SAFETY: waits for our own child; st is ours.
    while unsafe { libc::waitpid(pid, &mut st, 0) } < 0 {
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return -1;
        }
    }
    if libc::WIFEXITED(st) {
        libc::WEXITSTATUS(st)
    } else {
        128 + libc::WTERMSIG(st)
    }
}

/// Reads `f` to its end, or fails once `limit` has passed without one.
pub(crate) fn read_until(f: &mut File, limit: Duration) -> Result<String, String> {
    let end = Instant::now() + limit;
    let mut out = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("no answer within {} s", limit.as_secs()));
        }
        let mut p = libc::pollfd {
            fd: f.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = libc::c_int::try_from(left.as_millis().max(1)).unwrap_or(libc::c_int::MAX);
        // SAFETY: one pollfd we own.
        let r = unsafe { libc::poll(&mut p, 1, ms) };
        if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if r <= 0 {
            continue;
        }
        match f.read(&mut buf) {
            Ok(0) => return Ok(String::from_utf8_lossy(&out).into_owned()),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// A process's start time as the job states it: boot-relative, without
/// time spent suspended, at clock-tick granularity.
pub(crate) fn start_time_ns(pid: u32) -> Result<u64, String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|e| format!("process {pid}: {e}"))?;
    let ticks: u64 = stat
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().nth(19))
        .and_then(|t| t.parse().ok())
        .ok_or_else(|| format!("process {pid}: unreadable stat"))?;
    let tick = 1_000_000_000 / crate::check::sysconf(libc::_SC_CLK_TCK, 100);
    Ok((ticks * tick).saturating_sub(crate::check::boottime_offset_ns()))
}

/// A sealed, read-only in-memory copy of `src`. The box init runs from
/// one, so nothing in the box can reach the helper's binary on the host
/// through `/proc/1/exe` (as in runc's fix for CVE-2019-5736).
pub(crate) fn sealed_copy(src: &mut File) -> Result<File, String> {
    let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
    // SAFETY: a static name; the result is a new descriptor or -1.
    let mut fd = unsafe { libc::memfd_create(c"aegis-box".as_ptr(), flags | libc::MFD_EXEC) };
    if fd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
        // A kernel before MFD_EXEC: memfds are executable anyway.
        // SAFETY: as above.
        fd = unsafe { libc::memfd_create(c"aegis-box".as_ptr(), flags) };
    }
    if fd < 0 {
        return Err(errno("memfd_create"));
    }
    // SAFETY: a fresh descriptor nothing else owns.
    let mut m = unsafe { File::from_raw_fd(fd) };
    let mut body = Vec::new();
    src.read_to_end(&mut body)
        .map_err(|e| format!("read the helper: {e}"))?;
    // A dynamic init would load ld.so and libc from the box's root.
    match has_interp(&body) {
        Ok(false) => {}
        Ok(true) => {
            return Err("the helper is dynamically linked; the box init must be static".into())
        }
        Err(e) => return Err(format!("the helper: {e}")),
    }
    m.write_all(&body)
        .map_err(|e| format!("copy the helper: {e}"))?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    // SAFETY: fcntl on a descriptor we own.
    let add = |s: libc::c_int| unsafe { libc::fcntl(m.as_raw_fd(), libc::F_ADD_SEALS, s) };
    // F_SEAL_EXEC where the kernel has it (6.3), so the mode is fixed too.
    if add(seals | F_SEAL_EXEC) != 0
        && (std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL) || add(seals) != 0)
    {
        return Err(errno("seal the copy"));
    }
    // exec refuses a file someone holds open for writing: keep a
    // read-only descriptor and drop the one that wrote it.
    File::open(format!("/proc/self/fd/{}", m.as_raw_fd()))
        .map_err(|e| format!("reopen the sealed copy: {e}"))
}

/// Whether an ELF64 little-endian file asks for a dynamic loader (a
/// `PT_INTERP` program header). Anything else is an error.
pub(crate) fn has_interp(elf: &[u8]) -> Result<bool, String> {
    let at = |o: usize, n: usize| elf.get(o..o.checked_add(n)?);
    let int = |o: usize, n: usize| -> Option<u64> {
        Some(
            at(o, n)?
                .iter()
                .rev()
                .fold(0u64, |a, b| a << 8 | u64::from(*b)),
        )
    };
    if at(0, 6) != Some(b"\x7fELF\x02\x01".as_slice()) {
        return Err("not a 64-bit little-endian ELF file".into());
    }
    let (Some(off), Some(size), Some(n)) = (int(0x20, 8), int(0x36, 2), int(0x38, 2)) else {
        return Err("truncated ELF header".into());
    };
    for i in 0..n {
        let o = off
            .checked_add(i * size)
            .and_then(|o| usize::try_from(o).ok())
            .ok_or("bad program header offset")?;
        match int(o, 4) {
            Some(3) => return Ok(true),
            Some(_) => {}
            None => return Err("truncated program headers".into()),
        }
    }
    Ok(false)
}

const OPEN_TREE_CLONE: libc::c_uint = 1;
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 4;
const MOVE_MOUNT_T_EMPTY_PATH: libc::c_uint = 0x40;
const MOUNT_ATTR_RDONLY: u64 = 1;

#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

/// A detached copy of the mount at `dfd`/`path`: the one mount, or with
/// `recursive` the mounts below it too.
fn open_tree(dfd: RawFd, path: &CStr, recursive: bool) -> Result<OwnedFd, String> {
    let mut flags = OPEN_TREE_CLONE | (libc::O_CLOEXEC | libc::AT_NO_AUTOMOUNT) as libc::c_uint;
    if path.is_empty() {
        flags |= libc::AT_EMPTY_PATH as libc::c_uint;
    }
    if recursive {
        flags |= libc::AT_RECURSIVE as libc::c_uint;
    }
    // SAFETY: a descriptor or AT_FDCWD and a NUL-terminated path; the
    // result is a new descriptor or -1.
    let fd = unsafe { libc::syscall(libc::SYS_open_tree, dfd, path.as_ptr(), flags) };
    if fd < 0 {
        return Err(errno(&format!("open_tree {path:?}")));
    }
    // SAFETY: a fresh descriptor nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Attaches the detached mount `fd` on `to`, a descriptor or a path.
fn move_mount(fd: &OwnedFd, to: Result<&OwnedFd, &Path>) -> Result<(), String> {
    let (dfd, c, flags) = match to {
        Ok(t) => (
            t.as_raw_fd(),
            CString::default(),
            MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
        ),
        Err(p) => (libc::AT_FDCWD, cpath(p)?, MOVE_MOUNT_F_EMPTY_PATH),
    };
    // SAFETY: open descriptors, and empty or NUL-terminated paths.
    let r = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            fd.as_raw_fd(),
            c"".as_ptr(),
            dfd,
            c.as_ptr(),
            flags,
        )
    };
    if r != 0 {
        return Err(errno("move_mount"));
    }
    Ok(())
}

/// Makes the detached mount `fd`, and every mount in it, read-only,
/// adding that flag and changing no other.
fn set_ro(fd: &OwnedFd) -> Result<(), String> {
    let attr = MountAttr {
        attr_set: MOUNT_ATTR_RDONLY,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    let flags = (libc::AT_EMPTY_PATH | libc::AT_RECURSIVE) as libc::c_uint;
    // SAFETY: a descriptor, an empty path and a mount_attr we own,
    // passed with its size.
    let r = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            fd.as_raw_fd(),
            c"".as_ptr(),
            flags,
            &attr as *const MountAttr,
            std::mem::size_of::<MountAttr>(),
        )
    };
    if r != 0 {
        return Err(errno("make a mount read-only"));
    }
    Ok(())
}

fn sys_mount(
    src: &str,
    target: &Path,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> Result<(), String> {
    let s = cstr(src)?;
    let t = cpath(target)?;
    let f = fstype.map(cstr).transpose()?;
    let d = data.map(cstr).transpose()?;
    let ptr = |c: &Option<CString>| c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr());
    // SAFETY: NUL-terminated strings or null, as mount(2) takes them.
    let r = unsafe { libc::mount(s.as_ptr(), t.as_ptr(), ptr(&f), flags, ptr(&d).cast()) };
    if r != 0 {
        return Err(errno(&format!("mount {}", fstype.unwrap_or(src))));
    }
    Ok(())
}

/// The path that names what `fd` is open on.
fn fdpath(fd: &OwnedFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

/// openat2(2)'s `struct open_how`.
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Opens `path` below `root` as if `root` were `/`: no symlink or `..`
/// leaves it, and no magic link is followed.
pub(crate) fn openat2(root: &OwnedFd, path: &str, flags: libc::c_int) -> std::io::Result<OwnedFd> {
    openat2_resolve(root, path, flags, 0)
}

/// `openat2`, with more `RESOLVE_` flags.
pub(crate) fn openat2_resolve(
    root: &OwnedFd,
    path: &str,
    flags: libc::c_int,
    resolve: u64,
) -> std::io::Result<OwnedFd> {
    let c = CString::new(if path.is_empty() { "." } else { path })?;
    let how = OpenHow {
        flags: (flags | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS | resolve,
    };
    // SAFETY: a descriptor, a NUL-terminated path and an open_how we own,
    // passed with its size.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            c.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// The mount point `mount_point` inside the box whose root is `root`,
/// opened `O_PATH`; its last component is made (a file or a directory)
/// if it is missing. Every step stays inside the box.
pub(crate) fn target(root: &OwnedFd, mount_point: &str, file: bool) -> Result<OwnedFd, String> {
    let rel = mount_point.trim_matches('/');
    let open = || openat2(root, rel, libc::O_PATH);
    match open() {
        Ok(fd) => return Ok(fd),
        Err(e) if e.raw_os_error() != Some(libc::ENOENT) => {
            return Err(format!("{mount_point}: {e}"))
        }
        Err(_) => {}
    }
    let (parent, name) = rel.rsplit_once('/').unwrap_or(("", rel));
    if name.is_empty() || name == "." || name == ".." {
        return Err(format!("{mount_point}: not a mount point"));
    }
    let p = openat2(root, parent, libc::O_PATH | libc::O_DIRECTORY)
        .map_err(|e| format!("{mount_point}: {e}"))?;
    let n = cstr(name)?;
    // SAFETY: a directory descriptor and a NUL-terminated name.
    let r = unsafe {
        if file {
            let fl = libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_WRONLY;
            let fd = libc::openat(p.as_raw_fd(), n.as_ptr(), fl | libc::O_CLOEXEC, 0o644);
            if fd >= 0 {
                libc::close(fd);
            }
            fd.min(0)
        } else {
            libc::mkdirat(p.as_raw_fd(), n.as_ptr(), 0o755)
        }
    };
    if r != 0 {
        return Err(errno(&format!("make {mount_point}")));
    }
    open().map_err(|e| format!("{mount_point}: {e}"))
}

const SELINUX: &CStr = c"security.selinux";

/// The SELinux label of `p` (following links); none on a host without
/// labels.
fn label_of(p: &Path) -> Result<Option<Vec<u8>>, String> {
    let c = cpath(p)?;
    let mut buf = [0u8; 256];
    // SAFETY: NUL-terminated names and a buffer we own, with its length.
    let n = unsafe {
        libc::getxattr(
            c.as_ptr(),
            SELINUX.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n < 0 {
        let e = std::io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENODATA | libc::EOPNOTSUPP) => Ok(None),
            _ => Err(format!("label of {}: {e}", p.display())),
        };
    }
    Ok(Some(buf[..n as usize].to_vec()))
}

/// Gives `p` the label `l`, if there is one. Only ever called on what
/// the helper made itself, or a descriptor's path.
fn set_label(p: &Path, l: &Option<Vec<u8>>) -> Result<(), String> {
    let Some(l) = l else { return Ok(()) };
    let c = cpath(p)?;
    // SAFETY: NUL-terminated names and a buffer we own, with its length.
    let r = unsafe { libc::setxattr(c.as_ptr(), SELINUX.as_ptr(), l.as_ptr().cast(), l.len(), 0) };
    if r != 0 {
        return Err(errno(&format!("label {}", p.display())));
    }
    Ok(())
}

/// The device nodes the box's `/dev` gets, by number: never taken from
/// anything the tree could have touched.
pub const DEV_NODES: [(&str, u32, u32); 6] = [
    ("null", 1, 3),
    ("zero", 1, 5),
    ("full", 1, 7),
    ("random", 1, 8),
    ("urandom", 1, 9),
    ("tty", 5, 0),
];

/// The SELinux label of a host `/dev` entry, read by the helper in the
/// host's mount namespace before it forks: all the box takes from it.
#[derive(Clone, Debug)]
struct HostNode {
    label: Option<Vec<u8>>,
}

fn host_node(p: &Path) -> Result<HostNode, String> {
    Ok(HostNode {
        label: label_of(p)?,
    })
}

/// The host's `/dev` and each of `DEV_NODES` in it.
fn host_dev() -> Result<Vec<HostNode>, String> {
    std::iter::once(Path::new("/dev").to_path_buf())
        .chain(DEV_NODES.iter().map(|(n, ..)| Path::new("/dev").join(n)))
        .map(|p| host_node(&p))
        .collect()
}

/// Forks the box init into the -b scope and waits until it runs as PID 1
/// of the box. Everything it needs is opened here, before the fork.
fn start_box(
    dir: &Path,
    id: &str,
    job: &Job,
    tree: &Tree,
    plan: &[(Mount, Planned)],
    ca: Option<&(seed::Ca, Seeded)>,
) -> Result<(Started, BoxCtl), String> {
    let img = open_tree(libc::AT_FDCWD, &cpath(&dir.join("upper"))?, false)?;
    let ns = File::open(format!("/proc/{}/ns/mnt", tree.root.tgid))
        .map_err(|e| format!("the tree's mount namespace: {e}"))?;
    if ns.metadata().map(|m| m.ino()).ok() != Some(tree.mnt_ns) {
        return Err("the tree's mount namespace isn't the one checked".into());
    }
    let mut me = File::open("/proc/self/exe").map_err(|e| format!("/proc/self/exe: {e}"))?;
    let exe = sealed_copy(&mut me)?;
    drop(me);
    let dev = host_dev()?;
    let (go_r, mut go_w) = pipe()?;
    let (mut st_r, st_w) = pipe()?;
    // What the restore waiting in the box needs, and the helper's ends.
    let (rgo_r, rgo_w) = pipe()?;
    let (rlog_r, rlog_w) = pipe()?;
    let (rst_r, rst_w) = pipe()?;
    let open = |p: &Path| File::open(p).map_err(|e| format!("{}: {e}", p.display()));
    let restore = Restore {
        go: rgo_r,
        log: rlog_w,
        status: rst_w,
        criu: open(Path::new(criu::CRIU))?,
        images: open(&dir.join("criu"))?,
        built: st_w.as_raw_fd(),
    };
    // criu as the restore will run it: verify knows it by this.
    let criu_id = restore
        .criu
        .metadata()
        .map(|m| (m.dev(), m.ino()))
        .map_err(|e| format!("{}: {e}", criu::CRIU))?;
    // SAFETY: aegis-box runs a single thread, so the child may allocate.
    let a = unsafe { libc::fork() };
    if a < 0 {
        return Err(errno("fork"));
    }
    if a == 0 {
        drop((go_w, st_r, rgo_w, rlog_r, rst_r));
        let e = first_child(
            go_r,
            ns,
            &img,
            &exe,
            &dev,
            plan,
            ca,
            &tree.external,
            restore,
        );
        let _ = (&st_w).write_all(e.as_bytes());
        // SAFETY: ends the child without running the parent's destructors.
        unsafe { libc::_exit(1) }
    }
    drop((go_r, st_w, ns, img, exe, restore));
    let ctl = BoxCtl {
        criu_id,
        go: rgo_w,
        log: rlog_r,
        status: rst_r,
    };
    let high = u64::from(job.memory_high_mb) << 20;
    let pid = a as u32;
    let placed = run_prog("busctl", &scope::argv(id, pid, high, job.max_tasks))
        .and_then(|_| scope::wait_in(pid, id));
    if let Err(e) = placed {
        // SAFETY: our own child, not yet in any namespace of its own.
        unsafe { libc::kill(a, libc::SIGKILL) };
        reap(a);
        return Err(e);
    }
    let _ = go_w.write_all(&[1]);
    drop(go_w);
    // A box init that never answers is killed with its scope by cleanup.
    let msg = read_until(&mut st_r, BUILD_LIMIT);
    if msg.is_err() {
        // SAFETY: our own child, or a zombie of it.
        unsafe { libc::kill(a, libc::SIGKILL) };
    }
    let status = reap(a);
    let msg = msg.map_err(|e| format!("the box init: {e}"))?;
    if !msg.is_empty() {
        return Err(msg);
    }
    if status != 0 {
        return Err(format!("the box init's parent exited with {status}"));
    }
    let cg = scope::cgroup(id);
    let procs = std::fs::read_to_string(cg.join("cgroup.procs"))
        .map_err(|e| format!("{}: {e}", scope::name(id)))?;
    let pids: Vec<u32> = procs.lines().filter_map(|l| l.parse().ok()).collect();
    let status = |p: u32| std::fs::read_to_string(format!("/proc/{p}/status")).unwrap_or_default();
    let field = |st: &str, k: &str| -> Option<String> {
        st.lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix(':'))
            .and_then(|l| l.split_whitespace().last())
            .map(String::from)
    };
    // The init, PID 1 of the box, and its one child, the waiting restore.
    let init = pids
        .iter()
        .copied()
        .find(|&p| field(&status(p), "NSpid").as_deref() == Some("1"));
    let alone = |init: u32| {
        pids.len() == 2
            && pids
                .iter()
                .all(|&p| p == init || field(&status(p), "PPid") == Some(init.to_string()))
    };
    let Some(init) = init.filter(|&i| alone(i)) else {
        return Err(format!(
            "{} holds {} processes, not the box init and its restore",
            scope::name(id),
            pids.len()
        ));
    };
    let s = Started {
        init_pid: init,
        init_start_time_ns: start_time_ns(init)?,
        cgroup_id: std::fs::metadata(&cg)
            .map_err(|e| format!("{}: {e}", scope::name(id)))?
            .ino(),
    };
    Ok((s, ctl))
}

/// What the restore in the box is handed: the go from the helper, its
/// log and exit code back to it, criu and the images directory, both
/// opened on the host, and the build's status pipe, to close.
struct Restore {
    go: File,
    log: File,
    status: File,
    criu: File,
    images: File,
    built: RawFd,
}

/// How long the box init has to build the box and exec.
const BUILD_LIMIT: Duration = Duration::from_secs(60);

/// The first child: waits to be put in the -b scope, joins the tree's
/// mount namespace, makes the box's namespaces and forks the box init.
/// Returns only on failure, with the reason. Every setns() is here,
/// before the result names the scope, so the box is never joined after
/// aegisd arms it.
#[allow(clippy::too_many_arguments)]
fn first_child(
    go: File,
    ns: File,
    img: &OwnedFd,
    exe: &File,
    dev: &[HostNode],
    plan: &[(Mount, Planned)],
    ca: Option<&(seed::Ca, Seeded)>,
    ends: &[ExternalEnd],
    restore: Restore,
) -> String {
    let mut b = [0u8; 1];
    if (&go).read(&mut b).ok() != Some(1) {
        return "the box scope never started".into();
    }
    // SAFETY: a descriptor on a mount namespace, which we own.
    if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNS) } != 0 {
        return errno("setns into the tree's mount namespace");
    }
    drop(ns);
    // The cgroup namespace last but here: the scope is its root.
    let flags = libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWCGROUP;
    // SAFETY: plain syscall on our own process.
    if unsafe { libc::unshare(flags) } != 0 {
        return errno("unshare");
    }
    // SAFETY: still a single thread.
    match unsafe { libc::fork() } {
        -1 => errno("fork the box init"),
        0 => box_init(img, exe, dev, plan, ca, ends, restore),
        // SAFETY: ends the first child; the box init is reparented.
        _ => unsafe { libc::_exit(0) },
    }
}

/// PID 1 of the box, before it is `aegis-box init`: builds the mount
/// tree, pivots into it, makes the stand-ins for the tree's external
/// ends, leaves the restore waiting in a child and execs the sealed copy,
/// keeping the far ends. Returns only on failure.
fn box_init(
    img: &OwnedFd,
    exe: &File,
    dev: &[HostNode],
    plan: &[(Mount, Planned)],
    ca: Option<&(seed::Ca, Seeded)>,
    ends: &[ExternalEnd],
    restore: Restore,
) -> String {
    if let Err(e) = make_root(img, dev, plan, ca).and_then(|()| lo_up()) {
        return e;
    }
    let mut tree_ends = Vec::new();
    let mut kept = Vec::new();
    for e in ends {
        match ends::silent(e) {
            Ok((t, k)) => {
                tree_ends.push((t, *e));
                kept.push(k);
            }
            Err(err) => return format!("a stand-in for {e:?}: {err}"),
        }
    }
    // The box's own /dev/null for stdio, never the helper's journal stream.
    // SAFETY: plain open and dup2 on descriptors we own.
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if null < 0 {
            return errno("/dev/null in the box");
        }
        for fd in 0..3 {
            libc::dup2(null, fd);
        }
    }
    let mut argv: Vec<CString> = vec![c"aegis-box".into(), c"init".into()];
    for k in &kept {
        argv.push(CString::new(k.as_raw_fd().to_string()).unwrap_or_default());
    }
    // SAFETY: still a single thread.
    match unsafe { libc::fork() } {
        -1 => return errno("fork the restore"),
        0 => {
            drop(kept);
            restore_child(restore, tree_ends)
        }
        _ => {}
    }
    drop((tree_ends, restore));
    for k in &kept {
        inherit(k.as_raw_fd());
    }
    let mut a: Vec<*const libc::c_char> = argv.iter().map(|c| c.as_ptr()).collect();
    a.push(std::ptr::null());
    let envp = [c"PATH=/usr/sbin:/usr/bin".as_ptr(), std::ptr::null()];
    unblock_all();
    // SAFETY: null-terminated argv and envp that outlive the call.
    unsafe {
        libc::execveat(
            exe.as_raw_fd(),
            c"".as_ptr(),
            a.as_ptr().cast(),
            envp.as_ptr().cast(),
            libc::AT_EMPTY_PATH,
        )
    };
    errno("exec aegis-box init")
}

/// The box's loopback up, as a network namespace's own would be.
fn lo_up() -> Result<(), String> {
    // SAFETY: a socket we own, and ioctls on it with an ifreq we own.
    unsafe {
        let s = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if s < 0 {
            return Err(errno("socket"));
        }
        let s = OwnedFd::from_raw_fd(s);
        let mut ifr: libc::ifreq = std::mem::zeroed();
        for (d, b) in ifr.ifr_name.iter_mut().zip(b"lo") {
            *d = *b as libc::c_char;
        }
        if libc::ioctl(s.as_raw_fd(), libc::SIOCGIFFLAGS, &mut ifr) != 0 {
            return Err(errno("lo"));
        }
        ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        if libc::ioctl(s.as_raw_fd(), libc::SIOCSIFFLAGS, &ifr) != 0 {
            return Err(errno("lo up"));
        }
    }
    Ok(())
}

/// A child of the box init, in the box: waits for the helper's go, runs
/// `criu restore` as its own child, so the copies land in the box's PID
/// namespace with their PIDs and in its scope, and reports criu's exit
/// code. Never returns.
fn restore_child(r: Restore, ends: Vec<(OwnedFd, ExternalEnd)>) -> ! {
    // SAFETY: the build's status pipe: the helper reads it to its end.
    unsafe { libc::close(r.built) };
    let mut b = [0u8; 1];
    if (&r.go).read(&mut b).ok() != Some(1) {
        // SAFETY: ends the child; the helper gave up before the restore.
        unsafe { libc::_exit(1) }
    }
    let inherit: Vec<(RawFd, ExternalEnd)> =
        ends.iter().map(|(f, e)| (f.as_raw_fd(), *e)).collect();
    let argv = criu::restore_argv(&fdpath_of(&r.images), &inherit);
    let argv: Vec<CString> = argv.iter().filter_map(|a| cstr(a).ok()).collect();
    let null = File::open("/dev/null");
    // SAFETY: still a single thread.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let mut keep: Vec<RawFd> = inherit.iter().map(|(f, _)| *f).collect();
        keep.push(r.images.as_raw_fd());
        match &null {
            Ok(n) => exec_criu(&r.criu, &keep, n, &r.log, &argv),
            // SAFETY: ends the child.
            Err(_) => unsafe { libc::_exit(127) },
        }
    }
    drop((ends, null));
    let Restore { log, status, .. } = r;
    drop(log);
    let code = if pid < 0 { -1 } else { reap(pid) };
    let _ = (&status).write_all(code.to_string().as_bytes());
    // SAFETY: ends the child without running the parent's destructors.
    unsafe { libc::_exit(0) }
}

/// Whether nothing is at `p` now: asked after an open of it failed.
fn vanished(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

pub(crate) fn open_dir(p: &Path) -> Result<OwnedFd, String> {
    let c = cpath(p)?;
    // SAFETY: a NUL-terminated path; the result is ours or -1.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(errno(&format!("open {}", p.display())));
    }
    // SAFETY: a fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The box's mount tree, from the plan, in this (private) copy of the
/// tree's mount namespace; the CA seeded into it through its overlays;
/// then `pivot_root` into it.
fn make_root(
    img: &OwnedFd,
    dev: &[HostNode],
    plan: &[(Mount, Planned)],
    ca: Option<&(seed::Ca, Seeded)>,
) -> Result<(), String> {
    // SAFETY: sets this process's umask.
    unsafe { libc::umask(0) };
    sys_mount(
        "none",
        Path::new("/"),
        None,
        libc::MS_REC | libc::MS_PRIVATE,
        None,
    )?;
    let mut order: Vec<&(Mount, Planned)> = plan
        .iter()
        .filter(|(_, w)| *w != Planned::Dropped)
        .collect();
    // A parent before its children; mounts on one point keep their order.
    order.sort_by_key(|(m, _)| m.mount_point.len());
    // Every source is opened before anything is mounted over a path.
    let mut src = Vec::with_capacity(order.len());
    let mut gone = vec![false; order.len()];
    for (i, (m, w)) in order.iter().enumerate() {
        let p = Path::new(&m.mount_point);
        let fd = match w {
            Planned::Overlay { .. } => open_dir(p).map(Some),
            // Read-only per mount, whatever mountinfo said about it.
            Planned::Keep => open_tree(libc::AT_FDCWD, &cpath(p)?, false)
                .and_then(|fd| set_ro(&fd).map(|()| Some(fd))),
            _ => Ok(None),
        };
        src.push(match fd {
            Ok(fd) => fd,
            // Unmounted, and its directory removed, since the plan was read:
            // a logout's /run/user/<uid>, say. The box goes without it;
            // anything of the tree's still on it fails the restore.
            Err(e) if m.mount_point != "/" && vanished(p) => {
                eprintln!(
                    "aegis-box: {}: gone since the plan, left out: {e}",
                    m.mount_point
                );
                gone[i] = true;
                None
            }
            Err(e) => return Err(e),
        });
    }
    let stage = Path::new(STAGE);
    sys_mount(
        "tmpfs",
        stage,
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        Some("size=1m,mode=0700"),
    )?;
    let mkdir = |p: &Path, mode: u32| {
        std::fs::DirBuilder::new()
            .mode(mode)
            .create(p)
            .map_err(|e| format!("mkdir {}: {e}", p.display()))
    };
    let new_root = stage.join("root");
    mkdir(&new_root, 0o755)?;
    mkdir(&stage.join("upper"), 0o700)?;
    move_mount(img, Err(&stage.join("upper")))?;
    for d in ["u", "w"] {
        let p = stage.join("upper").join(d);
        if !p.exists() {
            mkdir(&p, 0o700)?;
        }
    }
    // Every mount point below the root is found from the box's root, so
    // a link the tree left can't steer a mount, or a mkdir, onto the host.
    let mut root: Option<OwnedFd> = None;
    for (((m, w), s), _) in order.iter().zip(&src).zip(&gone).filter(|(_, g)| !**g) {
        let t = if m.mount_point == "/" {
            open_dir(&new_root)?
        } else {
            let r = root.as_ref().ok_or("the tree has no root mount")?;
            target(r, &m.mount_point, m.file)?
        };
        match (w, s) {
            (Planned::Overlay { n }, Some(lower)) => overlay_on(lower, *n, &t)?,
            (Planned::Keep, Some(fd)) => move_mount(fd, Ok(&t))?,
            (Planned::Fresh, None) => fresh(m, &t, root.as_ref(), dev)?,
            _ => return Err(format!("{}: nothing to mount", m.mount_point)),
        }
        if m.mount_point == "/" {
            root = Some(open_dir(&new_root)?);
        }
    }
    drop(src);
    let root = root.ok_or("the tree has no root mount")?;
    if let Some((ca, s)) = ca {
        // A box without the CA is still a box: said, and built on.
        if let Err(e) = seed::write(&root, ca, s) {
            eprintln!("aegis-box: seeding the honeypot's CA: {e}");
        }
    }
    // So a socket bound to a host address restores; before /proc/sys is
    // made read-only. The box's own network namespace's, as this is.
    let nlb = "proc/sys/net/ipv4/ip_nonlocal_bind";
    openat2(&root, nlb, libc::O_WRONLY)
        .and_then(|f| File::from(f).write_all(b"1"))
        .map_err(|e| format!("/{nlb}: {e}"))?;
    mask(&root)?;
    // SAFETY: fchdir, pivot_root and umount2 on what we built.
    unsafe {
        if libc::fchdir(root.as_raw_fd()) != 0 {
            return Err(errno("chdir into the box"));
        }
        if libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) != 0 {
            return Err(errno("pivot_root"));
        }
        // The old root is stacked on the new one: detach it, and with it
        // the stage and the image's mount point.
        if libc::umount2(c".".as_ptr(), libc::MNT_DETACH) != 0 {
            return Err(errno("detach the old root"));
        }
        if libc::chdir(c"/".as_ptr()) != 0 {
            return Err(errno("chdir /"));
        }
    }
    Ok(())
}

/// An overlay on `t` over the lower directory `lower`, its upper directory
/// given the lower's owner, mode and label first: the overlay's root
/// takes them from there.
fn overlay_on(lower: &OwnedFd, n: u32, t: &OwnedFd) -> Result<(), String> {
    let up = PathBuf::from(format!("{STAGE}/upper/u/{n}"));
    let work = PathBuf::from(format!("{STAGE}/upper/w/{n}"));
    for d in [&up, &work] {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(d)
            .map_err(|e| format!("mkdir {}: {e}", d.display()))?;
    }
    let lp = fdpath(lower);
    let st = std::fs::metadata(&lp).map_err(|e| format!("stat lower {n}: {e}"))?;
    std::os::unix::fs::chown(&up, Some(st.uid()), Some(st.gid()))
        .and_then(|()| {
            std::fs::set_permissions(&up, std::fs::Permissions::from_mode(st.mode() & 0o7777))
        })
        .map_err(|e| format!("{}: {e}", up.display()))?;
    set_label(&up, &label_of(&lp)?)?;
    let (flags, data) = overlay(lower.as_raw_fd(), n);
    sys_mount("overlay", &fdpath(t), Some("overlay"), flags, Some(&data))
}

/// A fresh instance of a kernel filesystem the box gets its own of.
fn fresh(
    m: &Mount,
    t: &OwnedFd,
    root: Option<&OwnedFd>,
    dev_nodes: &[HostNode],
) -> Result<(), String> {
    use libc::{MS_NODEV, MS_NOEXEC, MS_NOSUID, MS_RDONLY};
    let p = fdpath(t);
    match m.fstype.as_str() {
        "proc" => sys_mount(
            "proc",
            &p,
            Some("proc"),
            MS_NOSUID | MS_NODEV | MS_NOEXEC,
            None,
        ),
        "sysfs" => sys_mount(
            "sysfs",
            &p,
            Some("sysfs"),
            MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
            None,
        ),
        // Read-only: setenforce from the box fails with EROFS.
        "selinuxfs" => sys_mount(
            "selinuxfs",
            &p,
            Some("selinuxfs"),
            MS_RDONLY | MS_NOSUID | MS_NOEXEC,
            None,
        ),
        "devpts" => sys_mount(
            "devpts",
            &p,
            Some("devpts"),
            MS_NOSUID | MS_NOEXEC,
            Some("newinstance,ptmxmode=0666,mode=0620,gid=5"),
        ),
        "mqueue" => sys_mount(
            "mqueue",
            &p,
            Some("mqueue"),
            MS_NOSUID | MS_NODEV | MS_NOEXEC,
            None,
        ),
        "devtmpfs" => dev(
            t,
            root.ok_or("no root for /dev")?,
            &m.mount_point,
            dev_nodes,
        ),
        other => Err(format!("no fresh {other}")),
    }
}

/// The box's `/dev`: a small tmpfs with `DEV_NODES` by number, each with
/// the owner, mode and label of the host's own node, and `ptmx` a link
/// to the box's devpts.
fn dev(t: &OwnedFd, root: &OwnedFd, mp: &str, host: &[HostNode]) -> Result<(), String> {
    sys_mount(
        "tmpfs",
        &fdpath(t),
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some(&format!("mode=0755,size={BOX_TMPFS_MB}m")),
    )?;
    // The tmpfs just mounted, not the directory under it.
    let d = openat2(
        root,
        mp.trim_start_matches('/'),
        libc::O_PATH | libc::O_DIRECTORY,
    )
    .map_err(|e| format!("{mp}: {e}"))?;
    let at = |n: &str| fdpath(&d).join(n);
    set_label(&fdpath(&d), &host[0].label)?;
    for ((name, major, minor), h) in DEV_NODES.iter().zip(&host[1..]) {
        let n = cstr(name)?;
        let rdev = libc::makedev(*major, *minor);
        // SAFETY: a directory descriptor and a NUL-terminated name.
        if unsafe { libc::mknodat(d.as_raw_fd(), n.as_ptr(), libc::S_IFCHR | DEV_MODE, rdev) } != 0
        {
            return Err(errno(&format!("mknod /dev/{name}")));
        }
        // SAFETY: as above; the node was just made, so it's no link.
        if unsafe {
            libc::fchownat(
                d.as_raw_fd(),
                n.as_ptr(),
                DEV_UID,
                DEV_GID,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(errno(&format!("chown /dev/{name}")));
        }
        set_label(&at(name), &h.label)?;
    }
    let link = |to: &CStr, name: &CStr| {
        // SAFETY: NUL-terminated strings and a directory descriptor.
        if unsafe { libc::symlinkat(to.as_ptr(), d.as_raw_fd(), name.as_ptr()) } != 0 {
            return Err(errno(&format!("/dev/{name:?}")));
        }
        Ok(())
    };
    link(c"pts/ptmx", c"ptmx")?;
    link(c"/proc/self/fd", c"fd")?;
    link(c"/proc/self/fd/0", c"stdin")?;
    link(c"/proc/self/fd/1", c"stdout")?;
    link(c"/proc/self/fd/2", c"stderr")?;
    for (name, mode) in [(c"pts", 0o755), (c"mqueue", 0o1777), (c"shm", 0o1777)] {
        // SAFETY: a directory descriptor and a NUL-terminated name.
        if unsafe { libc::mkdirat(d.as_raw_fd(), name.as_ptr(), mode) } != 0 {
            return Err(errno(&format!("/dev/{name:?}")));
        }
    }
    Ok(())
}

/// runc's masked and read-only paths, and `HIDDEN`, where the box has
/// them, each found from the box's root.
fn mask(root: &OwnedFd) -> Result<(), String> {
    let missing = |e: &std::io::Error| e.raw_os_error() == Some(libc::ENOENT);
    for p in READ_ONLY {
        let t = match openat2(root, p.trim_start_matches('/'), libc::O_PATH) {
            Ok(t) => t,
            Err(e) if missing(&e) => continue,
            Err(e) => return Err(format!("{p}: {e}")),
        };
        let clone = open_tree(t.as_raw_fd(), c"", true)?;
        set_ro(&clone)?;
        move_mount(&clone, Ok(&t))?;
    }
    let null = openat2(root, "dev/null", libc::O_PATH).map_err(|e| format!("/dev/null: {e}"))?;
    for p in MASKED.iter().chain(&HIDDEN) {
        let t = match openat2(root, p.trim_start_matches('/'), libc::O_PATH) {
            Ok(t) => t,
            Err(e) if missing(&e) => continue,
            Err(e) => return Err(format!("{p}: {e}")),
        };
        let dir = std::fs::metadata(fdpath(&t)).is_ok_and(|m| m.is_dir());
        if dir {
            sys_mount(
                "tmpfs",
                &fdpath(&t),
                Some("tmpfs"),
                libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                None,
            )?;
        } else {
            let clone = open_tree(null.as_raw_fd(), c"", false)?;
            move_mount(&clone, Ok(&t))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_proto::boxed::{read_result, JobOp, Proc, Stage};
    use std::collections::{BTreeMap, BTreeSet};
    use std::os::fd::AsFd;
    use std::path::PathBuf;

    const ID: &str = "AEG-20261203-101500-0123456789abcdef";
    const OTHER: &str = "AEG-20261203-101500-fedcba9876543210";

    fn job(id: &str, op: JobOp) -> Job {
        Job {
            op,
            incident: id.into(),
            root: Proc {
                tgid: 4242,
                start_time_ns: 9_000_000,
            },
            procs: vec![Proc {
                tgid: 4242,
                start_time_ns: 9_000_000,
            }],
            scope: format!("aegis-incident-{id}-q.scope"),
            network: "drop".into(),
            addr: None,
            tcp_port: 0,
            dns_port: 0,
            overlay_mb: 512,
            memory_high_mb: 384,
            max_tasks: 256,
            keep_images: false,
            baseline_unix_ns: 1,
        }
    }

    fn tree() -> Tree {
        Tree {
            root: Proc {
                tgid: 4242,
                start_time_ns: 9_000_000,
            },
            procs: vec![],
            rss_bytes: 1 << 20,
            mnt_ns: 1,
            used_mounts: BTreeSet::new(),
            external: vec![],
            mounts: crate::mounts::parse(
                "1 0 252:3 / / rw,relatime shared:1 - xfs /dev/vda3 rw\n\
                 2 1 0:22 / /proc rw,nosuid shared:2 - proc proc rw\n",
            )
            .unwrap(),
        }
    }

    /// A temp incidents directory with `<id>/box/job.json`.
    fn incidents(tag: &str, id: &str, j: &Job) -> PathBuf {
        let d = std::env::temp_dir().join(format!("aegis-box-b-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join(id).join("box")).unwrap();
        std::fs::write(
            d.join(id).join("box/job.json"),
            serde_json::to_vec(j).unwrap(),
        )
        .unwrap();
        d
    }

    fn result(b: &Path) -> aegis_proto::boxed::BoxResult {
        let f = std::fs::File::open(b).unwrap();
        read_result(f.as_fd(), "result.json").unwrap()
    }

    fn names(b: &Path) -> BTreeSet<String> {
        std::fs::read_dir(b)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    /// A host whose steps each make what the real one would, and fail at
    /// step `fail_at` (0: the image, 1: the box, 2: the dump, 3: the
    /// restore, 4: the verify).
    #[derive(Default)]
    struct Fake {
        leftover: Option<String>,
        fail_at: Option<u32>,
        created: bool,
        sys: PathBuf,
        teardowns: u32,
        refreezes: u32,
        external: Vec<ExternalEnd>,
        broken: bool,
        criu_stops: u32,
        /// What honeypot mode asked of it: "ca", "seed <paths>", "net".
        hp: Vec<String>,
        /// Where `network` looks for aegis-hp; None: it's there.
        netns: Option<PathBuf>,
        /// What `net_leftover` finds.
        net_left: Option<String>,
    }

    const SHA: &str = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";

    impl Host for Fake {
        fn leftover(&mut self, _: &Path, _: &str) -> Option<String> {
            self.leftover.clone()
        }
        fn net_leftover(&mut self, _: &str) -> Option<String> {
            self.hp.push("net-leftover".into());
            self.net_left.clone()
        }
        fn qualify(&mut self, _: &Job) -> Result<Tree, Refusal> {
            Ok(Tree {
                external: self.external.clone(),
                ..tree()
            })
        }
        fn free_space_ok(&mut self, _: &Path, _: u64, _: u32) -> bool {
            true
        }
        fn criu_ok(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn host_mounts(&mut self) -> Result<Vec<Mount>, String> {
            Ok(tree().mounts)
        }
        fn create_image(&mut self, dir: &Path, _: u32) -> Result<(), String> {
            self.created = true;
            std::fs::write(dir.join("upper.img"), "img").unwrap();
            std::fs::create_dir_all(dir.join("upper")).unwrap();
            if self.fail_at == Some(0) {
                return Err("mkfs.xfs: failed".into());
            }
            Ok(())
        }
        fn start_box(
            &mut self,
            dir: &Path,
            _: &str,
            _: &Job,
            _: &Tree,
            _: &[(Mount, Planned)],
            ca: Option<&(seed::Ca, Seeded)>,
        ) -> Result<Started, String> {
            if let Some((_, s)) = ca {
                self.hp.push(format!("seed {}", s.paths.join(" ")));
            }
            if self.fail_at == Some(1) {
                return Err("move_mount: failed".into());
            }
            assert!(dir.join("mounts.json").exists());
            Ok(Started {
                init_pid: 5001,
                init_start_time_ns: 12,
                cgroup_id: 8812,
            })
        }
        fn ca(&mut self) -> Option<(seed::Ca, Seeded)> {
            self.hp.push("ca".into());
            let pem = std::fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ca/one.pem"),
            )
            .unwrap();
            let paths = vec![seed::BUNDLE.to_string()];
            Some((seed::parse(&pem).unwrap(), Seeded { paths }))
        }
        fn network(&mut self, id: &str, job: &Job, s: &Started) -> Result<(), String> {
            self.hp.push("net".into());
            match &self.netns {
                Some(p) => net::setup(p, id, s.init_pid, s.init_start_time_ns, job),
                None => Ok(()),
            }
        }
        fn exe_sha256(&mut self, _: u32) -> Result<String, String> {
            Ok(SHA.into())
        }
        fn dump(&mut self, dir: &Path, _: &Job, _: &Tree) -> Result<(), String> {
            std::fs::write(dir.join("criu/dump.log"), "Error (criu/cr-dump.c): x").unwrap();
            std::fs::write(dir.join("criu/pages-1.img"), "secret").unwrap();
            if self.fail_at == Some(2) {
                return Err("criu dump exited 1".into());
            }
            Ok(())
        }
        fn restore(&mut self, dir: &Path) -> Result<(), String> {
            std::fs::write(dir.join("criu/restore.log"), "x").unwrap();
            if self.fail_at == Some(3) {
                return Err("criu restore exited 1".into());
            }
            Ok(())
        }
        fn verify(&mut self, _: &str, _: &Tree, _: &Started) -> Result<(), String> {
            if self.fail_at == Some(4) {
                return Err("the copy of 4242 isn't stopped".into());
            }
            Ok(())
        }
        fn refreeze(&mut self, _: &str) -> Result<(), String> {
            self.refreezes += 1;
            Ok(())
        }
        fn resumable(&mut self) -> bool {
            !self.broken
        }
        fn stop_criu(&mut self, _: &Path, _: &str) -> Result<(), String> {
            self.criu_stops += 1;
            Ok(())
        }
        fn teardown(&mut self, dir: &Path, id: &str, keep: bool) -> Vec<String> {
            self.teardowns += 1;
            crate::teardown::run_in(dir, id, keep, &self.sys)
        }
    }

    #[test]
    fn run_takes_the_id_from_its_argument_and_refuses_a_job_for_another() {
        let d = incidents("other", ID, &job(OTHER, JobOp::Migrate));
        let mut h = Fake::default();
        assert_eq!(run_job(&d, ID, &mut h), 0, "a written result is an answer");
        let r = result(&d.join(ID).join("box"));
        assert_eq!(r.stage, Some(Stage::Check));
        assert!(r.error.unwrap().contains("another incident"));
        assert!(!h.created);
        // The job's own id, matching, gets further.
        let d2 = incidents("same", ID, &job(ID, JobOp::Migrate));
        assert_eq!(run_job(&d2, ID, &mut Fake::default()), 0);
        assert!(result(&d2.join(ID).join("box")).ok);
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_dir_all(&d2).unwrap();
    }

    #[test]
    fn a_second_migrate_for_the_same_incident_refuses() {
        let sys = std::env::temp_dir().join(format!("aegis-box-b-sys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sys);
        std::fs::create_dir_all(&sys).unwrap();
        for leftover in ["result.json", "upper.img", "mounted"] {
            let d = incidents(leftover, ID, &job(ID, JobOp::Migrate));
            let b = d.join(ID).join("box");
            let mut mountinfo = String::new();
            if leftover == "mounted" {
                mountinfo = format!(
                    "90 1 7:0 / {} rw,nosuid,nodev,noexec - xfs /dev/loop0 rw\n",
                    b.join("upper").display()
                );
            } else {
                std::fs::write(b.join(leftover), "old").unwrap();
            }
            let found = leftover_in(&b, ID, &sys, &mountinfo);
            assert!(found.is_some(), "{leftover}");
            let before: BTreeMap<_, _> = names(&b)
                .into_iter()
                .filter(|n| n != "result.json")
                .map(|n| {
                    let c = std::fs::read(b.join(&n)).unwrap();
                    (n, c)
                })
                .collect();
            let mut h = Fake {
                leftover: found,
                ..Fake::default()
            };
            if leftover == "result.json" {
                // Never written over: it may describe a live box.
                assert_ne!(run_job(&d, ID, &mut h), 0);
                assert_eq!(std::fs::read(b.join("result.json")).unwrap(), b"old");
            } else {
                assert_eq!(run_job(&d, ID, &mut h), 0, "a written result is an answer");
                assert_eq!(result(&b).stage, Some(Stage::Check), "{leftover}");
            }
            assert!(!h.created);
            let after: BTreeMap<_, _> = names(&b)
                .into_iter()
                .filter(|n| n != "result.json")
                .map(|n| {
                    let c = std::fs::read(b.join(&n)).unwrap();
                    (n, c)
                })
                .collect();
            assert_eq!(before, after, "{leftover}");
            std::fs::remove_dir_all(&d).unwrap();
        }
        // Nothing left: nothing found.
        let d = incidents("clean", ID, &job(ID, JobOp::Migrate));
        assert_eq!(leftover_in(&d.join(ID).join("box"), ID, &sys, ""), None);
        // A box scope, a veth or a loop device on the image, each found.
        let b = d.join(ID).join("box");
        std::fs::create_dir_all(crate::teardown::scope_cgroup(&sys, ID)).unwrap();
        assert!(leftover_in(&b, ID, &sys, "").is_some());
        std::fs::remove_dir_all(sys.join("fs")).unwrap();
        std::fs::create_dir_all(sys.join("class/net").join(crate::net::veth_name(ID))).unwrap();
        assert!(leftover_in(&b, ID, &sys, "").is_some());
        std::fs::remove_dir_all(sys.join("class")).unwrap();
        std::fs::create_dir_all(sys.join("block/loop2/loop")).unwrap();
        std::fs::write(
            sys.join("block/loop2/loop/backing_file"),
            format!("{}\n", b.join("upper.img").display()),
        )
        .unwrap();
        assert!(leftover_in(&b, ID, &sys, "").is_some());
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_dir_all(&sys).unwrap();
    }

    #[test]
    fn a_failed_build_removes_what_it_built() {
        for at in [0, 1] {
            let d = incidents(&format!("fail{at}"), ID, &job(ID, JobOp::Migrate));
            let b = d.join(ID).join("box");
            let sys = d.join("sys");
            std::fs::create_dir_all(&sys).unwrap();
            let mut h = Fake {
                fail_at: Some(at),
                sys,
                ..Fake::default()
            };
            assert_eq!(run_job(&d, ID, &mut h), 0, "a written result is an answer");
            assert!(h.created);
            assert_eq!(
                names(&b),
                BTreeSet::from(["job.json".to_string(), "result.json".to_string()]),
                "failed at {at}"
            );
            assert_eq!(result(&b).stage, Some(Stage::Build));
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    #[test]
    fn any_failure_in_dump_restore_or_verify_kills_init_and_removes_the_build() {
        for (at, stage) in [(2, Stage::Dump), (3, Stage::Restore), (4, Stage::Verify)] {
            let d = incidents(&format!("stage{at}"), ID, &job(ID, JobOp::Migrate));
            let b = d.join(ID).join("box");
            let sys = d.join("sys");
            // A live box scope, for the teardown to kill.
            let cg = crate::teardown::scope_cgroup(&sys, ID);
            std::fs::create_dir_all(&cg).unwrap();
            std::fs::write(cg.join("cgroup.events"), "populated 0\n").unwrap();
            let mut h = Fake {
                fail_at: Some(at),
                sys,
                ..Fake::default()
            };
            assert_eq!(run_job(&d, ID, &mut h), 0, "a written result is an answer");
            let r = result(&b);
            assert!(!r.ok);
            assert_eq!(r.stage, Some(stage));
            assert!(h.teardowns >= 1, "{stage:?}: the box wasn't taken down");
            assert!(
                h.refreezes >= 1,
                "{stage:?}: the tree's scope wasn't frozen again"
            );
            let mut want = BTreeSet::from(["job.json".to_string(), "result.json".to_string()]);
            if stage == Stage::Dump {
                want.insert("criu".into());
                assert_eq!(
                    names(&b.join("criu")),
                    BTreeSet::from(["dump.log".to_string()])
                );
            }
            assert_eq!(names(&b), want, "{stage:?}");
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    #[test]
    fn an_ok_result_names_the_box_the_hash_and_each_stage() {
        let d = incidents("ok", ID, &job(ID, JobOp::Migrate));
        let mut h = Fake::default();
        assert_eq!(run_job(&d, ID, &mut h), 0);
        let r = result(&d.join(ID).join("box"));
        assert!(r.ok);
        assert_eq!(r.root_exe_sha256.as_deref(), Some(SHA));
        let stages: Vec<&str> = r.ms.keys().map(String::as_str).collect();
        assert_eq!(stages, ["build", "check", "dump", "restore", "verify"]);
        assert_eq!(h.teardowns, 0);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_tree_with_a_file_on_a_foreign_mount_is_refused_at_check() {
        let d = incidents("file", ID, &job(ID, JobOp::Migrate));
        let mut h = Fake {
            external: vec![ExternalEnd::File { mnt_id: 38, ino: 3 }],
            ..Fake::default()
        };
        assert_eq!(run_job(&d, ID, &mut h), 0);
        assert_eq!(result(&d.join(ID).join("box")).stage, Some(Stage::Check));
        assert!(!h.created);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_helper_stopped_mid_dump_freezes_the_tree_again_and_names_the_stage() {
        let d = incidents("middump", ID, &job(ID, JobOp::Migrate));
        let b = d.join(ID).join("box");
        std::fs::write(b.join(BUILDING), "dump").unwrap();
        std::fs::create_dir_all(b.join("criu")).unwrap();
        std::fs::write(b.join(CRIU_PID), "4321\n").unwrap();
        std::fs::write(b.join(DUMP_ARMED), "").unwrap();
        let sys = d.join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        let mut h = Fake {
            sys,
            ..Fake::default()
        };
        assert_eq!(stop_job(&d, ID, "timeout", &mut h), 0);
        assert_eq!(h.refreezes, 1);
        assert_eq!(h.criu_stops, 1, "the criu it left must be killed");
        assert_eq!(result(&b).stage, Some(Stage::Dump));
        assert!(!result(&b).resumable, "criu was killed with it");
        assert_eq!(
            names(&b),
            BTreeSet::from(["job.json".to_string(), "result.json".to_string()])
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_failure_after_the_dump_says_whether_the_original_can_run_again() {
        for (at, broken) in [(2, true), (2, false), (3, true), (4, false)] {
            let d = incidents(&format!("resum{at}{broken}"), ID, &job(ID, JobOp::Migrate));
            let sys = d.join("sys");
            std::fs::create_dir_all(&sys).unwrap();
            let mut h = Fake {
                fail_at: Some(at),
                broken,
                sys,
                ..Fake::default()
            };
            run_job(&d, ID, &mut h);
            let r = result(&d.join(ID).join("box"));
            assert!(!r.ok);
            assert_eq!(r.resumable, !broken, "failed at {at}");
            std::fs::remove_dir_all(&d).unwrap();
        }
        // Before the dump criu was never near it.
        let d = incidents("resum1", ID, &job(ID, JobOp::Migrate));
        let sys = d.join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        let mut h = Fake {
            fail_at: Some(1),
            broken: true,
            sys,
            ..Fake::default()
        };
        run_job(&d, ID, &mut h);
        assert!(result(&d.join(ID).join("box")).resumable);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_stop_is_held_until_a_safe_point_and_answered_with_a_result() {
        let d = incidents("term", ID, &job(ID, JobOp::Migrate));
        let sys = d.join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        let mut h = Fake {
            sys,
            ..Fake::default()
        };
        block_term();
        // SAFETY: SIGTERM to this thread, which holds it blocked.
        unsafe { libc::pthread_kill(libc::pthread_self(), libc::SIGTERM) };
        assert!(term_pending(), "a stop must wait, not kill the helper");
        assert_eq!(run_job(&d, ID, &mut h), 0);
        let r = result(&d.join(ID).join("box"));
        assert_eq!(r.stage, Some(Stage::Dump));
        assert!(r.error.unwrap().contains("stopped"));
        assert!(h.teardowns >= 1);
        // Take the signal and let this test thread go back as it was.
        let set = term_set();
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: a set and timespec we own.
        unsafe { libc::sigtimedwait(&set, std::ptr::null_mut(), &ts) };
        unblock_all();
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_hung_criu_is_killed_only_after_the_freeze() {
        let order = std::cell::RefCell::new(Vec::new());
        let r = halt(
            &mut || {
                order.borrow_mut().push("freeze");
                Ok(())
            },
            &mut || order.borrow_mut().push("kill"),
        );
        assert_eq!(r, Ok(()));
        assert_eq!(*order.borrow(), ["freeze", "kill"]);
        // A freeze that can't be confirmed still ends criu, and says so.
        order.borrow_mut().clear();
        let r = halt(
            &mut || {
                order.borrow_mut().push("freeze");
                Err("not frozen".into())
            },
            &mut || order.borrow_mut().push("kill"),
        );
        assert!(r.is_err());
        assert_eq!(*order.borrow(), ["freeze", "kill"]);
    }

    #[test]
    fn the_unit_stops_the_helper_alone() {
        let unit = include_str!("../../packaging/aegis-box@.service");
        assert!(unit.lines().any(|l| l == "KillMode=process"), "{unit}");
    }

    #[test]
    fn dump_armed_must_be_roots_and_name_criu() {
        let d = std::env::temp_dir().join(format!("aegis-box-armed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert!(!armed(&d, 4321));
        std::fs::write(d.join(DUMP_ARMED), "").unwrap();
        assert!(!armed(&d, 4321), "an empty file names no criu");
        std::fs::write(d.join(DUMP_ARMED), "1234\n").unwrap();
        assert!(!armed(&d, 4321), "another process's PID");
        std::fs::remove_file(d.join(DUMP_ARMED)).unwrap();
        std::fs::write(d.join("elsewhere"), "4321\n").unwrap();
        std::os::unix::fs::symlink(d.join("elsewhere"), d.join(DUMP_ARMED)).unwrap();
        assert!(!armed(&d, 4321), "a link");
        std::fs::remove_file(d.join(DUMP_ARMED)).unwrap();
        std::fs::write(d.join(DUMP_ARMED), "4321\n").unwrap();
        let root = std::fs::metadata(&d).unwrap().uid() == 0;
        assert_eq!(armed(&d, 4321), root);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_teardown_job_keeps_the_result_it_finds() {
        let d = incidents("td", ID, &job(ID, JobOp::Teardown));
        let b = d.join(ID).join("box");
        std::fs::write(b.join("result.json"), "kept").unwrap();
        std::fs::create_dir_all(b.join("criu")).unwrap();
        let sys = d.join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        let mut h = Fake {
            sys,
            ..Fake::default()
        };
        assert_eq!(run_job(&d, ID, &mut h), 0);
        assert_eq!(std::fs::read(b.join("result.json")).unwrap(), b"kept");
        assert!(!b.join("criu").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn overlay_options_are_exactly_the_four() {
        assert_eq!(OVERLAY_FLAGS, libc::MS_NODEV);
        assert_eq!(OVERLAY_FLAGS & libc::MS_NOSUID, 0);
        assert_eq!(OVERLAY_OPTS, "redirect_dir=off,metacopy=off,index=off");
        let (flags, data) = overlay(7, 3);
        assert_eq!(flags, libc::MS_NODEV);
        assert_eq!(
            data,
            "lowerdir=/proc/self/fd/7,upperdir=/mnt/upper/u/3,workdir=/mnt/upper/w/3,\
             redirect_dir=off,metacopy=off,index=off"
        );
    }

    #[test]
    fn the_masked_proc_set_is_runcs() {
        assert_eq!(
            MASKED,
            [
                "/proc/acpi",
                "/proc/asound",
                "/proc/interrupts",
                "/proc/kcore",
                "/proc/keys",
                "/proc/latency_stats",
                "/proc/timer_list",
                "/proc/timer_stats",
                "/proc/sched_debug",
                "/proc/scsi",
                "/sys/firmware",
                "/sys/devices/virtual/powercap",
            ]
        );
        assert_eq!(
            READ_ONLY,
            [
                "/proc/bus",
                "/proc/fs",
                "/proc/irq",
                "/proc/sys",
                "/proc/sysrq-trigger",
            ]
        );
        assert_eq!(
            HIDDEN[..],
            [
                "/var/lib/aegis-v2",
                "/etc/aegis-v2",
                "/var/lib/aegis-honeypot"
            ][..]
        );
    }

    #[test]
    fn the_dev_nodes_are_fixed_numbers_never_the_trees() {
        let want = [
            ("null", 1, 3),
            ("zero", 1, 5),
            ("full", 1, 7),
            ("random", 1, 8),
            ("urandom", 1, 9),
            ("tty", 5, 0),
        ];
        assert_eq!(DEV_NODES, want);
        // Owner and mode are fixed too: only the label comes from the host.
        assert_eq!((DEV_UID, DEV_GID, DEV_MODE), (0, 0, 0o666));
        // With ptmx, which is a link into the box's own devpts, the set.
        let mut names: Vec<&str> = DEV_NODES.iter().map(|(n, ..)| *n).collect();
        names.push("ptmx");
        assert_eq!(names, DEV_SET);
    }

    /// An ELF64 header with program headers of the given types.
    fn elf(types: &[u32]) -> Vec<u8> {
        let mut e = vec![0u8; 64 + 56 * types.len()];
        e[..6].copy_from_slice(b"\x7fELF\x02\x01");
        e[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        e[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        e[0x38..0x3a].copy_from_slice(&(types.len() as u16).to_le_bytes());
        for (i, t) in types.iter().enumerate() {
            e[64 + 56 * i..68 + 56 * i].copy_from_slice(&t.to_le_bytes());
        }
        e
    }

    fn kernel_at_least(major: u32, minor: u32) -> bool {
        let r = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
        let mut v = r
            .split(|c: char| !c.is_ascii_digit())
            .map(|x| x.parse::<u32>().unwrap_or(0));
        (v.next().unwrap_or(0), v.next().unwrap_or(0)) >= (major, minor)
    }

    #[test]
    fn a_dynamic_or_foreign_init_is_never_sealed_for_exec() {
        let p = std::env::temp_dir().join(format!("aegis-box-dyn-{}", std::process::id()));
        // PT_PHDR, PT_INTERP, PT_LOAD: it would load a libc from the box.
        for bad in [
            elf(&[6, 3, 1]),
            b"#!/bin/sh\n".to_vec(),
            b"\x7fELF".to_vec(),
        ] {
            std::fs::write(&p, &bad).unwrap();
            assert!(sealed_copy(&mut File::open(&p).unwrap()).is_err());
        }
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn the_init_runs_from_a_sealed_copy() {
        let p = std::env::temp_dir().join(format!("aegis-box-seal-{}", std::process::id()));
        std::fs::write(&p, elf(&[1, 2])).unwrap();
        let mut c = sealed_copy(&mut File::open(&p).unwrap()).unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        assert_eq!(got, elf(&[1, 2]));
        // SAFETY: fcntl on a descriptor we own.
        let seals = unsafe { libc::fcntl(c.as_raw_fd(), libc::F_GET_SEALS) };
        let want = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
        assert_eq!(seals & want, want);
        // From 6.3 the mode can't change either: no chmod through /proc/1/exe.
        if kernel_at_least(6, 3) {
            assert_ne!(seals & F_SEAL_EXEC, 0);
            let r = std::fs::set_permissions(
                format!("/proc/self/fd/{}", c.as_raw_fd()),
                std::fs::Permissions::from_mode(0o644),
            );
            assert!(r.is_err());
        }
        // Opened again for writing, as /proc/1/exe could be: no write lands.
        let w = OpenOptions::new()
            .write(true)
            .open(format!("/proc/self/fd/{}", c.as_raw_fd()));
        if let Ok(mut w) = w {
            assert!(w.write_all(b"x").is_err());
            assert!(w.set_len(0).is_err());
        }
        // The descriptor the init is exec'd from isn't open for writing.
        // SAFETY: fcntl on a descriptor we own.
        let fl = unsafe { libc::fcntl(c.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(fl & libc::O_ACCMODE, libc::O_RDONLY);
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn only_a_missing_path_counts_as_vanished() {
        let d = std::env::temp_dir().join(format!("aegis-box-gone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("file"), b"").unwrap();
        // A dangling link is something: an open of it fails for another reason.
        std::os::unix::fs::symlink(d.join("nowhere"), d.join("dangling")).unwrap();
        assert!(vanished(&d.join("nowhere")));
        assert!(vanished(&d.join("nowhere/below")));
        assert!(!vanished(&d));
        assert!(!vanished(&d.join("dangling")));
        // Open as a directory fails on a file, and that isn't vanishing.
        assert!(open_dir(&d.join("file")).is_err() && !vanished(&d.join("file")));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn targets_resolve_inside_the_box_root() {
        let d = std::env::temp_dir().join(format!("aegis-box-res-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (root, host) = (d.join("root"), d.join("host"));
        std::fs::create_dir_all(root.join("inside")).unwrap();
        std::fs::create_dir_all(&host).unwrap();
        // Absolute links to a host directory, and a way up.
        std::os::unix::fs::symlink(&host, root.join("abs")).unwrap();
        std::os::unix::fs::symlink("/inside", root.join("in")).unwrap();
        std::os::unix::fs::symlink("../../host", root.join("up")).unwrap();
        let r = open_dir(&root).unwrap();
        // Through the absolute link: the host directory isn't reached.
        assert!(target(&r, "/abs/made", false).is_err());
        assert!(target(&r, "/up/made", false).is_err());
        assert!(!host.join("made").exists());
        // A link that stays inside: the directory is made there.
        target(&r, "/in/made", false).unwrap();
        assert!(root.join("inside/made").is_dir());
        target(&r, "/inside/file", true).unwrap();
        assert!(root.join("inside/file").is_file());
        // An existing one is opened, not made again.
        target(&r, "/inside/made", false).unwrap();
        // Magic links aren't followed, even where /proc is reachable.
        let slash = open_dir(Path::new("/")).unwrap();
        let e = openat2(&slash, "proc/self/root/etc", libc::O_PATH).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_box_init_that_never_answers_is_given_up_on() {
        let (mut r, w) = pipe().unwrap();
        let t = Instant::now();
        assert!(read_until(&mut r, Duration::from_millis(300)).is_err());
        assert!(t.elapsed() >= Duration::from_millis(300));
        drop(w);
        let (mut r, mut w) = pipe().unwrap();
        w.write_all(b"move_mount: failed").unwrap();
        drop(w);
        assert_eq!(
            read_until(&mut r, Duration::from_secs(5)).unwrap(),
            "move_mount: failed"
        );
    }

    /// Every file under `b` with its contents.
    fn files(b: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut stack = vec![b.to_path_buf()];
        while let Some(p) = stack.pop() {
            for e in std::fs::read_dir(&p).unwrap() {
                let e = e.unwrap().path();
                let k = e.strip_prefix(b).unwrap().to_string_lossy().into_owned();
                if e.is_dir() {
                    stack.push(e.clone());
                    out.insert(k + "/", Vec::new());
                } else {
                    out.insert(k, std::fs::read(&e).unwrap());
                }
            }
        }
        out
    }

    /// A box built and answered for: what a live, armed box leaves.
    fn a_live_box(b: &Path) {
        std::fs::write(b.join("upper.img"), "img").unwrap();
        std::fs::write(b.join("mounts.json"), "{}").unwrap();
        std::fs::create_dir_all(b.join("upper/u/0")).unwrap();
        std::fs::create_dir_all(b.join("criu")).unwrap();
        let ok = BoxResult {
            ok: true,
            init_pid: 5001,
            init_start_time_ns: 12,
            cgroup_id: 8812,
            ..BoxResult::default()
        };
        std::fs::write(b.join("result.json"), serde_json::to_vec(&ok).unwrap()).unwrap();
    }

    #[test]
    fn a_failing_rerun_leaves_a_live_box_untouched() {
        let d = incidents("live", ID, &job(ID, JobOp::Migrate));
        let b = d.join(ID).join("box");
        a_live_box(&b);
        let before = files(&b);
        let sys = d.join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        let mut h = Fake {
            leftover: leftover_in(&b, ID, &sys, ""),
            sys,
            ..Fake::default()
        };
        assert!(h.leftover.is_some());
        // The re-run refuses without a word in result.json, and its unit's
        // stop backstop does nothing either.
        assert_ne!(run_job(&d, ID, &mut h), 0);
        for r in ["exit-code", "timeout", "signal"] {
            assert_eq!(stop_job(&d, ID, r, &mut h), 0);
        }
        assert_eq!(files(&b), before);
        assert_eq!(h.teardowns, 0);
        assert!(!h.created);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_helper_killed_after_its_result_leaves_the_box_untouched() {
        let d = incidents("answered", ID, &job(ID, JobOp::Migrate));
        let b = d.join(ID).join("box");
        a_live_box(&b);
        // Killed between the result's rename and the marker's removal.
        std::fs::write(b.join(BUILDING), "").unwrap();
        let mut before = files(&b);
        before.remove(BUILDING);
        let mut h = Fake::default();
        assert_eq!(stop_job(&d, ID, "signal", &mut h), 0);
        assert_eq!(files(&b), before);
        assert_eq!(h.teardowns, 0);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_helper_killed_mid_build_is_cleaned_up_with_a_failure() {
        let d = incidents("midbuild", ID, &job(ID, JobOp::Migrate));
        let b = d.join(ID).join("box");
        std::fs::write(b.join(BUILDING), "").unwrap();
        std::fs::write(b.join("upper.img"), "img").unwrap();
        std::fs::write(b.join("mounts.json"), "{}").unwrap();
        std::fs::create_dir_all(b.join("upper")).unwrap();
        std::fs::create_dir_all(b.join("criu")).unwrap();
        let sys = d.join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        let mut h = Fake {
            sys,
            ..Fake::default()
        };
        // A clean stop is not a reason.
        assert_eq!(stop_job(&d, ID, "success", &mut h), 0);
        assert!(b.join("upper.img").exists());
        assert_eq!(stop_job(&d, ID, "timeout", &mut h), 0);
        assert_eq!(h.teardowns, 1);
        assert_eq!(
            names(&b),
            BTreeSet::from(["job.json".to_string(), "result.json".to_string()])
        );
        let r = result(&b);
        assert!(!r.ok);
        assert_eq!(r.stage, Some(Stage::Build));
        assert!(r.resumable, "criu never came near it");
        assert_eq!(h.criu_stops, 0);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_finished_run_leaves_no_marker() {
        for fail_at in [None, Some(0), Some(1)] {
            let d = incidents("marker", ID, &job(ID, JobOp::Migrate));
            let b = d.join(ID).join("box");
            let sys = d.join("sys");
            std::fs::create_dir_all(&sys).unwrap();
            let mut h = Fake {
                fail_at,
                sys,
                ..Fake::default()
            };
            assert_eq!(run_job(&d, ID, &mut h), 0);
            assert!(!b.join(BUILDING).exists(), "{fail_at:?}");
            assert!(b.join("result.json").exists());
            std::fs::remove_dir_all(&d).unwrap();
        }
        // A marker left by an earlier run is a leftover: refused, kept.
        let d = incidents("marker2", ID, &job(ID, JobOp::Migrate));
        let b = d.join(ID).join("box");
        std::fs::write(b.join(BUILDING), "").unwrap();
        assert!(leftover_in(&b, ID, &d, "").is_some());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_dev_set_is_the_seven_nodes() {
        assert_eq!(
            DEV_SET,
            ["null", "zero", "full", "random", "urandom", "tty", "ptmx"]
        );
    }

    fn hp_job(id: &str) -> Job {
        Job {
            network: "honeypot".into(),
            addr: Some(std::net::Ipv4Addr::new(127, 77, 0, 5)),
            tcp_port: 2580,
            dns_port: 2553,
            ..job(id, JobOp::Migrate)
        }
    }

    #[test]
    fn drop_mode_seeds_nothing_and_makes_no_veth() {
        let d = incidents("drop-mode", ID, &job(ID, JobOp::Migrate));
        let mut h = Fake::default();
        assert_eq!(run_job(&d, ID, &mut h), 0);
        let b = d.join(ID).join("box");
        assert!(result(&b).ok);
        assert!(h.hp.is_empty(), "{:?}", h.hp);
        assert!(!b.join("seeded.json").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn honeypot_mode_records_the_seeded_paths_then_seeds_and_links_the_box() {
        let d = incidents("hp-mode", ID, &hp_job(ID));
        let mut h = Fake::default();
        assert_eq!(run_job(&d, ID, &mut h), 0);
        let b = d.join(ID).join("box");
        assert!(result(&b).ok);
        assert_eq!(
            h.hp,
            [
                "net-leftover",
                "ca",
                &format!("seed {}", seed::BUNDLE),
                "net"
            ]
        );
        let f = File::open(&b).unwrap();
        let s: Seeded = aegis_proto::boxed::read_capped(f.as_fd(), "seeded.json").unwrap();
        assert_eq!(s.paths, [seed::BUNDLE]);
        // Honeypot mode without its address is refused before anything.
        let j = Job {
            addr: None,
            ..hp_job(ID)
        };
        let d2 = incidents("hp-noaddr", ID, &j);
        let mut h = Fake::default();
        run_job(&d2, ID, &mut h);
        let r = result(&d2.join(ID).join("box"));
        assert_eq!(r.stage, Some(Stage::Check));
        assert!(!h.created && h.hp.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_dir_all(&d2).unwrap();
    }

    #[test]
    fn a_missing_aegis_hp_namespace_fails_the_build_stage() {
        let d = incidents("no-hp", ID, &hp_job(ID));
        let sys = d.join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        let mut h = Fake {
            netns: Some(d.join("run/netns/aegis-hp")),
            sys,
            ..Fake::default()
        };
        assert_eq!(run_job(&d, ID, &mut h), 0);
        let b = d.join(ID).join("box");
        let r = result(&b);
        assert!(!r.ok);
        assert_eq!(r.stage, Some(Stage::Build));
        let e = r.error.unwrap();
        assert!(
            e.contains("aegis-hp") && e.contains("aegis-honeypot-netns.service"),
            "{e}"
        );
        // Nothing dumped, the build taken down: the tree stays at the floor.
        assert!(r.resumable);
        assert_eq!((h.teardowns, h.refreezes), (1, 0));
        assert_eq!(
            names(&b),
            BTreeSet::from(["job.json".to_string(), "result.json".to_string()])
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn only_honeypot_mode_looks_for_leftovers_in_aegis_hp() {
        let left = || Fake {
            net_left: Some("veth aeb456789abcdef in aegis-hp".into()),
            ..Fake::default()
        };
        // Drop mode: aegis-hp isn't looked at, whatever is in it.
        let d = incidents("left-drop", ID, &job(ID, JobOp::Migrate));
        let mut h = left();
        run_job(&d, ID, &mut h);
        assert!(result(&d.join(ID).join("box")).ok);
        assert!(h.hp.is_empty(), "{:?}", h.hp);
        // Honeypot mode: refused at check, nothing made.
        let d2 = incidents("left-hp", ID, &hp_job(ID));
        let mut h = left();
        run_job(&d2, ID, &mut h);
        let r = result(&d2.join(ID).join("box"));
        assert_eq!(r.stage, Some(Stage::Check));
        assert!(r.error.unwrap().contains("aegis-hp is left"));
        assert!(!h.created);
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_dir_all(&d2).unwrap();
    }
}
