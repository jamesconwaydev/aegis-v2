// SPDX-License-Identifier: MIT OR Apache-2.0
//! `aegisctl`: ask a running aegisd what it's seen, and check a host
//! before you install it.

mod preflight;
mod render;

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{ErrorKind, IsTerminal, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use aegis_proto::{Request, Response};
use aegisctl::boxfs;
use aegisctl::merge::{self, Answer, Approve, Opts, Run, Step};
use clap::{Args, Parser, Subcommand};
use serde_json::Value;

#[derive(Parser)]
#[command(version, about = "Talk to aegisd and check a host for it.")]
struct Cli {
    /// aegisd's control socket.
    #[arg(long, global = true, default_value = aegis_proto::SOCKET)]
    socket: PathBuf,
    /// Print JSON instead of a table.
    #[arg(long, global = true)]
    json: bool,
    /// aegisd's config, where `incidents diff` and `show` find the
    /// incidents directory.
    #[arg(long, global = true, default_value = boxfs::CONFIG)]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show the daemon's mode, probes and counters.
    Status,
    /// Look at incidents.
    #[command(subcommand)]
    Incidents(Inc),
    /// Check this host can run aegisd. Works before it's installed.
    /// Exits 0 if all pass, 1 on any FAIL, 2 if there are only warnings.
    Preflight,
}

#[derive(Subcommand)]
enum Inc {
    /// List every incident.
    List,
    /// Show one incident in full.
    Show { id: String },
    /// Show what happened in an incident, one line per decision.
    Timeline { id: String },
    /// Thaw a quarantined tree and restore its network, or lift a
    /// throttle's limits. From v0.2.0.
    Release { id: String },
    /// SIGKILL a quarantined tree. From v0.2.0.
    Kill { id: String },
    /// Write every honeypot session's packets, merged into one pcap, to
    /// stdout, which must not be a terminal. From v0.3.0.
    Pcap { id: String },
    /// Print a STIX 2.1 bundle of what the incident saw. From v0.3.0.
    Stix { id: String },
    /// List what a boxed tree changed, one line per path. Root only;
    /// works with aegisd stopped. From v0.4.0.
    Diff { id: String },
    /// Put what a dead box changed onto the host, one approved path at
    /// a time. Root only. From v0.4.0.
    Merge(MergeArgs),
    /// Delete a dead box and its image. Root only. From v0.4.0.
    Discard {
        id: String,
        /// Don't ask first.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Args)]
struct MergeArgs {
    id: String,
    /// Print what would be done, and do nothing.
    #[arg(long)]
    dry_run: bool,
    /// Merge the changes at these host paths.
    #[arg(long, value_name = "PATH", num_args = 1..)]
    approve: Vec<OsString>,
    /// Merge every change.
    #[arg(long, conflicts_with = "approve")]
    approve_all: bool,
    /// Let setuid, setgid and file capabilities through.
    #[arg(long)]
    allow_privileged: bool,
    /// Merge these approved paths even though they conflict.
    #[arg(long, value_name = "PATH", num_args = 1..)]
    confirm: Vec<OsString>,
    /// Also allowlist the incident's root executable, pinned to its hash.
    #[arg(long)]
    allow: bool,
}

const MAX_REPLY: usize = 16 * 1024 * 1024;
const DEADLINE: Duration = aegis_proto::REPLY_DEADLINE;

/// Read one line, at most MAX_REPLY bytes, within DEADLINE overall. Also
/// what came after the newline in the same read.
fn read_reply(s: &mut UnixStream) -> Result<(Vec<u8>, Vec<u8>), String> {
    let start = Instant::now();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let left = DEADLINE
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| format!("no reply from aegisd within {} s", DEADLINE.as_secs()))?;
        s.set_read_timeout(Some(left.min(Duration::from_secs(10))))
            .map_err(|e| e.to_string())?;
        let n = match s.read(&mut chunk) {
            Ok(0) => return Err("aegisd closed the connection without a full reply".into()),
            Ok(n) => n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => return Err(format!("no reply from aegisd: {e}")),
        };
        if let Some(i) = chunk[..n].iter().position(|&b| b == b'\n') {
            buf.extend_from_slice(&chunk[..i]);
            return if buf.len() > MAX_REPLY {
                Err(too_big())
            } else {
                Ok((buf, chunk[i + 1..n].to_vec()))
            };
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_REPLY {
            return Err(too_big());
        }
    }
}

fn too_big() -> String {
    "aegisd's reply is over 16 MiB; refusing to read it".into()
}

/// Connect and send one request. Errors are ready to print.
fn send(socket: &Path, req: &Request) -> Result<UnixStream, String> {
    let t = Some(Duration::from_secs(10));
    let mut s = UnixStream::connect(socket).map_err(|e| match e.kind() {
        ErrorKind::NotFound | ErrorKind::ConnectionRefused => format!(
            "aegisd is not running (no socket at {})",
            render::clean(&socket.display().to_string())
        ),
        ErrorKind::PermissionDenied => "aegisctl must run as root".into(),
        _ => format!(
            "can't connect to {}: {e}",
            render::clean(&socket.display().to_string())
        ),
    })?;
    s.set_write_timeout(t).map_err(|e| e.to_string())?;
    let mut line = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    line.push(b'\n');
    s.write_all(&line)
        .map_err(|e| format!("send failed: {e}"))?;
    Ok(s)
}

/// A reply line, with the daemon's errors ready to print.
fn parse_reply(line: &[u8]) -> Result<Response, String> {
    match serde_json::from_slice(line).map_err(|e| format!("unreadable reply from aegisd: {e}"))? {
        Response::Error(m) if m == "permission denied" => Err("aegisctl must run as root".into()),
        // serde's words for a request this daemon predates.
        Response::Error(m) if m.starts_with("bad request: unknown variant") => Err(
            "aegisd is older than this aegisctl and can't answer that; it needs v0.3.0 or later"
                .into(),
        ),
        Response::Error(m) => Err(format!("aegisd: {}", render::clean(&m))),
        r => Ok(r),
    }
}

/// Send one request, read one reply. Errors are ready to print.
fn call(socket: &Path, req: &Request) -> Result<Response, String> {
    let mut s = send(socket, req)?;
    parse_reply(&read_reply(&mut s)?.0)
}

/// `incidents pcap` writes binary, so not to a terminal.
fn pcap_target(tty: bool) -> Result<(), String> {
    if tty {
        Err("stdout is a terminal; redirect it to a file (> incident.pcap)".into())
    } else {
        Ok(())
    }
}

/// Copies exactly `n` bytes, or says how far it got.
fn copy_exact(r: impl Read, w: &mut impl Write, n: u64) -> Result<(), String> {
    let got = std::io::copy(&mut r.take(n), w).map_err(|e| match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => {
            format!("aegisd stopped sending for {} s", DEADLINE.as_secs())
        }
        _ => format!("pcap not written whole: {e}"),
    })?;
    if got == n {
        Ok(())
    } else {
        Err(format!(
            "aegisd stopped after {got} of {n} bytes; the pcap is cut short"
        ))
    }
}

/// The merged pcap of incident `id`, to `out`; why any sessions were
/// left out of it.
fn pcap(socket: &Path, id: &str, out: &mut impl Write) -> Result<Vec<String>, String> {
    let mut s = send(socket, &Request::IncidentPcap { id: id.into() })?;
    let (line, rest) = read_reply(&mut s)?;
    let Response::Pcap {
        bytes,
        sessions,
        notes,
        ..
    } = parse_reply(&line)?
    else {
        return Err("aegisd sent a reply this aegisctl doesn't understand".into());
    };
    // A header and nothing else is no capture: say so, write nothing.
    if sessions == 0 {
        let why: Vec<String> = notes.iter().map(|n| render::clean(n)).collect();
        return Err(format!("nothing to export: {}", why.join("; ")));
    }
    // Each read may wait this long; the whole pcap may take longer.
    s.set_read_timeout(Some(DEADLINE))
        .map_err(|e| e.to_string())?;
    copy_exact(std::io::Cursor::new(rest).chain(s), out, bytes)?;
    out.flush()
        .map_err(|e| format!("pcap not written whole: {e}"))?;
    Ok(notes)
}

/// `incidents diff`: what the box of incident `id` changed, as text or
/// JSON, for a caller whose effective uid is `euid`.
fn diff(config: &Path, id: &str, euid: u32, json: bool) -> Result<String, String> {
    if !aegis_proto::is_incident_id(id) {
        return Err(format!(
            "{id} is not an incident id (AEG-YYYYMMDD-HHMMSS- and 16 hex digits)"
        ));
    }
    if euid != 0 {
        return Err("incidents diff must run as root: it reads the box's image itself".into());
    }
    let dir = boxfs::incident_dir(config, id)?;
    if std::fs::symlink_metadata(&dir).is_err() {
        return Err(format!("no incident {id} in {}", dir.display()));
    }
    let (up, mounts, seeded) = boxfs::load(&dir.join("box")).map_err(|e| {
        if e == "has no box" {
            format!("{id} has no box")
        } else {
            e
        }
    })?;
    let w = boxfs::walk(&up, &mounts, &seeded, Path::new("/"));
    Ok(if json {
        boxfs::json(&w)
    } else {
        boxfs::text(&w)
    })
}

fn no_box(id: &str) -> impl Fn(String) -> String + '_ {
    move |e| {
        if e == "has no box" {
            format!("{id} has no box")
        } else if e == boxfs::STILL_MOUNTED {
            mounted(id)
        } else {
            e
        }
    }
}

fn mounted(id: &str) -> String {
    format!("box/upper is still mounted; `aegisctl incidents kill {id}` takes the box down")
}

/// The incident directory of `id`, which must be there.
fn incident(config: &Path, id: &str) -> Result<PathBuf, String> {
    let dir = boxfs::incident_dir(config, id)?;
    if std::fs::symlink_metadata(&dir).is_err() {
        return Err(format!("no incident {id} in {}", dir.display()));
    }
    Ok(dir)
}

/// Asks about one step on the terminal; end of input is a quit.
fn prompt(what: &str) -> Answer {
    eprint!("{} [y,n,q]? ", render::clean(what));
    let mut l = String::new();
    match std::io::stdin().read_line(&mut l) {
        Ok(0) | Err(_) => Answer::Quit,
        Ok(_) => merge::answer(&l),
    }
}

/// `restorecon` on one merged path, so policy decides its label.
fn restorecon(p: &[u8]) -> Result<(), String> {
    let o = restorecon_cmd(p)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("/usr/sbin/restorecon: {e}"))?;
    if o.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&o.stderr).trim().to_string())
    }
}

/// `restorecon -F` on `p`: the whole context reset, the SELinux user
/// included, so the label is exactly what `matchpathcon` gives.
fn restorecon_cmd(p: &[u8]) -> std::process::Command {
    let mut c = std::process::Command::new("/usr/sbin/restorecon");
    c.arg("-F").arg(OsStr::from_bytes(p));
    c
}

/// `box/merge.log`, to append to.
fn open_log(b: BorrowedFd) -> Result<File, String> {
    let flags = libc::O_WRONLY
        | libc::O_APPEND
        | libc::O_CREAT
        | libc::O_NOFOLLOW
        | libc::O_NOCTTY
        | libc::O_CLOEXEC;
    // SAFETY: a valid fd, a NUL-terminated name, a mode.
    let fd = unsafe {
        libc::openat(
            std::os::fd::AsRawFd::as_raw_fd(&b),
            c"merge.log".as_ptr(),
            flags,
            0o600,
        )
    };
    if fd < 0 {
        return Err(format!(
            "box/merge.log: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: fd was just returned to us and nothing else owns it.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// Largest `incident.json` or `timeline.jsonl` read for `--allow`.
const MAX_INCIDENT: u64 = 16 << 20;

/// The allowlist entry `--allow` adds, checked against the executable
/// as it is on the host now, and a note for each signal it doesn't
/// forgive.
fn allow(dir: &Path, b: BorrowedFd, host: BorrowedFd) -> Result<(String, Vec<String>), String> {
    let inc = read_incident(dir)?;
    // One decision a line, with the process that made it; a line that
    // doesn't parse attributes nothing.
    let tl: Vec<Value> = read_file(dir, "timeline.jsonl")?
        .unwrap_or_default()
        .split(|&b| b == b'\n')
        .filter_map(|l| serde_json::from_slice(l).ok())
        .collect();
    let res = aegis_proto::boxed::read_result(b, "result.json")?;
    let seen = res.root_exe_sha256.as_deref();
    if seen.is_none() {
        return merge::allow_rule(&inc, &tl, "", None);
    }
    let now = merge::sha256_of(host, merge::root_exe(&inc)?)?;
    merge::allow_rule(&inc, &tl, &now, seen)
}

/// `name` in the incident directory, at most `MAX_INCIDENT` bytes, none
/// if it isn't there.
fn read_file(dir: &Path, name: &str) -> Result<Option<Vec<u8>>, String> {
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(name))
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{name}: {e}")),
    };
    let mut v = Vec::new();
    f.take(MAX_INCIDENT + 1)
        .read_to_end(&mut v)
        .map_err(|e| format!("{name}: {e}"))?;
    if v.len() as u64 > MAX_INCIDENT {
        return Err(format!("{name} is over 16 MiB"));
    }
    Ok(Some(v))
}

/// The incident's `incident.json`.
fn read_incident(dir: &Path) -> Result<Value, String> {
    let v = read_file(dir, "incident.json")?.ok_or("incident.json: not there")?;
    serde_json::from_slice(&v).map_err(|e| format!("incident.json: {e}"))
}

/// A warning if the incident's root executable is a shell or a language
/// runtime, which `--allow` would forgive for every script it runs.
fn interpreter_warning(dir: &Path) -> String {
    let inc = read_incident(dir).unwrap_or_default();
    match merge::root_exe(&inc) {
        Ok(exe) if merge::interpreter(exe) => format!(
            "warning: {} runs other programs' code; allowing it forgives every script it runs for this signal\n",
            render::clean(exe)
        ),
        _ => String::new(),
    }
}

/// The drop-in `--allow` owns, in `allowlist.d` beside the config. It
/// never touches a file an admin wrote.
const ALLOW_FILE: &str = "10-aegisctl.toml";

/// `rule` added to `allowlist.d/10-aegisctl.toml` beside `config`, by rename.
fn write_allow(config: &Path, rule: &str) -> Result<PathBuf, String> {
    let d = config
        .parent()
        .unwrap_or(Path::new("/"))
        .join("allowlist.d");
    std::fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
    let p = d.join(ALLOW_FILE);
    let existing = match std::fs::read_to_string(&p) {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    let text = merge::add_rule(&existing, rule).map_err(|e| format!("{}: {e}", p.display()))?;
    let tmp = d.join(format!(".{ALLOW_FILE}.{}", std::process::id()));
    let w = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &p)
    };
    w().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{}: {e}", p.display())
    })?;
    Ok(p)
}

fn paths(v: &[OsString]) -> BTreeSet<Vec<u8>> {
    v.iter().map(|p| p.as_bytes().to_vec()).collect()
}

/// What the flags approve, and whether to ask about each path: with no
/// approval given, a dry run shows everything, a terminal is asked
/// (about every path, so the plan is of everything), and without one
/// nothing is approved.
fn approval(a: &MergeArgs, tty: bool) -> (Approve, bool) {
    if a.approve_all {
        (Approve::All, false)
    } else if !a.approve.is_empty() {
        (Approve::Paths(paths(&a.approve)), false)
    } else if a.dry_run {
        (Approve::All, false)
    } else if tty {
        (Approve::All, true)
    } else {
        (Approve::None, false)
    }
}

/// `incidents merge`, for a caller whose effective uid is `euid`, with
/// the box `alive` or not. What to print and the exit code.
fn merge(config: &Path, a: &MergeArgs, euid: u32, alive: bool) -> Result<(String, u8), String> {
    let id = &a.id;
    if euid != 0 {
        return Err("incidents merge must run as root: it writes to the host".into());
    }
    if alive {
        return Err(format!(
            "the box of {id} is still running; kill it first (aegisctl incidents kill {id})"
        ));
    }
    let dir = incident(config, id)?;
    let b = boxfs::open_box(&dir.join("box")).map_err(no_box(id))?;
    // One decision: a mounted box/upper is refused, never read.
    let (up, mounts, seeded) = boxfs::load_dead(b.as_fd()).map_err(no_box(id))?;
    let job = aegis_proto::boxed::read_job(b.as_fd(), "job.json")?;
    let w = boxfs::walk(&up, &mounts, &seeded, Path::new("/"));
    merge::mergeable(&w)?;
    let host = merge::Host::open(Path::new("/"))?;
    let rule = if a.allow {
        Some(allow(&dir, b.as_fd(), host.fd())?)
    } else {
        None
    };
    let mut warn = String::new();
    if rule.is_some() {
        warn = interpreter_warning(&dir);
    }
    let none = !a.approve_all && a.approve.is_empty();
    let (approve, interactive) = approval(a, std::io::stdin().is_terminal());
    let opts = Opts {
        allow_privileged: a.allow_privileged,
        confirmed_conflicts: paths(&a.confirm),
    };
    let mut ask = prompt;
    let ask: Option<&mut dyn FnMut(&str) -> Answer> =
        if interactive { Some(&mut ask) } else { None };
    let base = job.baseline_unix_ns;
    if a.dry_run {
        let mut o = warn + &merge::run(&w, &host, base, &approve, &opts, ask, Run::DryRun).0;
        if none {
            o += "Nothing is approved yet, so this is every change, as --approve-all would merge it.\n";
        }
        if let Some((r, notes)) = &rule {
            o += &format!("--allow would add to allowlist.d/{ALLOW_FILE}:\n{r}");
            for n in notes {
                o += &format!("{}\n", render::clean(n));
            }
        }
        return Ok((o, 0));
    }
    let mut log = open_log(b.as_fd())?;
    let mut relabel = restorecon;
    let mut exec = |s: &[Step]| merge::execute(s, &up, host.fd(), &mut log, &mut relabel);
    let (mut out, clean) = merge::run(
        &w,
        &host,
        base,
        &approve,
        &opts,
        ask,
        Run::Execute(&mut exec),
    );
    out = warn + &out;
    // Something planned wasn't done, or wasn't labelled.
    let code = if clean { 0 } else { 1 };
    if rule.is_none() {
        return Ok((out, code));
    }
    // Hashed again: the merge may have just replaced it.
    let written = allow(&dir, b.as_fd(), host.fd())
        .and_then(|(r, notes)| Ok((write_allow(config, &r)?, notes)));
    match written {
        Ok((p, notes)) => {
            for n in notes {
                out += &format!("{}\n", render::clean(&n));
            }
            out += &format!(
                "Added a pin for the root executable to {}.\nReload aegisd to use it: systemctl reload aegisd\n",
                p.display()
            );
            Ok((out, code))
        }
        Err(e) => {
            out += &format!("Not allowlisted: {e}\n");
            Ok((out, 1))
        }
    }
}

/// Refuses a box whose image is still mounted at `box/upper`: it may
/// still be written to, whatever its scope says.
fn up_mounted(b: BorrowedFd, id: &str) -> Result<(), String> {
    if boxfs::mounted_upper(b)?.is_some() {
        return Err(mounted(id));
    }
    Ok(())
}

/// How many changes in the box open at `b` aren't merged, in words.
fn count_unmerged(b: BorrowedFd) -> String {
    match boxfs::load_dead(b) {
        Ok((up, m, s)) => {
            let w = boxfs::walk_paths(&up, &m, &s, Path::new("/"));
            let log = boxfs::merge_log(b).ok().flatten().unwrap_or_default();
            let n = merge::unmerged(&w, &log);
            format!(
                "{}{n} unmerged change{}",
                if w.cut { "at least " } else { "" },
                if n == 1 { "" } else { "s" }
            )
        }
        Err(e) if e == "has no box" => "no image".into(),
        Err(e) => format!("an unknown number of unmerged changes ({e})"),
    }
}

/// `incidents discard`: deletes `box/` once `yes`, or once `confirm`
/// says so, having said how much of it was never merged (`count`).
fn discard(
    config: &Path,
    id: &str,
    euid: u32,
    alive: bool,
    yes: bool,
    confirm: &mut dyn FnMut(&str) -> bool,
    count: &dyn Fn(BorrowedFd) -> String,
) -> Result<String, String> {
    if euid != 0 {
        return Err("incidents discard must run as root".into());
    }
    if alive {
        return Err(format!(
            "the box of {id} is still running; kill it first (aegisctl incidents kill {id})"
        ));
    }
    let bdir = incident(config, id)?.join("box");
    if std::fs::symlink_metadata(&bdir).is_err() {
        return Err(format!("{id} has no box"));
    }
    let what = {
        let b = boxfs::open_box(&bdir)?;
        up_mounted(b.as_fd(), id)?;
        format!("the box of {id}, with {}", count(b.as_fd()))
    };
    if !yes && !confirm(&what) {
        return Err(format!("not deleted: {what}. Run with --yes to delete it"));
    }
    std::fs::remove_dir_all(&bdir).map_err(|e| format!("{}: {e}", bdir.display()))?;
    Ok(format!("Deleted {what}.\n"))
}

/// Asks on the terminal before a discard; never without one.
fn confirm_discard(what: &str) -> bool {
    if !std::io::stdin().is_terminal() {
        return false;
    }
    eprint!("Delete {}? [y/N] ", render::clean(what));
    let mut l = String::new();
    std::io::stdin().read_line(&mut l).is_ok() && merge::answer(&l) == Answer::Yes
}

/// JSON for stdout: pretty, and with nothing a terminal would act on.
fn json_text(v: &Value) -> String {
    aegis_proto::clean_json(&serde_json::to_string_pretty(v).unwrap_or_default()) + "\n"
}

/// `{"Variant": payload}` to `payload`, for --json.
fn payload(r: &Response) -> Value {
    match serde_json::to_value(r) {
        Ok(Value::Object(m)) if m.len() == 1 => m.into_iter().next().unwrap().1,
        Ok(v) => v,
        Err(_) => Value::Null,
    }
}

/// What to print and the exit code.
fn run(cli: &Cli) -> Result<(String, u8), String> {
    let wrong = || "aegisd sent a reply this aegisctl doesn't understand".to_string();
    let pretty = json_text;
    let mut id = String::new();
    let req = match &cli.cmd {
        Cmd::Preflight => {
            let path: Vec<PathBuf> =
                std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect();
            let c = preflight::Preflight::run_with(
                Path::new("/"),
                &path,
                &cli.socket,
                &preflight::systemd_active,
                &preflight::run_criu,
            );
            let out = if cli.json {
                pretty(&Value::Array(c.iter().map(|c| c.to_json()).collect()))
            } else {
                render::preflight(&c, render::use_colour())
            };
            return Ok((out, preflight::exit_code(&c)));
        }
        Cmd::Status => Request::Status,
        Cmd::Incidents(Inc::List) => Request::IncidentsList,
        Cmd::Incidents(
            Inc::Show { id: i }
            | Inc::Timeline { id: i }
            | Inc::Release { id: i }
            | Inc::Kill { id: i }
            | Inc::Pcap { id: i }
            | Inc::Stix { id: i }
            | Inc::Diff { id: i }
            | Inc::Merge(MergeArgs { id: i, .. })
            | Inc::Discard { id: i, .. },
        ) if !aegis_proto::is_incident_id(i) => {
            return Err(format!(
                "{i} is not an incident id (AEG-YYYYMMDD-HHMMSS- and 16 hex digits)"
            ));
        }
        Cmd::Incidents(Inc::Diff { id }) => {
            // SAFETY: no arguments, no memory.
            let euid = unsafe { libc::geteuid() };
            return diff(&cli.config, id, euid, cli.json).map(|o| (o, 0));
        }
        Cmd::Incidents(Inc::Merge(a)) => {
            // SAFETY: no arguments, no memory.
            let euid = unsafe { libc::geteuid() };
            return merge(&cli.config, a, euid, boxfs::box_alive(&a.id));
        }
        Cmd::Incidents(Inc::Discard { id, yes }) => {
            // SAFETY: no arguments, no memory.
            let euid = unsafe { libc::geteuid() };
            let alive = boxfs::box_alive(id);
            return discard(
                &cli.config,
                id,
                euid,
                alive,
                *yes,
                &mut confirm_discard,
                &count_unmerged,
            )
            .map(|o| (o, 0));
        }
        Cmd::Incidents(Inc::Show { id: i }) => {
            id = i.clone();
            Request::IncidentShow { id: i.clone() }
        }
        Cmd::Incidents(Inc::Release { id }) => Request::IncidentRelease { id: id.clone() },
        Cmd::Incidents(Inc::Kill { id }) => Request::IncidentKill { id: id.clone() },
        Cmd::Incidents(Inc::Stix { id }) => Request::IncidentStix { id: id.clone() },
        Cmd::Incidents(Inc::Pcap { id }) => {
            pcap_target(std::io::stdout().is_terminal())?;
            let out = std::io::stdout().lock();
            for n in pcap(&cli.socket, id, &mut std::io::BufWriter::new(out))? {
                eprintln!("aegisctl: left out of the pcap: {}", render::clean(&n));
            }
            return Ok((String::new(), 0));
        }
        Cmd::Incidents(Inc::Timeline { id: i }) => {
            id = i.clone();
            Request::IncidentTimeline { id: i.clone() }
        }
    };
    let resp = call(&cli.socket, &req)?;
    let out = match (&resp, cli.json) {
        (Response::Done(m), true) => pretty(&serde_json::json!({ "done": m })),
        (Response::Done(m), false) => render::done(m),
        (Response::Stix(v), _) => pretty(v),
        (Response::Timeline(lines), true) => pretty(&Value::Array(lines.clone())),
        (_, true) => pretty(&payload(&resp)),
        (Response::Status { .. }, false) => render::status(&resp).unwrap(),
        (Response::Incidents(l), false) => render::incidents(l),
        (Response::Incident(v), false) => {
            let mut o = render::incident(v, render::current_boot_id().as_deref());
            if render::tried_box(v) {
                // SAFETY: no arguments, no memory.
                let euid = unsafe { libc::geteuid() };
                o += &render::box_section(&id, &boxfs::view(&cli.config, &id, euid));
            }
            o
        }
        (Response::Timeline(l), false) => {
            // Best effort: names come from the incident, lines print without them.
            let v = match call(&cli.socket, &Request::IncidentShow { id }) {
                Ok(Response::Incident(v)) => Some(v),
                _ => None,
            };
            render::timeline(l, v.as_ref())
        }
        (Response::Error(_) | Response::Pcap { .. }, _) => return Err(wrong()),
    };
    Ok((out, 0))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok((out, code)) => {
            match std::io::stdout().lock().write_all(out.as_bytes()) {
                Err(e) if e.kind() != ErrorKind::BrokenPipe => {
                    eprintln!("aegisctl: write failed: {e}");
                    return ExitCode::from(1);
                }
                _ => {}
            }
            ExitCode::from(code)
        }
        Err(e) => {
            eprintln!("aegisctl: {}", render::clean(&e));
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::net::UnixListener;

    /// A daemon that answers one request with `reply`, in one write.
    fn fake(name: &str, reply: Vec<u8>) -> PathBuf {
        let d = std::env::temp_dir().join(format!("aegisctl-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("s");
        let l = UnixListener::bind(&p).unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            let _ = s.write_all(&reply);
        });
        p
    }

    #[test]
    fn pcap_writes_exactly_what_the_reply_line_promised() {
        let body: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
        let mut r = br#"{"Pcap":{"bytes":200000,"sessions":2,"left_out":0}}"#.to_vec();
        r.push(b'\n');
        r.extend(&body);
        let mut out = Vec::new();
        assert!(pcap(&fake("pcap", r), "AEG-x", &mut out)
            .unwrap()
            .is_empty());
        assert_eq!(out, body);
    }

    #[test]
    fn pcap_passes_on_why_sessions_were_left_out() {
        let mut r = br#"{"Pcap":{"bytes":3,"sessions":1,"left_out":2,"notes":["2 newer sessions past the 256 MiB or 1048576-record cap"]}}"#.to_vec();
        r.extend(b"\nabc");
        let notes = pcap(&fake("notes", r), "AEG-x", &mut Vec::new()).unwrap();
        assert_eq!(
            notes,
            ["2 newer sessions past the 256 MiB or 1048576-record cap"]
        );
    }

    #[test]
    fn a_pcap_of_no_sessions_is_an_error_and_writes_nothing() {
        let mut r = br#"{"Pcap":{"bytes":24,"sessions":0,"left_out":1,"notes":["x"]}}"#.to_vec();
        r.push(b'\n');
        r.extend([0u8; 24]);
        let mut out = Vec::new();
        let e = pcap(&fake("zero", r), "AEG-x", &mut out).unwrap_err();
        assert!(e.contains("nothing to export") && e.contains('x'), "{e}");
        assert!(out.is_empty());
    }

    #[test]
    fn pcap_cut_short_is_an_error() {
        let mut r = br#"{"Pcap":{"bytes":10,"sessions":1,"left_out":0}}"#.to_vec();
        r.extend(b"\nabc");
        let e = pcap(&fake("short", r), "AEG-x", &mut Vec::new()).unwrap_err();
        assert!(e.contains("3 of 10 bytes"), "{e}");
    }

    #[test]
    fn pcap_with_nothing_to_export_is_the_daemons_error() {
        let r = b"{\"error\":\"nothing to export: no honeypot sessions\"}\n".to_vec();
        let e = pcap(&fake("none", r), "AEG-x", &mut Vec::new()).unwrap_err();
        assert_eq!(e, "aegisd: nothing to export: no honeypot sessions");
    }

    const ID: &str = "AEG-20261204-101500-0123456789abcdef";

    /// A config whose incidents dir is a fresh temp directory.
    fn incidents_fx(name: &str) -> (PathBuf, PathBuf) {
        let d = std::env::temp_dir().join(format!("aegisctl-diff-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("inc")).unwrap();
        let c = d.join("config.toml");
        std::fs::write(
            &c,
            format!("[incidents]\ndir = \"{}\"\n", d.join("inc").display()),
        )
        .unwrap();
        (c, d.join("inc"))
    }

    #[test]
    fn diff_refuses_a_bad_id_and_a_non_root_caller() {
        let (c, _) = incidents_fx("refuse");
        for bad in [
            "AEG-1",
            "../../etc/passwd",
            "AEG-20261204-101500-0123456789abcdeg",
        ] {
            let e = diff(&c, bad, 0, false).unwrap_err();
            assert!(e.contains("is not an incident id"), "{e}");
        }
        let e = diff(&c, ID, 1000, false).unwrap_err();
        assert!(e.contains("must run as root"), "{e}");
    }

    #[test]
    fn diff_of_an_incident_without_a_box_says_so() {
        let (c, inc) = incidents_fx("nobox");
        let e = diff(&c, ID, 0, false).unwrap_err();
        assert!(e.contains("no incident"), "{e}");
        std::fs::create_dir_all(inc.join(ID)).unwrap();
        let e = diff(&c, ID, 0, true).unwrap_err();
        assert!(e.contains("has no box"), "{e}");
        // A failed migration leaves box/ without an image.
        std::fs::create_dir_all(inc.join(ID).join("box")).unwrap();
        let e = diff(&c, ID, 0, false).unwrap_err();
        assert!(e.contains("has no box"), "{e}");
    }

    fn merge_args(id: &str) -> MergeArgs {
        MergeArgs {
            id: id.into(),
            dry_run: false,
            approve: Vec::new(),
            approve_all: true,
            allow_privileged: false,
            confirm: Vec::new(),
            allow: false,
        }
    }

    #[test]
    fn merge_refuses_a_live_box() {
        let (c, inc) = incidents_fx("merge-live");
        let b = inc.join(ID).join("box");
        std::fs::create_dir_all(&b).unwrap();
        let e = merge(&c, &merge_args(ID), 0, true).unwrap_err();
        assert!(
            e.contains("still running") && e.contains("incidents kill"),
            "{e}"
        );
        let e = merge(&c, &merge_args(ID), 1000, false).unwrap_err();
        assert!(e.contains("must run as root"), "{e}");
        assert_eq!(std::fs::read_dir(&b).unwrap().count(), 0, "nothing written");
        let e = merge(&c, &merge_args(ID), 0, false).unwrap_err();
        assert!(e.contains("has no box"), "{e}");
    }

    fn no_count(_: BorrowedFd) -> String {
        panic!("counted a box it shouldn't have")
    }

    #[test]
    fn discard_refuses_a_live_box() {
        let (c, inc) = incidents_fx("discard-live");
        let b = inc.join(ID).join("box");
        std::fs::create_dir_all(&b).unwrap();
        let mut never = |_: &str| -> bool { panic!("asked") };
        let e = discard(&c, ID, 0, true, true, &mut never, &no_count).unwrap_err();
        assert!(e.contains("still running"), "{e}");
        let e = discard(&c, ID, 1000, false, true, &mut never, &no_count).unwrap_err();
        assert!(e.contains("must run as root"), "{e}");
        assert!(b.is_dir());
    }

    #[test]
    fn discard_names_the_unmerged_count_and_removes_box_only_after_yes() {
        let (c, inc) = incidents_fx("discard");
        let b = inc.join(ID).join("box");
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(b.join("upper.img"), "img").unwrap();
        let count = |_: BorrowedFd| "3 unmerged changes".to_string();
        let mut asked = Vec::new();
        let mut no = |w: &str| {
            asked.push(w.to_string());
            false
        };
        let e = discard(&c, ID, 0, false, false, &mut no, &count).unwrap_err();
        assert!(
            e.contains("3 unmerged changes") && e.contains("--yes"),
            "{e}"
        );
        assert!(asked[0].contains("3 unmerged changes"), "{asked:?}");
        assert!(b.join("upper.img").is_file(), "kept without a yes");
        let mut yes = |_: &str| true;
        let o = discard(&c, ID, 0, false, false, &mut yes, &count).unwrap();
        assert!(o.contains("3 unmerged changes"), "{o}");
        assert!(!b.exists());
        assert!(inc.join(ID).is_dir(), "only box/ goes");
        // --yes asks nothing.
        std::fs::create_dir_all(&b).unwrap();
        let mut never = |_: &str| -> bool { panic!("asked") };
        discard(&c, ID, 0, false, true, &mut never, &count).unwrap();
        assert!(!b.exists());
        let e = discard(&c, ID, 0, false, true, &mut never, &count).unwrap_err();
        assert!(e.contains("has no box"), "{e}");
    }

    #[test]
    fn allow_writes_its_own_drop_in_beside_the_config() {
        use std::os::unix::fs::PermissionsExt;
        let (c, _) = incidents_fx("allow");
        let d = c.parent().unwrap().join("allowlist.d");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("custom.toml"), "# mine\n").unwrap();
        let h = "ab".repeat(32);
        let rule = |exe: &str| {
            let inc = json!({"root": {"exe": exe}, "evidence": [{"signal": "egress_scan"}]});
            merge::allow_rule(&inc, &[], &h, Some(&h)).unwrap().0
        };
        let p = write_allow(&c, &rule("/opt/a")).unwrap();
        assert_eq!(p, d.join("10-aegisctl.toml"));
        write_allow(&c, &rule("/opt/b")).unwrap();
        let t: toml::Table = toml::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(t["allowlist"]["pinned"].as_table().unwrap().len(), 2);
        let m = std::fs::metadata(&p).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o644);
        assert_eq!(
            std::fs::read_to_string(d.join("custom.toml")).unwrap(),
            "# mine\n"
        );
        assert_eq!(
            std::fs::read_dir(&d).unwrap().count(),
            2,
            "no temporary left"
        );
        // A file that doesn't parse is left alone.
        std::fs::write(&p, "[allowlist\n").unwrap();
        assert!(write_allow(&c, &rule("/opt/c")).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "[allowlist\n");
    }

    #[test]
    fn allow_warns_about_an_interpreter() {
        let (_, inc) = incidents_fx("interp");
        let d = inc.join(ID);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("incident.json"),
            r#"{"root":{"exe":"/usr/bin/python3"}}"#,
        )
        .unwrap();
        assert!(interpreter_warning(&d).contains("forgives every script"));
        std::fs::write(
            d.join("incident.json"),
            r#"{"root":{"exe":"/usr/bin/backup"}}"#,
        )
        .unwrap();
        assert_eq!(interpreter_warning(&d), "");
    }

    #[test]
    fn restorecon_resets_the_whole_label() {
        let c = restorecon_cmd(b"/etc/crontab");
        assert_eq!(c.get_program(), "/usr/sbin/restorecon");
        let args: Vec<_> = c.get_args().collect();
        assert_eq!(args, ["-F", "/etc/crontab"]);
    }

    #[test]
    fn approval_follows_the_flags() {
        let a = |approve: &[&str], all: bool, dry: bool| MergeArgs {
            approve: approve.iter().map(OsString::from).collect(),
            approve_all: all,
            dry_run: dry,
            ..merge_args(ID)
        };
        let one = Approve::Paths([b"/etc/x".to_vec()].into());
        for tty in [false, true] {
            assert_eq!(
                approval(&a(&["/etc/x"], false, false), tty),
                (one.clone(), false)
            );
            assert_eq!(
                approval(&a(&["/etc/x"], false, true), tty),
                (one.clone(), false)
            );
            assert_eq!(approval(&a(&[], true, false), tty), (Approve::All, false));
            assert_eq!(approval(&a(&[], false, true), tty), (Approve::All, false));
        }
        // No approval: a terminal is asked about everything; no terminal, nothing.
        assert_eq!(approval(&a(&[], false, false), true), (Approve::All, true));
        assert_eq!(
            approval(&a(&[], false, false), false),
            (Approve::None, false)
        );
    }

    #[test]
    fn merge_and_discard_refuse_a_box_whose_upper_is_still_mounted() {
        let (c, inc) = incidents_fx("mounted");
        let b = inc.join(ID).join("box");
        std::fs::create_dir_all(b.join("upper")).unwrap();
        let t = std::ffi::CString::new(b.join("upper").as_os_str().as_bytes()).unwrap();
        // SAFETY: NUL-terminated strings; no data.
        let r = unsafe {
            libc::mount(
                c"tmpfs".as_ptr(),
                t.as_ptr(),
                c"tmpfs".as_ptr(),
                0,
                std::ptr::null(),
            )
        };
        if r != 0 {
            eprintln!("skipped: mounting needs CAP_SYS_ADMIN");
            return;
        }
        let e = merge(&c, &merge_args(ID), 0, false).unwrap_err();
        let mut never = |_: &str| -> bool { panic!("asked") };
        let d = discard(&c, ID, 0, false, true, &mut never, &no_count).unwrap_err();
        // SAFETY: a NUL-terminated path.
        unsafe { libc::umount2(t.as_ptr(), libc::MNT_DETACH) };
        assert!(e.contains("still mounted"), "{e}");
        assert!(d.contains("still mounted"), "{d}");
    }

    #[test]
    fn pcap_refuses_a_terminal() {
        assert!(pcap_target(true).unwrap_err().contains("redirect"));
        assert!(pcap_target(false).is_ok());
    }

    #[test]
    fn an_older_daemon_is_named_as_the_problem() {
        let e = parse_reply(
            br#"{"error":"bad request: unknown variant `IncidentStix`, expected one of `Status`"}"#,
        )
        .unwrap_err();
        assert!(e.contains("older") && e.contains("v0.3.0"), "{e}");
    }

    #[test]
    fn json_output_has_no_raw_controls_and_is_the_same_json() {
        let v = json!({"k": "\u{1b}]0;pwn\u{7} \u{1b}[2J \u{9b}31m \u{202e}"});
        let o = json_text(&v);
        assert!(o.chars().all(|c| c == '\n' || !c.is_control()), "{o:?}");
        assert!(!o.contains('\u{202e}'));
        assert_eq!(serde_json::from_str::<Value>(&o).unwrap(), v);
    }
}
