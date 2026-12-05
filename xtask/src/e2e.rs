// SPDX-License-Identifier: MIT OR Apache-2.0
//! `cargo xtask e2e`: build the RPMs and the test simulator for a host's
//! architecture, install them cleanly, run every scenario in
//! tests/e2e/scenarios.toml, and assert what aegisd recorded.
//!
//! Each scenario is judged alone: incidents are cleared between them. The
//! harness also checks that no SELinux denial mentioning aegis was
//! raised and that /etc is byte-for-byte unchanged: aegisd must never
//! touch it, in audit or enforce mode.
//!
//! An enforce-mode scenario switches the config to enforce before the
//! /etc hash is taken. Afterwards it releases or kills every incident
//! the scenario left, puts the config back, and sweeps away any scope,
//! nft table or process still standing, whether the scenario passed or
//! not. One that sets `network = "honeypot"` also gets the honeypot's
//! socket started, and stopped again in the sweep.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context as _, Result};
use serde::Deserialize;

use crate::{engine, in_container, root, rpm::rpm, Arch};

#[derive(clap::Args)]
pub struct Args {
    /// SSH destination, e.g. root@203.0.113.10 or james@127.0.0.1.
    #[arg(long)]
    host: String,
    /// SSH identity file.
    #[arg(long)]
    key: Option<PathBuf>,
    /// SSH client config file, for a Lima VM:
    /// `limactl show-ssh --format=config aegis-rocky10 > cfg`.
    #[arg(long)]
    ssh_config: Option<PathBuf>,
    /// Port, when neither --host nor --ssh-config carries it.
    #[arg(long)]
    port: Option<u16>,
    /// Run every remote command through sudo (a non-root login user, as
    /// on a Lima VM).
    #[arg(long)]
    sudo: bool,
    /// Leave the aegis packages and prerequisites installed afterwards.
    #[arg(long)]
    keep: bool,
    /// Run on a host without the /etc/aegis-e2e-host marker file. The
    /// run reinstalls aegis-v2, deletes /var/lib/aegis-v2, installs and
    /// removes packages and flips SELinux to enforcing: never point it
    /// at a machine you care about.
    #[arg(long)]
    yes_wipe: bool,
    /// Run only the scenarios named (repeatable); all of them otherwise.
    #[arg(long)]
    only: Vec<String>,
}

/// A host that says it is a disposable test machine.
const MARKER: &str = "/etc/aegis-e2e-host";

#[derive(Deserialize)]
struct Scenarios {
    /// Shell put before the run and check of each box scenario
    /// (`filesystem = "overlay"`): the helpers they share.
    #[serde(default)]
    box_prelude: String,
    scenario: Vec<Scenario>,
}

#[derive(Deserialize)]
struct Scenario {
    name: String,
    run: String,
    expect: String,
    #[serde(default = "audit")]
    mode: String,
    /// Shell run under `set -e` once the verdict settles; must exit 0.
    check: Option<String>,
    /// Enforce mode: config lines (`key = value`) that replace the one
    /// line setting that key, for this scenario only.
    #[serde(default)]
    set: Vec<String>,
    /// Enforce mode: action kinds the scenario expects to fail, so a
    /// failure of one of these doesn't fail it (its check says it did).
    #[serde(default)]
    may_fail: Vec<String>,
}

impl Scenario {
    fn honeypot(&self) -> bool {
        self.set.iter().any(|l| l == "network = \"honeypot\"")
    }

    fn overlay(&self) -> bool {
        self.set.iter().any(|l| l == "filesystem = \"overlay\"")
    }
}

fn audit() -> String {
    "audit".into()
}

/// An SSH connection to the host. Every command is a fresh connection
/// (no multiplexing), so a scenario that runs `true` still exercises a
/// full login.
struct Remote {
    opts: Vec<String>,
    host: String,
    sudo: bool,
}

impl Remote {
    fn new(a: &Args) -> Self {
        let mut opts = vec![
            "-o".into(),
            "BatchMode=yes".into(),
            "-o".into(),
            "StrictHostKeyChecking=accept-new".into(),
            "-o".into(),
            "ControlMaster=no".into(),
            "-o".into(),
            "ControlPath=none".into(),
            "-o".into(),
            "ConnectTimeout=20".into(),
        ];
        if let Some(k) = &a.key {
            opts.push("-i".into());
            opts.push(k.display().to_string());
        }
        if let Some(c) = &a.ssh_config {
            opts.push("-F".into());
            opts.push(c.display().to_string());
        }
        if let Some(p) = a.port {
            opts.push("-p".into());
            opts.push(p.to_string());
        }
        Self {
            opts,
            host: a.host.clone(),
            sudo: a.sudo,
        }
    }

    fn ssh(&self) -> Command {
        let mut c = Command::new("ssh");
        c.args(&self.opts).arg("--").arg(&self.host);
        c
    }

    /// The command line sent to the remote login shell, under sudo when
    /// the login user isn't root.
    fn wrap(&self, cmd: &str) -> String {
        if self.sudo {
            format!("sudo -n bash -c {}", shq(cmd))
        } else {
            cmd.to_string()
        }
    }

    /// Run a command; return (success, stdout, stderr). Never errors on a
    /// non-zero exit.
    fn try_run(&self, cmd: &str) -> Result<(bool, String, String)> {
        let out = self
            .ssh()
            .arg(self.wrap(cmd))
            .output()
            .with_context(|| format!("ssh {cmd}"))?;
        Ok((
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }

    /// Run a command, returning its stdout; error on a non-zero exit.
    fn check(&self, cmd: &str) -> Result<String> {
        let (ok, out, err) = self.try_run(cmd)?;
        if !ok {
            bail!("remote `{cmd}` failed: {}", err.trim());
        }
        Ok(out)
    }

    /// Stream a local file to a remote path (as the login user, into a
    /// world-writable dir), then set its mode.
    fn upload(&self, local: &Path, remote_path: &str, mode: &str) -> Result<()> {
        let f = File::open(local).with_context(|| format!("opening {}", local.display()))?;
        let status = self
            .ssh()
            .arg(format!("cat > {}", shq(remote_path)))
            .stdin(Stdio::from(f))
            .status()
            .context("ssh upload")?;
        if !status.success() {
            bail!("uploading {} failed", local.display());
        }
        self.check(&format!("chmod {mode} {}", shq(remote_path)))?;
        Ok(())
    }
}

/// Single-quote a string for a POSIX shell.
fn shq(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn shq_all(v: &[String]) -> String {
    v.iter().map(|s| shq(s)).collect::<Vec<_>>().join(" ")
}

/// What `aegisctl incidents list --json` holds, as the table shows it:
/// "none", the single incident's verdict, or "N incidents: v1,v2".
fn summarize(json: &str) -> Result<String> {
    let v: serde_json::Value = serde_json::from_str(json).context("incidents list --json")?;
    let arr = v.as_array().context("expected a JSON array")?;
    let verdicts: Vec<&str> = arr
        .iter()
        .map(|i| i["verdict"].as_str().unwrap_or("?"))
        .collect();
    Ok(match verdicts.as_slice() {
        [] => "none".into(),
        [one] => (*one).into(),
        many => format!("{} incidents: {}", many.len(), many.join(",")),
    })
}

/// True if SELinux logged any denial since `marker`, whatever its
/// domain: aegisd's, the box helper's, or a tree's
/// (`date '+%x %T'` on the host). Fails closed: an ssh failure, a
/// missing ausearch or any ausearch failure other than "no matches" is
/// an error, never a clean result.
///
/// Without a terminal ausearch reads stdin, not the audit log, and
/// answers `<no matches>` to everything; `--input-logs` stops that. As
/// a guard against any other way it could read nothing, it must first
/// find some event since the marker: every ssh login in between writes
/// several, so an empty answer there means the log isn't being read.
fn avc_since(remote: &Remote, marker: &str) -> Result<bool> {
    let (ok, out, err) = remote.try_run(&format!(
        "command -v ausearch >/dev/null || {{ echo 'ausearch not found' >&2; exit 2; }}; \
         ausearch --input-logs -ts {marker} </dev/null >/dev/null 2>&1 \
           || {{ echo 'ausearch saw no events at all since the marker' >&2; exit 2; }}; \
         ausearch --input-logs -m AVC,USER_AVC,SELINUX_ERR -ts {marker} </dev/null"
    ))?;
    judge_ausearch(ok, &out, &err)
}

/// ausearch exits 1 both for "no matches" and for real failures (a bad
/// time, an unreadable log), so only its own `<no matches>` line makes a
/// non-zero exit clean.
fn judge_ausearch(ok: bool, out: &str, err: &str) -> Result<bool> {
    if ok {
        // An AVC record can be a grant (auditallow), as a policy load
        // logs; only a denial counts.
        return Ok(out.lines().any(|l| {
            ((l.starts_with("type=AVC ") || l.starts_with("type=USER_AVC "))
                && l.contains(" denied "))
                || l.starts_with("type=SELINUX_ERR ")
        }));
    }
    if err.lines().any(|l| l.trim() == "<no matches>") {
        return Ok(false);
    }
    bail!("ausearch failed: {}", err.trim())
}

fn marker(remote: &Remote) -> Result<String> {
    Ok(remote.check("date '+%x %T'")?.trim().to_string())
}

const CONFIG: &str = "/etc/aegis-v2/config.toml";
/// The installed config, kept so an enforce scenario can put it back.
const CONFIG_ORIG: &str = "/var/tmp/aegis-e2e-config.toml";
/// What an enforce scenario may leave behind, removed after each one
/// and again at the end: incident scopes (killed first, since a frozen
/// one would sit out the stop timeout), the scenarios' ptrace target,
/// aegisd's nft table, the simulator's pid file and the strace copies;
/// and from the honeypot scenarios, the honeypot's units with any
/// runtime drop-in a scenario gave them, sessions left in the spool for
/// a later incident on the same address to file, the witness nft table,
/// beacon's log, its fork-bomb children's files, the macvtap link (and
/// the module, if a scenario loaded it) and the checks' scratch files;
/// and from the box scenarios, each box helper's run (its stop takes
/// down what the helper built), then anything of a box still there: a
/// mount or loop device under the incidents, the `aegis-hp` namespace
/// with its veths and units, the io_uring setting, the second procfs,
/// the fixtures and what a merge put on the host.
const SWEEP: &str = "systemctl kill -s KILL 'aegis-incident-*' 2>/dev/null; \
     systemctl stop 'aegis-incident-*' 2>/dev/null; \
     systemctl stop 'aegis-box@*' 2>/dev/null; \
     systemctl reset-failed 'aegis-box@*' 2>/dev/null; \
     findmnt -rn -o TARGET | grep '^/var/lib/aegis-v2/incidents/' | sort -r \
       | while read -r m; do umount -l \"$m\"; done; \
     losetup -nO NAME,BACK-FILE | awk '$2 ~ \"^/var/lib/aegis-v2/incidents/\" {print $1}' \
       | while read -r d; do losetup -d \"$d\"; done; \
     systemctl stop aegis-honeypot-box.socket aegis-honeypot-netns.service 2>/dev/null; \
     ip netns delete aegis-hp 2>/dev/null; \
     systemctl reset-failed aegis-honeypot-box.socket aegis-honeypot-netns.service 2>/dev/null; \
     if [ -s /run/aegis-e2e.uring ]; then \
       sysctl -qw kernel.io_uring_disabled=$(cat /run/aegis-e2e.uring); fi; \
     umount /var/lib/aegis-e2e-proc2 2>/dev/null; rmdir /var/lib/aegis-e2e-proc2 2>/dev/null; \
     rm -rf /var/lib/aegis-e2e-box /tmp/aegis-sim-dropper /tmp/aegis-e2e-httpd; \
     systemctl stop aegis-e2e-target 2>/dev/null; \
     systemctl reset-failed 'aegis-incident-*' aegis-e2e-target 2>/dev/null; \
     systemctl stop aegis-honeypot.socket aegis-honeypot.service 2>/dev/null; \
     if [ -d /run/systemd/system/aegis-honeypot.service.d ]; then \
       rm -rf /run/systemd/system/aegis-honeypot.service.d; systemctl daemon-reload; fi; \
     systemctl reset-failed aegis-honeypot.socket aegis-honeypot.service 2>/dev/null; \
     nft delete table inet aegis 2>/dev/null; \
     nft delete table inet aegis_e2e 2>/dev/null; \
     find /var/lib/aegis-honeypot/spool -mindepth 1 -delete 2>/dev/null; \
     ip link del aegtap0 2>/dev/null; rm -f /dev/aegis-beacon-tap; \
     if [ -f /run/aegis-e2e.mods-before ]; then for m in macvtap macvlan; do \
       grep -qx $m /run/aegis-e2e.mods-before || rmmod $m 2>/dev/null; done; fi; \
     rm -rf /run/aegis-sim.pid /run/aegis-beacon.log /run/aegis-beacon-kids /run/aegis-e2e.* \
       /tmp/aegis-strace.*; true";
/// Exits non-zero if the sweep left anything.
const SWEPT: &str = "! systemctl list-units --all --no-legend 'aegis-incident-*' \
     aegis-e2e-target.service | grep -q . && ! nft list table inet aegis >/dev/null 2>&1 \
     && ! nft list table inet aegis_e2e >/dev/null 2>&1 \
     && ! systemctl is-active -q aegis-honeypot.socket aegis-honeypot.service \
     && ! ip link show aegtap0 >/dev/null 2>&1 \
     && ! systemctl list-units --all --no-legend 'aegis-box@*' | grep -q . \
     && ! systemctl is-active -q aegis-honeypot-box.socket aegis-honeypot-netns.service \
     && ! ip netns list | grep -qw aegis-hp \
     && ! ip -o link show | grep -q ': aeb' \
     && ! findmnt -rn -o TARGET | grep -q '^/var/lib/aegis-v2/incidents/' \
     && ! losetup -nO BACK-FILE | grep -q '^/var/lib/aegis-v2/incidents/'";
const SHA_ETC: &str = "find /etc -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum";
const PREREQS: [&str; 4] = ["gdb", "podman", "python3-pip", "strace"];
/// What the package makes for the honeypot that `dnf remove` leaves, as
/// (is it there, remove it): its user and group (sysusers), the tmpfiles
/// directory, and the keys and CA it makes at first start in its state
/// directory.
const HONEYPOT_LEFT: [(&str, &str); 4] = [
    ("getent passwd aegis-honeypot", "userdel aegis-honeypot"),
    ("getent group aegis-honeypot", "groupdel aegis-honeypot"),
    ("test -e /run/aegis-honeypot", "rm -rf /run/aegis-honeypot"),
    (
        "test -e /var/lib/aegis-honeypot",
        "rm -rf /var/lib/aegis-honeypot",
    ),
];
const INCIDENTS: &str = "/var/lib/aegis-v2/incidents";
/// How long "no incident" must hold before it counts: past aegisd's 6 s
/// verification hold, so a signal still waiting on a verdict is scored.
const SETTLE: Duration = Duration::from_secs(8);
/// How long to wait for an expected incident to appear.
const DEADLINE: Duration = Duration::from_secs(15);

struct Row {
    name: String,
    expect: String,
    got: String,
    avc: bool,
    etc_ok: bool,
    ran: bool,
    /// The scenario's check passed (true when it has none).
    check_ok: bool,
    /// Enforce mode only: every incident left was released or killed,
    /// and the config and host were put back.
    ended: bool,
    /// Enforce mode only: no incident recorded a failed action.
    acts_ok: bool,
    pass: bool,
}

pub fn run(args: Args) -> Result<()> {
    let remote = Remote::new(&args);
    check_disposable(&remote, args.yes_wipe)?;

    // Which architecture the host wants, and build for it (never on the host).
    let machine = remote.check("uname -m")?.trim().to_string();
    let arch = match machine.as_str() {
        "x86_64" => Arch::X86_64,
        "aarch64" | "arm64" => Arch::Aarch64,
        other => bail!("unsupported host arch {other}"),
    };
    println!("host {} is {arch}; building", args.host);
    let engine = engine(arch)?;
    rpm(&engine, arch)?; // builds release binaries into dist/<arch>/ too
    build_sim(&engine, arch)?;

    // The RPMs for this arch and version (plus the noarch SELinux module).
    let rpms = rpms_for(&root().join("dist/rpm"), arch)?;
    let remote_rpms: Vec<String> = rpms
        .iter()
        .map(|r| format!("/tmp/{}", r.file_name().unwrap().to_string_lossy()))
        .collect();

    // Read-only facts cleanup needs; every change to the host happens
    // inside the closure, so a failure part-way still cleans up.
    let orig_enforce = remote.check("getenforce")?.trim().to_string();
    // Each removed at the end only if it wasn't here before (an
    // unanswered query counts as there).
    let honeypot_added: Vec<&str> = HONEYPOT_LEFT
        .iter()
        .filter(|(there, _)| !remote.try_run(there).map(|r| r.0).unwrap_or(true))
        .map(|(_, rm)| *rm)
        .collect();
    // Record which prerequisites we add, so cleanup removes only those
    // (an unanswered query counts as present: never remove what we
    // didn't add).
    let added: Vec<&str> = PREREQS
        .iter()
        .copied()
        .filter(|p| {
            !remote
                .try_run(&format!("rpm -q {p}"))
                .map(|r| r.0)
                .unwrap_or(true)
        })
        .collect();

    let result = (|| -> Result<(Vec<Row>, bool)> {
        for (r, dest) in rpms.iter().zip(&remote_rpms) {
            remote.upload(r, dest, "0644")?;
        }
        // /tmp/aegis-sim carries the temp-dir exec signal for the
        // scenarios that want it; /usr/local/bin/aegis-sim for the ones
        // that don't.
        remote.upload(
            &root().join(format!("dist/{arch}/aegis-sim")),
            "/tmp/aegis-sim",
            "0755",
        )?;
        remote.check("install -m 0755 /tmp/aegis-sim /usr/local/bin/aegis-sim")?;
        // Enforcing for the run; Lima boots permissive.
        if orig_enforce == "Permissive" {
            remote.check("setenforce 1")?;
        }

        // Covers the whole run, installs included.
        let run_marker = marker(&remote)?;
        remote.check(&format!("dnf -y install {}", PREREQS.join(" ")))?;
        remote.try_run("dnf -y remove aegis-v2 aegis-v2-selinux")?;
        remote.check(&format!("dnf -y install {}", shq_all(&remote_rpms)))?;
        remote.check("systemctl enable --now aegisd")?;
        remote.check(&format!("cp -p {CONFIG} {CONFIG_ORIG}"))?;

        let scenarios = load_scenarios()?;
        if let Some(n) = args
            .only
            .iter()
            .find(|n| !scenarios.iter().any(|s| &s.name == *n))
        {
            bail!("no scenario named {n}");
        }
        let mut rows = Vec::new();
        for s in scenarios
            .iter()
            .filter(|s| args.only.is_empty() || args.only.contains(&s.name))
        {
            rows.push(run_scenario(&remote, s)?);
        }
        let run_avc = avc_since(&remote, &run_marker)?;
        Ok((rows, run_avc))
    })();

    // Always clean up, whatever happened above.
    cleanup(
        &remote,
        &remote_rpms,
        &added,
        &orig_enforce,
        &honeypot_added,
        args.keep,
    );

    let (rows, run_avc) = result?;
    print_table(&rows);
    println!(
        "whole-run AVC check: {}",
        if run_avc {
            "DENY (see ausearch on the host)"
        } else {
            "ok"
        }
    );
    if run_avc || rows.iter().any(|r| !r.pass) {
        bail!("one or more scenarios failed");
    }
    println!("\nall scenarios passed");
    Ok(())
}

/// Refuses a host that hasn't been marked as a test machine, unless the
/// caller said `--yes-wipe`.
fn check_disposable(remote: &Remote, yes_wipe: bool) -> Result<()> {
    if yes_wipe {
        return Ok(());
    }
    let (marked, _, _) = remote.try_run(&format!("test -f {MARKER}"))?;
    if !marked {
        bail!(
            "{host} has no {MARKER}, so it isn't marked as a disposable test host.\n\
             The e2e run reinstalls aegis-v2, deletes /var/lib/aegis-v2, installs \
             and removes packages and sets SELinux enforcing.\n\
             If that's fine, mark the host (ssh {host} touch {MARKER}) or pass --yes-wipe.",
            host = remote.host
        );
    }
    Ok(())
}

fn build_sim(engine: &str, arch: Arch) -> Result<()> {
    in_container(
        engine,
        arch,
        &format!(
            "cargo build --locked -p aegis-sim --release \
             && cp /target/release/aegis-sim dist/{arch}/"
        ),
    )?;
    println!("built dist/{arch}/aegis-sim");
    Ok(())
}

/// This version's RPMs for `arch`, plus the noarch ones; stale builds of
/// other versions in the same dir are left out.
fn rpms_for(dir: &Path, arch: Arch) -> Result<Vec<PathBuf>> {
    let want_arch = format!(".{arch}.rpm");
    let want_ver = format!("-{}-", env!("CARGO_PKG_VERSION"));
    let mut out = Vec::new();
    for ent in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let p = ent?.path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if name.contains(&want_ver) && (name.ends_with(&want_arch) || name.ends_with(".noarch.rpm"))
        {
            out.push(p);
        }
    }
    if out.is_empty() {
        bail!("no RPMs for {arch} in {}", dir.display());
    }
    Ok(out)
}

fn load_scenarios() -> Result<Vec<Scenario>> {
    let path = root().join("tests/e2e/scenarios.toml");
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let s: Scenarios = toml::from_str(&text).context("parsing scenarios.toml")?;
    for sc in &s.scenario {
        if !matches!(
            sc.expect.as_str(),
            "none" | "would_throttle" | "would_quarantine" | "throttled" | "quarantined"
        ) {
            bail!("scenario {}: bad expect `{}`", sc.name, sc.expect);
        }
        if !matches!(sc.mode.as_str(), "audit" | "enforce") {
            bail!("scenario {}: bad mode `{}`", sc.name, sc.mode);
        }
        if sc.mode != "enforce" && !(sc.set.is_empty() && sc.may_fail.is_empty()) {
            bail!(
                "scenario {}: set and may_fail need mode = \"enforce\"",
                sc.name
            );
        }
        for l in &sc.set {
            setting(l).with_context(|| format!("scenario {}", sc.name))?;
        }
    }
    let mut out = s.scenario;
    for sc in out.iter_mut().filter(|sc| sc.overlay()) {
        sc.run = format!("{}\n{}", s.box_prelude, sc.run);
        sc.check = sc.check.take().map(|c| format!("{}\n{c}", s.box_prelude));
    }
    Ok(out)
}

fn run_scenario(remote: &Remote, s: &Scenario) -> Result<Row> {
    // Clear incidents and restart so this scenario is judged alone.
    remote.check("systemctl stop aegisd")?;
    remote.check(&format!("rm -rf {INCIDENTS}"))?;
    remote.check("systemctl start aegisd")?;

    if s.mode != "enforce" {
        return judge(remote, s);
    }
    // A run killed part-way may have left a target or scope behind.
    let _ = remote.try_run(SWEEP);
    // Whatever happens in the scenario, the host is put back after it.
    let row = set_mode(remote, "enforce", &s.set)
        .and_then(|()| {
            if s.honeypot() && s.overlay() {
                // As the docs have it: both socket units, then the
                // service, which takes both sets and makes its CA at
                // start. A box built before the CA is there doesn't
                // trust it.
                remote.check(
                    "systemctl start aegis-honeypot.socket aegis-honeypot-netns.service \
                     aegis-honeypot-box.socket \
                     && systemctl start aegis-honeypot.service \
                     && timeout 15 sh -c \
                       'until [ -s /var/lib/aegis-honeypot/ca.pem ]; do sleep 0.2; done'",
                )?;
            } else if s.honeypot() {
                remote.check("systemctl start aegis-honeypot.socket")?;
            }
            Ok(())
        })
        .and_then(|()| judge(remote, s));
    let ended = end_enforce(remote).map_err(|e| eprintln!("  {}: ending: {e:#}", s.name));
    let mut row = row?;
    row.ended = ended.is_ok();
    // Read after the ending, so a failed release or kill counts too.
    // Fails closed: anything that can't be read is a failure.
    row.acts_ok = match remote
        .check(&format!(
            "for f in {INCIDENTS}/*/incident.json; do [ -e \"$f\" ] || continue; \
             cat \"$f\" || exit 1; done"
        ))
        .and_then(|t| failed_actions(&t, &s.may_fail))
    {
        Ok(f) if f.is_empty() => true,
        Ok(f) => {
            for a in f {
                eprintln!("  {}: failed action: {a}", s.name);
            }
            false
        }
        Err(e) => {
            eprintln!("  {}: reading the actions: {e:#}", s.name);
            false
        }
    };
    row.pass &= row.ended && row.acts_ok;
    Ok(row)
}

/// Each failed action in `text`, one or more `incident.json` documents
/// back to back, but for the kinds in `may_fail`. Enforce mode records
/// every step it takes, and a step that failed means the scenario didn't
/// do what its verdict says, even when the check's own pids look right.
fn failed_actions(text: &str, may_fail: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for inc in serde_json::Deserializer::from_str(text).into_iter::<serde_json::Value>() {
        let inc = inc.context("incident.json")?;
        let acts = inc["actions"]
            .as_array()
            .with_context(|| format!("{}: no actions array", inc["id"]))?;
        for a in acts {
            let allowed = may_fail.iter().any(|k| a["kind"] == k.as_str());
            if a["ok"] != true && !allowed {
                out.push(format!(
                    "{} {}: {}",
                    inc["id"].as_str().unwrap_or("?"),
                    a["kind"].as_str().unwrap_or("?"),
                    a["error"].as_str().unwrap_or("")
                ));
            }
        }
    }
    Ok(out)
}

fn judge(remote: &Remote, s: &Scenario) -> Result<Row> {
    let etc_before = remote.check(SHA_ETC)?;
    let marker = marker(remote)?;

    // Run the scenario itself. A command that fails fails the scenario.
    let (ran, _out, err) = remote.try_run(&s.run)?;
    if !ran {
        eprintln!("  {}: command exited non-zero: {}", s.name, err.trim());
    }

    // Poll until the expected result shows up or the deadline passes.
    // An absence can't be seen early, so "none" is only taken once the
    // settle time (probe drain plus the verification hold) is up.
    let start = Instant::now();
    let got = loop {
        let got = summarize(&remote.check("aegisctl incidents list --json")?)?;
        let settled = start.elapsed() >= SETTLE;
        if (got == s.expect && (s.expect != "none" || settled)) || start.elapsed() >= DEADLINE {
            break got;
        }
        std::thread::sleep(Duration::from_millis(500));
    };

    // Straight after the verdict: a scenario's process stays only so long.
    // Traced, so a failure shows the command that failed.
    let check_ok = match &s.check {
        None => true,
        Some(c) => {
            let (ok, out, err) = remote.try_run(&format!("set -ex\n{c}"))?;
            if !ok {
                eprintln!("  {}: check failed: {} {}", s.name, out.trim(), err.trim());
            }
            // A step the host couldn't run passes, and says so.
            for l in out.lines().filter(|l| l.starts_with("SKIP: ")) {
                eprintln!("  {}: {l}", s.name);
            }
            ok
        }
    };

    let avc = avc_since(remote, &marker).unwrap_or_else(|e| {
        eprintln!(
            "  {}: AVC check failed, counting it as a denial: {e:#}",
            s.name
        );
        true
    });

    let etc_after = remote.check(SHA_ETC)?;
    let etc_ok = etc_before == etc_after;

    let verdict_ok = got == s.expect;
    let pass = ran && verdict_ok && check_ok && !avc && etc_ok;

    Ok(Row {
        name: s.name.clone(),
        expect: s.expect.clone(),
        got,
        avc,
        etc_ok,
        ran,
        check_ok,
        ended: true,
        acts_ok: true,
        pass,
    })
}

/// A `set` line split into its key and value. Both are kept to plain
/// characters, so they go into sed and grep as they are.
fn setting(line: &str) -> Result<(&str, &str)> {
    let plain = |s: &str, extra: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || extra.contains(c))
    };
    match line.split_once(" = ") {
        Some((k, v)) if plain(k, "") && plain(v, "\".") => Ok((k, v)),
        _ => bail!("bad set line `{line}`: want `key = value`"),
    }
}

/// Writes the installed config with `mode` and the `set` lines swapped
/// in, reloads, and waits for aegisd to report the mode. Each key must
/// be on exactly one line of the installed config. The file is rewritten
/// in place, so it keeps its SELinux label.
fn set_mode(remote: &Remote, mode: &str, set: &[String]) -> Result<()> {
    let mut sed = format!("s/^mode = .*/mode = \"{mode}\"/");
    let mut checks = format!("grep -qx 'mode = \"{mode}\"' {CONFIG}");
    for l in set {
        let (k, _) = setting(l)?;
        sed.push_str(&format!(";s/^{k} = .*/{l}/"));
        checks.push_str(&format!(
            " && [ \"$(grep -c '^{k} = ' {CONFIG_ORIG})\" = 1 ] && grep -qx '{l}' {CONFIG}"
        ));
    }
    remote.check(&format!(
        "sed {} {CONFIG_ORIG} > {CONFIG} && {checks} && systemctl reload aegisd",
        shq(&sed)
    ))?;
    wait_mode(remote, mode)?;
    let network = set.iter().find_map(|l| l.strip_prefix("network = "));
    match network {
        Some(n) => wait_status(remote, &["quarantine", "network", n.trim_matches('"')]),
        None => Ok(()),
    }
}

fn wait_mode(remote: &Remote, mode: &str) -> Result<()> {
    wait_status(remote, &["mode", mode])
}

/// Waits for `aegisctl status` to have a line of exactly `words`.
fn wait_status(remote: &Remote, words: &[&str]) -> Result<()> {
    let start = Instant::now();
    loop {
        let st = remote.check("aegisctl status")?;
        if st
            .lines()
            .any(|l| l.split_whitespace().collect::<Vec<_>>() == words)
        {
            return Ok(());
        }
        if start.elapsed() >= DEADLINE {
            bail!(
                "aegisd never reported `{}` after the reload",
                words.join(" ")
            );
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// After an enforce scenario: release or kill every incident still
/// enforced, put the config back, then sweep. Each step runs even if
/// an earlier one failed; any failure is returned.
fn end_enforce(remote: &Remote) -> Result<()> {
    let mut errs = Vec::new();
    match remote
        .check("aegisctl incidents list --json")
        .and_then(|j| enforced(&j))
    {
        Ok(left) => {
            for (id, verb) in &left {
                match remote.try_run(&format!("aegisctl incidents {verb} {id}")) {
                    Ok((false, out, err)) => {
                        errs.push(format!("{verb} {id}: {} {}", out.trim(), err.trim()))
                    }
                    Ok(_) => {}
                    Err(e) => errs.push(format!("{verb} {id}: {e:#}")),
                }
            }
            // A STATE that was wrong would let the sweep hide it.
            let ids: Vec<String> = left.into_iter().map(|(id, _)| id).collect();
            if let Err(e) = remote
                .check("aegisctl incidents list --json")
                .and_then(|j| all_ended(&j, &ids))
            {
                errs.push(format!("after ending: {e:#}"));
            }
        }
        Err(e) => errs.push(format!("listing incidents: {e:#}")),
    }
    if let Err(e) = remote
        .check(&format!(
            "cat {CONFIG_ORIG} > {CONFIG} && systemctl reload aegisd"
        ))
        .and_then(|_| wait_mode(remote, "audit"))
    {
        errs.push(format!("restoring the config: {e:#}"));
    }
    let _ = remote.try_run(SWEEP);
    if !remote.try_run(SWEPT).is_ok_and(|r| r.0) {
        errs.push("the sweep left a scope, the target or the nft table".into());
    }
    if errs.is_empty() {
        Ok(())
    } else {
        bail!("{}", errs.join("; "))
    }
}

/// Each incident aegisd still throttles or quarantines, with the command
/// that ends it: a quarantine, observed, boxed or neither, is killed, a throttle
/// released. One the
/// scenario ended itself (release-enforce, say) is left alone. Any
/// other state on a throttled or quarantined verdict, or none, is an
/// error: skipping it would let the sweep hide it.
fn enforced(json: &str) -> Result<Vec<(String, &'static str)>> {
    let v: serde_json::Value = serde_json::from_str(json).context("incidents list --json")?;
    let mut out = Vec::new();
    for i in v.as_array().context("expected a JSON array")? {
        let id = i["id"].as_str().context("incident without an id")?;
        if !matches!(i["verdict"].as_str(), Some("quarantined" | "throttled")) {
            continue;
        }
        let verb = match i["state"].as_str() {
            // Observed (honeypot mode) is quarantined and running, and so
            // is a box's copy.
            Some("quarantined" | "observing" | "boxed") => "kill",
            Some("throttled") => "release",
            Some("released" | "killed") => continue,
            Some(s) => bail!("{id}: an enforced verdict with state {s}"),
            None => bail!("{id}: incidents list --json has no state"),
        };
        out.push((id.to_string(), verb));
    }
    Ok(out)
}

/// Fails unless every incident in `ids` now reads killed or released.
fn all_ended(json: &str, ids: &[String]) -> Result<()> {
    let v: serde_json::Value = serde_json::from_str(json).context("incidents list --json")?;
    let list = v.as_array().context("expected a JSON array")?;
    let bad: Vec<String> = ids
        .iter()
        .filter_map(|id| {
            let state = list
                .iter()
                .find(|i| i["id"] == id.as_str())
                .and_then(|i| i["state"].as_str());
            (!matches!(state, Some("killed" | "released")))
                .then(|| format!("{id} is {}", state.unwrap_or("missing")))
        })
        .collect();
    if bad.is_empty() {
        Ok(())
    } else {
        bail!("not ended: {}", bad.join(", "))
    }
}

fn cleanup(
    remote: &Remote,
    remote_rpms: &[String],
    added: &[&str],
    orig_enforce: &str,
    honeypot_added: &[&str],
    keep: bool,
) {
    // In case a run stopped part-way through an enforce scenario.
    let _ = remote.try_run(&format!(
        "if [ -f {CONFIG_ORIG} ]; then cat {CONFIG_ORIG} > {CONFIG}; \
         systemctl reload aegisd; rm -f {CONFIG_ORIG}; fi"
    ));
    let _ = remote.try_run(SWEEP);
    if !keep {
        let _ = remote.try_run("systemctl stop aegisd");
        let _ = remote.try_run("dnf -y remove aegis-v2 aegis-v2-selinux");
        // The slices enforce mode created outlive the package, and
        // systemd still has the removed unit loaded.
        let _ = remote.try_run("systemctl stop aegis.slice; systemctl daemon-reload");
        // Runtime-created state rpm doesn't own, so erase leaves it behind.
        let _ = remote.try_run("rm -rf /var/lib/aegis-v2");
        // userdel takes a same-named group with it; groupdel then fails.
        for rm in honeypot_added {
            let _ = remote.try_run(rm);
        }
        if !added.is_empty() {
            let _ = remote.try_run(&format!("dnf -y remove {}", added.join(" ")));
        }
        let _ = remote.try_run(&format!(
            "rm -f /tmp/aegis-sim /usr/local/bin/aegis-sim /tmp/aegis-sim-dropped.* \
             /tmp/aegis-strace.* {}",
            shq_all(remote_rpms)
        ));
    }
    if orig_enforce == "Permissive" {
        let _ = remote.try_run("setenforce 0");
    }
}

fn print_table(rows: &[Row]) {
    println!(
        "\n{:<26} {:<17} {:<17} {:<5} {:<5} {:<4} {:<5} {:<5} {:<5} result",
        "scenario", "expect", "got", "avc", "etc", "ran", "check", "end", "acts"
    );
    for r in rows {
        println!(
            "{:<26} {:<17} {:<17} {:<5} {:<5} {:<4} {:<5} {:<5} {:<5} {}",
            r.name,
            r.expect,
            r.got,
            if r.avc { "DENY" } else { "ok" },
            if r.etc_ok { "ok" } else { "CHG" },
            if r.ran { "ok" } else { "err" },
            if r.check_ok { "ok" } else { "FAIL" },
            if r.ended { "ok" } else { "FAIL" },
            if r.acts_ok { "ok" } else { "FAIL" },
            if r.pass { "PASS" } else { "FAIL" },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scenarios_file_parses() {
        let s = load_scenarios().unwrap();
        assert!(s.iter().any(|s| s.mode == "enforce" && s.check.is_some()));
        assert!(s.iter().any(Scenario::honeypot));
        // The box helpers go before each box scenario's run and check,
        // and nowhere else.
        let boxes: Vec<&Scenario> = s.iter().filter(|s| s.overlay()).collect();
        assert!(boxes.iter().any(|s| s.honeypot()));
        for b in &boxes {
            assert!(b.run.contains("box_fixtures()"), "{}", b.name);
            assert!(
                b.check.as_ref().unwrap().contains("box_fixtures()"),
                "{}",
                b.name
            );
        }
        for o in s.iter().filter(|s| !s.overlay()) {
            assert!(!o.run.contains("box_fixtures()"), "{}", o.name);
        }
    }

    #[test]
    fn set_lines_are_plain_key_and_value() {
        assert_eq!(
            setting("network = \"honeypot\"").unwrap(),
            ("network", "\"honeypot\"")
        );
        assert_eq!(
            setting("auto_expire_seconds = 30").unwrap(),
            ("auto_expire_seconds", "30")
        );
        for bad in [
            "network=\"x\"",
            "a = b/c",
            "a = 'b'",
            " = 1",
            "a = ",
            "a.b = 1",
            "a = $(x)",
        ] {
            assert!(setting(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn enforced_incidents_and_how_they_end() {
        let j = r#"[{"id":"AEG-1","verdict":"quarantined","state":"quarantined"},
                   {"id":"AEG-2","verdict":"throttled","state":"throttled"},
                   {"id":"AEG-3","verdict":"would_quarantine","state":"held"},
                   {"id":"AEG-4","verdict":"quarantined","state":"released"},
                   {"id":"AEG-5","verdict":"quarantined","state":"killed"},
                   {"id":"AEG-6","verdict":"would_quarantine","state":"expired"},
                   {"id":"AEG-7","verdict":"would_throttle","state":null},
                   {"id":"AEG-8","verdict":"quarantined","state":"observing"},
                   {"id":"AEG-9","verdict":"quarantined","state":"boxed"}]"#;
        assert_eq!(
            enforced(j).unwrap(),
            [
                ("AEG-1".into(), "kill"),
                ("AEG-2".into(), "release"),
                ("AEG-8".into(), "kill"),
                ("AEG-9".into(), "kill")
            ]
        );
        assert!(enforced("{}").is_err());
        // An enforced verdict without a state: an older or broken daemon.
        assert!(enforced(r#"[{"id":"AEG-1","verdict":"quarantined"}]"#).is_err());
        assert!(enforced(r#"[{"id":"AEG-1","verdict":"throttled","state":null}]"#).is_err());
        // A state that can't follow an enforced verdict fails closed.
        for st in ["held", "expired", "bogus"] {
            let j = format!(r#"[{{"id":"AEG-1","verdict":"quarantined","state":"{st}"}}]"#);
            assert!(enforced(&j).is_err(), "{st}");
        }
    }

    #[test]
    fn ended_incidents_must_read_killed_or_released() {
        let ids = ["AEG-1".to_string(), "AEG-2".to_string()];
        let j = r#"[{"id":"AEG-1","state":"killed"},{"id":"AEG-2","state":"released"}]"#;
        assert!(all_ended(j, &ids).is_ok());
        let j = r#"[{"id":"AEG-1","state":"killed"},{"id":"AEG-2","state":"throttled"}]"#;
        let e = all_ended(j, &ids).unwrap_err().to_string();
        assert!(e.contains("AEG-2 is throttled"), "{e}");
        assert!(all_ended(r#"[{"id":"AEG-1","state":"killed"}]"#, &ids).is_err());
    }

    #[test]
    fn any_failed_action_fails_the_scenario() {
        let ok = r#"{"id":"AEG-1","actions":[{"kind":"scope","ok":true}]}"#;
        let bad = r#"{"id":"AEG-2","actions":[{"kind":"attach","ok":false,
            "error":"Process migration not available on non-delegated units."}]}"#;
        assert!(failed_actions(ok, &[]).unwrap().is_empty());
        assert!(failed_actions("", &[]).unwrap().is_empty());
        let f = failed_actions(&format!("{ok}\n{bad}"), &[]).unwrap();
        assert_eq!(f.len(), 1);
        assert!(f[0].starts_with("AEG-2 attach: Process migration"), "{f:?}");
        assert!(failed_actions("{", &[]).is_err());
        assert!(failed_actions(r#"{"id":"AEG-3"}"#, &[]).is_err());
        // A kind the scenario expects to fail is let through; others not.
        let may = ["attach".to_string()];
        assert!(failed_actions(&format!("{ok}\n{bad}"), &may)
            .unwrap()
            .is_empty());
        assert_eq!(failed_actions(bad, &["scope".into()]).unwrap().len(), 1);
    }

    #[test]
    fn ausearch_outcomes() {
        assert!(!judge_ausearch(false, "", "<no matches>\n").unwrap());
        let deny =
            |c: &str| format!("type=AVC msg=audit(1.2:3): avc:  denied  {{ read }} for comm={c}");
        assert!(judge_ausearch(true, &deny("\"aegisd\""), "").unwrap());
        // Any domain's denial counts: the helper's, a tree's, anyone's.
        assert!(judge_ausearch(true, &deny("\"aegis-box\""), "").unwrap());
        assert!(judge_ausearch(true, &deny("\"sshd\""), "").unwrap());
        assert!(judge_ausearch(
            true,
            "type=USER_AVC msg=audit(1.2:3): pid=1 msg='avc:  denied  { start } for'",
            ""
        )
        .unwrap());
        assert!(judge_ausearch(
            true,
            "type=SELINUX_ERR msg=audit(1.2:3): op=security_bounded_transition result=denied",
            ""
        )
        .unwrap());
        // A grant is no denial.
        assert!(!judge_ausearch(
            true,
            "type=AVC msg=audit(1.2:3): avc:  granted  { load_policy } for comm=\"load_policy\"",
            ""
        )
        .unwrap());
        // Any other failure fails the check rather than reading clean.
        assert!(judge_ausearch(false, "", "Invalid start time\n").is_err());
        assert!(judge_ausearch(false, "", "ausearch not found\n").is_err());
        assert!(judge_ausearch(
            false,
            "",
            "ausearch saw no events at all since the marker\n"
        )
        .is_err());
        assert!(judge_ausearch(false, "", "").is_err());
    }
}
