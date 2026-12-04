// SPDX-License-Identifier: MIT OR Apache-2.0
use std::time::Duration;

use anyhow::{bail, Result};

use crate::proctable::ProcKey;
use crate::verify::run_bounded;

/// A hung systemd or nft must not wedge the enforcer thread.
const CMD_TIMEOUT: Duration = Duration::from_secs(5);

const BUSCTL: &str = "/usr/bin/busctl";
const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// Runs a command: program, args. Tests pass a fake.
pub type Run = fn(&str, &[String]) -> Result<String>;
/// Is this tgid still the process that started at this time?
pub type Alive = fn(u32, u64) -> bool;
/// Reads a cgroup's `cgroup.events` file, given its path. Tests pass a fake.
pub type Events = fn(&str) -> Result<String>;
/// Reads `/proc/<tgid>/cgroup`. Tests pass a fake.
pub type Cgroup = fn(u32) -> Option<String>;

fn read_events(path: &str) -> Result<String> {
    Ok(std::fs::read_to_string(path)?)
}

fn read_cgroup(tgid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{tgid}/cgroup")).ok()
}

/// Runs `prog args`, returning stdout; errors on spawn failure, timeout
/// or a non-zero exit (with stderr).
pub fn run_cmd(prog: &str, args: &[String]) -> Result<String> {
    let cmd = || format!("{prog} {}", args.join(" "));
    match run_bounded(prog, args, CMD_TIMEOUT) {
        None => bail!("{}: failed to run or timed out", cmd()),
        Some((Some(0), out, _)) => Ok(String::from_utf8_lossy(&out).into_owned()),
        Some((code, _, err)) => bail!(
            "{}: exit {code:?}: {}",
            cmd(),
            String::from_utf8_lossy(&err).trim()
        ),
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub cpu_quota_percent: u32,
    pub memory_high_bytes: u64,
}

pub struct Systemd {
    run: Run,
    alive: Alive,
    events: Events,
    cgroup: Cgroup,
}

/// Whether `/proc/<pid>/cgroup` text puts the process in `unit` or in a
/// cgroup below it.
pub fn in_unit(cgroup: &str, unit: &str) -> bool {
    let tail = format!("/{unit}");
    let below = format!("{tail}/");
    cgroup.lines().any(|l| {
        let l = l.trim_end();
        l.ends_with(&tail) || l.contains(&below)
    })
}

impl Systemd {
    pub fn new() -> Self {
        Self {
            cgroup: read_cgroup,
            ..Self::with(run_cmd, crate::pipeline::proc_start_matches)
        }
    }

    /// For tests: no process is ever found already in a unit.
    pub fn with(run: Run, alive: Alive) -> Self {
        Self {
            run,
            alive,
            events: read_events,
            cgroup: |_| None,
        }
    }

    #[cfg(test)]
    pub fn with_cgroup(mut self, cgroup: Cgroup) -> Self {
        self.cgroup = cgroup;
        self
    }

    #[cfg(test)]
    pub fn with_events(mut self, events: Events) -> Self {
        self.events = events;
        self
    }

    /// Does the kernel say the scope is frozen? `systemctl freeze` can
    /// exit non-zero after the freeze took effect, so the exit status
    /// alone cannot tell.
    pub fn is_frozen(&self, slice: &str, scope: &str) -> Result<bool> {
        self.event(slice, scope, "frozen 1")
    }

    /// Does the scope still hold a process? False once its cgroup is gone.
    pub fn is_populated(&self, slice: &str, scope: &str) -> Result<bool> {
        self.event(slice, scope, "populated 1")
    }

    fn event(&self, slice: &str, scope: &str, line: &str) -> Result<bool> {
        let path = format!(
            "/sys/fs/cgroup/{}/cgroup.events",
            super::nft::Nft::scope_cgroup(slice, scope)
        );
        match (self.events)(&path) {
            Ok(t) => Ok(t.lines().any(|l| l.trim() == line)),
            // No cgroup: every process is gone, so nothing is frozen
            // and nothing is left in it.
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    /// Moves `pids` into a new transient scope under `slice`.
    pub fn start_scope(
        &self,
        name: &str,
        slice: &str,
        pids: &[ProcKey],
        limits: Option<Limits>,
    ) -> Result<()> {
        self.with_live(name, pids, |p| {
            self.call_start(name, slice, p, &limits, None)
        })
    }

    /// `start_scope` with `limits` and `TasksMax=tasks_max`: an observed
    /// tree runs, so it gets the throttle caps and can't fork without end.
    pub fn start_capped_scope(
        &self,
        name: &str,
        slice: &str,
        pids: &[ProcKey],
        limits: Limits,
        tasks_max: u32,
    ) -> Result<()> {
        self.with_live(name, pids, |p| {
            self.call_start(name, slice, p, &Some(limits), Some(tasks_max))
        })
    }

    /// Moves `pids` into `unit`, a scope that already runs: how a
    /// newcomer joins a quarantined tree. A process moved into a frozen
    /// cgroup stops as it lands (cgroup-v2.rst, "Cgroup Freezer"), so
    /// there is no second freeze. A process already in `unit` (a child
    /// forked there after the move) is left out, and if that is all of
    /// them busctl isn't run at all. So is one in a cgroup below `unit`,
    /// which a root process may make in the delegated scope. Ok(false)
    /// when nothing was moved.
    pub fn attach(&self, unit: &str, pids: &[ProcKey]) -> Result<bool> {
        let pids: Vec<ProcKey> = pids
            .iter()
            .copied()
            .filter(|k| !(self.cgroup)(k.tgid).is_some_and(|c| in_unit(&c, unit)))
            .collect();
        if pids.is_empty() {
            return Ok(false);
        }
        let r = self.with_live(unit, &pids, |p| {
            let mut a: Vec<String> = [
                "call",
                "org.freedesktop.systemd1",
                "/org/freedesktop/systemd1",
                "org.freedesktop.systemd1.Manager",
                "AttachProcessesToUnit",
                "ssau",
                unit,
                "",
            ]
            .map(String::from)
            .into();
            a.push(p.len().to_string());
            a.extend(p.iter().map(|k| k.tgid.to_string()));
            (self.run)(BUSCTL, &a).map(drop)
        });
        match r {
            Ok(()) => Ok(true),
            // Every one exited before systemd looked: nothing was left
            // to move, so nothing failed. A short-lived child (the `seq`
            // of a `$(...)`) is often gone before its job runs.
            // The error is still logged: a refusal that hits every
            // newcomer must show in the journal even when all were
            // short-lived.
            Err(e) if pids.iter().all(|k| !(self.alive)(k.tgid, k.start_time_ns)) => {
                eprintln!("aegisd: warning: attach to {unit}, all exited first: {e:#}");
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    /// A pid that exits before systemd looks fails the whole call, so on
    /// failure the dead ones are dropped and it is tried once more.
    fn with_live(
        &self,
        name: &str,
        pids: &[ProcKey],
        call: impl Fn(&[ProcKey]) -> Result<()>,
    ) -> Result<()> {
        if pids.is_empty() {
            bail!("no processes to move into {name}");
        }
        let Err(e) = call(pids) else { return Ok(()) };
        let live: Vec<ProcKey> = pids
            .iter()
            .copied()
            .filter(|k| (self.alive)(k.tgid, k.start_time_ns))
            .collect();
        if live.len() == pids.len() {
            return Err(e);
        }
        if live.is_empty() {
            return Err(e.context("the process tree had already exited"));
        }
        call(&live)
    }

    fn call_start(
        &self,
        name: &str,
        slice: &str,
        pids: &[ProcKey],
        limits: &Option<Limits>,
        tasks_max: Option<u32>,
    ) -> Result<()> {
        let id = name.strip_prefix("aegis-incident-").unwrap_or(name);
        let id = id.strip_suffix(".scope").unwrap_or(id);
        let mut a: Vec<String> = [
            "call",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "StartTransientUnit",
            "ssa(sv)a(sa(sv))",
            name,
            "fail",
        ]
        .map(String::from)
        .into();
        let n = 4 + 2 * usize::from(limits.is_some()) + usize::from(tasks_max.is_some());
        a.push(n.to_string());
        a.extend(["PIDs", "au"].map(String::from));
        a.push(pids.len().to_string());
        a.extend(pids.iter().map(|k| k.tgid.to_string()));
        a.extend(["Slice", "s", slice].map(String::from));
        if let Some(l) = limits {
            // CPUQuotaPerSecUSec: 1% of a CPU is 10 000 us per second.
            a.extend(["CPUQuotaPerSecUSec", "t"].map(String::from));
            a.push((u64::from(l.cpu_quota_percent) * 10_000).to_string());
            a.extend(["MemoryHigh", "t"].map(String::from));
            a.push(l.memory_high_bytes.to_string());
        }
        if let Some(t) = tasks_max {
            a.extend(["TasksMax", "t"].map(String::from));
            a.push(t.to_string());
        }
        // systemd refuses AttachProcessesToUnit on a scope that isn't
        // delegated (since v238: "Process migration not available on
        // non-delegated units"), and newcomers join by that call.
        // systemd still applies the limits, freezes, thaws and kills the
        // scope. Delegation makes every controller available to it, but
        // systemd enables none in its subtree_control, so its processes
        // stay in the scope's own cgroup. With no User= the cgroup stays
        // root-owned, and a root process could leave any cgroup anyway.
        a.extend(["Delegate", "b", "true"].map(String::from));
        a.extend(["Description", "s"].map(String::from));
        a.push(format!("Aegis incident {id}"));
        a.push("0".into());
        (self.run)(BUSCTL, &a).map(drop)
    }

    fn ctl(&self, args: &[&str]) -> Result<()> {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        (self.run)(SYSTEMCTL, &a).map(drop)
    }

    pub fn freeze(&self, unit: &str) -> Result<()> {
        self.ctl(&["freeze", unit])
    }

    pub fn thaw(&self, unit: &str) -> Result<()> {
        self.ctl(&["thaw", unit])
    }

    pub fn kill(&self, unit: &str) -> Result<()> {
        self.ctl(&["kill", "--signal=SIGKILL", unit])
    }

    /// Starts `unit` without waiting for it to finish starting.
    pub fn start_unit(&self, unit: &str) -> Result<()> {
        self.ctl(&["start", "--no-block", unit])
    }

    /// Stops `unit`, waiting for systemd to say it has.
    pub fn stop_unit(&self, unit: &str) -> Result<()> {
        self.ctl(&["stop", unit])
    }

    /// Caps `unit` at `percent` of one CPU until the next boot.
    pub fn set_cpu_quota(&self, unit: &str, percent: u32) -> Result<()> {
        self.ctl(&[
            "set-property",
            "--runtime",
            unit,
            &format!("CPUQuota={percent}%"),
        ])
    }

    /// Sends SIGCONT to every process in `unit`.
    pub fn cont(&self, unit: &str) -> Result<()> {
        self.ctl(&["kill", "--signal=SIGCONT", unit])
    }

    pub fn lift_limits(&self, unit: &str) -> Result<()> {
        self.ctl(&[
            "set-property",
            "--runtime",
            unit,
            "CPUQuota=",
            "MemoryHigh=infinity",
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::time::Instant;

    thread_local! { static CALLS: RefCell<Vec<Vec<String>>> = const { RefCell::new(Vec::new()) }; }

    fn ok(_: &str, a: &[String]) -> Result<String> {
        CALLS.with(|c| c.borrow_mut().push(a.to_vec()));
        Ok(String::new())
    }
    fn fail_once(_: &str, a: &[String]) -> Result<String> {
        let n = CALLS.with(|c| {
            c.borrow_mut().push(a.to_vec());
            c.borrow().len()
        });
        if n == 1 {
            bail!("No such process")
        } else {
            Ok(String::new())
        }
    }
    fn alive_10(tgid: u32, _: u64) -> bool {
        tgid == 10
    }
    fn k(tgid: u32) -> ProcKey {
        ProcKey {
            tgid,
            start_time_ns: 1,
        }
    }
    fn take() -> Vec<Vec<String>> {
        CALLS.with(|c| c.take())
    }
    const HEAD: [&str; 8] = [
        "call",
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "StartTransientUnit",
        "ssa(sv)a(sa(sv))",
        "aegis-incident-AEG-x-q.scope",
        "fail",
    ];

    #[test]
    fn run_bounded_kills_a_child_past_the_deadline() {
        let t = Instant::now();
        let r = run_bounded("/bin/sleep", &["5"], Duration::from_millis(100));
        assert!(r.is_none());
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn start_scope_rejects_empty_pids() {
        take();
        assert!(Systemd::with(ok, alive_10)
            .start_scope("n.scope", "s", &[], None)
            .is_err());
        assert!(take().is_empty());
    }

    #[test]
    fn start_scope_builds_busctl_argv() {
        take();
        Systemd::with(ok, alive_10)
            .start_scope(
                "aegis-incident-AEG-x-q.scope",
                "aegis-quarantine.slice",
                &[k(10), k(11)],
                None,
            )
            .unwrap();
        let mut want: Vec<&str> = HEAD.to_vec();
        want.extend([
            "4",
            "PIDs",
            "au",
            "2",
            "10",
            "11",
            "Slice",
            "s",
            "aegis-quarantine.slice",
            "Delegate",
            "b",
            "true",
            "Description",
            "s",
            "Aegis incident AEG-x-q",
            "0",
        ]);
        assert_eq!(take(), vec![want]);
    }

    #[test]
    fn start_scope_encodes_limits() {
        take();
        let l = Limits {
            cpu_quota_percent: 25,
            memory_high_bytes: 268435456,
        };
        Systemd::with(ok, alive_10)
            .start_scope("aegis-incident-AEG-x-q.scope", "s.slice", &[k(10)], Some(l))
            .unwrap();
        let c = take();
        let j = c[0].join(" ");
        assert!(
            j.contains("CPUQuotaPerSecUSec t 250000 MemoryHigh t 268435456"),
            "{j}"
        );
        assert_eq!(c[0][8], "6");
        assert!(
            j.contains("MemoryHigh t 268435456 Delegate b true Description"),
            "{j}"
        );
    }

    #[test]
    fn a_capped_scope_also_sets_tasks_max() {
        take();
        let l = Limits {
            cpu_quota_percent: 25,
            memory_high_bytes: 268435456,
        };
        Systemd::with(ok, alive_10)
            .start_capped_scope("aegis-incident-AEG-x-q.scope", "s.slice", &[k(10)], l, 256)
            .unwrap();
        let c = take();
        let j = c[0].join(" ");
        assert_eq!(c[0][8], "7");
        assert!(
            j.contains("MemoryHigh t 268435456 TasksMax t 256 Delegate b true"),
            "{j}"
        );
    }

    #[test]
    fn scope_start_retries_without_dead_pids() {
        take();
        Systemd::with(fail_once, alive_10)
            .start_scope(
                "aegis-incident-AEG-x-q.scope",
                "s.slice",
                &[k(10), k(11)],
                None,
            )
            .unwrap();
        let c = take();
        assert_eq!(c.len(), 2);
        assert_eq!(&c[1][10..13], ["au", "1", "10"]);
    }

    #[test]
    fn attach_builds_busctl_argv_and_retries_without_dead_pids() {
        take();
        Systemd::with(fail_once, alive_10)
            .attach("u.scope", &[k(10), k(11)])
            .unwrap();
        let c = take();
        let want = |n: &[&str]| {
            let mut w: Vec<String> = [
                "call",
                "org.freedesktop.systemd1",
                "/org/freedesktop/systemd1",
                "org.freedesktop.systemd1.Manager",
                "AttachProcessesToUnit",
                "ssau",
                "u.scope",
                "",
            ]
            .map(String::from)
            .into();
            w.extend(n.iter().map(|s| s.to_string()));
            w
        };
        assert_eq!(c, [want(&["2", "10", "11"]), want(&["1", "10"])]);
    }

    #[test]
    fn is_frozen_reads_the_scopes_cgroup_events() {
        fn events(p: &str) -> Result<String> {
            assert_eq!(
                p,
                "/sys/fs/cgroup/aegis.slice/s.slice/u.scope/cgroup.events"
            );
            Ok("populated 1\nfrozen 1\n".into())
        }
        fn thawed(_: &str) -> Result<String> {
            Ok("populated 1\nfrozen 0\n".into())
        }
        let s = Systemd::with(ok, alive_10).with_events(events);
        assert!(s.is_frozen("s.slice", "u.scope").unwrap());
        let s = Systemd::with(ok, alive_10).with_events(thawed);
        assert!(!s.is_frozen("s.slice", "u.scope").unwrap());
        fn gone(_: &str) -> Result<String> {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound).into())
        }
        fn denied(_: &str) -> Result<String> {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into())
        }
        let s = Systemd::with(ok, alive_10).with_events(gone);
        assert!(!s.is_frozen("s.slice", "u.scope").unwrap());
        let s = Systemd::with(ok, alive_10).with_events(denied);
        assert!(s.is_frozen("s.slice", "u.scope").is_err());
    }

    #[test]
    fn scope_start_errors_when_all_pids_dead() {
        take();
        let e = Systemd::with(fail_once, alive_10)
            .start_scope("n.scope", "s.slice", &[k(11)], None)
            .unwrap_err();
        assert!(format!("{e:#}").contains("already exited"));
        assert_eq!(take().len(), 1);
    }

    #[test]
    fn attach_skips_what_is_already_in_the_unit() {
        fn cg(tgid: u32) -> Option<String> {
            (tgid == 11).then(|| "0::/aegis.slice/aegis-throttle.slice/u.scope\n".into())
        }
        take();
        let s = Systemd::with(ok, alive_10).with_cgroup(cg);
        assert!(!s.attach("u.scope", &[k(11)]).unwrap());
        assert!(take().is_empty());
        assert!(s.attach("u.scope", &[k(10), k(11)]).unwrap());
        let c = take();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0][c[0].len() - 2..], ["1".to_string(), "10".into()]);
    }

    #[test]
    fn attach_skips_what_is_in_a_cgroup_below_the_unit() {
        fn cg(tgid: u32) -> Option<String> {
            match tgid {
                11 => Some("0::/aegis.slice/aegis-throttle.slice/u.scope/w\n".into()),
                // A different unit whose name only starts the same.
                12 => Some("0::/aegis.slice/aegis-throttle.slice/u.scope2/w\n".into()),
                _ => None,
            }
        }
        take();
        let s = Systemd::with(ok, |_, _| true).with_cgroup(cg);
        assert!(!s.attach("u.scope", &[k(11)]).unwrap());
        assert!(take().is_empty());
        assert!(s.attach("u.scope", &[k(11), k(12)]).unwrap());
        let c = take();
        assert_eq!(c[0][c[0].len() - 2..], ["1".to_string(), "12".into()]);
    }

    #[test]
    fn attach_of_processes_all_gone_moves_nothing_and_fails_nothing() {
        fn fail(_: &str, a: &[String]) -> Result<String> {
            CALLS.with(|c| c.borrow_mut().push(a.to_vec()));
            bail!("Call failed: No such process")
        }
        take();
        let s = Systemd::with(fail, alive_10);
        assert!(!s.attach("u.scope", &[k(11), k(12)]).unwrap());
        // One still alive: its failure is a failure.
        assert!(s.attach("u.scope", &[k(10), k(11)]).is_err());
    }

    #[test]
    fn the_box_calls_are_what_systemctl_expects() {
        take();
        let s = Systemd::with(ok, |_, _| true);
        s.start_unit("aegis-box@AEG-1.service").unwrap();
        s.stop_unit("aegis-box@AEG-1.service").unwrap();
        s.set_cpu_quota("b.scope", 25).unwrap();
        s.cont("b.scope").unwrap();
        let c: Vec<String> = take().iter().map(|a| a.join(" ")).collect();
        assert_eq!(
            c,
            [
                "start --no-block aegis-box@AEG-1.service",
                "stop aegis-box@AEG-1.service",
                "set-property --runtime b.scope CPUQuota=25%",
                "kill --signal=SIGCONT b.scope",
            ]
        );
    }
}
