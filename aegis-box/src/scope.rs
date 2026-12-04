// SPDX-License-Identifier: MIT OR Apache-2.0
//! The box's scope, `aegis-incident-<id>-b.scope` (design §4.5): started
//! around the box init before it forks anything, with the memory and
//! task limits and nothing else. Never `MemoryMax`, never an OOM policy
//! that kills: an OOM kill in the box loses a process no admin killed.

use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const SLICE: &str = "aegis-quarantine.slice";
/// Where systemd puts the slice's cgroup.
pub const SLICE_CGROUP: &str = "/sys/fs/cgroup/aegis.slice/aegis-quarantine.slice";

/// The box scope's unit name; derived from the incident id, never read
/// from the job.
pub fn name(id: &str) -> String {
    format!("aegis-incident-{id}-b.scope")
}

/// The box scope's cgroup directory.
pub fn cgroup(id: &str) -> PathBuf {
    PathBuf::from(SLICE_CGROUP).join(name(id))
}

/// The `busctl` arguments that start the scope with `pid` in it.
pub fn argv(id: &str, pid: u32, high_bytes: u64, tasks_max: u32) -> Vec<String> {
    let mut a: Vec<String> = [
        "call",
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "StartTransientUnit",
        "ssa(sv)a(sa(sv))",
    ]
    .map(String::from)
    .into();
    a.push(name(id));
    a.push("fail".into());
    a.push("5".into());
    a.extend(["Slice", "s", SLICE].map(String::from));
    a.extend(["PIDs", "au", "1"].map(String::from));
    a.push(pid.to_string());
    a.extend(["MemoryHigh", "t"].map(String::from));
    a.push(high_bytes.to_string());
    a.extend(["MemorySwapMax", "t", "0"].map(String::from));
    a.extend(["TasksMax", "t"].map(String::from));
    a.push(tasks_max.to_string());
    a.push("0".into());
    a
}

/// Waits until systemd has moved `pid` into the scope: starting a
/// transient unit returns before its processes are moved.
pub fn wait_in(pid: u32, id: &str) -> Result<(), String> {
    let want = format!("/aegis.slice/{SLICE}/{}", name(id));
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(5) {
        let cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
        if cg.lines().any(|l| l.strip_prefix("0::") == Some(&want)) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(format!("process {pid} never reached {}", name(id)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "AEG-20261203-101500-0123456789abcdef";

    #[test]
    fn scope_argv_sets_memory_high_swap_zero_and_tasks_max_only() {
        let a = argv(ID, 4242, 384 << 20, 256);
        let want = [
            "call",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "StartTransientUnit",
            "ssa(sv)a(sa(sv))",
            "aegis-incident-AEG-20261203-101500-0123456789abcdef-b.scope",
            "fail",
            "5",
            "Slice",
            "s",
            "aegis-quarantine.slice",
            "PIDs",
            "au",
            "1",
            "4242",
            "MemoryHigh",
            "t",
            "402653184",
            "MemorySwapMax",
            "t",
            "0",
            "TasksMax",
            "t",
            "256",
            "0",
        ];
        assert_eq!(a, want);
        for banned in ["MemoryMax", "OOMPolicy", "CPUQuota", "CPUQuotaPerSecUSec"] {
            assert!(!a.iter().any(|x| x == banned), "{banned}");
        }
    }
}
