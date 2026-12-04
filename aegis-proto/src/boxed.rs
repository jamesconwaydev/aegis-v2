// SPDX-License-Identifier: MIT OR Apache-2.0
//! What aegisd and aegis-box pass each other, one migration at a time,
//! in the incident directory: `box/job.json` (aegisd's ask),
//! `box/result.json` (the helper's answer), `box/mounts.json` and
//! `box/seeded.json` (what diff and merge map the upper layer through).
//! Each side reads the other's file as hostile: shape-checked, size-capped
//! and never through a link.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io::Read;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd};
use std::os::unix::fs::MetadataExt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Largest file either side reads.
pub const MAX_FILE: u64 = 64 * 1024;
/// Longest error text a result carries.
pub const MAX_ERROR: usize = 512;

/// Reads `name` in `dir_fd` as JSON: a regular file owned by root, at
/// most `MAX_FILE` bytes, opened without following a link.
pub fn read_capped<T: DeserializeOwned>(dir_fd: BorrowedFd, name: &str) -> Result<T, String> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(format!("{name:?} isn't a file name"));
    }
    let c = CString::new(name).map_err(|_| format!("{name:?} isn't a file name"))?;
    let flags =
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: a valid directory fd and a NUL-terminated name.
    let fd = unsafe { libc::openat(dir_fd.as_raw_fd(), c.as_ptr(), flags) };
    if fd < 0 {
        return Err(format!("{name}: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: fd was just returned to us and nothing else owns it.
    let f = unsafe { File::from_raw_fd(fd) };
    let m = f.metadata().map_err(|e| format!("{name}: {e}"))?;
    if !m.file_type().is_file() {
        return Err(format!("{name}: not a regular file"));
    }
    if m.uid() != 0 {
        return Err(format!("{name}: not owned by root"));
    }
    let mut buf = Vec::new();
    f.take(MAX_FILE + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{name}: {e}"))?;
    if buf.len() as u64 > MAX_FILE {
        return Err(format!("{name}: larger than {MAX_FILE} bytes"));
    }
    serde_json::from_slice(&buf).map_err(|e| format!("{name}: {e}"))
}

/// `s` cut to at most `MAX_ERROR` bytes, on a character boundary.
pub fn cut_error(s: &str) -> String {
    let mut end = s.len().min(MAX_ERROR);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobOp {
    Migrate,
    Teardown,
}

/// A process as aegisd knows it: tgid and the probe's start time
/// (`CLOCK_MONOTONIC` ns).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proc {
    pub tgid: u32,
    pub start_time_ns: u64,
}

/// `box/job.json`, written by aegisd.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub op: JobOp,
    pub incident: String,
    pub root: Proc,
    /// Every process in the `-q` scope, the root included.
    pub procs: Vec<Proc>,
    /// The `-q` scope's unit name.
    pub scope: String,
    /// `quarantine.network`: `drop` or `honeypot`.
    pub network: String,
    /// The incident's address in honeypot mode.
    pub addr: Option<Ipv4Addr>,
    pub tcp_port: u16,
    pub dns_port: u16,
    pub overlay_mb: u32,
    pub memory_high_mb: u32,
    pub max_tasks: u32,
    pub keep_images: bool,
    /// Wall clock read just before the freeze was asked for. Earlier is
    /// the safe side for merge.
    pub baseline_unix_ns: u64,
}

/// Where a migration stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    Check,
    Build,
    Dump,
    Restore,
    Verify,
    Teardown,
    Timeout,
}

/// `box/result.json`, written by the helper.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoxResult {
    pub ok: bool,
    pub stage: Option<Stage>,
    pub error: Option<String>,
    /// The box init, as the host sees it.
    pub init_pid: u32,
    pub init_start_time_ns: u64,
    /// The `-b` scope's cgroup id.
    pub cgroup_id: u64,
    /// The root process's executable, hashed before the dump: what
    /// `merge --allow` compares against.
    pub root_exe_sha256: Option<String>,
    /// Milliseconds spent in each stage.
    pub ms: BTreeMap<String, u64>,
}

impl BoxResult {
    /// A failure at `stage`, its text cut to `MAX_ERROR`.
    pub fn failure(stage: Stage, error: &str) -> Self {
        Self {
            stage: Some(stage),
            error: Some(cut_error(error)),
            ..Self::default()
        }
    }
}

/// One overlay in the box: `u/<n>` in the image over the tree's mount.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpperMount {
    pub n: u32,
    /// Where the tree saw it.
    pub mount_point: String,
    /// The backing device, `major:minor`.
    pub dev: String,
    /// The directory within that filesystem (mountinfo's root field).
    pub fs_root: String,
    /// The host path naming the same directory, if the host has one.
    pub host_path: Option<String>,
}

/// `box/mounts.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mounts {
    pub uppers: Vec<UpperMount>,
}

/// `box/seeded.json`: paths the helper wrote into the box, which diff
/// hides and merge never merges.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seeded {
    pub paths: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use std::path::PathBuf;

    fn job() -> Job {
        Job {
            op: JobOp::Migrate,
            incident: "AEG-20261203-101500-0123456789abcdef".into(),
            root: Proc {
                tgid: 4242,
                start_time_ns: 9_000_000,
            },
            procs: vec![
                Proc {
                    tgid: 4242,
                    start_time_ns: 9_000_000,
                },
                Proc {
                    tgid: 4243,
                    start_time_ns: 9_100_000,
                },
            ],
            scope: "aegis-incident-AEG-20261203-101500-0123456789abcdef-q.scope".into(),
            network: "honeypot".into(),
            addr: Some(Ipv4Addr::new(10, 99, 99, 1)),
            tcp_port: 2580,
            dns_port: 2553,
            overlay_mb: 512,
            memory_high_mb: 384,
            max_tasks: 256,
            keep_images: false,
            baseline_unix_ns: 1_796_300_000_000_000_000,
        }
    }

    const JOB: &str = r#"{"op":"migrate","incident":"AEG-20261203-101500-0123456789abcdef","root":{"tgid":4242,"start_time_ns":9000000},"procs":[{"tgid":4242,"start_time_ns":9000000},{"tgid":4243,"start_time_ns":9100000}],"scope":"aegis-incident-AEG-20261203-101500-0123456789abcdef-q.scope","network":"honeypot","addr":"10.99.99.1","tcp_port":2580,"dns_port":2553,"overlay_mb":512,"memory_high_mb":384,"max_tasks":256,"keep_images":false,"baseline_unix_ns":1796300000000000000}"#;

    const RESULT: &str = r#"{"ok":true,"stage":null,"error":null,"init_pid":5001,"init_start_time_ns":12000000,"cgroup_id":8812,"root_exe_sha256":"ab12","ms":{"dump":310,"restore":220}}"#;

    #[test]
    fn job_and_result_wire_format() {
        assert_eq!(serde_json::to_string(&job()).unwrap(), JOB);
        assert_eq!(serde_json::from_str::<Job>(JOB).unwrap(), job());
        let r = BoxResult {
            ok: true,
            init_pid: 5001,
            init_start_time_ns: 12_000_000,
            cgroup_id: 8812,
            root_exe_sha256: Some("ab12".into()),
            ms: [("dump".into(), 310), ("restore".into(), 220)].into(),
            ..BoxResult::default()
        };
        assert_eq!(serde_json::to_string(&r).unwrap(), RESULT);
        assert_eq!(serde_json::from_str::<BoxResult>(RESULT).unwrap(), r);
        let f = BoxResult::failure(Stage::Dump, "criu exited 1");
        let s = serde_json::to_string(&f).unwrap();
        assert!(
            s.contains(r#""stage":"dump","error":"criu exited 1""#),
            "{s}"
        );
        let m = Mounts {
            uppers: vec![UpperMount {
                n: 0,
                mount_point: "/tmp".into(),
                dev: "252:3".into(),
                fs_root: "/tmp".into(),
                host_path: None,
            }],
        };
        let s = serde_json::to_string(&m).unwrap();
        assert_eq!(
            s,
            r#"{"uppers":[{"n":0,"mount_point":"/tmp","dev":"252:3","fs_root":"/tmp","host_path":null}]}"#
        );
        assert_eq!(serde_json::from_str::<Mounts>(&s).unwrap(), m);
        assert!(serde_json::from_str::<Seeded>(r#"{"paths":["/etc/pki"],"x":1}"#).is_err());
    }

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn result_rejects_hostile_input() {
        let d = Dir(std::env::temp_dir().join(format!("aegis-proto-boxed-{}", std::process::id())));
        let p = |n: &str| d.0.join(n);
        std::fs::create_dir_all(&d.0).unwrap();
        std::fs::write(p("good"), RESULT).unwrap();
        let mut big = RESULT.trim_end_matches('}').to_string();
        big.push_str(&format!(r#","pad":"{}"}}"#, "x".repeat(65 * 1024)));
        std::fs::write(p("big"), big).unwrap();
        std::os::unix::fs::symlink("good", p("link")).unwrap();
        std::fs::create_dir(p("dir")).unwrap();
        std::fs::write(p("theirs"), RESULT).unwrap();
        std::os::unix::fs::chown(p("theirs"), Some(1000), Some(1000)).unwrap();
        std::fs::write(
            p("unknown"),
            RESULT.replace(r#""ok":true"#, r#""ok":true,"extra":1"#),
        )
        .unwrap();
        std::fs::write(p("short"), &RESULT[..40]).unwrap();
        let dir = File::open(&d.0).unwrap();
        let read = |n: &str| read_capped::<BoxResult>(dir.as_fd(), n);
        assert!(read("good").is_ok(), "{:?}", read("good"));
        for n in [
            "big", "link", "dir", "theirs", "unknown", "short", "missing", "../good", "",
        ] {
            assert!(read(n).is_err(), "{n} was accepted");
        }
    }

    #[test]
    fn a_long_error_is_cut_to_512_bytes_on_a_char_boundary() {
        // 511 ASCII bytes, then a 3-byte character across the limit.
        let s = format!("{}€tail", "a".repeat(511));
        let cut = cut_error(&s);
        assert_eq!(cut, "a".repeat(511));
        assert_eq!(cut_error("short"), "short");
        let e = BoxResult::failure(Stage::Restore, &"é".repeat(400))
            .error
            .unwrap();
        assert!(e.len() <= MAX_ERROR && e.len() == 512, "{}", e.len());
    }
}
