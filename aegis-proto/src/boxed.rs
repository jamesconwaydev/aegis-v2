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

/// `box/result.json`, read and checked.
pub fn read_result(dir_fd: BorrowedFd, name: &str) -> Result<BoxResult, String> {
    let mut r: BoxResult = read_capped(dir_fd, name)?;
    r.error = r.error.as_deref().map(cut_error);
    r.check().map_err(|e| format!("{name}: {e}"))?;
    Ok(r)
}

/// `box/job.json`, read and checked.
pub fn read_job(dir_fd: BorrowedFd, name: &str) -> Result<Job, String> {
    let j: Job = read_capped(dir_fd, name)?;
    j.check().map_err(|e| format!("{name}: {e}"))?;
    Ok(j)
}

/// An incident id as aegisd makes it: `AEG-`, then ASCII letters,
/// digits and dashes.
fn is_incident(s: &str) -> bool {
    s.len() <= 64
        && s.strip_prefix("AEG-").is_some_and(|r| {
            !r.is_empty() && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl Job {
    /// What the shape can't say: the incident is an id, and the scope is
    /// that incident's `-q` scope.
    pub fn check(&self) -> Result<(), String> {
        if !is_incident(&self.incident) {
            return Err("incident isn't an incident id".into());
        }
        if self.scope != format!("aegis-incident-{}-q.scope", self.incident) {
            return Err("scope isn't the incident's".into());
        }
        Ok(())
    }
}

/// Unicode's format characters (category Cf): invisible, and some
/// reorder what is shown around them.
fn is_format(c: char) -> bool {
    matches!(c as u32,
        0xAD | 0x600..=0x605 | 0x61C | 0x6DD | 0x70F | 0x890..=0x891 | 0x8E2 | 0x180E
        | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F
        | 0xFEFF | 0xFFF9..=0xFFFB | 0x110BD | 0x110CD | 0x13430..=0x1343F
        | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F)
}

/// `s` cut to at most `MAX_ERROR` bytes, on a character boundary.
/// Control characters and line separators become spaces, format
/// characters go: one printable line.
pub fn cut_error(s: &str) -> String {
    let s: String = s
        .chars()
        .filter(|&c| !is_format(c))
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                c
            }
        })
        .collect();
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
    /// Whether the original may run again: false once criu was killed
    /// with it, or it isn't as it was before criu touched it (a parasite
    /// may be left in it); then it may only be killed. Always stated.
    pub resumable: bool,
}

impl BoxResult {
    /// What the shape can't say: a success names a live box, a failure
    /// names its stage and why.
    pub fn check(&self) -> Result<(), String> {
        if self.ok && (self.init_pid == 0 || self.init_start_time_ns == 0 || self.cgroup_id == 0) {
            return Err("a success without the box's init or scope".into());
        }
        if self.ok && (self.stage.is_some() || self.error.is_some()) {
            return Err("a success with a failing stage or error".into());
        }
        let hex64 =
            |h: &str| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if self.root_exe_sha256.as_deref().is_some_and(|h| !hex64(h)) {
            return Err("root_exe_sha256 isn't a sha256".into());
        }
        if !self.ok && (self.stage.is_none() || self.error.is_none()) {
            return Err("a failure without its stage or error".into());
        }
        Ok(())
    }

    /// A failure at `stage`, its text cut to `MAX_ERROR`. Not resumable
    /// unless the caller knows better.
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

    const RESULT: &str = r#"{"ok":true,"stage":null,"error":null,"init_pid":5001,"init_start_time_ns":12000000,"cgroup_id":8812,"root_exe_sha256":"2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881","ms":{"dump":310,"restore":220},"resumable":true}"#;

    #[test]
    fn job_and_result_wire_format() {
        assert_eq!(serde_json::to_string(&job()).unwrap(), JOB);
        assert_eq!(serde_json::from_str::<Job>(JOB).unwrap(), job());
        let r = BoxResult {
            ok: true,
            init_pid: 5001,
            init_start_time_ns: 12_000_000,
            cgroup_id: 8812,
            root_exe_sha256: Some(
                "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881".into(),
            ),
            ms: [("dump".into(), 310), ("restore".into(), 220)].into(),
            resumable: true,
            ..BoxResult::default()
        };
        assert_eq!(serde_json::to_string(&r).unwrap(), RESULT);
        // Whether the original may run again is always stated.
        let missing = RESULT.replace(r#","resumable":true"#, "");
        assert!(serde_json::from_str::<BoxResult>(&missing).is_err());
        let failed = r#"{"ok":false,"stage":"dump","error":"x","init_pid":0,"init_start_time_ns":0,"cgroup_id":0,"root_exe_sha256":null,"ms":{}}"#;
        assert!(serde_json::from_str::<BoxResult>(failed).is_err());
        // And a failure says no unless told otherwise.
        assert!(!BoxResult::failure(Stage::Check, "x").resumable);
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
        // Every field known: only its size is wrong.
        let big = RESULT.replace(
            r#""error":null"#,
            &format!(r#""error":"{}""#, "x".repeat(65 * 1024)),
        );
        assert!(serde_json::from_str::<BoxResult>(&big).is_ok());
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
        // Format characters go; line and paragraph separators become spaces.
        assert_eq!(
            cut_error("a\u{202E}b\u{2028}c\u{200B}d\u{2066}e\u{2029}f\u{FEFF}"),
            "ab cde f"
        );
        let e = BoxResult::failure(Stage::Restore, &"é".repeat(400))
            .error
            .unwrap();
        assert!(e.len() <= MAX_ERROR && e.len() == 512, "{}", e.len());
    }

    fn in_dir(files: &[(&str, &str)]) -> (Dir, File) {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d =
            Dir(std::env::temp_dir().join(format!("aegis-proto-chk-{}-{n}", std::process::id())));
        std::fs::create_dir_all(&d.0).unwrap();
        for (name, body) in files {
            std::fs::write(d.0.join(name), body).unwrap();
        }
        let f = File::open(&d.0).unwrap();
        (d, f)
    }

    #[test]
    fn a_result_is_checked_after_it_parses() {
        let fail = r#"{"ok":false,"stage":"dump","error":"criu exited 1","init_pid":0,"init_start_time_ns":0,"cgroup_id":0,"root_exe_sha256":null,"ms":{},"resumable":false}"#;
        let cases = [
            ("good", RESULT.to_string(), true),
            ("fail", fail.to_string(), true),
            (
                "fail_unsaid",
                fail.replace(r#","resumable":false"#, ""),
                false,
            ),
            (
                "no_pid",
                RESULT.replace(r#""init_pid":5001"#, r#""init_pid":0"#),
                false,
            ),
            (
                "no_start",
                RESULT.replace(
                    r#""init_start_time_ns":12000000"#,
                    r#""init_start_time_ns":0"#,
                ),
                false,
            ),
            (
                "no_cg",
                RESULT.replace(r#""cgroup_id":8812"#, r#""cgroup_id":0"#),
                false,
            ),
            (
                "no_stage",
                fail.replace(r#""stage":"dump""#, r#""stage":null"#),
                false,
            ),
            (
                "no_error",
                fail.replace(r#""error":"criu exited 1""#, r#""error":null"#),
                false,
            ),
            (
                "ok_stage",
                RESULT.replace(r#""stage":null"#, r#""stage":"verify""#),
                false,
            ),
            (
                "ok_error",
                RESULT.replace(r#""error":null"#, r#""error":"x""#),
                false,
            ),
            (
                "sha_upper",
                RESULT.replace(
                    "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881",
                    "2D711642B726B04401627CA9FBAC32F5C8530FB1903CC4DB02258717921A4881",
                ),
                false,
            ),
            (
                "sha_short",
                RESULT.replace(
                    "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881",
                    "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a488",
                ),
                false,
            ),
            (
                "sha_none",
                RESULT.replace(
                    r#""2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881""#,
                    "null",
                ),
                true,
            ),
        ];
        let files: Vec<(&str, &str)> = cases.iter().map(|(n, b, _)| (*n, b.as_str())).collect();
        let (_d, dir) = in_dir(&files);
        for (n, _, ok) in &cases {
            assert_eq!(read_result(dir.as_fd(), n).is_ok(), *ok, "{n}");
        }
        // The error comes back as one printable line, cut, however it was written.
        let hostile = fail.replace(
            "criu exited 1",
            &format!(r"a\nb\u001b[31mc\t{}", "é".repeat(400)),
        );
        let (_d, dir) = in_dir(&[("r", &hostile)]);
        let e = read_result(dir.as_fd(), "r").unwrap().error.unwrap();
        assert!(e.starts_with("a b [31mc "), "{e:?}");
        assert!(
            e.len() <= MAX_ERROR && !e.chars().any(char::is_control),
            "{e:?}"
        );
    }

    #[test]
    fn a_job_is_checked_after_it_parses() {
        let cases = [
            ("good", JOB.to_string(), true),
            (
                "slash",
                JOB.replace(
                    "AEG-20261203-101500-0123456789abcdef\",\"root",
                    "AEG-../x\",\"root",
                ),
                false,
            ),
            (
                "empty",
                JOB.replace(
                    "\"incident\":\"AEG-20261203-101500-0123456789abcdef\"",
                    "\"incident\":\"\"",
                ),
                false,
            ),
            ("scope", JOB.replace("-q.scope", "-x.scope"), false),
            (
                "other",
                JOB.replace(
                    "aegis-incident-AEG-20261203-101500-0123456789abcdef-q",
                    "aegis-incident-AEG-20261203-101500-0123456789abcdee-q",
                ),
                false,
            ),
        ];
        let files: Vec<(&str, &str)> = cases.iter().map(|(n, b, _)| (*n, b.as_str())).collect();
        let (_d, dir) = in_dir(&files);
        for (n, _, ok) in &cases {
            assert_eq!(read_job(dir.as_fd(), n).is_ok(), *ok, "{n}");
        }
    }
}
