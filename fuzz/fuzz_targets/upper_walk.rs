// SPDX-License-Identifier: MIT OR Apache-2.0
//! A box's upper layer as a hostile tree could leave it, walked and
//! printed as `incidents diff` does. The bytes are a list of steps that
//! build an image side and a host side in a scratch directory:
//! directories, files, long names, links on both sides, hard links,
//! whiteouts, opaque markers, FIFOs, file capabilities, odd modes and
//! names. The output must be inert on a terminal, and must never show a
//! sentinel planted outside the case that links point at.
#![no_main]

use std::ffi::{CString, OsStr};
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use aegis_proto::boxed::{Mounts, Seeded, UpperMount};
use aegisctl::boxfs::{json, text, walk, Upper, MAX_ENTRIES};
use libfuzzer_sys::fuzz_target;

/// In every name planted outside the case; no step can spell it (step
/// names are at most 8 bytes, long ones one repeated byte).
const SENTINEL: &str = "zq-sentinel-7f3a";

static DIR: LazyLock<PathBuf> = LazyLock::new(|| {
    let d = aegis_fuzz::scratch_dir("upper_walk");
    let s = d.join(format!("{SENTINEL}-dir"));
    fs::create_dir_all(&s).unwrap();
    fs::write(
        s.join(format!("{SENTINEL}-file")),
        format!("{SENTINEL}-content"),
    )
    .unwrap();
    d
});

fn upper(n: u32, mount_point: &str, host_path: Option<&str>) -> UpperMount {
    UpperMount {
        n,
        mount_point: mount_point.into(),
        dev: "7:0".into(),
        fs_root: "/".into(),
        host_path: host_path.map(String::from),
    }
}

fn c(p: &Path) -> CString {
    CString::new(p.as_os_str().as_bytes()).unwrap()
}

fn mknod(p: &Path, mode: libc::mode_t) {
    // SAFETY: a NUL-terminated path. Fails without CAP_MKNOD, which is fine.
    unsafe { libc::mknod(c(p).as_ptr(), mode | 0o600, 0) };
}

fn setxattr(p: &Path, key: &std::ffi::CStr, v: &[u8]) {
    // SAFETY: NUL-terminated path and name, a buffer of its length. Fails
    // without privilege, which is fine.
    unsafe { libc::lsetxattr(c(p).as_ptr(), key.as_ptr(), v.as_ptr().cast(), v.len(), 0) };
}

/// Writes `bytes` to a new or existing regular file at `p`; never
/// through a link the steps planted, never blocking on a FIFO.
fn put(p: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?
        .write_all(bytes)
}

/// chmod that refuses a link instead of changing what it points to.
fn chmod(p: &Path, mode: u32) {
    // SAFETY: a NUL-terminated path.
    unsafe {
        libc::fchmodat(
            libc::AT_FDCWD,
            c(p).as_ptr(),
            mode,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
}

/// Makes `name` in the directory `d`, which may be too deep for a whole
/// path, by descriptor.
fn mkdir_in(d: &Path, name: &[u8]) -> bool {
    let Ok(dir) = fs::File::open(d) else {
        return false;
    };
    let n = CString::new(name).unwrap();
    // SAFETY: a valid fd and a NUL-terminated name.
    unsafe { libc::mkdirat(std::os::fd::AsRawFd::as_raw_fd(&dir), n.as_ptr(), 0o755) == 0 }
}

/// No control character but newlines, no C1, no invisible mark.
fn inert(o: &str) -> bool {
    o.chars()
        .all(|ch| ch == '\n' || aegis_proto::clean(&ch.to_string()) == ch.to_string())
}

fuzz_target!(|data: &[u8]| {
    let case = DIR.join("case");
    let _ = fs::remove_dir_all(&case);
    let (img, host) = (case.join("img"), case.join("host"));
    fs::create_dir_all(img.join("u/0")).unwrap();
    fs::create_dir_all(img.join("u/1")).unwrap();
    fs::create_dir_all(img.join("u/2")).unwrap();
    fs::create_dir_all(&host).unwrap();
    let sentinel = DIR.join(format!("{SENTINEL}-dir"));
    let (base_up, base_host) = (img.join("u/0"), host.clone());
    let (mut up, mut hp) = (base_up.clone(), base_host.clone());
    let mut it = data.iter().copied();
    for _ in 0..64 {
        let Some(op) = it.next() else { break };
        let len = it.next().unwrap_or(0) as usize % 8 + 1;
        let mut name: Vec<u8> = it
            .by_ref()
            .take(len)
            .map(|b| if b == b'/' || b == 0 { b'_' } else { b })
            .collect();
        if name.is_empty() || name == b"." || name == b".." {
            name = b"_".to_vec();
        }
        let n = OsStr::from_bytes(&name);
        let arg = it.next().unwrap_or(0);
        // A long name: one byte, up to 255 times, so paths reach the cap.
        let long = vec![if name[0] == b'.' { b'L' } else { name[0] }; 200 + arg as usize % 56];
        let _ = match op % 17 {
            0 => fs::create_dir(up.join(n)).map(|()| up.push(n)),
            1 => put(&up.join(n), &vec![arg; arg as usize % 32]),
            2 => std::os::unix::fs::symlink(
                if arg % 2 == 0 {
                    sentinel.as_path()
                } else {
                    Path::new("..")
                },
                up.join(n),
            ),
            3 => {
                mknod(&up.join(n), libc::S_IFCHR);
                Ok(())
            }
            4 => {
                setxattr(&up, c"trusted.overlay.opaque", b"y");
                Ok(())
            }
            5 => {
                if up != base_up {
                    up.pop();
                }
                if hp != base_host {
                    hp.pop();
                }
                Ok(())
            }
            6 => put(&hp.join(n), &vec![arg; arg as usize % 32]),
            7 => fs::create_dir(hp.join(n)).map(|()| hp.push(n)),
            8 => {
                chmod(&up.join(n), 0o700 | (u32::from(arg) << 4 & 0o7000));
                Ok(())
            }
            9 => {
                mknod(&up.join(n), libc::S_IFIFO);
                Ok(())
            }
            // Box-only, or under a mount point near the path cap.
            10 => put(&img.join(["u/1", "u/2"][arg as usize % 2]).join(n), &[arg]),
            // Long names, nested: up and host alike.
            11 => {
                if mkdir_in(&up, &long) {
                    up.push(OsStr::from_bytes(&long));
                }
                Ok(())
            }
            12 => {
                if mkdir_in(&hp, &long) {
                    hp.push(OsStr::from_bytes(&long));
                }
                Ok(())
            }
            // The host's own links, into the sentinel or back up.
            13 => std::os::unix::fs::symlink(
                if arg % 2 == 0 {
                    sentinel.as_path()
                } else {
                    Path::new("..")
                },
                hp.join(n),
            ),
            // A hard link to whatever the last file step made.
            14 => fs::read_dir(&up)
                .ok()
                .and_then(|mut d| d.next())
                .and_then(Result::ok)
                .map_or(Ok(()), |e| fs::hard_link(e.path(), up.join(n))),
            15 => {
                mknod(&hp.join(n), libc::S_IFIFO);
                Ok(())
            }
            _ => {
                // VFS_CAP_REVISION_2, one bit from the input.
                let mut cap = vec![0, 0, 0, 2];
                cap.extend(1u32.wrapping_shl(u32::from(arg) % 32).to_le_bytes());
                cap.extend([0u8; 12]);
                let _ = put(&up.join(n), b"x");
                setxattr(&up.join(n), c"security.capability", &cap);
                Ok(())
            }
        };
    }
    let mounts = Mounts {
        uppers: vec![
            upper(0, "/", Some("/")),
            upper(1, "/run/b\u{1b}", None),
            upper(0, "/dup", Some("/")),
            upper(7, "/absent", Some("/nowhere/../etc")),
            upper(2, &format!("/{}", "m".repeat(4090)), Some("/")),
        ],
    };
    let seeded = Seeded {
        paths: vec!["/_".into()],
    };
    let w = walk(&Upper::at(&img).unwrap(), &mounts, &seeded, &host);
    assert!(w.changes.len() <= MAX_ENTRIES);
    assert!(w.changes.iter().all(|c| c.tree_path != b"/_"));
    let (t, j) = (text(&w), json(&w));
    assert!(inert(&t), "{t:?}");
    assert!(inert(&j), "{j:?}");
    assert!(!t.contains(SENTINEL) && !j.contains(SENTINEL), "{t}");
    serde_json::from_str::<serde_json::Value>(&j).unwrap();
});
