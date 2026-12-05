// SPDX-License-Identifier: MIT OR Apache-2.0
//! A box's upper layer as a hostile tree could leave it, walked as
//! `incidents diff` walks it. The bytes are a list of steps that build
//! an image side and a host side in a scratch directory: directories,
//! files, links, whiteouts, opaque markers, FIFOs, odd modes and names.
#![no_main]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::LazyLock;

use aegis_proto::boxed::{Mounts, Seeded, UpperMount};
use aegisctl::boxfs::{walk, Upper, MAX_ENTRIES};
use libfuzzer_sys::fuzz_target;

static DIR: LazyLock<PathBuf> = LazyLock::new(|| aegis_fuzz::scratch_dir("upper_walk"));

fn upper(n: u32, mount_point: &str, host_path: Option<&str>) -> UpperMount {
    UpperMount {
        n,
        mount_point: mount_point.into(),
        dev: "7:0".into(),
        fs_root: "/".into(),
        host_path: host_path.map(String::from),
    }
}

fn mknod(p: &std::path::Path, mode: libc::mode_t) {
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
    // SAFETY: a NUL-terminated path. Fails without CAP_MKNOD, which is fine.
    unsafe { libc::mknod(c.as_ptr(), mode | 0o600, 0) };
}

fn opaque(p: &std::path::Path) {
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
    // SAFETY: NUL-terminated path and name, a one-byte value. Fails
    // without CAP_SYS_ADMIN, which is fine.
    unsafe {
        libc::lsetxattr(
            c.as_ptr(),
            c"trusted.overlay.opaque".as_ptr(),
            c"y".as_ptr().cast(),
            1,
            0,
        )
    };
}

/// Writes `bytes` to a new or existing regular file at `p`; never
/// through a link the steps planted, never blocking on a FIFO.
fn put(p: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?
        .write_all(bytes)
}

/// chmod that refuses a link instead of changing what it points to.
fn chmod(p: &std::path::Path, mode: u32) {
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
    // SAFETY: a NUL-terminated path.
    unsafe { libc::fchmodat(libc::AT_FDCWD, c.as_ptr(), mode, libc::AT_SYMLINK_NOFOLLOW) };
}

fuzz_target!(|data: &[u8]| {
    let case = DIR.join("case");
    let _ = fs::remove_dir_all(&case);
    let (img, host) = (case.join("img"), case.join("host"));
    fs::create_dir_all(img.join("u/0")).unwrap();
    fs::create_dir_all(img.join("u/1")).unwrap();
    fs::create_dir_all(&host).unwrap();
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
        let _ = match op % 11 {
            0 => fs::create_dir(up.join(n)).map(|()| up.push(n)),
            1 => put(&up.join(n), &vec![arg; arg as usize % 32]),
            2 => std::os::unix::fs::symlink(
                if arg % 2 == 0 { "/etc/shadow" } else { ".." },
                up.join(n),
            ),
            3 => {
                mknod(&up.join(n), libc::S_IFCHR);
                Ok(())
            }
            4 => {
                opaque(&up);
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
            _ => put(&img.join("u/1").join(n), &[arg]),
        };
    }
    let mounts = Mounts {
        uppers: vec![
            upper(0, "/", Some("/")),
            upper(1, "/run/b\u{1b}", None),
            upper(0, "/dup", Some("/")),
            upper(7, "/absent", Some("/nowhere/../etc")),
        ],
    };
    let seeded = Seeded {
        paths: vec!["/_".into()],
    };
    let w = walk(&Upper::at(&img).unwrap(), &mounts, &seeded, &host);
    assert!(w.changes.len() <= MAX_ENTRIES);
    assert!(w.changes.iter().all(|c| c.tree_path != b"/_"));
    serde_json::to_string(&w).unwrap();
});
