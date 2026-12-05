// SPDX-License-Identifier: MIT OR Apache-2.0
//! `incidents diff` against a real XFS image, mounted at `box/upper` as
//! while a box runs, unmounted as after a kill, and with a dirty log as
//! after a crash. Needs root, loop devices and mkfs.xfs; skipped with a
//! message otherwise.

use std::ffi::CString;
use std::fs;
use std::hash::{DefaultHasher, Hasher};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const ID: &str = "AEG-20261204-101500-0123456789abcdef";

fn missing() -> Option<&'static str> {
    // SAFETY: no arguments, no memory.
    if unsafe { libc::geteuid() } != 0 {
        return Some("needs root");
    }
    if !Path::new("/dev/loop-control").exists() {
        return Some("no /dev/loop-control");
    }
    if Command::new("mkfs.xfs").arg("-V").output().is_err() {
        return Some("no mkfs.xfs");
    }
    None
}

fn run(cmd: &str, args: &[&str]) {
    let s = Command::new(cmd).args(args).status().unwrap();
    assert!(s.success(), "{cmd} {args:?}: {s}");
}

fn c(p: &Path) -> CString {
    CString::new(p.as_os_str().as_bytes()).unwrap()
}

fn hash(p: &Path) -> u64 {
    let mut f = fs::File::open(p).unwrap();
    let mut h = DefaultHasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).unwrap();
        if n == 0 {
            return h.finish();
        }
        h.write(&buf[..n]);
    }
}

/// Loop devices backed by `img`.
fn loops_of(img: &Path) -> Vec<String> {
    let want = img.to_string_lossy().into_owned();
    fs::read_dir("/sys/block")
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            fs::read_to_string(e.path().join("loop/backing_file"))
                .is_ok_and(|b| b.trim_end().trim_end_matches(" (deleted)") == want)
        })
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

fn diff(cfg: &Path) -> (bool, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_aegisctl"))
        .arg("--config")
        .arg(cfg)
        .args(["incidents", "diff", ID])
        .output()
        .unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// Waits up to 5 s for `f`.
fn eventually(f: impl Fn() -> bool) -> bool {
    for _ in 0..50 {
        if f() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    false
}

#[test]
fn diff_reads_an_image_mounted_or_not_and_writes_nothing() {
    if let Some(why) = missing() {
        eprintln!("skipped: {why}");
        return;
    }
    let base: PathBuf = std::env::temp_dir().join(format!("aegisctl-img-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let b = base.join("inc").join(ID).join("box");
    fs::create_dir_all(b.join("upper")).unwrap();
    let cfg = base.join("config.toml");
    fs::write(
        &cfg,
        format!("[incidents]\ndir = \"{}\"\n", base.join("inc").display()),
    )
    .unwrap();
    let img = b.join("upper.img");
    fs::File::create(&img).unwrap().set_len(300 << 20).unwrap();
    run("mkfs.xfs", &["-q", &img.to_string_lossy()]);
    let up = b.join("upper");
    let mnt = || {
        run(
            "mount",
            &[
                "-o",
                "loop,nosuid,nodev,noexec",
                &img.to_string_lossy(),
                &up.to_string_lossy(),
            ],
        )
    };
    mnt();
    let u = up.join("u/0");
    fs::create_dir_all(&u).unwrap();
    fs::create_dir_all(up.join("w/0")).unwrap();
    // What the tree did over the host's root: a new file, a deleted
    // file, a replaced directory.
    fs::write(u.join("aegis-diff-new"), "x").unwrap();
    fs::create_dir(u.join("etc")).unwrap();
    let hst = fs::metadata("/etc").unwrap();
    fs::set_permissions(u.join("etc"), hst.permissions()).unwrap();
    // SAFETY: NUL-terminated paths and names, buffers of their lengths.
    unsafe {
        assert_eq!(
            libc::mknod(
                c(&u.join("etc/os-release")).as_ptr(),
                libc::S_IFCHR | 0o600,
                0
            ),
            0
        );
        fs::create_dir(u.join("opt")).unwrap();
        let k = c"trusted.overlay.opaque";
        assert_eq!(
            libc::lsetxattr(
                c(&u.join("opt")).as_ptr(),
                k.as_ptr(),
                c"y".as_ptr().cast(),
                1,
                0
            ),
            0
        );
    }
    fs::write(
        b.join("mounts.json"),
        r#"{"uppers":[{"n":0,"mount_point":"/","dev":"7:0","fs_root":"/","host_path":"/"}]}"#,
    )
    .unwrap();

    let (ok, live, err) = diff(&cfg);
    assert!(ok, "{err}");
    // Kind and path; the type of a deleted path is the host's.
    let rows: Vec<(String, String)> = live
        .lines()
        .skip(1)
        .map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            (w[0].to_string(), w[w.len() - 1].to_string())
        })
        .collect();
    let want = [
        ("added", "/aegis-diff-new"),
        ("deleted", "/etc/os-release"),
        ("replaced", "/opt"),
    ]
    .map(|(k, p)| (k.to_string(), p.to_string()));
    assert_eq!(rows, want, "{live}");
    assert_eq!(live.lines().count(), 4, "{live}");

    run("umount", &[&up.to_string_lossy()]);
    assert!(eventually(|| loops_of(&img).is_empty()));
    let before = hash(&img);
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let (ok, dead, err) = diff(&cfg);
    assert!(ok, "{err}");
    assert_eq!(dead, live, "the same lines mounted or not");
    assert_eq!(hash(&img), before, "nothing written to the image");
    assert_eq!(
        fs::read_to_string("/proc/self/mountinfo").unwrap(),
        mountinfo,
        "nothing mounted here"
    );
    assert!(
        eventually(|| loops_of(&img).is_empty()),
        "its loop device goes with it"
    );

    // A crash: the log is left dirty, and isn't replayed to read it.
    if Command::new("xfs_io").arg("-V").output().is_ok() {
        mnt();
        fs::write(u.join("after"), "a").unwrap();
        run(
            "xfs_io",
            &["-x", "-c", "shutdown -f", &up.to_string_lossy()],
        );
        run("umount", &[&up.to_string_lossy()]);
        assert!(eventually(|| loops_of(&img).is_empty()));
        let before = hash(&img);
        let (ok, out, err) = diff(&cfg);
        assert!(ok, "{err}");
        assert!(out.contains("log wasn't replayed"), "{out}");
        assert_eq!(
            hash(&img),
            before,
            "a dirty log isn't replayed onto the image"
        );
    } else {
        eprintln!("skipped the dirty-log case: no xfs_io");
    }
    let _ = fs::remove_dir_all(&base);
}
