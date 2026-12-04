// SPDX-License-Identifier: MIT OR Apache-2.0
//! Taking a box down: the box scope killed, the veth removed, the image
//! unmounted and its loop device detached, the dump images deleted. The
//! image and the records stay, for diff and merge. Each step looks
//! first, so a second run finds nothing to do and says nothing.

use std::path::Path;
use std::time::{Duration, Instant};

use crate::{mounts, run_prog, scope};

/// The box's host-side veth: 15 characters at most, from the id's hex.
pub fn veth(id: &str) -> String {
    format!("aeb{}", &id[id.len().saturating_sub(12)..])
}

/// Takes down the box of incident `id` whose directory is `dir`
/// (`incidents/<id>/box`). Returns what it couldn't do.
pub fn run(dir: &Path, id: &str, keep_images: bool) -> Vec<String> {
    run_in(dir, id, keep_images, Path::new("/sys"))
}

/// `run`, with sysfs at `sys`.
pub(crate) fn run_in(dir: &Path, id: &str, keep_images: bool, sys: &Path) -> Vec<String> {
    let mut failed = Vec::new();
    // The box first: its overlays hold the image busy.
    let cg = scope_cgroup(sys, id);
    if populated(&cg) {
        if let Err(e) = std::fs::write(cg.join("cgroup.kill"), "1") {
            failed.push(format!("kill {}: {e}", scope::name(id)));
        } else if !wait_empty(&cg) {
            failed.push(format!("{} still has processes", scope::name(id)));
        }
    }
    let v = veth(id);
    if sys.join("class/net").join(&v).exists() {
        if let Err(e) = run_prog("ip", &["link".into(), "del".into(), v]) {
            failed.push(e);
        }
    }
    let upper = dir.join("upper");
    // Stacked mounts come off one at a time; a few is plenty.
    for _ in 0..4 {
        let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        match mounted(&info, &upper) {
            Ok(false) => break,
            Ok(true) => {
                if let Err(e) = umount(&upper) {
                    failed.push(e);
                    break;
                }
            }
            Err(e) => {
                failed.push(format!("mountinfo: {e}"));
                break;
            }
        }
    }
    let img = dir.join("upper.img");
    for dev in loops(sys, &img) {
        // `mount -o loop` sets autoclear: the device may go on its own.
        if let Err(e) = run_prog("losetup", &["-d".into(), dev.clone()]) {
            if loops(sys, &img).contains(&dev) {
                failed.push(e);
            }
        }
    }
    if !keep_images {
        match std::fs::remove_dir_all(dir.join("criu")) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                failed.push(format!("criu/: {e}"));
            }
            _ => {}
        }
    }
    failed
}

/// Unmounts `p`; lazily if something still holds it.
fn umount(p: &Path) -> Result<(), String> {
    let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
    // SAFETY: a NUL-terminated path.
    if unsafe { libc::umount2(c.as_ptr(), libc::UMOUNT_NOFOLLOW) } == 0 {
        return Ok(());
    }
    // SAFETY: as above.
    if unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) } == 0 {
        return Ok(());
    }
    Err(format!(
        "umount {}: {}",
        p.display(),
        std::io::Error::last_os_error()
    ))
}

/// Whether a cgroup has processes; a missing one has none.
pub(crate) fn populated(cg: &Path) -> bool {
    std::fs::read_to_string(cg.join("cgroup.events"))
        .is_ok_and(|e| e.lines().any(|l| l == "populated 1"))
}

/// The box scope's cgroup under `sys`.
pub(crate) fn scope_cgroup(sys: &Path, id: &str) -> std::path::PathBuf {
    sys.join("fs/cgroup/aegis.slice")
        .join(scope::SLICE)
        .join(scope::name(id))
}

/// Whether `path` is a mount point in this mount namespace.
pub(crate) fn mounted(mountinfo: &str, path: &Path) -> Result<bool, String> {
    let p = path.to_string_lossy();
    Ok(mounts::parse(mountinfo)?.iter().any(|m| m.mount_point == p))
}

/// The loop devices whose backing file is `img`.
pub(crate) fn loops(sys: &Path, img: &Path) -> Vec<String> {
    let img = img.to_string_lossy();
    let deleted = format!("{img} (deleted)");
    let Ok(rd) = std::fs::read_dir(sys.join("block")) else {
        return Vec::new();
    };
    rd.filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let b = std::fs::read_to_string(e.path().join("loop/backing_file")).ok()?;
            let b = b.trim_end_matches('\n');
            (name.starts_with("loop") && (b == img || b == deleted)).then(|| format!("/dev/{name}"))
        })
        .collect()
}

fn wait_empty(cg: &Path) -> bool {
    let t0 = Instant::now();
    while populated(cg) {
        if t0.elapsed() > Duration::from_secs(5) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const ID: &str = "AEG-20261203-101500-0123456789abcdef";

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("aegis-box-td-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Every path under `d` with its contents (directories empty).
    fn snapshot(d: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut stack = vec![d.to_path_buf()];
        while let Some(p) = stack.pop() {
            for e in std::fs::read_dir(&p).unwrap() {
                let e = e.unwrap().path();
                let k = e.strip_prefix(d).unwrap().to_string_lossy().into_owned();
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

    fn a_box(d: &Path) -> std::path::PathBuf {
        let b = d.join("box");
        std::fs::create_dir_all(b.join("criu")).unwrap();
        std::fs::create_dir_all(b.join("upper")).unwrap();
        for f in [
            "job.json",
            "result.json",
            "upper.img",
            "mounts.json",
            "seeded.json",
        ] {
            std::fs::write(b.join(f), f).unwrap();
        }
        std::fs::write(b.join("criu/pages-1.img"), "x").unwrap();
        b
    }

    #[test]
    fn teardown_keeps_the_image_and_the_records() {
        let d = tmp("keep");
        let b = a_box(&d);
        let sys = d.join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        assert_eq!(run_in(&b, ID, false, &sys), Vec::<String>::new());
        let left: Vec<String> = snapshot(&b).into_keys().collect();
        assert_eq!(
            left,
            [
                "job.json",
                "mounts.json",
                "result.json",
                "seeded.json",
                "upper.img",
                "upper/"
            ]
        );
        // keep_images keeps the dump.
        let b = a_box(&tmp("keep2"));
        assert!(run_in(&b, ID, true, &sys).is_empty());
        assert!(b.join("criu/pages-1.img").exists());
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_dir_all(tmp("keep2")).unwrap();
    }

    #[test]
    fn teardown_twice_is_quiet() {
        let d = tmp("twice");
        let b = a_box(&d);
        let sys = d.join("sys");
        // A scope that has emptied: nothing to kill.
        let cg = scope_cgroup(&sys, ID);
        std::fs::create_dir_all(&cg).unwrap();
        std::fs::write(cg.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        assert!(run_in(&b, ID, false, &sys).is_empty());
        let before = snapshot(&d);
        assert!(run_in(&b, ID, false, &sys).is_empty());
        assert_eq!(snapshot(&d), before);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_loop_device_is_found_by_its_backing_file() {
        let d = tmp("loop");
        let img = d.join("box/upper.img");
        for (n, f) in [
            ("loop0", "/elsewhere.img"),
            ("loop3", &*img.to_string_lossy()),
            ("loop5", &format!("{} (deleted)", img.display())),
        ] {
            std::fs::create_dir_all(d.join("sys/block").join(n).join("loop")).unwrap();
            std::fs::write(
                d.join("sys/block").join(n).join("loop/backing_file"),
                format!("{f}\n"),
            )
            .unwrap();
        }
        let mut l = loops(&d.join("sys"), &img);
        l.sort();
        assert_eq!(l, ["/dev/loop3", "/dev/loop5"]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn veth_names_fit_ifnamsiz() {
        assert_eq!(veth(ID), "aeb456789abcdef");
        assert!(veth(ID).len() <= 15);
    }
}
