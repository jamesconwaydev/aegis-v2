// SPDX-License-Identifier: MIT OR Apache-2.0
//! The box's writable storage (design §4.5): a sparse XFS image in the
//! incident directory, loop-mounted at `box/upper`. A full image gives
//! the tree `ENOSPC`, which is what a full disk looks like.

use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use crate::run_prog;

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// How `box/upper` is mounted. The box's overlays sit on top and set
/// their own flags; nothing on the image itself is ever run or opened as
/// a device from the host.
pub const MOUNT_OPTS: &str = "loop,nosuid,nodev,noexec";

/// Makes `upper.img` of `mb` MiB in `dir` and mounts it at `dir/upper`.
pub fn create(dir: &Path, mb: u32) -> Result<(), String> {
    let img = dir.join("upper.img");
    allocate(&img, mb)?;
    let img = img.to_string_lossy().into_owned();
    run_prog("mkfs.xfs", &["-q".into(), img.clone()])?;
    let upper = dir.join("upper");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&upper)
        .map_err(|e| format!("upper/: {e}"))?;
    let upper = upper.to_string_lossy().into_owned();
    run_prog("mount", &["-o".into(), MOUNT_OPTS.into(), img, upper])?;
    Ok(())
}

/// A new file of `mb` MiB at `p`, every block allocated now: a full
/// host disk fails the build, never a write in the box later.
pub fn allocate(p: &Path, mb: u32) -> Result<(), String> {
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    let len = libc::off_t::try_from(u64::from(mb) * MIB).map_err(|e| e.to_string())?;
    // SAFETY: fallocate on a descriptor we own.
    if unsafe { libc::fallocate(f.as_raw_fd(), 0, 0, len) } != 0 {
        return Err(format!(
            "{}: {}",
            p.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Whether `avail` bytes hold the dump (about `rss`), the image at its
/// cap, and a GiB to spare.
pub fn room(avail: u64, rss: u64, cap_mb: u32) -> bool {
    rss.checked_add(u64::from(cap_mb) * MIB)
        .and_then(|n| n.checked_add(GIB))
        .is_some_and(|need| avail >= need)
}

/// Whether the filesystem holding `dir` has `room` now.
pub fn free_space_ok(dir: &Path, rss: u64, cap_mb: u32) -> bool {
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: a NUL-terminated path; statvfs fills st, which we own.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return false;
    }
    room(st.f_bavail.saturating_mul(st.f_frsize), rss, cap_mb)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_image_mount_is_nosuid_nodev_noexec() {
        let mut o: Vec<&str> = MOUNT_OPTS.split(',').collect();
        o.sort_unstable();
        assert_eq!(o, ["loop", "nodev", "noexec", "nosuid"]);
    }

    #[test]
    fn the_image_is_allocated_not_sparse() {
        use std::os::unix::fs::MetadataExt;
        let p = std::env::temp_dir().join(format!("aegis-box-img-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        allocate(&p, 2).unwrap();
        let m = std::fs::metadata(&p).unwrap();
        assert_eq!(m.len(), 2 * MIB);
        assert!(m.blocks() * 512 >= 2 * MIB, "{} blocks", m.blocks());
        // Never over a file that is there.
        assert!(allocate(&p, 2).is_err());
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn no_room_for_rss_cap_and_one_gib_refuses() {
        let rss = 300 * MIB;
        let need = rss + 512 * MIB + GIB;
        assert!(room(need, rss, 512));
        assert!(room(need + 1, rss, 512));
        assert!(!room(need - 1, rss, 512));
        assert!(!room(0, 0, 300));
        assert!(!room(u64::MAX - 1, u64::MAX, 512));
    }
}
