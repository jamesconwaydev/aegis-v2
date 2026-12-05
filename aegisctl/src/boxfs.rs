// SPDX-License-Identifier: MIT OR Apache-2.0
//! A box's upper layer, read for `incidents diff` and `show` (design
//! §4.9). A hostile tree wrote it, so it is walked the way the spool is:
//! every open is relative to a directory descriptor and never follows a
//! link, no path is built from a name in it, `u/<n>` counts only as far
//! as `mounts.json` names it, and the walk and each comparison are
//! capped. An image that isn't mounted is mounted read-only in a private
//! mount namespace, and never attached to any directory.

use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use aegis_proto::boxed::{read_capped, Mounts, Seeded};
use serde::{Serialize, Serializer};

/// Most entries a walk visits; past it the walk stops and says so.
pub const MAX_ENTRIES: usize = 100_000;
/// Largest file compared byte for byte; a bigger one counts as modified.
pub const MAX_COMPARE: u64 = 64 << 20;
/// Deepest directory a walk enters; deeper counts as a cut. Bounds the
/// stack and the descriptors held open, two a level.
pub const MAX_DEPTH: usize = 128;
/// Longest path a change keeps; a longer one is cut.
pub const MAX_PATH: usize = 4096;
/// Most path bytes, tree and host paths together, a walk keeps.
pub const MAX_PATH_BYTES: usize = 64 << 20;
/// Most bytes a walk compares in all; past it a file the same size as
/// the host's counts as modified unread.
pub const COMPARE_BUDGET: u64 = 4 << 30;
/// What XFS answers when its log needs replaying on a read-only device.
/// Only that error is retried with `norecovery`.
pub const DIRTY_LOG_ERRNO: i32 = libc::EROFS;
/// aegisd's config, which says where incidents live.
pub const CONFIG: &str = "/etc/aegis-v2/config.toml";
const DEFAULT_DIR: &str = "/var/lib/aegis-v2/incidents";
/// Where the box scopes' cgroups are.
const SLICE_CGROUP: &str = "/sys/fs/cgroup/aegis.slice/aegis-quarantine.slice";

pub(crate) const DIR_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOATIME;
pub(crate) const FILE_FLAGS: libc::c_int = libc::O_RDONLY
    | libc::O_NOFOLLOW
    | libc::O_NONBLOCK
    | libc::O_NOCTTY
    | libc::O_CLOEXEC
    | libc::O_NOATIME;

/// The directory of incident `id`: `[incidents] dir` from `config`, or
/// aegisd's default when there's no config.
pub fn incident_dir(config: &Path, id: &str) -> Result<PathBuf, String> {
    if !aegis_proto::is_incident_id(id) {
        return Err(format!(
            "{id} is not an incident id (AEG-YYYYMMDD-HHMMSS- and 16 hex digits)"
        ));
    }
    let src = match std::fs::read_to_string(config) {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", config.display())),
    };
    let dir = crate::config_value(&src, "incidents", "dir").unwrap_or_else(|| DEFAULT_DIR.into());
    let dir = PathBuf::from(dir);
    if !dir.is_absolute() {
        return Err(format!(
            "{}: [incidents] dir isn't an absolute path",
            config.display()
        ));
    }
    Ok(dir.join(id))
}

/// Whether incident `id`'s box has processes: its `-b` scope's cgroup
/// says `populated 1`. A kernel fact, so it holds with aegisd stopped.
pub fn box_alive(id: &str) -> bool {
    state_in(Path::new(SLICE_CGROUP), id) != "ended"
}

/// `running`, `frozen` or `ended`, from the `-b` scope's
/// `cgroup.events` under `slice`.
pub fn state_in(slice: &Path, id: &str) -> &'static str {
    if !aegis_proto::is_incident_id(id) {
        return "ended";
    }
    let ev = slice
        .join(format!("aegis-incident-{id}-b.scope"))
        .join("cgroup.events");
    let ev = std::fs::read_to_string(ev).unwrap_or_default();
    match (
        ev.lines().any(|l| l == "populated 1"),
        ev.lines().any(|l| l == "frozen 1"),
    ) {
        (false, _) => "ended",
        (true, true) => "frozen",
        (true, false) => "running",
    }
}

pub(crate) fn last_err() -> std::io::Error {
    std::io::Error::last_os_error()
}

fn cpath(p: &Path) -> Result<CString, String> {
    CString::new(p.as_os_str().as_bytes())
        .map_err(|_| format!("{}: a NUL in the path", p.display()))
}

/// `name` in `dir`, opened with `flags`.
pub(crate) fn openat(dir: BorrowedFd, name: &CStr, flags: libc::c_int) -> std::io::Result<OwnedFd> {
    // SAFETY: a valid directory fd and a NUL-terminated name.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(last_err());
    }
    // SAFETY: fd was just returned to us and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A directory named by a path the caller trusts (the config's, `/`),
/// itself not a link.
pub(crate) fn open_path_dir(p: &Path) -> Result<OwnedFd, String> {
    let c = cpath(p)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: a NUL-terminated path.
    let fd = unsafe { libc::open(c.as_ptr(), flags) };
    if fd < 0 {
        return Err(format!("{}: {}", p.display(), last_err()));
    }
    // SAFETY: fd was just returned to us and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn fstat(fd: BorrowedFd) -> std::io::Result<libc::stat> {
    // SAFETY: st is plain old data, filled by fstat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid fd and an out-pointer we own.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(last_err());
    }
    Ok(st)
}

/// `name` in `dir`, not followed, not automounted.
pub(crate) fn lstatat(dir: BorrowedFd, name: &CStr) -> std::io::Result<libc::stat> {
    // SAFETY: st is plain old data, filled by fstatat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let flags = libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT;
    // SAFETY: a valid fd, a NUL-terminated name, an out-pointer we own.
    if unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut st, flags) } != 0 {
        return Err(last_err());
    }
    Ok(st)
}

/// The value of xattr `key` on `fd` if it has one: up to 64 bytes of
/// it, or nothing for a longer value, which is there all the same.
fn xattr(fd: BorrowedFd, key: &CStr) -> Option<Vec<u8>> {
    // SAFETY: a valid fd and a NUL-terminated name; size 0 asks the length.
    let len = unsafe { libc::fgetxattr(fd.as_raw_fd(), key.as_ptr(), std::ptr::null_mut(), 0) };
    if len < 0 {
        return None;
    }
    let mut buf = [0u8; 64];
    if len as usize > buf.len() {
        return Some(Vec::new());
    }
    // SAFETY: a valid fd, a NUL-terminated name, a buffer of buf.len().
    let n = unsafe {
        libc::fgetxattr(
            fd.as_raw_fd(),
            key.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    // ERANGE: it grew past the buffer since; still there.
    match n {
        n if n >= 0 => Some(buf[..n as usize].to_vec()),
        _ if last_err().raw_os_error() == Some(libc::ERANGE) => Some(Vec::new()),
        _ => None,
    }
}

/// Where a symlink points, read without following it. The kernel may
/// update the link's atime (relatime), the one write a diff of a live
/// box can cause; the image of a dead box is mounted read-only.
pub(crate) fn readlink(dir: BorrowedFd, name: &CStr) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 4097];
    // SAFETY: a valid fd, a NUL-terminated name, a buffer of buf.len().
    let n = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    (n >= 0 && (n as usize) < buf.len()).then(|| {
        buf.truncate(n as usize);
        buf
    })
}

/// The names in `dir`, sorted, at most `max` of them.
pub(crate) fn names(dir: BorrowedFd, max: usize) -> std::io::Result<Vec<Vec<u8>>> {
    // A fresh open, so the listing has its own offset.
    let fd = openat(dir, c".", DIR_FLAGS)?.into_raw_fd();
    // SAFETY: fd is ours; fdopendir takes it over on success.
    let d = unsafe { libc::fdopendir(fd) };
    if d.is_null() {
        let e = last_err();
        // SAFETY: fdopendir failed, so fd is still ours to close.
        unsafe { libc::close(fd) };
        return Err(e);
    }
    let mut v = Vec::new();
    let mut err = None;
    while v.len() < max {
        // SAFETY: errno is this thread's.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: d is an open DIR stream.
        let e = unsafe { libc::readdir(d) };
        if e.is_null() {
            let os = last_err();
            if os.raw_os_error() != Some(0) {
                err = Some(os);
            }
            break;
        }
        // SAFETY: d_name is NUL-terminated, valid until the next readdir.
        let n = unsafe { CStr::from_ptr((*e).d_name.as_ptr()) }.to_bytes();
        if n != b"." && n != b".." {
            v.push(n.to_vec());
        }
    }
    // SAFETY: d is open and closed once.
    unsafe { libc::closedir(d) };
    if let Some(e) = err {
        return Err(e);
    }
    v.sort();
    Ok(v)
}

/// The box's image, open at its root (the directory holding `u/`).
pub struct Upper {
    pub(crate) root: OwnedFd,
    /// Mounted without replaying a log left dirty (the image wasn't
    /// unmounted cleanly): the newest changes may be missing.
    pub stale: bool,
    // The loop device and the detached mount, held for as long as the
    // walk needs them; both go when aegisctl exits.
    _keep: Vec<OwnedFd>,
}

impl Upper {
    /// A directory already laid out as the image is, for tests and the
    /// fuzz target.
    pub fn at(dir: &Path) -> Result<Upper, String> {
        Ok(Upper {
            root: open_path_dir(dir)?,
            stale: false,
            _keep: Vec::new(),
        })
    }

    /// Bytes in use on the image's filesystem, and its size.
    pub fn usage(&self) -> Option<(u64, u64)> {
        // SAFETY: plain old data, filled by fstatvfs.
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: a valid fd and an out-pointer we own.
        if unsafe { libc::fstatvfs(self.root.as_raw_fd(), &mut s) } != 0 {
            return None;
        }
        let f = s.f_frsize;
        Some((s.f_blocks.saturating_sub(s.f_bfree) * f, s.f_blocks * f))
    }
}

/// The upper layer of the box in `box_dir`: `box/upper` if the image is
/// mounted there (the box is up), otherwise `upper.img` mounted
/// read-only, `nosuid,nodev,noexec`, in a private mount namespace of
/// this process. Leaves this process in that namespace.
pub fn open(box_dir: &Path) -> Result<Upper, String> {
    open_at(open_path_dir(box_dir)?.as_fd(), true)
}

/// Why `upper.img` with this `st` isn't to be mounted, if it isn't.
fn check_image(st: &libc::stat) -> Result<(), String> {
    if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_uid != 0 {
        return Err("box/upper.img isn't a regular file owned by root".into());
    }
    if st.st_mode & 0o022 != 0 {
        return Err("box/upper.img is group- or other-writable".into());
    }
    Ok(())
}

/// `box/upper` in the box directory `b`, if the image is mounted there:
/// it is on another device than `box/`.
pub fn mounted_upper(b: BorrowedFd) -> Result<Option<OwnedFd>, String> {
    let bdev = fstat(b).map_err(|e| format!("box/: {e}"))?.st_dev;
    match openat(b, c"upper", DIR_FLAGS) {
        Ok(u) => {
            let dev = fstat(u.as_fd())
                .map_err(|e| format!("box/upper: {e}"))?
                .st_dev;
            Ok((dev != bdev).then_some(u))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("box/upper: {e}")),
    }
}

/// Whether a failed first mount is the dirty log, and only that, so the
/// image may be read with `norecovery`.
fn dirty_log(errno: i32) -> bool {
    errno == DIRTY_LOG_ERRNO
}

/// `open`, for the box directory open at `b`.
fn open_at(b: BorrowedFd, live: bool) -> Result<Upper, String> {
    if let Some(u) = mounted_upper(b)? {
        if !live {
            return Err(STILL_MOUNTED.into());
        }
        return Ok(Upper {
            root: u,
            stale: false,
            _keep: Vec::new(),
        });
    }
    let img = openat(b, c"upper.img", FILE_FLAGS & !libc::O_NOATIME)
        .map_err(|e| format!("box/upper.img: {e}"))?;
    check_image(&fstat(img.as_fd()).map_err(|e| format!("box/upper.img: {e}"))?)?;
    private_ns()?;
    let (lo, dev) = loop_attach(img.as_fd())?;
    // On a read-only device XFS refuses a dirty log rather than replay it.
    let (m, stale) = match mount_ro(&dev, false) {
        Ok(m) => (m, false),
        Err((_, e)) if dirty_log(e) => (mount_ro(&dev, true).map_err(|e| e.0)?, true),
        Err((m, _)) => return Err(m),
    };
    let root = openat(m.as_fd(), c".", DIR_FLAGS).map_err(|e| format!("the image: {e}"))?;
    Ok(Upper {
        root,
        stale,
        _keep: vec![m, lo],
    })
}

/// This process in a mount namespace of its own whose mounts propagate
/// nowhere.
fn private_ns() -> Result<(), String> {
    // SAFETY: no pointers.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(format!("unshare(CLONE_NEWNS): {}", last_err()));
    }
    let flags = libc::MS_REC | libc::MS_PRIVATE;
    // SAFETY: a NUL-terminated target; the other pointers may be null.
    let r = unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null(),
        )
    };
    if r != 0 {
        return Err(format!("making mounts private: {}", last_err()));
    }
    Ok(())
}

const LOOP_CTL_GET_FREE: libc::c_ulong = 0x4C82;
const LOOP_CONFIGURE: libc::c_ulong = 0x4C0A;
const LO_FLAGS_READ_ONLY: u32 = 1;
const LO_FLAGS_AUTOCLEAR: u32 = 4;

/// `struct loop_info64`.
#[repr(C)]
struct LoopInfo64 {
    device: u64,
    inode: u64,
    rdevice: u64,
    offset: u64,
    sizelimit: u64,
    number: u32,
    encrypt_type: u32,
    encrypt_key_size: u32,
    flags: u32,
    file_name: [u8; 64],
    crypt_name: [u8; 64],
    encrypt_key: [u8; 32],
    init: [u64; 2],
}

/// `struct loop_config`.
#[repr(C)]
struct LoopConfig {
    fd: u32,
    block_size: u32,
    info: LoopInfo64,
    reserved: [u64; 8],
}

/// A free loop device over `img`, read-only, gone with its last user.
fn loop_attach(img: BorrowedFd) -> Result<(OwnedFd, CString), String> {
    let ctl = open_dev(c"/dev/loop-control", libc::O_RDWR | libc::O_CLOEXEC)
        .map_err(|e| format!("/dev/loop-control: {e}"))?;
    for _ in 0..8 {
        // SAFETY: an ioctl with no argument on a descriptor we own.
        let n = unsafe { libc::ioctl(ctl.as_raw_fd(), LOOP_CTL_GET_FREE as _) };
        if n < 0 {
            return Err(format!("no free loop device: {}", last_err()));
        }
        let dev = CString::new(format!("/dev/loop{n}")).expect("no NUL");
        let lo = open_dev(&dev, libc::O_RDONLY | libc::O_CLOEXEC)
            .map_err(|e| format!("{}: {e}", dev.to_string_lossy()))?;
        // SAFETY: plain old data; zero is every field's "unset".
        let mut cfg: LoopConfig = unsafe { std::mem::zeroed() };
        cfg.fd = img.as_raw_fd() as u32;
        cfg.info.flags = LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR;
        // SAFETY: LOOP_CONFIGURE reads a loop_config we own.
        if unsafe { libc::ioctl(lo.as_raw_fd(), LOOP_CONFIGURE as _, &cfg) } == 0 {
            return Ok((lo, dev));
        }
        // Someone took it between the two calls: ask again.
        if last_err().raw_os_error() != Some(libc::EBUSY) {
            return Err(format!("{}: {}", dev.to_string_lossy(), last_err()));
        }
    }
    Err("no free loop device after 8 tries".into())
}

/// A device node by a path that names no file of the box.
fn open_dev(p: &CStr, flags: libc::c_int) -> std::io::Result<OwnedFd> {
    // SAFETY: a NUL-terminated path.
    let fd = unsafe { libc::open(p.as_ptr(), flags) };
    if fd < 0 {
        return Err(last_err());
    }
    // SAFETY: fd was just returned to us and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

const FSOPEN_CLOEXEC: libc::c_uint = 1;
const FSCONFIG_SET_FLAG: libc::c_uint = 0;
const FSCONFIG_SET_STRING: libc::c_uint = 1;
const FSCONFIG_CMD_CREATE: libc::c_uint = 6;
const FSMOUNT_CLOEXEC: libc::c_uint = 1;
const MOUNT_ATTR_RDONLY: libc::c_uint = 0x1;
const MOUNT_ATTR_NOSUID: libc::c_uint = 0x2;
const MOUNT_ATTR_NODEV: libc::c_uint = 0x4;
const MOUNT_ATTR_NOEXEC: libc::c_uint = 0x8;

/// The XFS on `dev` as a detached mount, read-only to the superblock
/// and `nosuid,nodev,noexec`; with `norecovery`, a dirty log is read as
/// it is instead of refused.
fn mount_ro(dev: &CStr, norecovery: bool) -> Result<OwnedFd, (String, i32)> {
    let sys = |r: libc::c_long, what: &str| {
        if r < 0 {
            let e = last_err();
            Err((
                format!("mounting the image ({what}): {e}"),
                e.raw_os_error().unwrap_or(0),
            ))
        } else {
            Ok(r)
        }
    };
    // SAFETY: a NUL-terminated name.
    let fs = sys(
        unsafe { libc::syscall(libc::SYS_fsopen, c"xfs".as_ptr(), FSOPEN_CLOEXEC) },
        "fsopen",
    )?;
    // SAFETY: fs was just returned to us and nothing else owns it.
    let fs = unsafe { OwnedFd::from_raw_fd(fs as i32) };
    // ro: nothing written. nouuid: a copy still mounted elsewhere (a
    // box's own namespace) doesn't refuse this one.
    let mut flags = vec![c"ro", c"nouuid"];
    if norecovery {
        flags.push(c"norecovery");
    }
    for flag in flags {
        // SAFETY: a valid fd, NUL-terminated key, no value.
        let r = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                fs.as_raw_fd(),
                FSCONFIG_SET_FLAG,
                flag.as_ptr(),
                std::ptr::null::<libc::c_char>(),
                0,
            )
        };
        sys(r, &flag.to_string_lossy())?;
    }
    // SAFETY: a valid fd, NUL-terminated key and value.
    let r = unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            fs.as_raw_fd(),
            FSCONFIG_SET_STRING,
            c"source".as_ptr(),
            dev.as_ptr(),
            0,
        )
    };
    sys(r, "source")?;
    // SAFETY: a valid fd, no key or value.
    let r = unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            fs.as_raw_fd(),
            FSCONFIG_CMD_CREATE,
            std::ptr::null::<libc::c_char>(),
            std::ptr::null::<libc::c_char>(),
            0,
        )
    };
    sys(r, "create")?;
    let attrs = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC;
    // SAFETY: a valid fd.
    let m = sys(
        unsafe { libc::syscall(libc::SYS_fsmount, fs.as_raw_fd(), FSMOUNT_CLOEXEC, attrs) },
        "fsmount",
    )?;
    // SAFETY: m was just returned to us and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(m as i32) })
}

/// What `diff` and `show` read from `box_dir`: the upper layer,
/// `mounts.json`, and `seeded.json` if the box was seeded.
pub fn load(box_dir: &Path) -> Result<(Upper, Mounts, Seeded), String> {
    load_at(open_box(box_dir)?.as_fd())
}

/// `box_dir`, opened once for everything read from it.
pub fn open_box(box_dir: &Path) -> Result<OwnedFd, String> {
    match open_path_dir(box_dir) {
        Ok(b) => Ok(b),
        Err(_) if !box_dir.exists() => Err("has no box".into()),
        Err(e) => Err(e),
    }
}

/// `load_at` for merge and discard, which must never read a box whose
/// image is still mounted at `box/upper`: decided once, here, and
/// refused.
pub fn load_dead(b: BorrowedFd) -> Result<(Upper, Mounts, Seeded), String> {
    if mounted_upper(b)?.is_some() {
        return Err(STILL_MOUNTED.into());
    }
    load_with(b, false)
}

/// What `load_dead` says of a box whose image is still mounted.
pub const STILL_MOUNTED: &str = "box/upper is still mounted";

/// `load`, for the box directory open at `b`.
pub fn load_at(b: BorrowedFd) -> Result<(Upper, Mounts, Seeded), String> {
    load_with(b, true)
}

/// `load_at`, reading a mounted `box/upper` only if `live` allows it.
fn load_with(b: BorrowedFd, live: bool) -> Result<(Upper, Mounts, Seeded), String> {
    match lstatat(b, c"upper.img") {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Err("has no box".into()),
        Err(e) => return Err(format!("box/upper.img: {e}")),
    }
    let mounts: Mounts = read_capped(b, "mounts.json")?;
    let seeded: Seeded = match lstatat(b, c"seeded.json") {
        Err(e) if e.kind() == ErrorKind::NotFound => Seeded::default(),
        _ => read_capped(b, "seeded.json")?,
    };
    Ok((open_at(b, live)?, mounts, seeded))
}

/// How an upper entry differs from the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Nothing on the host there.
    Added,
    /// Other bytes, a bigger file than is compared, or another link target.
    Modified,
    /// A whiteout: the host path is hidden in the box.
    Deleted,
    /// An opaque directory, or another type of file than the host's.
    Replaced,
    /// The same bytes; owner, mode, times or xattrs differ.
    Meta,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FileType {
    File,
    Dir,
    Symlink,
    Char,
    Block,
    Fifo,
    Socket,
    /// A whiteout over nothing the host has now.
    Unknown,
}

pub(crate) fn file_type(mode: libc::mode_t) -> FileType {
    match mode & libc::S_IFMT {
        libc::S_IFREG => FileType::File,
        libc::S_IFDIR => FileType::Dir,
        libc::S_IFLNK => FileType::Symlink,
        libc::S_IFCHR => FileType::Char,
        libc::S_IFBLK => FileType::Block,
        libc::S_IFIFO => FileType::Fifo,
        libc::S_IFSOCK => FileType::Socket,
        _ => FileType::Unknown,
    }
}

/// One changed path. Paths are bytes, as the tree wrote them; JSON
/// carries one as a string when it is UTF-8, else as its bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Change {
    pub kind: Kind,
    /// The path as the tree saw it.
    #[serde(serialize_with = "path_json")]
    pub tree_path: Vec<u8>,
    /// The host path it maps to; none for a filesystem only the box had.
    #[serde(serialize_with = "opt_path_json")]
    pub host_path: Option<Vec<u8>>,
    /// The box's entry; for a deletion, what the host has there.
    pub file_type: FileType,
    pub size: u64,
    /// A character or block device node.
    pub device: bool,
    /// A setuid or setgid regular file.
    pub setid: bool,
    /// A regular file with file capabilities.
    pub fcaps: bool,
    /// Where it is in the image, from its root: `u/<n>/` and the path
    /// within that upper. Built from names read there, so only ever
    /// opened one component at a time.
    #[serde(skip)]
    pub src: Vec<u8>,
    /// The box's entry as merge would copy it, for the plan's lines.
    #[serde(skip)]
    pub meta: Meta,
}

/// What a box's entry would bring to the host: owner, mode, whether it
/// carries a POSIX ACL, its size and, for a link, its target.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Meta {
    pub uid: u32,
    pub gid: u32,
    /// The permission bits, setuid, setgid and sticky included.
    pub mode: u32,
    pub size: u64,
    pub acl: bool,
    pub target: Option<Vec<u8>>,
}

/// Whether `fd` carries a POSIX ACL, access or default.
fn has_acl(fd: BorrowedFd) -> bool {
    xattr(fd, c"system.posix_acl_access").is_some()
        || xattr(fd, c"system.posix_acl_default").is_some()
}

/// Something about the walk worth saying that isn't a change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "note", rename_all = "snake_case")]
pub enum Note {
    /// `mounts.json` names `u/<n>` more than once; it was walked once.
    DuplicateUpper { n: u32 },
    /// `u/<name>` that `mounts.json` doesn't name; not walked.
    StrayUpper {
        #[serde(serialize_with = "path_json")]
        name: Vec<u8>,
    },
    /// A host directory that couldn't be opened, for a reason other than
    /// its not being there: nothing below it is listed, as nothing can
    /// be told apart from the host's.
    HostUnreadable {
        #[serde(serialize_with = "path_json")]
        host_path: Vec<u8>,
        error: String,
    },
}

/// Why a walk stopped early.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Cut {
    /// `MAX_ENTRIES` visited.
    Entries,
    /// A directory `MAX_DEPTH` deep.
    Depth,
    /// A path over `MAX_PATH` bytes.
    PathLength,
    /// `MAX_PATH_BYTES` of paths kept.
    PathBytes,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Walk {
    pub changes: Vec<Change>,
    /// Stopped early: there is more.
    pub cut: bool,
    /// Why, each reason once.
    pub cut_why: Vec<Cut>,
    /// Entries that couldn't be read, so aren't listed.
    pub unread: u64,
    /// The image's log wasn't replayed: the newest changes may be missing.
    pub stale: bool,
    /// Past `COMPARE_BUDGET`, files the same size as the host's were
    /// counted as modified without being read.
    pub compare_capped: bool,
    pub notes: Vec<Note>,
    /// Host paths of entries left out as seeded: the box has them, so
    /// merge never deletes them as missing from it.
    #[serde(skip)]
    pub hidden: BTreeSet<Vec<u8>>,
}

impl Walk {
    fn cut(&mut self, why: Cut) {
        self.cut = true;
        if !self.cut_why.contains(&why) {
            self.cut_why.push(why);
        }
    }
}

fn path_json<S: Serializer>(p: &[u8], s: S) -> Result<S::Ok, S::Error> {
    match std::str::from_utf8(p) {
        Ok(t) => s.serialize_str(t),
        Err(_) => p.serialize(s),
    }
}

fn opt_path_json<S: Serializer>(p: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
    match p {
        Some(p) => path_json(p, s),
        None => s.serialize_none(),
    }
}

pub(crate) fn join(base: &[u8], name: &[u8]) -> Vec<u8> {
    let mut p = base.to_vec();
    if !p.ends_with(b"/") {
        p.push(b'/');
    }
    p.extend_from_slice(name);
    p
}

/// The host directory `name` in `dir`, never through a link. None if
/// there's nothing there; an error for anything else, a link included.
fn open_host(dir: BorrowedFd, name: &CStr) -> std::io::Result<Option<OwnedFd>> {
    match openat(dir, name, DIR_FLAGS & !libc::O_NOATIME) {
        Ok(d) => Ok(Some(d)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// `host_path` below `root`, one component at a time, never through a
/// link. None if a part of it isn't there.
fn host_dir(root: BorrowedFd, host_path: &str) -> std::io::Result<Option<OwnedFd>> {
    let Some(mut d) = open_host(root, c".")? else {
        return Ok(None);
    };
    for c in host_path.split('/').filter(|c| !c.is_empty()) {
        if c == "." || c == ".." {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        let c = CString::new(c).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        match open_host(d.as_fd(), &c)? {
            Some(n) => d = n,
            None => return Ok(None),
        }
    }
    Ok(Some(d))
}

/// A regular file `name` in `dir`, opened without following a link and
/// without blocking on a FIFO swapped in for it. A device node swapped in
/// between the lstat and this open does nothing when opened: the box's
/// image is mounted nodev (`image::MOUNT_OPTS` in aegis-box while the box
/// lives, `MOUNT_ATTR_NODEV` here after), and its type is checked before
/// a byte is read.
fn open_file(dir: BorrowedFd, name: &CStr) -> Option<File> {
    let fd = openat(dir, name, FILE_FLAGS)
        .or_else(|_| openat(dir, name, FILE_FLAGS & !libc::O_NOATIME))
        .ok()?;
    let st = fstat(fd.as_fd()).ok()?;
    (st.st_mode & libc::S_IFMT == libc::S_IFREG).then(|| File::from(fd))
}

/// Fills `buf` from `r` until it is full or `r` ends.
fn fill(r: &mut impl Read, buf: &mut [u8]) -> Option<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some(n)
}

/// Whether two regular files hold the same bytes, read up to
/// `MAX_COMPARE`. Anything it can't settle is a no.
fn same_bytes(up: BorrowedFd, host: BorrowedFd, name: &CStr) -> bool {
    let (Some(a), Some(b)) = (open_file(up, name), open_file(host, name)) else {
        return false;
    };
    let (mut a, mut b) = (a.take(MAX_COMPARE + 1), b.take(MAX_COMPARE + 1));
    let (mut x, mut y) = (vec![0u8; 64 << 10], vec![0u8; 64 << 10]);
    loop {
        match (fill(&mut a, &mut x), fill(&mut b, &mut y)) {
            (Some(0), Some(0)) => return true,
            (Some(n), Some(m)) if n == m && x[..n] == y[..m] => {}
            _ => return false,
        }
    }
}

/// What a path costs once printed, at most: pretty JSON writes a
/// path that isn't UTF-8 as an array, up to 13 bytes a byte (indent,
/// `255`, comma, newline); a UTF-8 one takes at most 6 (`\u00XX`), which
/// also covers the text's `\xNN`.
fn rendered(p: &[u8]) -> usize {
    p.len()
        * if std::str::from_utf8(p).is_ok() {
            6
        } else {
            13
        }
}

struct Walker {
    out: Walk,
    seen: usize,
    seeded: BTreeSet<Vec<u8>>,
    /// The image's device: a directory on another is a mount, not entered.
    dev: libc::dev_t,
    /// Path bytes kept so far.
    path_bytes: usize,
    /// Names listed and not yet let go, at every level; the most at once.
    held: usize,
    peak_held: usize,
    /// Bytes left to compare; None compares nothing.
    budget: Option<u64>,
}

impl Walker {
    /// Keeps `c`, unless it was seeded or the path budget is spent.
    /// False once the walk has to stop.
    fn push(&mut self, c: Change) -> bool {
        if self.seeded.contains(&c.tree_path) {
            if let Some(h) = c.host_path {
                self.out.hidden.insert(h);
            }
            return true;
        }
        // A link's target is printed too, so it's charged as a path is.
        let n = rendered(&c.tree_path)
            + c.host_path.as_deref().map_or(0, rendered)
            + c.meta.target.as_deref().map_or(0, rendered);
        if self.path_bytes + n > MAX_PATH_BYTES {
            self.out.cut(Cut::PathBytes);
            return false;
        }
        self.path_bytes += n;
        self.out.changes.push(c);
        true
    }

    /// Whether `name`, the same size as the host's, holds its bytes;
    /// within the compare budget, and as modified past it.
    fn same(&mut self, up: BorrowedFd, host: BorrowedFd, name: &CStr, size: u64) -> bool {
        if size > MAX_COMPARE {
            return false;
        }
        match self.budget {
            Some(left) if left >= size => {
                self.budget = Some(left - size);
                same_bytes(up, host, name)
            }
            Some(_) => {
                self.out.compare_capped = true;
                false
            }
            None => false,
        }
    }

    /// Every entry of the upper directory `up`, against the host
    /// directory `host` if there is one. False once the walk has to stop.
    fn dir(
        &mut self,
        up: &OwnedFd,
        host: Option<&OwnedFd>,
        tree: &[u8],
        hp: Option<&[u8]>,
        src: &[u8],
        depth: usize,
    ) -> bool {
        // Entries are counted as they're listed, so the names held at all
        // levels together never pass MAX_ENTRIES.
        let room = MAX_ENTRIES - self.seen;
        let Ok(mut list) = names(up.as_fd(), room + 1) else {
            self.out.unread += 1;
            return true;
        };
        let full = list.len() > room;
        if full {
            list.truncate(room);
            self.out.cut(Cut::Entries);
        }
        self.seen += list.len();
        let n = list.len();
        self.held += n;
        self.peak_held = self.peak_held.max(self.held);
        let go_on = self.entries(list, up, host, tree, hp, src, depth);
        self.held -= n;
        // A full listing only means "list no more": what it did list is
        // counted and bounded, so it is still visited and reported.
        go_on
    }

    /// `dir`'s work on the names it listed.
    #[allow(clippy::too_many_arguments)]
    fn entries(
        &mut self,
        list: Vec<Vec<u8>>,
        up: &OwnedFd,
        host: Option<&OwnedFd>,
        tree: &[u8],
        hp: Option<&[u8]>,
        src: &[u8],
        depth: usize,
    ) -> bool {
        for name in list {
            // readdir names never hold a NUL.
            let Ok(cname) = CString::new(name.clone()) else {
                continue;
            };
            let t = join(tree, &name);
            let h = hp.map(|p| join(p, &name));
            if t.len() > MAX_PATH || h.as_ref().is_some_and(|h| h.len() > MAX_PATH) {
                self.out.cut(Cut::PathLength);
                continue;
            }
            let Ok(st) = lstatat(up.as_fd(), &cname) else {
                self.out.unread += 1;
                continue;
            };
            let hst = match host.map(|h| lstatat(h.as_fd(), &cname)) {
                None => None,
                Some(Ok(s)) => Some(s),
                Some(Err(e)) if e.kind() == ErrorKind::NotFound => None,
                Some(Err(_)) => {
                    self.out.unread += 1;
                    continue;
                }
            };
            let ft = file_type(st.st_mode);
            let whiteout = ft == FileType::Char && st.st_rdev == 0;
            let mut c = Change {
                kind: Kind::Added,
                tree_path: t.clone(),
                host_path: h.clone(),
                file_type: ft,
                size: st.st_size as u64,
                device: matches!(ft, FileType::Char | FileType::Block) && !whiteout,
                setid: ft == FileType::File && st.st_mode & (libc::S_ISUID | libc::S_ISGID) != 0,
                fcaps: false,
                src: join(src, &name),
                meta: Meta {
                    uid: st.st_uid,
                    gid: st.st_gid,
                    mode: st.st_mode & 0o7777,
                    size: st.st_size as u64,
                    acl: false,
                    target: (ft == FileType::Symlink)
                        .then(|| readlink(up.as_fd(), &cname))
                        .flatten(),
                },
            };
            if whiteout {
                c.kind = Kind::Deleted;
                c.file_type = hst.map_or(FileType::Unknown, |h| file_type(h.st_mode));
                c.size = 0;
                if !self.push(c) {
                    return false;
                }
                continue;
            }
            if ft == FileType::Dir {
                let Ok(sub) = openat(up.as_fd(), &cname, DIR_FLAGS) else {
                    self.out.unread += 1;
                    continue;
                };
                let opaque = xattr(sub.as_fd(), c"trusted.overlay.opaque").as_deref() == Some(b"y");
                c.meta.acl = has_acl(sub.as_fd());
                let host_is_dir = hst.map(|h| file_type(h.st_mode) == FileType::Dir);
                let kind = match host_is_dir {
                    // Nothing on the host: new, opaque or not.
                    None => Some(Kind::Added),
                    _ if opaque => Some(Kind::Replaced),
                    Some(false) => Some(Kind::Replaced),
                    Some(true) => {
                        let h = hst.expect("host stat");
                        let differs = st.st_mode & 0o7777 != h.st_mode & 0o7777
                            || st.st_uid != h.st_uid
                            || st.st_gid != h.st_gid;
                        // Copied up only to hold a changed child: no change.
                        differs.then_some(Kind::Meta)
                    }
                };
                let c_src = c.src.clone();
                if let Some(k) = kind {
                    c.kind = k;
                    if !self.push(c) {
                        return false;
                    }
                }
                // What was opened, not what was looked up, decides.
                if fstat(sub.as_fd()).map_or(true, |s| s.st_dev != self.dev) {
                    continue;
                }
                if depth + 1 >= MAX_DEPTH {
                    self.out.cut(Cut::Depth);
                    continue;
                }
                let hsub = match (host, host_is_dir) {
                    (Some(hd), Some(true)) if !opaque => match open_host(hd.as_fd(), &cname) {
                        Ok(d) => d,
                        Err(e) => {
                            self.unreadable_host(h.unwrap_or_default(), &e);
                            continue;
                        }
                    },
                    _ => None,
                };
                if !self.dir(&sub, hsub.as_ref(), &t, h.as_deref(), &c_src, depth + 1) {
                    return false;
                }
                continue;
            }
            c.kind = match (host, hst) {
                (Some(hd), Some(hs)) if file_type(hs.st_mode) == ft => match ft {
                    FileType::File => {
                        let size = st.st_size as u64;
                        if st.st_size == hs.st_size
                            && self.same(up.as_fd(), hd.as_fd(), &cname, size)
                        {
                            Kind::Meta
                        } else {
                            Kind::Modified
                        }
                    }
                    FileType::Symlink => {
                        let a = readlink(up.as_fd(), &cname);
                        if a.is_some() && a == readlink(hd.as_fd(), &cname) {
                            Kind::Meta
                        } else {
                            Kind::Modified
                        }
                    }
                    FileType::Char | FileType::Block if st.st_rdev != hs.st_rdev => Kind::Modified,
                    _ => Kind::Meta,
                },
                (_, Some(_)) => Kind::Replaced,
                (_, None) => Kind::Added,
            };
            if ft == FileType::File {
                if let Some(f) = open_file(up.as_fd(), &cname) {
                    c.fcaps = xattr(f.as_fd(), c"security.capability").is_some();
                    c.meta.acl = has_acl(f.as_fd());
                }
            }
            if !self.push(c) {
                return false;
            }
        }
        true
    }

    /// A host directory that couldn't be opened: one unread, and a note.
    fn unreadable_host(&mut self, host_path: Vec<u8>, e: &std::io::Error) {
        self.out.unread += 1;
        self.out.notes.push(Note::HostUnreadable {
            host_path,
            error: e.to_string(),
        });
    }
}

/// Every change in `upper`, each `u/<n>` that `mounts` names mapped to
/// the tree's path and to its host path below `host_root`, less the
/// paths in `seeded`. Sorted by name within each directory, so the same
/// upper gives the same list.
pub fn walk(upper: &Upper, mounts: &Mounts, seeded: &Seeded, host_root: &Path) -> Walk {
    walk_with(upper, mounts, seeded, host_root, Some(COMPARE_BUDGET))
}

/// `walk` without reading a byte of any file: the same paths, but a file
/// the same size as the host's is never told apart from a modified one.
/// For counting.
pub fn walk_paths(upper: &Upper, mounts: &Mounts, seeded: &Seeded, host_root: &Path) -> Walk {
    walk_with(upper, mounts, seeded, host_root, None)
}

fn walk_with(
    upper: &Upper,
    mounts: &Mounts,
    seeded: &Seeded,
    host_root: &Path,
    budget: Option<u64>,
) -> Walk {
    run(upper, mounts, seeded, host_root, budget).out
}

fn run(
    upper: &Upper,
    mounts: &Mounts,
    seeded: &Seeded,
    host_root: &Path,
    budget: Option<u64>,
) -> Walker {
    let mut w = Walker {
        out: Walk {
            stale: upper.stale,
            ..Walk::default()
        },
        seen: 0,
        seeded: seeded.paths.iter().map(|p| p.as_bytes().to_vec()).collect(),
        dev: fstat(upper.root.as_fd()).map_or(0, |s| s.st_dev),
        path_bytes: 0,
        held: 0,
        peak_held: 0,
        budget,
    };
    let u = match openat(upper.root.as_fd(), c"u", DIR_FLAGS) {
        Ok(u) => u,
        Err(e) if e.kind() == ErrorKind::NotFound => return w,
        Err(_) => {
            w.out.unread += 1;
            return w;
        }
    };
    let mut ups: Vec<_> = mounts.uppers.iter().collect();
    ups.sort_by_key(|m| m.n);
    let named: BTreeSet<Vec<u8>> = ups.iter().map(|m| m.n.to_string().into_bytes()).collect();
    for pair in ups.windows(2) {
        if pair[0].n == pair[1].n && !w.out.notes.contains(&Note::DuplicateUpper { n: pair[0].n }) {
            w.out.notes.push(Note::DuplicateUpper { n: pair[0].n });
        }
    }
    ups.dedup_by_key(|m| m.n);
    match names(u.as_fd(), 4096) {
        Ok(all) => {
            for name in all.into_iter().filter(|n| !named.contains(n)) {
                w.out.notes.push(Note::StrayUpper { name });
            }
        }
        Err(_) => w.out.unread += 1,
    }
    let host = open_path_dir(host_root);
    for m in ups {
        if w.out.cut {
            break;
        }
        let n = CString::new(m.n.to_string()).expect("digits");
        let dir = match openat(u.as_fd(), &n, DIR_FLAGS) {
            Ok(d) => d,
            // An overlay the tree never wrote to.
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => {
                w.out.unread += 1;
                continue;
            }
        };
        let hdir = match (&host, &m.host_path) {
            (_, None) => None,
            (Ok(r), Some(p)) => match host_dir(r.as_fd(), p) {
                Ok(d) => d,
                Err(e) => {
                    w.unreadable_host(p.as_bytes().to_vec(), &e);
                    continue;
                }
            },
            (Err(e), Some(p)) => {
                let e = std::io::Error::other(e.clone());
                w.unreadable_host(p.as_bytes().to_vec(), &e);
                continue;
            }
        };
        let hp = m.host_path.as_ref().map(|p| p.as_bytes());
        let src = format!("u/{}", m.n).into_bytes();
        if !w.dir(&dir, hdir.as_ref(), m.mount_point.as_bytes(), hp, &src, 0) {
            break;
        }
    }
    w
}

/// A path from the upper layer, for a terminal, one way to read it
/// back: `\` as `\\`, bytes that aren't UTF-8 as `\xNN`, then `clean`;
/// and in double quotes, `"` as `\"`, if it holds any space, so no name
/// can pass for the ` -> ` or ` (box only)` that follows a path.
pub fn shown(b: &[u8]) -> String {
    let mut o = String::new();
    for c in b.utf8_chunks() {
        o += &c.valid().replace('\\', "\\\\");
        for x in c.invalid() {
            o += &format!("\\x{x:02x}");
        }
    }
    let o = aegis_proto::clean(&o);
    // U+2800 prints as a blank and isn't whitespace to Unicode.
    if o.chars().any(|c| c.is_whitespace() || c == '\u{2800}') {
        format!("\"{}\"", o.replace('"', "\\\""))
    } else {
        o
    }
}

fn cut_reason(c: Cut) -> String {
    match c {
        Cut::Entries => format!("at {MAX_ENTRIES} entries"),
        Cut::Depth => format!("at {MAX_DEPTH} levels deep"),
        Cut::PathLength => format!("at paths over {MAX_PATH} bytes"),
        Cut::PathBytes => format!("at {} MiB of paths", MAX_PATH_BYTES >> 20),
    }
}

/// What the notes, cuts and caps of `w` say, a line each.
fn trailer(w: &Walk) -> String {
    let mut o = String::new();
    for n in &w.notes {
        o += &match n {
            Note::DuplicateUpper { n } => {
                format!("mounts.json names u/{n} more than once; it was walked once\n")
            }
            Note::StrayUpper { name } => format!(
                "u/{} isn't named in mounts.json and wasn't walked\n",
                shown(name)
            ),
            Note::HostUnreadable { host_path, error } => format!(
                "host directory {} couldn't be opened ({}); nothing below it is listed\n",
                shown(host_path),
                aegis_proto::clean(error)
            ),
        };
    }
    if w.unread > 0 {
        o += &format!("{} entries couldn't be read and aren't listed\n", w.unread);
    }
    if w.stale {
        o += "the image wasn't unmounted cleanly and its log wasn't replayed: the newest changes may be missing\n";
    }
    if w.compare_capped {
        o += &format!(
            "past {} GiB of comparing, files the same size as the host's count as modified unread\n",
            COMPARE_BUDGET >> 30
        );
    }
    if w.cut {
        let why: Vec<String> = w.cut_why.iter().map(|c| cut_reason(*c)).collect();
        o += &format!(
            "stopped {}: there are more changes than these\n",
            why.join(" and ")
        );
    }
    o
}

/// `incidents diff` as text: one line per change, then what the walk
/// has to say. The path is the tree's; the host path follows an arrow
/// when it differs, and a filesystem only the box had is marked so.
pub fn text(w: &Walk) -> String {
    let mut o = if w.changes.is_empty() {
        "No changes.\n".to_string()
    } else {
        let mut rows = vec![["KIND", "TYPE", "FLAGS", "PATH"].map(String::from).to_vec()];
        for c in &w.changes {
            let kind = match c.kind {
                Kind::Added => "added",
                Kind::Modified => "modified",
                Kind::Deleted => "deleted",
                Kind::Replaced => "replaced",
                Kind::Meta => "metadata",
            };
            let flags: Vec<&str> = [(c.device, "device"), (c.setid, "setid"), (c.fcaps, "fcaps")]
                .into_iter()
                .filter_map(|(on, f)| on.then_some(f))
                .collect();
            let t = shown(&c.tree_path);
            let path = match &c.host_path {
                None => format!("{t} (box only)"),
                Some(h) if *h == c.tree_path => t,
                Some(h) => format!("{t} -> {}", shown(h)),
            };
            rows.push(vec![
                kind.into(),
                format!("{:?}", c.file_type).to_lowercase(),
                if flags.is_empty() {
                    "-".into()
                } else {
                    flags.join(",")
                },
                path,
            ]);
        }
        crate::table(&rows)
    };
    o += &trailer(w);
    o
}

/// `incidents diff --json`: exact paths, nothing a terminal acts on.
pub fn json(w: &Walk) -> String {
    let v = serde_json::to_string_pretty(w).unwrap_or_default();
    aegis_proto::clean_json(&v) + "\n"
}

/// What `show` says of a box.
pub struct BoxView {
    /// `running`, `frozen` or `ended`.
    pub state: &'static str,
    /// Bytes used on the image, and its size.
    pub image: Result<(u64, u64), String>,
    /// The changed paths, found without comparing any file's bytes.
    pub changes: Result<Walk, String>,
    /// What `box/merge.log` records; none if there isn't one.
    pub merge_log: Result<Option<crate::merge::LogSummary>, String>,
}

/// `merge.log` in the box directory `b`, if it's there: at most
/// `MAX_LOG + 1` bytes of it, so a reader can tell it was cut.
pub fn merge_log(b: BorrowedFd) -> Result<Option<Vec<u8>>, String> {
    let f = match openat(b, c"merge.log", FILE_FLAGS) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("box/merge.log: {e}")),
    };
    let mut v = Vec::new();
    File::from(f)
        .take(crate::merge::MAX_LOG as u64 + 1)
        .read_to_end(&mut v)
        .map_err(|e| format!("box/merge.log: {e}"))?;
    Ok(Some(v))
}

/// What `merge.log` in the box directory `b` adds up to, if it's there.
fn merge_lines(b: BorrowedFd) -> Result<Option<crate::merge::LogSummary>, String> {
    Ok(merge_log(b)?.map(|v| crate::merge::summarize(&v)))
}

/// The box of incident `id`, as `show` reports it to a caller whose
/// effective uid is `euid`. Only root reads the image.
pub fn view(config: &Path, id: &str, euid: u32) -> BoxView {
    let state = state_in(Path::new(SLICE_CGROUP), id);
    let err = |e: String| BoxView {
        state,
        image: Err(e.clone()),
        changes: Err(e.clone()),
        merge_log: Err(e),
    };
    if euid != 0 {
        let mut v = err("root only".into());
        v.changes = Err(format!(
            "not read: run `sudo aegisctl incidents diff {id}` to see them"
        ));
        return v;
    }
    let dir = match incident_dir(config, id) {
        Ok(d) => d.join("box"),
        Err(e) => return err(e),
    };
    let b = match open_box(&dir) {
        Ok(b) => b,
        Err(e) if e == "has no box" => {
            return BoxView {
                merge_log: Ok(None),
                ..err("no box image".into())
            }
        }
        Err(e) => return err(e),
    };
    let merge_log = merge_lines(b.as_fd());
    match load_at(b.as_fd()) {
        Ok((up, mounts, seeded)) => BoxView {
            state,
            image: up.usage().ok_or_else(|| "unreadable".to_string()),
            changes: Ok(walk_paths(&up, &mounts, &seeded, Path::new("/"))),
            merge_log,
        },
        Err(e) if e == "has no box" => BoxView {
            merge_log,
            ..err("no box image".into())
        },
        Err(e) => BoxView {
            merge_log,
            ..err(e)
        },
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use aegis_proto::boxed::UpperMount;
    use std::ffi::{CString, OsStr};
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{symlink, PermissionsExt};

    /// Whether this process can make device nodes and set trusted.*
    /// and security.* xattrs in `dir`: real root, not root in a user
    /// namespace or a container without CAP_SYS_ADMIN.
    fn privileged(dir: &Path) -> bool {
        let p = dir.join(".probe");
        let c = CString::new(p.as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path; NUL-terminated names and a
        // one-byte value.
        let ok = unsafe {
            libc::mknod(c.as_ptr(), libc::S_IFCHR | 0o600, libc::makedev(1, 3)) == 0
                && libc::lsetxattr(
                    c.as_ptr(),
                    c"trusted.aegis".as_ptr(),
                    c"y".as_ptr().cast(),
                    1,
                    0,
                ) == 0
        };
        let _ = fs::remove_file(&p);
        ok
    }

    /// A box image's root (`u/0`) and a host root, side by side. On
    /// /dev/shm when there is one: tmpfs takes trusted.* xattrs, where
    /// the container's overlay root refuses them.
    struct Fx {
        base: PathBuf,
    }

    impl Fx {
        fn new(name: &str) -> Self {
            let shm = Path::new("/dev/shm");
            let tmp = if shm.is_dir() {
                shm.to_path_buf()
            } else {
                std::env::temp_dir()
            };
            let base = tmp.join(format!("aegisctl-boxfs-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(base.join("img/u/0")).unwrap();
            fs::create_dir_all(base.join("host")).unwrap();
            Fx { base }
        }
        fn up(&self, rel: &str) -> PathBuf {
            self.base.join("img/u/0").join(rel)
        }
        fn host(&self, rel: &str) -> PathBuf {
            self.base.join("host").join(rel)
        }
        fn walk_with(&self, mounts: &Mounts, seeded: &Seeded) -> Walk {
            let u = Upper::at(&self.base.join("img")).unwrap();
            walk(&u, mounts, seeded, &self.base.join("host"))
        }
        fn walk(&self) -> Walk {
            self.walk_with(&mounts(&[(0, "/", Some("/"))]), &Seeded::default())
        }
    }

    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn mounts(m: &[(u32, &str, Option<&str>)]) -> Mounts {
        Mounts {
            uppers: m
                .iter()
                .map(|(n, mp, hp)| UpperMount {
                    n: *n,
                    mount_point: mp.to_string(),
                    dev: "253:0".into(),
                    fs_root: "/".into(),
                    host_path: hp.map(String::from),
                })
                .collect(),
        }
    }

    fn find<'a>(w: &'a Walk, tree: &str) -> &'a Change {
        w.changes
            .iter()
            .find(|c| c.tree_path == tree.as_bytes())
            .unwrap_or_else(|| panic!("{tree} not in {w:?}"))
    }

    fn mknod(p: &Path, kind: libc::mode_t, major: u32, minor: u32) {
        let c = CString::new(p.as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path.
        let r = unsafe { libc::mknod(c.as_ptr(), kind | 0o644, libc::makedev(major, minor)) };
        assert_eq!(
            r,
            0,
            "mknod {}: {}",
            p.display(),
            std::io::Error::last_os_error()
        );
    }

    fn setxattr(p: &Path, k: &str, v: &[u8]) {
        let c = CString::new(p.as_os_str().as_bytes()).unwrap();
        let k = CString::new(k).unwrap();
        // SAFETY: NUL-terminated path and name, a buffer of v.len() bytes.
        let r = unsafe { libc::lsetxattr(c.as_ptr(), k.as_ptr(), v.as_ptr().cast(), v.len(), 0) };
        assert_eq!(
            r,
            0,
            "setxattr {}: {}",
            p.display(),
            std::io::Error::last_os_error()
        );
    }

    #[test]
    fn link_targets_count_against_the_path_budget() {
        let f = Fx::new("long-targets");
        let target = "a".repeat(4095);
        for i in 0..3000 {
            symlink(&target, f.up(&format!("l{i}"))).unwrap();
        }
        let w = f.walk();
        assert!(w.cut_why.contains(&Cut::PathBytes), "{:?}", w.cut_why);
        let kept: usize = w
            .changes
            .iter()
            .map(|c| {
                rendered(&c.tree_path)
                    + c.host_path.as_deref().map_or(0, rendered)
                    + c.meta.target.as_deref().map_or(0, rendered)
            })
            .sum();
        assert!(kept <= MAX_PATH_BYTES, "{kept}");
        assert!(w.changes.len() < 3000);
    }

    #[test]
    fn a_dead_load_refuses_a_mounted_upper() {
        let f = Fx::new("dead-load");
        let b = f.base.join("box");
        fs::create_dir_all(b.join("upper")).unwrap();
        fs::write(b.join("upper.img"), "").unwrap();
        let t = CString::new(b.join("upper").as_os_str().as_bytes()).unwrap();
        // SAFETY: NUL-terminated strings; no data.
        let r = unsafe {
            libc::mount(
                c"tmpfs".as_ptr(),
                t.as_ptr(),
                c"tmpfs".as_ptr(),
                0,
                std::ptr::null(),
            )
        };
        if r != 0 {
            eprintln!("skipped: mounting needs CAP_SYS_ADMIN");
            return;
        }
        let d = open_path_dir(&b).unwrap();
        let e = load_dead(d.as_fd()).err();
        // SAFETY: a NUL-terminated path.
        unsafe { libc::umount2(t.as_ptr(), libc::MNT_DETACH) };
        assert_eq!(e.as_deref(), Some(STILL_MOUNTED));
    }

    #[test]
    fn each_kind_is_told_apart() {
        let f = Fx::new("kinds");
        fs::write(f.up("new"), "n").unwrap();
        fs::write(f.host("changed"), "old").unwrap();
        fs::write(f.up("changed"), "new").unwrap();
        fs::write(f.host("same"), "same").unwrap();
        fs::write(f.up("same"), "same").unwrap();
        fs::set_permissions(f.up("same"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(f.host("same"), fs::Permissions::from_mode(0o644)).unwrap();
        let w = f.walk();
        assert_eq!(find(&w, "/new").kind, Kind::Added);
        assert_eq!(find(&w, "/changed").kind, Kind::Modified);
        assert_eq!(find(&w, "/same").kind, Kind::Meta);
        assert_eq!(find(&w, "/same").file_type, FileType::File);
        if !privileged(&f.base) {
            eprintln!(
                "skipped: whiteout and opaque cases need real root (CAP_MKNOD, CAP_SYS_ADMIN)"
            );
            return;
        }
        fs::write(f.host("gone"), "g").unwrap();
        mknod(&f.up("gone"), libc::S_IFCHR, 0, 0);
        fs::create_dir(f.host("d")).unwrap();
        fs::write(f.host("d/old"), "o").unwrap();
        fs::create_dir(f.up("d")).unwrap();
        setxattr(&f.up("d"), "trusted.overlay.opaque", b"y");
        fs::write(f.up("d/old"), "o").unwrap();
        let w = f.walk();
        let gone = find(&w, "/gone");
        assert_eq!((gone.kind, gone.file_type), (Kind::Deleted, FileType::File));
        assert!(!gone.device, "a whiteout isn't a device");
        assert_eq!(find(&w, "/d").kind, Kind::Replaced);
        // A new directory marked opaque, with nothing on the host: added.
        fs::create_dir(f.up("fresh")).unwrap();
        setxattr(&f.up("fresh"), "trusted.overlay.opaque", b"y");
        assert_eq!(find(&f.walk(), "/fresh").kind, Kind::Added);
        // Below an opaque directory nothing of the host shows through.
        assert_eq!(find(&w, "/d/old").kind, Kind::Added);
    }

    #[test]
    fn metadata_only_is_decided_by_bytes_not_by_mtime() {
        let f = Fx::new("mtime");
        fs::write(f.host("x"), "aaaa").unwrap();
        fs::write(f.up("x"), "bbbb").unwrap();
        let t = fs::metadata(f.host("x")).unwrap().modified().unwrap();
        fs::File::options()
            .write(true)
            .open(f.up("x"))
            .unwrap()
            .set_modified(t)
            .unwrap();
        assert_eq!(find(&f.walk(), "/x").kind, Kind::Modified);
    }

    #[test]
    fn a_file_over_the_compare_cap_is_modified() {
        let f = Fx::new("cap");
        for p in [f.host("big"), f.up("big")] {
            fs::File::create(&p)
                .unwrap()
                .set_len(MAX_COMPARE + 1)
                .unwrap();
        }
        fs::write(f.host("small"), "s").unwrap();
        fs::write(f.up("small"), "s").unwrap();
        let w = f.walk();
        assert_eq!(find(&w, "/big").kind, Kind::Modified);
        assert_eq!(find(&w, "/big").size, MAX_COMPARE + 1);
        assert_eq!(find(&w, "/small").kind, Kind::Meta);
    }

    #[test]
    fn the_walk_never_follows_a_symlink() {
        let f = Fx::new("links");
        let outside = f.base.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), "s").unwrap();
        symlink("/etc/shadow", f.up("shadow")).unwrap();
        symlink(&outside, f.up("out")).unwrap();
        // The host has a directory there; the box's link still isn't walked.
        fs::create_dir(f.host("out")).unwrap();
        fs::write(f.host("out/secret"), "h").unwrap();
        let w = f.walk();
        let s = find(&w, "/shadow");
        assert_eq!((s.kind, s.file_type), (Kind::Added, FileType::Symlink));
        assert_eq!(s.size, "/etc/shadow".len() as u64);
        let o = find(&w, "/out");
        assert_eq!((o.kind, o.file_type), (Kind::Replaced, FileType::Symlink));
        assert!(
            !w.changes.iter().any(|c| c.tree_path.starts_with(b"/out/")),
            "{w:?}"
        );
        assert_eq!(w.changes.len(), 2, "{w:?}");
    }

    #[test]
    fn a_device_node_setuid_setgid_or_file_capability_is_flagged() {
        let f = Fx::new("flags");
        for (n, mode) in [("suid", 0o4755), ("sgid", 0o2755), ("plain", 0o755)] {
            fs::write(f.up(n), "x").unwrap();
            fs::set_permissions(f.up(n), fs::Permissions::from_mode(mode)).unwrap();
        }
        let w = f.walk();
        assert!(find(&w, "/suid").setid && find(&w, "/sgid").setid);
        let p = find(&w, "/plain");
        assert!(!p.setid && !p.device && !p.fcaps);
        if !privileged(&f.base) {
            eprintln!(
                "skipped: device node and file capability cases need real root (CAP_MKNOD, CAP_SYS_ADMIN)"
            );
            return;
        }
        mknod(&f.up("null"), libc::S_IFCHR, 1, 3);
        mknod(&f.up("disk"), libc::S_IFBLK, 8, 0);
        fs::write(f.up("capped"), "x").unwrap();
        // VFS_CAP_REVISION_2, CAP_NET_RAW permitted.
        let mut cap = vec![0, 0, 0, 2];
        cap.extend(1u32.wrapping_shl(13).to_le_bytes());
        cap.extend([0u8; 12]);
        setxattr(&f.up("capped"), "security.capability", &cap);
        let w = f.walk();
        assert!(find(&w, "/null").device && find(&w, "/disk").device);
        assert_eq!(find(&w, "/disk").file_type, FileType::Block);
        assert!(find(&w, "/capped").fcaps);
    }

    #[test]
    fn paths_map_through_mounts_json() {
        let f = Fx::new("map");
        fs::create_dir_all(f.host("tmp/systemd-private-abc/tmp")).unwrap();
        fs::write(f.up("x"), "x").unwrap();
        let m = mounts(&[(0, "/tmp", Some("/tmp/systemd-private-abc/tmp"))]);
        let w = f.walk_with(&m, &Seeded::default());
        let c = find(&w, "/tmp/x");
        assert_eq!(
            c.host_path.as_deref(),
            Some(&b"/tmp/systemd-private-abc/tmp/x"[..])
        );
        // u/<n> counts only as mounts.json names it: u/1 is ignored.
        fs::create_dir_all(f.base.join("img/u/1")).unwrap();
        fs::write(f.base.join("img/u/1/stray"), "s").unwrap();
        let w = f.walk_with(&m, &Seeded::default());
        assert_eq!(w.changes.len(), 1, "{w:?}");
    }

    #[test]
    fn an_upper_with_no_host_path_is_box_only() {
        let f = Fx::new("boxonly");
        fs::write(f.up("y"), "y").unwrap();
        // Even with the same name on the host, nothing is compared.
        fs::write(f.host("y"), "y").unwrap();
        let w = f.walk_with(&mounts(&[(0, "/run/private", None)]), &Seeded::default());
        let c = find(&w, "/run/private/y");
        assert_eq!((c.kind, c.host_path.as_ref()), (Kind::Added, None));
    }

    #[test]
    fn seeded_paths_are_hidden() {
        let f = Fx::new("seeded");
        fs::create_dir_all(f.up("etc/pki")).unwrap();
        fs::write(f.up("etc/pki/bundle.pem"), "ca").unwrap();
        fs::write(f.up("etc/pki/mine"), "m").unwrap();
        let s = Seeded {
            paths: vec!["/etc/pki/bundle.pem".into()],
        };
        let w = f.walk_with(&mounts(&[(0, "/", Some("/"))]), &s);
        assert!(w
            .changes
            .iter()
            .all(|c| c.tree_path != b"/etc/pki/bundle.pem"));
        find(&w, "/etc/pki/mine");
    }

    #[test]
    fn names_are_exact_in_json() {
        let f = Fx::new("json");
        fs::write(f.up("a\u{1b}b"), "").unwrap();
        fs::write(
            f.base.join("img/u/0").join(OsStr::from_bytes(b"g\xffh")),
            "",
        )
        .unwrap();
        let v = serde_json::to_value(f.walk()).unwrap();
        let paths: Vec<&serde_json::Value> = v["changes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| &c["tree_path"])
            .collect();
        assert!(paths.contains(&&serde_json::json!("/a\u{1b}b")), "{v}");
        let bytes: Vec<u8> = b"/g\xffh".to_vec();
        assert!(paths.contains(&&serde_json::json!(bytes)), "{v}");
    }

    #[test]
    fn incident_dir_reads_the_config() {
        let f = Fx::new("conf");
        let id = "AEG-20261204-101500-0123456789abcdef";
        let c = f.base.join("config.toml");
        fs::write(&c, "[incidents]\ndir = \"/srv/inc\"\n").unwrap();
        assert_eq!(
            incident_dir(&c, id).unwrap(),
            Path::new("/srv/inc").join(id)
        );
        let none = f.base.join("missing.toml");
        assert_eq!(
            incident_dir(&none, id).unwrap(),
            Path::new("/var/lib/aegis-v2/incidents").join(id)
        );
        assert!(incident_dir(&c, "AEG-../../etc").is_err());
        fs::write(&c, "[incidents]\ndir = \"rel\"\n").unwrap();
        assert!(incident_dir(&c, id).is_err());
    }

    #[test]
    fn box_alive_reads_the_scopes_cgroup_events() {
        let f = Fx::new("cg");
        let id = "AEG-20261204-101500-0123456789abcdef";
        let cg = f.base.join(format!("aegis-incident-{id}-b.scope"));
        assert_eq!(state_in(&f.base, id), "ended");
        fs::create_dir(&cg).unwrap();
        fs::write(cg.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        assert_eq!(state_in(&f.base, id), "running");
        fs::write(cg.join("cgroup.events"), "populated 1\nfrozen 1\n").unwrap();
        assert_eq!(state_in(&f.base, id), "frozen");
        fs::write(cg.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        assert_eq!(state_in(&f.base, id), "ended");
        assert_eq!(state_in(&f.base, "../x"), "ended");
    }

    /// `n` nested directories named `seg` below `base`, made one level at
    /// a time by descriptor: the whole path is past PATH_MAX. Returns the
    /// deepest.
    fn deep(base: &Path, seg: &str, n: usize) -> OwnedFd {
        let seg = CString::new(seg).unwrap();
        let mut d = open_path_dir(base).unwrap();
        for _ in 0..n {
            // SAFETY: a valid fd and a NUL-terminated name.
            assert_eq!(
                unsafe { libc::mkdirat(d.as_raw_fd(), seg.as_ptr(), 0o755) },
                0
            );
            d = openat(d.as_fd(), &seg, DIR_FLAGS).unwrap();
        }
        d
    }

    fn touch(dir: BorrowedFd, name: &str) {
        let c = CString::new(name).unwrap();
        let flags = libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC;
        // SAFETY: a valid fd and a NUL-terminated name.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), flags, 0o644) };
        assert!(fd >= 0, "{}", last_err());
        // SAFETY: fd is ours.
        unsafe { libc::close(fd) };
    }

    fn kept_path_bytes(w: &Walk) -> usize {
        w.changes
            .iter()
            .map(|c| c.tree_path.len() + c.host_path.as_ref().map_or(0, Vec::len))
            .sum()
    }

    #[test]
    fn a_path_over_4096_bytes_is_cut_and_never_kept() {
        let f = Fx::new("long");
        let d = deep(&f.up(""), &"d".repeat(255), 20);
        touch(d.as_fd(), "x");
        let w = f.walk();
        assert!(w.cut && w.cut_why == [Cut::PathLength], "{:?}", w.cut_why);
        assert!(w.changes.iter().all(|c| c.tree_path.len() <= MAX_PATH
            && c.host_path.as_ref().is_none_or(|h| h.len() <= MAX_PATH)));
        let t = text(&w);
        assert!(
            t.lines()
                .last()
                .unwrap()
                .contains("at paths over 4096 bytes"),
            "{t}"
        );
    }

    #[test]
    fn the_kept_paths_are_capped_at_64_mib() {
        let f = Fx::new("pathbytes");
        let d = deep(&f.up(""), &"d".repeat(255), 14);
        for i in 0..9000 {
            touch(d.as_fd(), &format!("{i:05}{}", "f".repeat(250)));
        }
        let w = f.walk();
        assert!(
            w.cut && w.cut_why.contains(&Cut::PathBytes),
            "{:?}",
            w.cut_why
        );
        assert!(kept_path_bytes(&w) <= MAX_PATH_BYTES);
        assert!(w.changes.len() < 9000);
        assert!(json(&w).contains("\"path_bytes\""));
        assert!(text(&w).contains("at 64 MiB of paths"));
    }

    #[test]
    fn past_the_compare_budget_a_same_size_file_is_modified_and_says_so() {
        let f = Fx::new("budget");
        for n in ["a", "b"] {
            fs::write(f.host(n), "12345678").unwrap();
            fs::write(f.up(n), "12345678").unwrap();
        }
        let u = Upper::at(&f.base.join("img")).unwrap();
        let m = mounts(&[(0, "/", Some("/"))]);
        let w = walk_with(&u, &m, &Seeded::default(), &f.base.join("host"), Some(10));
        assert_eq!(find(&w, "/a").kind, Kind::Meta);
        assert_eq!(find(&w, "/b").kind, Kind::Modified);
        assert!(w.compare_capped);
        assert!(text(&w).contains("past 4 GiB of comparing"));
        assert!(json(&w).contains("\"compare_capped\": true"));
        // Within it, nothing is said.
        let w = f.walk();
        assert_eq!(find(&w, "/b").kind, Kind::Meta);
        assert!(!w.compare_capped);
    }

    #[test]
    fn a_host_dir_that_cannot_be_opened_is_unread_not_added() {
        let f = Fx::new("hostdir");
        fs::create_dir(f.host("real")).unwrap();
        symlink("real", f.host("link")).unwrap();
        fs::write(f.up("x"), "x").unwrap();
        let w = f.walk_with(&mounts(&[(0, "/l", Some("/link"))]), &Seeded::default());
        assert!(w.changes.is_empty(), "{w:?}");
        assert_eq!(w.unread, 1);
        assert!(
            matches!(&w.notes[..], [Note::HostUnreadable { host_path, .. }] if host_path == b"/link"),
            "{:?}",
            w.notes
        );
        assert!(text(&w).contains("host directory /link couldn't be opened"));
        // Nothing there at all: the host really has none of it.
        let w = f.walk_with(
            &mounts(&[(0, "/l", Some("/missing/too"))]),
            &Seeded::default(),
        );
        assert_eq!(find(&w, "/l/x").kind, Kind::Added);
        assert!(w.notes.is_empty() && w.unread == 0, "{w:?}");
    }

    #[test]
    fn only_the_dirty_log_error_is_retried_without_recovery() {
        assert!(dirty_log(DIRTY_LOG_ERRNO));
        for e in [libc::EINVAL, libc::ENOENT, libc::EBUSY, libc::EUCLEAN, 0] {
            assert!(!dirty_log(e), "{e}");
        }
    }

    #[test]
    fn duplicate_and_stray_uppers_are_said() {
        let f = Fx::new("notes");
        fs::create_dir_all(f.base.join("img/u/7")).unwrap();
        fs::write(f.up("x"), "x").unwrap();
        let w = f.walk_with(
            &mounts(&[(0, "/", Some("/")), (0, "/again", Some("/"))]),
            &Seeded::default(),
        );
        assert_eq!(w.changes.len(), 1, "{w:?}");
        assert_eq!(
            w.notes,
            [
                Note::DuplicateUpper { n: 0 },
                Note::StrayUpper {
                    name: b"7".to_vec()
                }
            ]
        );
        let t = text(&w);
        assert!(t.contains("mounts.json names u/0 more than once"), "{t}");
        assert!(t.contains("u/7 isn't named in mounts.json"), "{t}");
    }

    #[test]
    fn an_image_others_can_write_is_refused() {
        // SAFETY: plain old data.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        st.st_mode = libc::S_IFREG | 0o600;
        assert!(check_image(&st).is_ok());
        for mode in [0o620, 0o602, 0o666] {
            st.st_mode = libc::S_IFREG | mode;
            assert!(check_image(&st).is_err(), "{mode:o}");
        }
        st.st_mode = libc::S_IFREG | 0o600;
        st.st_uid = 1000;
        assert!(check_image(&st).is_err());
        st.st_uid = 0;
        st.st_mode = libc::S_IFLNK | 0o600;
        assert!(check_image(&st).is_err());
    }

    #[test]
    fn a_long_xattr_value_is_still_there() {
        let f = Fx::new("xattr");
        let p = f.up("file");
        fs::write(&p, "x").unwrap();
        let c = CString::new(p.as_os_str().as_bytes()).unwrap();
        let big = [7u8; 100];
        // SAFETY: NUL-terminated path and name, a buffer of its length.
        let r = unsafe {
            libc::lsetxattr(
                c.as_ptr(),
                c"user.big".as_ptr(),
                big.as_ptr().cast(),
                big.len(),
                0,
            )
        };
        if r != 0 {
            eprintln!("skipped: no user.* xattrs here: {}", last_err());
            return;
        }
        // SAFETY: as above, one byte.
        unsafe {
            libc::lsetxattr(
                c.as_ptr(),
                c"user.small".as_ptr(),
                c"y".as_ptr().cast(),
                1,
                0,
            )
        };
        let fd = open_file(open_path_dir(&f.up("")).unwrap().as_fd(), c"file").unwrap();
        assert!(xattr(fd.as_fd(), c"user.big").is_some());
        assert_eq!(xattr(fd.as_fd(), c"user.small").as_deref(), Some(&b"y"[..]));
        assert_eq!(xattr(fd.as_fd(), c"user.none"), None);
    }

    fn mkdir_fd(d: BorrowedFd, name: &[u8]) -> OwnedFd {
        let c = CString::new(name).unwrap();
        // SAFETY: a valid fd and a NUL-terminated name.
        assert_eq!(
            unsafe { libc::mkdirat(d.as_raw_fd(), c.as_ptr(), 0o755) },
            0
        );
        openat(d, &c, DIR_FLAGS).unwrap()
    }

    #[test]
    fn printed_paths_stay_within_the_path_budget() {
        let f = Fx::new("printed");
        let base = open_path_dir(&f.up("")).unwrap();
        let d = mkdir_fd(base.as_fd(), &[0xff; 255]);
        for i in 0..12000 {
            touch(d.as_fd(), &format!("{i:05}"));
        }
        let w = f.walk();
        assert!(w.cut_why.contains(&Cut::PathBytes), "{:?}", w.cut_why);
        // What prints, not what's kept, is what the budget bounds.
        let (j, t) = (json(&w), text(&w));
        assert!(j.len() < MAX_PATH_BYTES + (8 << 20), "{}", j.len());
        assert!(t.len() < MAX_PATH_BYTES + (8 << 20), "{}", t.len());
    }

    #[test]
    fn names_held_across_levels_never_pass_the_entry_cap() {
        let f = Fx::new("held");
        let mut d = open_path_dir(&f.up("")).unwrap();
        for _ in 0..3 {
            let next = mkdir_fd(d.as_fd(), b"a");
            for i in 0..40_000 {
                touch(d.as_fd(), &format!("f{i:05}"));
            }
            d = next;
        }
        let u = Upper::at(&f.base.join("img")).unwrap();
        let m = mounts(&[(0, "/", Some("/"))]);
        let w = run(&u, &m, &Seeded::default(), &f.base.join("host"), None);
        assert!(w.out.cut_why.contains(&Cut::Entries), "{:?}", w.out.cut_why);
        assert!(w.peak_held <= MAX_ENTRIES, "{}", w.peak_held);
        assert!(w.out.changes.len() <= MAX_ENTRIES);
    }

    #[test]
    fn a_subdirectory_at_the_cap_never_drops_what_was_already_listed() {
        // The first name in order is a directory holding one file; the
        // listing above it fills the cap exactly.
        let f = Fx::new("cap-sub");
        let d = open_path_dir(&f.up("")).unwrap();
        let sub = mkdir_fd(d.as_fd(), b"0");
        touch(sub.as_fd(), "inner");
        for i in 1..MAX_ENTRIES {
            touch(d.as_fd(), &format!("f{i:06}"));
        }
        let u = Upper::at(&f.base.join("img")).unwrap();
        let m = mounts(&[(0, "/", Some("/"))]);
        let w = run(&u, &m, &Seeded::default(), &f.base.join("host"), None);
        assert!(w.out.cut_why.contains(&Cut::Entries), "{:?}", w.out.cut_why);
        assert!(
            w.out.changes.len() >= MAX_ENTRIES - 1,
            "{}",
            w.out.changes.len()
        );
        assert!(w.peak_held <= MAX_ENTRIES, "{}", w.peak_held);
    }
}
