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
/// aegisd's config, which says where incidents live.
pub const CONFIG: &str = "/etc/aegis-v2/config.toml";
const DEFAULT_DIR: &str = "/var/lib/aegis-v2/incidents";
/// Where the box scopes' cgroups are.
const SLICE_CGROUP: &str = "/sys/fs/cgroup/aegis.slice/aegis-quarantine.slice";

const DIR_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOATIME;
const FILE_FLAGS: libc::c_int = libc::O_RDONLY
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

fn last_err() -> std::io::Error {
    std::io::Error::last_os_error()
}

fn cpath(p: &Path) -> Result<CString, String> {
    CString::new(p.as_os_str().as_bytes())
        .map_err(|_| format!("{}: a NUL in the path", p.display()))
}

/// `name` in `dir`, opened with `flags`.
fn openat(dir: BorrowedFd, name: &CStr, flags: libc::c_int) -> std::io::Result<OwnedFd> {
    // SAFETY: a valid directory fd and a NUL-terminated name.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(last_err());
    }
    // SAFETY: fd was just returned to us and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A directory named by a path the caller trusts (the config's, `/`).
fn open_path_dir(p: &Path) -> Result<OwnedFd, String> {
    let c = cpath(p)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: a NUL-terminated path.
    let fd = unsafe { libc::open(c.as_ptr(), flags) };
    if fd < 0 {
        return Err(format!("{}: {}", p.display(), last_err()));
    }
    // SAFETY: fd was just returned to us and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstat(fd: BorrowedFd) -> std::io::Result<libc::stat> {
    // SAFETY: st is plain old data, filled by fstat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid fd and an out-pointer we own.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(last_err());
    }
    Ok(st)
}

/// `name` in `dir`, not followed, not automounted.
fn lstatat(dir: BorrowedFd, name: &CStr) -> std::io::Result<libc::stat> {
    // SAFETY: st is plain old data, filled by fstatat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let flags = libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT;
    // SAFETY: a valid fd, a NUL-terminated name, an out-pointer we own.
    if unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut st, flags) } != 0 {
        return Err(last_err());
    }
    Ok(st)
}

/// The value of xattr `key` on `fd`, at most 64 bytes of it.
fn xattr(fd: BorrowedFd, key: &CStr) -> Option<Vec<u8>> {
    let mut buf = [0u8; 64];
    // SAFETY: a valid fd, a NUL-terminated name, a buffer of buf.len().
    let n = unsafe {
        libc::fgetxattr(
            fd.as_raw_fd(),
            key.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    (n >= 0).then(|| buf[..n as usize].to_vec())
}

/// Where a symlink points, read without following it.
fn readlink(dir: BorrowedFd, name: &CStr) -> Option<Vec<u8>> {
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
fn names(dir: BorrowedFd, max: usize) -> std::io::Result<Vec<Vec<u8>>> {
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
    root: OwnedFd,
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
    let b = open_path_dir(box_dir)?;
    let bdev = fstat(b.as_fd()).map_err(|e| format!("box/: {e}"))?.st_dev;
    match openat(b.as_fd(), c"upper", DIR_FLAGS) {
        Ok(u) => {
            let dev = fstat(u.as_fd())
                .map_err(|e| format!("box/upper: {e}"))?
                .st_dev;
            // Another device than box/'s: the image is mounted there.
            if dev != bdev {
                return Ok(Upper {
                    root: u,
                    stale: false,
                    _keep: Vec::new(),
                });
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("box/upper: {e}")),
    }
    let img = openat(b.as_fd(), c"upper.img", FILE_FLAGS & !libc::O_NOATIME)
        .map_err(|e| format!("box/upper.img: {e}"))?;
    let st = fstat(img.as_fd()).map_err(|e| format!("box/upper.img: {e}"))?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_uid != 0 {
        return Err("box/upper.img isn't a regular file owned by root".into());
    }
    private_ns()?;
    let (lo, dev) = loop_attach(img.as_fd())?;
    // On a read-only device XFS refuses a dirty log rather than replay it.
    let (m, stale) = match mount_ro(&dev, false) {
        Ok(m) => (m, false),
        Err(_) => (mount_ro(&dev, true)?, true),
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
fn mount_ro(dev: &CStr, norecovery: bool) -> Result<OwnedFd, String> {
    let sys = |r: libc::c_long, what: &str| {
        if r < 0 {
            Err(format!("mounting the image ({what}): {}", last_err()))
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
    let b = open_path_dir(box_dir).map_err(|_| "has no box".to_string())?;
    match lstatat(b.as_fd(), c"upper.img") {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Err("has no box".into()),
        Err(e) => return Err(format!("box/upper.img: {e}")),
    }
    let mounts: Mounts = read_capped(b.as_fd(), "mounts.json")?;
    let seeded: Seeded = match lstatat(b.as_fd(), c"seeded.json") {
        Err(e) if e.kind() == ErrorKind::NotFound => Seeded::default(),
        _ => read_capped(b.as_fd(), "seeded.json")?,
    };
    Ok((open(box_dir)?, mounts, seeded))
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

fn file_type(mode: libc::mode_t) -> FileType {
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
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Walk {
    pub changes: Vec<Change>,
    /// Stopped at `MAX_ENTRIES` or `MAX_DEPTH`: there is more.
    pub cut: bool,
    /// Entries that couldn't be read, so aren't listed.
    pub unread: u64,
    /// The image's log wasn't replayed: the newest changes may be missing.
    pub stale: bool,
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

fn join(base: &[u8], name: &[u8]) -> Vec<u8> {
    let mut p = base.to_vec();
    if !p.ends_with(b"/") {
        p.push(b'/');
    }
    p.extend_from_slice(name);
    p
}

/// `host_path` below `root`, one component at a time, never through a
/// link. None if any part is missing, a link, or not a plain name.
fn host_dir(root: &OwnedFd, host_path: &str) -> Option<OwnedFd> {
    let mut d = openat(root.as_fd(), c".", DIR_FLAGS & !libc::O_NOATIME).ok()?;
    for c in host_path.split('/').filter(|c| !c.is_empty()) {
        if c == "." || c == ".." {
            return None;
        }
        let c = CString::new(c).ok()?;
        d = openat(d.as_fd(), &c, DIR_FLAGS & !libc::O_NOATIME).ok()?;
    }
    Some(d)
}

/// A regular file `name` in `dir`, opened without following a link and
/// without blocking on a FIFO swapped in for it.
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
fn same_bytes(up: BorrowedFd, host: BorrowedFd, name: &CStr, size: u64) -> bool {
    if size > MAX_COMPARE {
        return false;
    }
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

struct Walker {
    out: Walk,
    seen: usize,
    seeded: BTreeSet<Vec<u8>>,
    /// The image's device: a directory on another is a mount, not entered.
    dev: libc::dev_t,
}

impl Walker {
    fn push(&mut self, c: Change) {
        if !self.seeded.contains(&c.tree_path) {
            self.out.changes.push(c);
        }
    }

    /// Every entry of the upper directory `up`, against the host
    /// directory `host` if there is one.
    fn dir(
        &mut self,
        up: &OwnedFd,
        host: Option<&OwnedFd>,
        tree: &[u8],
        hp: Option<&[u8]>,
        depth: usize,
    ) {
        let Ok(list) = names(up.as_fd(), MAX_ENTRIES - self.seen + 1) else {
            self.out.unread += 1;
            return;
        };
        for name in list {
            if self.seen == MAX_ENTRIES {
                self.out.cut = true;
                return;
            }
            self.seen += 1;
            // readdir names never hold a NUL.
            let Ok(cname) = CString::new(name.clone()) else {
                continue;
            };
            let Ok(st) = lstatat(up.as_fd(), &cname) else {
                self.out.unread += 1;
                continue;
            };
            let hst = host.and_then(|h| lstatat(h.as_fd(), &cname).ok());
            let t = join(tree, &name);
            let h = hp.map(|p| join(p, &name));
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
            };
            if whiteout {
                c.kind = Kind::Deleted;
                c.file_type = hst.map_or(FileType::Unknown, |h| file_type(h.st_mode));
                c.size = 0;
                self.push(c);
                continue;
            }
            if ft == FileType::Dir {
                let Ok(sub) = openat(up.as_fd(), &cname, DIR_FLAGS) else {
                    self.out.unread += 1;
                    continue;
                };
                let opaque = xattr(sub.as_fd(), c"trusted.overlay.opaque").as_deref() == Some(b"y");
                let host_is_dir = hst.map(|h| file_type(h.st_mode) == FileType::Dir);
                let kind = match host_is_dir {
                    _ if opaque => Some(Kind::Replaced),
                    None => Some(Kind::Added),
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
                if let Some(k) = kind {
                    c.kind = k;
                    self.push(c);
                }
                if st.st_dev != self.dev {
                    continue;
                }
                if depth + 1 >= MAX_DEPTH {
                    self.out.cut = true;
                    continue;
                }
                let hsub = match (host, host_is_dir) {
                    (Some(hd), Some(true)) if !opaque => {
                        openat(hd.as_fd(), &cname, DIR_FLAGS & !libc::O_NOATIME).ok()
                    }
                    _ => None,
                };
                self.dir(&sub, hsub.as_ref(), &t, h.as_deref(), depth + 1);
                continue;
            }
            c.kind = match (host, hst) {
                (Some(hd), Some(hs)) if file_type(hs.st_mode) == ft => match ft {
                    FileType::File => {
                        let same = st.st_size == hs.st_size
                            && same_bytes(up.as_fd(), hd.as_fd(), &cname, st.st_size as u64);
                        if same {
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
                c.fcaps = open_file(up.as_fd(), &cname)
                    .is_some_and(|f| xattr(f.as_fd(), c"security.capability").is_some());
            }
            self.push(c);
        }
    }
}

/// Every change in `upper`, each `u/<n>` that `mounts` names mapped to
/// the tree's path and to its host path below `host_root`, less the
/// paths in `seeded`. Sorted by name within each directory, so the same
/// upper gives the same list.
pub fn walk(upper: &Upper, mounts: &Mounts, seeded: &Seeded, host_root: &Path) -> Walk {
    let mut w = Walker {
        out: Walk {
            stale: upper.stale,
            ..Walk::default()
        },
        seen: 0,
        seeded: seeded.paths.iter().map(|p| p.as_bytes().to_vec()).collect(),
        dev: fstat(upper.root.as_fd()).map_or(0, |s| s.st_dev),
    };
    let u = match openat(upper.root.as_fd(), c"u", DIR_FLAGS) {
        Ok(u) => u,
        Err(e) if e.kind() == ErrorKind::NotFound => return w.out,
        Err(_) => {
            w.out.unread += 1;
            return w.out;
        }
    };
    let host = open_path_dir(host_root).ok();
    let mut ups: Vec<_> = mounts.uppers.iter().collect();
    ups.sort_by_key(|m| m.n);
    ups.dedup_by_key(|m| m.n);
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
            (Some(r), Some(p)) => host_dir(r, p),
            _ => None,
        };
        let hp = m.host_path.as_ref().map(|p| p.as_bytes());
        w.dir(&dir, hdir.as_ref(), m.mount_point.as_bytes(), hp, 0);
    }
    w.out
}

/// What `show` says of a box.
pub struct BoxView {
    /// `running`, `frozen` or `ended`.
    pub state: &'static str,
    /// Bytes used on the image, and its size.
    pub image: Result<(u64, u64), String>,
    pub changes: Result<Walk, String>,
    /// Lines in `box/merge.log`; none if there isn't one.
    pub merge_log: Result<Option<u64>, String>,
}

/// Lines in `box/merge.log` in `dir`, if it's there.
fn merge_lines(dir: &Path) -> Result<Option<u64>, String> {
    let b = open_path_dir(dir)?;
    let f = match openat(b.as_fd(), c"merge.log", FILE_FLAGS) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("box/merge.log: {e}")),
    };
    let mut f = File::from(f);
    let mut buf = vec![0u8; 64 << 10];
    let mut n = 0u64;
    loop {
        match f.read(&mut buf) {
            Ok(0) => return Ok(Some(n)),
            Ok(k) => n += buf[..k].iter().filter(|&&b| b == b'\n').count() as u64,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("box/merge.log: {e}")),
        }
    }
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
    let merge_log = merge_lines(&dir);
    match load(&dir) {
        Ok((up, mounts, seeded)) => BoxView {
            state,
            image: up.usage().ok_or_else(|| "unreadable".to_string()),
            changes: Ok(walk(&up, &mounts, &seeded, Path::new("/"))),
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
}
