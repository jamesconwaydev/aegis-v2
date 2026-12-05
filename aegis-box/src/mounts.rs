// SPDX-License-Identifier: MIT OR Apache-2.0
//! Which of the tree's mounts the box carries, and how (design §4.5).
//! The rule the plan never breaks: the box holds no writable view of a
//! host filesystem. A writable directory on a real filesystem gets an
//! overlay; a read-only one is kept; proc, sys and dev are made fresh;
//! everything else is left out.

use std::collections::BTreeSet;
use std::path::Path;

use aegis_proto::boxed::{Mounts, UpperMount};

use crate::Refusal;

/// Filesystems a writable directory mount may be overlaid on.
pub const OVERLAY_FS: [&str; 5] = ["xfs", "ext4", "btrfs", "tmpfs", "nfs4"];
/// Made afresh inside the box, never carried over, each at the one
/// mount point it has. One mounted anywhere else (a chroot's procfs, an
/// rbind of `/sys`) is left out: the masks and read-only paths the box
/// puts on a fresh one are fixed paths under `/proc` and `/sys`.
pub const FRESH_FS: [(&str, &str); 6] = [
    ("proc", "/proc"),
    ("sysfs", "/sys"),
    ("devtmpfs", "/dev"),
    ("devpts", "/dev/pts"),
    ("mqueue", "/dev/mqueue"),
    ("selinuxfs", "/sys/fs/selinux"),
];
/// Never in the box at all.
pub const ABSENT_FS: [&str; 8] = [
    "cgroup",
    "cgroup2",
    "bpf",
    "tracefs",
    "debugfs",
    "securityfs",
    "configfs",
    "efivarfs",
];
/// Most lines `parse` takes.
pub const MAX_LINES: usize = 4096;

/// One line of `/proc/<pid>/mountinfo`, paths decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    pub id: u32,
    pub parent: u32,
    pub major: u32,
    pub minor: u32,
    /// The directory within the filesystem that is mounted.
    pub root: String,
    pub mount_point: String,
    /// Per-mount options (`rw`, `nosuid` and so on).
    pub options: String,
    pub fstype: String,
    pub source: String,
    /// Superblock options, as the kernel wrote them (not decoded).
    pub super_options: String,
    /// The mount point is a file, not a directory (`mark_files`).
    pub file: bool,
}

impl Mount {
    /// Read-only as mounted here. A read-only superblock under a
    /// writable mount doesn't count: remounting the mount read-write is
    /// all it takes, so it is treated as writable.
    pub fn read_only(&self) -> bool {
        self.options.split(',').any(|x| x == "ro")
    }

    pub fn dev(&self) -> String {
        format!("{}:{}", self.major, self.minor)
    }
}

/// What the box does with one mount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Planned {
    /// An overlay with `u/<n>` and `w/<n>` in the image.
    Overlay { n: u32 },
    /// Carried as it is: read-only.
    Keep,
    /// A fresh instance of its kind.
    Fresh,
    /// Left out of the box.
    Dropped,
}

/// Parses a mountinfo table.
pub fn parse(mountinfo: &str) -> Result<Vec<Mount>, String> {
    let mut out = Vec::new();
    for (i, l) in mountinfo.lines().enumerate() {
        if i == MAX_LINES {
            return Err(format!("more than {MAX_LINES} mounts"));
        }
        out.push(parse_line(l).ok_or_else(|| format!("mountinfo line {}: unreadable", i + 1))?);
    }
    Ok(out)
}

fn parse_line(l: &str) -> Option<Mount> {
    // id parent major:minor root mount_point options [optional...] - fstype source super
    let f: Vec<&str> = l.split(' ').collect();
    let sep = f.iter().skip(6).position(|&x| x == "-")? + 6;
    let (major, minor) = f.get(2)?.split_once(':')?;
    let [fstype, source, super_options] = f.get(sep + 1..)? else {
        return None;
    };
    Some(Mount {
        id: f[0].parse().ok()?,
        parent: f[1].parse().ok()?,
        major: major.parse().ok()?,
        minor: minor.parse().ok()?,
        root: unescape(f[3]),
        mount_point: unescape(f[4]),
        options: f[5].into(),
        fstype: unescape(fstype),
        source: unescape(source),
        // Raw: decoding first would let a path in an option read as "ro".
        super_options: super_options.to_string(),
        file: false,
    })
}

/// The kernel writes space, tab, newline and backslash as `\ooo`.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let oct = b
            .get(i + 1..i + 4)
            .filter(|d| d.iter().all(|c| (b'0'..=b'7').contains(c)));
        match oct {
            Some(d) if b[i] == b'\\' => {
                let v = d.iter().fold(0u32, |a, c| a * 8 + u32::from(c - b'0'));
                out.push(v as u8);
                i += 4;
            }
            _ => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether `path` is `dir` or below it, by whole components.
pub fn under(path: &str, dir: &str) -> Option<String> {
    if dir == "/" {
        return path.starts_with('/').then(|| path.to_string());
    }
    let rest = path.strip_prefix(dir)?;
    (rest.is_empty() || rest.starts_with('/')).then(|| rest.to_string())
}

/// The mount `path` is on: the deepest mount point above it, and of
/// those, the last mounted.
pub fn mount_of<'a>(mounts: &'a [Mount], path: &str) -> Option<&'a Mount> {
    mounts
        .iter()
        .filter(|m| under(path, &m.mount_point).is_some())
        .max_by_key(|m| m.mount_point.len())
}

/// Sets `file` on each mount whose mount point, under `root` (a
/// process's `/proc/<pid>/root`), isn't a directory by `is_dir`.
pub fn mark_files(mounts: &mut [Mount], root: &Path, is_dir: impl Fn(&Path) -> Option<bool>) {
    for m in mounts {
        let p = root.join(m.mount_point.trim_start_matches('/'));
        // One that can't be looked at counts as a file: it gets no overlay.
        m.file = is_dir(&p) != Some(true);
    }
}

/// Plans each of the tree's mounts, in mount order. `used` holds the
/// mounts the tree has a descriptor, mapping, cwd or root on; one that
/// would be dropped refuses the migration.
pub fn plan(tree: &[Mount], used: &BTreeSet<u32>) -> Result<Vec<(Mount, Planned)>, Refusal> {
    let mut n = 0;
    let mut out = Vec::with_capacity(tree.len());
    for m in tree {
        let fs = m.fstype.as_str();
        let fresh = FRESH_FS.iter().find(|(f, _)| *f == fs);
        // Hidden in the box whatever it is: another box's image, say,
        // which an overlay here would keep mounted.
        let hidden = crate::build::HIDDEN
            .iter()
            .any(|h| under(&m.mount_point, h).is_some());
        let w = if ABSENT_FS.contains(&fs) {
            Planned::Dropped
        } else if fresh.is_some() || hidden {
            if fresh.is_some_and(|(_, at)| *at == m.mount_point) && !hidden {
                Planned::Fresh
            } else if used.contains(&m.id) {
                return Err(Refusal::MountLeftOut {
                    mount_point: m.mount_point.clone(),
                });
            } else {
                Planned::Dropped
            }
        } else if m.read_only() {
            Planned::Keep
        } else if !m.file && OVERLAY_FS.contains(&fs) {
            n += 1;
            Planned::Overlay { n: n - 1 }
        } else if used.contains(&m.id) {
            return Err(Refusal::MountNotMigrated {
                mount_point: m.mount_point.clone(),
            });
        } else {
            Planned::Dropped
        };
        out.push((m.clone(), w));
    }
    Ok(out)
}

/// `box/mounts.json` for a plan: each overlay, and the host path that
/// names its lower directory if the host's table has one.
pub fn record(plan: &[(Mount, Planned)], host: &[Mount]) -> Mounts {
    let uppers = plan
        .iter()
        .filter_map(|(m, w)| match *w {
            Planned::Overlay { n } => Some(UpperMount {
                n,
                mount_point: m.mount_point.clone(),
                dev: m.dev(),
                fs_root: m.root.clone(),
                host_path: host_path(m, host),
            }),
            _ => None,
        })
        .collect();
    Mounts { uppers }
}

/// The host path of `m`'s directory: through the host mount of the same
/// device whose root holds it most closely.
fn host_path(m: &Mount, host: &[Mount]) -> Option<String> {
    host.iter()
        .filter(|h| (h.major, h.minor) == (m.major, m.minor))
        .filter_map(|h| Some((h, under(&m.root, &h.root)?)))
        .max_by_key(|(h, _)| h.root.len())
        .map(|(h, rest)| {
            let rest = if h.root == "/" {
                &rest[1..]
            } else {
                rest.trim_start_matches('/')
            };
            match (h.mount_point.as_str(), rest) {
                (mp, "") => mp.to_string(),
                ("/", r) => format!("/{r}"),
                (mp, r) => format!("{mp}/{r}"),
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<Mount> {
        let p = format!(
            "{}/tests/fixtures/mountinfo/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        parse(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    fn line(id: u32, dev: &str, root: &str, mp: &str, opts: &str, fs: &str) -> String {
        format!("{id} 1 {dev} {root} {mp} {opts} shared:1 - {fs} src rw\n")
    }

    fn at<'a>(p: &'a [(Mount, Planned)], mp: &str) -> &'a Planned {
        &p.iter().find(|(m, _)| m.mount_point == mp).unwrap().1
    }

    #[test]
    fn a_writable_real_filesystem_becomes_an_overlay() {
        let host = fixture("host");
        assert_eq!(host.len(), 29);
        let p = plan(&host, &BTreeSet::new()).unwrap();
        let overlays: Vec<(&str, u32)> = p
            .iter()
            .filter_map(|(m, w)| match w {
                Planned::Overlay { n } => Some((m.mount_point.as_str(), *n)),
                _ => None,
            })
            .collect();
        assert_eq!(
            overlays,
            [
                ("/", 0),
                ("/dev/shm", 1),
                ("/run", 2),
                ("/boot", 3),
                ("/run/user/501", 4),
                ("/run/netns", 5)
            ]
        );
        // A bind mount is numbered with the rest.
        let sbx = fixture("sandboxed-unit");
        let p = plan(&sbx, &BTreeSet::new()).unwrap();
        assert_eq!(*at(&p, "/srv"), Planned::Overlay { n: 1 });
        assert_eq!(*at(&p, "/tmp"), Planned::Overlay { n: 2 });
        assert_eq!(*at(&p, "/var/tmp"), Planned::Overlay { n: 3 });
    }

    #[test]
    fn read_only_and_inaccessible_stay_as_they_are() {
        let p = plan(&fixture("sandboxed-unit"), &BTreeSet::new()).unwrap();
        for mp in [
            "/",
            "/boot",
            "/boot/efi",
            "/home",
            "/root",
            "/run",
            "/run/user",
            "/var/lib/nfs/rpc_pipefs",
        ] {
            assert_eq!(*at(&p, mp), Planned::Keep, "{mp}");
        }
    }

    #[test]
    fn proc_sys_dev_are_fresh_and_cgroupfs_bpffs_tracefs_debugfs_securityfs_configfs_efivarfs_are_absent(
    ) {
        let p = plan(&fixture("host"), &BTreeSet::new()).unwrap();
        for mp in [
            "/proc",
            "/sys",
            "/dev",
            "/dev/pts",
            "/dev/mqueue",
            "/sys/fs/selinux",
        ] {
            assert_eq!(*at(&p, mp), Planned::Fresh, "{mp}");
        }
        for mp in [
            "/sys/fs/cgroup",
            "/sys/fs/bpf",
            "/sys/kernel/tracing",
            "/sys/kernel/debug",
            "/sys/kernel/debug/tracing",
            "/sys/kernel/security",
            "/sys/kernel/config",
            "/sys/firmware/efi/efivars",
        ] {
            assert_eq!(*at(&p, mp), Planned::Dropped, "{mp}");
        }
        // Even when the tree has a descriptor there: it is absent all the same.
        let used = BTreeSet::from([43]);
        assert_eq!(
            *at(&plan(&fixture("host"), &used).unwrap(), "/sys/fs/cgroup"),
            Planned::Dropped
        );
    }

    #[test]
    fn a_writable_mount_that_cannot_take_an_overlay_is_dropped_unless_used() {
        let mut m = fixture("podman");
        let resolv = m
            .iter()
            .position(|m| m.mount_point == "/etc/resolv.conf")
            .unwrap();
        m[resolv].file = true;
        let fuse = parse(&line(
            700,
            "0:90",
            "/",
            "/mnt/fuse",
            "rw,nosuid,nodev",
            "fuse.sshfs",
        ))
        .unwrap();
        m.extend(fuse);
        let p = plan(&m, &BTreeSet::new()).unwrap();
        assert_eq!(*at(&p, "/etc/resolv.conf"), Planned::Dropped);
        assert_eq!(*at(&p, "/mnt/fuse"), Planned::Dropped);
        for id in [m[resolv].id, 700] {
            let e = plan(&m, &BTreeSet::from([id])).unwrap_err();
            assert!(matches!(e, Refusal::MountNotMigrated { .. }), "{e}");
        }
    }

    #[test]
    fn a_fresh_filesystem_anywhere_but_its_own_mount_point_is_left_out() {
        // A chroot's procfs, an rbind of /proc and /sys, and one procfs
        // file bound over another path.
        let t = line(10, "0:22", "/", "/proc", "rw,nosuid", "proc")
            + &line(11, "0:90", "/", "/srv/jail/proc", "rw,nosuid", "proc")
            + &line(12, "0:22", "/", "/mnt/rproc", "rw,nosuid", "proc")
            + &line(
                13,
                "0:22",
                "/sys/kernel/core_pattern",
                "/etc/cp",
                "rw",
                "proc",
            )
            + &line(14, "0:21", "/", "/srv/jail/sys", "ro,nosuid", "sysfs")
            + &line(15, "0:5", "/", "/srv/jail/dev", "rw,nosuid", "devtmpfs")
            + &line(
                16,
                "0:23",
                "/",
                "/srv/jail/sys/fs/selinux",
                "rw",
                "selinuxfs",
            );
        let mut m = parse(&t).unwrap();
        m[3].file = true;
        let p = plan(&m, &BTreeSet::new()).unwrap();
        assert_eq!(*at(&p, "/proc"), Planned::Fresh);
        for mp in [
            "/srv/jail/proc",
            "/mnt/rproc",
            "/etc/cp",
            "/srv/jail/sys",
            "/srv/jail/dev",
            "/srv/jail/sys/fs/selinux",
        ] {
            assert_eq!(*at(&p, mp), Planned::Dropped, "{mp}");
        }
        // One the tree uses refuses the box, by name, instead.
        for (id, mp) in [(11, "/srv/jail/proc"), (12, "/mnt/rproc"), (13, "/etc/cp")] {
            let e = plan(&m, &BTreeSet::from([id])).unwrap_err();
            assert!(
                matches!(&e, Refusal::MountLeftOut { mount_point } if mount_point == mp),
                "{e}"
            );
            assert!(e.to_string().contains(mp), "{e}");
        }
        assert_eq!(
            *at(&plan(&m, &BTreeSet::from([10])).unwrap(), "/proc"),
            Planned::Fresh
        );
    }

    #[test]
    fn a_mount_where_the_box_hides_everything_is_left_out() {
        // Another box's image, mounted while that box runs, and a read-only
        // mount below the honeypot's state.
        let t = line(1, "252:3", "/", "/", "rw", "xfs")
            + &line(
                2,
                "7:0",
                "/",
                "/var/lib/aegis-v2/incidents/AEG-20261203-101500-0123456789abcdef/box/upper",
                "rw,nosuid,nodev",
                "xfs",
            )
            + &line(3, "252:3", "/x", "/var/lib/aegis-honeypot/x", "ro", "xfs")
            + &line(4, "0:40", "/", "/var/lib/aegis-v2x", "rw", "tmpfs");
        let m = parse(&t).unwrap();
        let p = plan(&m, &BTreeSet::new()).unwrap();
        assert_eq!(p[0].1, Planned::Overlay { n: 0 });
        assert_eq!(p[1].1, Planned::Dropped);
        assert_eq!(p[2].1, Planned::Dropped);
        // Only whole components count.
        assert_eq!(p[3].1, Planned::Overlay { n: 1 });
        let e = plan(&m, &BTreeSet::from([2])).unwrap_err();
        assert!(matches!(e, Refusal::MountLeftOut { .. }), "{e}");
    }

    /// The per-mount options of each line, split from the raw text: an
    /// oracle that shares no code with `parse` or `Mount`.
    fn raw_mount_ro(text: &str) -> Vec<bool> {
        text.lines()
            .map(|l| l.split(' ').nth(5).unwrap().split(',').any(|o| o == "ro"))
            .collect()
    }

    #[test]
    fn the_plan_never_keeps_a_writable_host_filesystem() {
        let extra = line(1, "0:70", "/", "/merged", "rw,relatime", r"overlay")
            .replace("src rw", r"overlay lowerdir=/a\054ro\054b,upperdir=/u")
            + &line(2, "252:3", "/", "/srv/ro-sb", "rw,relatime", "xfs")
                .replace("src rw", "/dev/vda3 ro")
            + &line(3, "0:71", "/", "/opt/ro-sb", "rw", "squashfs")
                .replace("src rw", "/dev/loop1 ro");
        let mut texts: Vec<String> = ["host", "sandboxed-unit", "podman"]
            .iter()
            .map(|f| {
                let p = format!(
                    "{}/tests/fixtures/mountinfo/{f}",
                    env!("CARGO_MANIFEST_DIR")
                );
                std::fs::read_to_string(p).unwrap()
            })
            .collect();
        texts.push(extra);
        for t in &texts {
            let ro = raw_mount_ro(t);
            for (i, (m, w)) in plan(&parse(t).unwrap(), &BTreeSet::new())
                .unwrap()
                .iter()
                .enumerate()
            {
                if *w == Planned::Keep {
                    assert!(ro[i], "kept a mount that is writable per mount: {m:?}");
                }
                if let Planned::Overlay { .. } = w {
                    assert!(
                        !ro[i] && !m.file && OVERLAY_FS.contains(&m.fstype.as_str()),
                        "{m:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn super_options_are_not_decoded_before_they_are_split() {
        // An overlay whose lowerdir holds "\054ro\054" isn't read-only.
        let t = line(1, "0:70", "/", "/merged", "rw,relatime", "overlay")
            .replace("src rw", r"overlay lowerdir=/a\054ro\054b,upperdir=/u");
        let m = parse(&t).unwrap();
        assert_eq!(m[0].super_options, r"lowerdir=/a\054ro\054b,upperdir=/u");
        assert!(!m[0].read_only());
        assert_eq!(plan(&m, &BTreeSet::new()).unwrap()[0].1, Planned::Dropped);
    }

    #[test]
    fn a_read_only_superblock_under_a_writable_mount_is_not_kept() {
        let t = line(1, "252:3", "/", "/srv", "rw,relatime", "xfs")
            .replace("src rw", "/dev/vda3 ro")
            + &line(2, "0:71", "/", "/opt", "rw", "squashfs").replace("src rw", "/dev/loop1 ro");
        let p = plan(&parse(&t).unwrap(), &BTreeSet::new()).unwrap();
        assert_eq!(p[0].1, Planned::Overlay { n: 0 });
        assert_eq!(p[1].1, Planned::Dropped);
        assert!(plan(&parse(&t).unwrap(), &BTreeSet::from([2])).is_err());
    }

    #[test]
    fn mark_files_finds_a_file_mount_point_under_the_root() {
        let d = std::env::temp_dir().join(format!("aegis-box-mf-{}", std::process::id()));
        std::fs::create_dir_all(d.join("etc/dir")).unwrap();
        std::fs::write(d.join("etc/resolv.conf"), "").unwrap();
        let t = line(1, "0:29", "/r", "/etc/resolv.conf", "rw", "tmpfs")
            + &line(2, "0:29", "/d", "/etc/dir", "rw", "tmpfs")
            + &line(3, "0:29", "/g", "/gone", "rw", "tmpfs");
        let mut m = parse(&t).unwrap();
        mark_files(&mut m, &d, |p| {
            std::fs::metadata(p).ok().map(|m| m.is_dir())
        });
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(
            m.iter().map(|m| m.file).collect::<Vec<_>>(),
            [true, false, true]
        );
    }

    #[test]
    fn private_tmp_maps_to_its_host_directory() {
        let sbx = fixture("sandboxed-unit");
        let r = record(&plan(&sbx, &BTreeSet::new()).unwrap(), &fixture("host"));
        let tmp = r.uppers.iter().find(|u| u.mount_point == "/tmp").unwrap();
        let want =
            "/tmp/systemd-private-6f2724d9e91d4ba8a2e8e3774c0d4fd2-fixture-sbx.service-mDGHer/tmp";
        assert_eq!(tmp.fs_root, want);
        assert_eq!(tmp.dev, "252:3");
        assert_eq!(tmp.host_path.as_deref(), Some(want));
        let srv = r.uppers.iter().find(|u| u.mount_point == "/srv").unwrap();
        assert_eq!(srv.host_path.as_deref(), Some("/srv"));
        // Within a host mount that isn't at "/": /run/netns is tmpfs 0:29 at /netns.
        let run = parse(&line(9, "0:29", "/netns/x", "/n", "rw", "tmpfs")).unwrap();
        let r = record(&plan(&run, &BTreeSet::new()).unwrap(), &fixture("host"));
        assert_eq!(r.uppers[0].host_path.as_deref(), Some("/run/netns/x"));
    }

    #[test]
    fn a_private_tmpfs_has_no_host_path() {
        let m = parse(&line(9, "0:99", "/", "/tmp", "rw,nosuid,nodev", "tmpfs")).unwrap();
        let r = record(&plan(&m, &BTreeSet::new()).unwrap(), &fixture("host"));
        assert_eq!(r.uppers.len(), 1);
        assert_eq!(r.uppers[0].host_path, None);
        // A root field that only shares a prefix with a host one is no match.
        let m = parse(&line(9, "0:29", "/netnsx", "/n", "rw", "tmpfs")).unwrap();
        let r = record(&plan(&m, &BTreeSet::new()).unwrap(), &fixture("host"));
        assert_eq!(r.uppers[0].host_path.as_deref(), Some("/run/netnsx"));
    }

    #[test]
    fn two_mounts_of_one_host_directory_get_two_uppers_with_the_same_host_path() {
        let t = line(1, "252:3", "/srv/data", "/a", "rw", "xfs")
            + &line(2, "252:3", "/srv/data", "/b", "rw", "xfs");
        let r = record(
            &plan(&parse(&t).unwrap(), &BTreeSet::new()).unwrap(),
            &fixture("host"),
        );
        assert_eq!(r.uppers.len(), 2);
        assert_eq!((r.uppers[0].n, r.uppers[1].n), (0, 1));
        assert_eq!(r.uppers[0].host_path.as_deref(), Some("/srv/data"));
        assert_eq!(r.uppers[1].host_path, r.uppers[0].host_path);
    }

    #[test]
    fn hostile_mount_paths_decode_and_stay_one_line() {
        let long = "/x".repeat(2048);
        let t = line(1, "252:3", "/a\\040b", "/m\\012n\\134", "rw", "xfs")
            + &line(2, "252:3", &long, "/l", "rw", "xfs")
            + &line(3, "252:3", "/bad\\9", "/q\\04", "rw", "xfs");
        let m = parse(&t).unwrap();
        assert_eq!(m.len(), 3);
        assert_eq!(m[0].root, "/a b");
        assert_eq!(m[0].mount_point, "/m\nn\\");
        assert_eq!(m[1].root.len(), 4096);
        // A backslash not followed by three octal digits is kept as it is.
        assert_eq!(
            (m[2].root.as_str(), m[2].mount_point.as_str()),
            ("/bad\\9", "/q\\04")
        );
        let too_many = line(1, "252:3", "/", "/", "rw", "xfs").repeat(MAX_LINES + 1);
        assert!(parse(&too_many).is_err());
        assert!(parse(&line(1, "252:3", "/", "/", "rw", "xfs").repeat(MAX_LINES)).is_ok());
        for bad in [
            "1 2 3:4 / /\n",
            "x 1 0:1 / / rw - xfs s rw\n",
            "1 1 01 / / rw - xfs s rw\n",
            "1 1 0:1 / / rw shared:1 xfs s rw\n",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
