// SPDX-License-Identifier: MIT OR Apache-2.0
//! criu's command lines (design §4.4, §4.6), as Rocky 10's criu 4.2
//! took them in the feasibility spike. The log always goes to criu's
//! stdout (`-o -`), a pipe the helper reads: a held task may never write
//! a regular file, and the parasite writes its lines where criu does.

use std::os::fd::RawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use crate::ExternalEnd;

/// Where criu lives. The helper opens it on the host and runs it by
/// descriptor, so nothing in a mount namespace it enters can stand in.
pub const CRIU: &str = "/usr/sbin/criu";

fn path(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// `criu dump` of the tree rooted at `root` into `images`, the frozen
/// scope `freeze_cgroup` thawed for it and frozen again on success. Left
/// running, never stopped: the freezer holds the tree, and a `SIGSTOP`
/// would show through `waitpid` to its parent.
pub fn dump_argv(
    root: u32,
    images: &Path,
    freeze_cgroup: &Path,
    ends: &[ExternalEnd],
) -> Vec<String> {
    let mut a: Vec<String> = ["criu", "dump", "-t"].map(String::from).into();
    a.push(root.to_string());
    a.extend(["-D".into(), path(images)]);
    a.extend(
        [
            "--leave-running",
            "--tcp-close",
            "--shell-job",
            "--file-locks",
            "--freeze-cgroup",
        ]
        .map(String::from),
    );
    a.push(path(freeze_cgroup));
    a.extend(["-o", "-", "-v4"].map(String::from));
    for e in ends {
        // A pipe needs nothing at dump; criu takes it from the image.
        let ext = match *e {
            ExternalEnd::Pipe { .. } => continue,
            ExternalEnd::Unix { ino } => format!("unix[{ino}]"),
            ExternalEnd::Tty { rdev, dev } => format!("tty[{rdev:x}:{dev:x}]"),
            ExternalEnd::File { mnt_id, ino } => format!("file[{mnt_id:x}:{ino:x}]"),
        };
        a.extend(["--external".into(), ext]);
    }
    a
}

/// How `--inherit-fd` names an end. `tty[]` and `file[]` take
/// hexadecimal: criu silently matches nothing in decimal.
fn inherit_name(e: &ExternalEnd) -> String {
    match *e {
        ExternalEnd::Pipe { ino, .. } => format!("pipe:[{ino}]"),
        ExternalEnd::Unix { ino } => format!("socket:[{ino}]"),
        ExternalEnd::Tty { rdev, dev } => format!("tty[{rdev:x}:{dev:x}]"),
        ExternalEnd::File { mnt_id, ino } => format!("file[{mnt_id:x}:{ino:x}]"),
    }
}

/// `criu restore` from `images`, inside the box: stopped, detached, in
/// the cgroup criu runs in, with one `--inherit-fd` per replaced end.
pub fn restore_argv(images: &Path, inherit: &[(RawFd, ExternalEnd)]) -> Vec<String> {
    let mut a: Vec<String> = ["criu", "restore", "-D"].map(String::from).into();
    a.push(path(images));
    a.extend(
        [
            "--shell-job",
            "--tcp-close",
            "--leave-stopped",
            "--restore-detached",
            "--manage-cgroups=ignore",
            "-o",
            "-",
            "-v4",
        ]
        .map(String::from),
    );
    for (fd, e) in inherit {
        a.extend([
            "--inherit-fd".into(),
            format!("fd[{fd}]:{}", inherit_name(e)),
        ]);
    }
    a
}

/// The images hold the tree's whole memory, secrets included. The
/// directory must be root's and 0700, and each image in it a regular
/// file of root's; criu writes them 0644, so each is made 0600.
pub fn seal_images(dir: &Path) -> Result<(), String> {
    let m = std::fs::symlink_metadata(dir).map_err(|e| format!("criu/: {e}"))?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o7777 != 0o700 {
        return Err(format!("criu/ isn't root's and 0700 ({:o})", m.mode()));
    }
    for e in std::fs::read_dir(dir).map_err(|e| format!("criu/: {e}"))? {
        let e = e.map_err(|e| format!("criu/: {e}"))?;
        let name = e.file_name().to_string_lossy().into_owned();
        let not = || format!("criu/{name} isn't a regular file of root's");
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(e.path())
            .map_err(|_| not())?;
        let m = f.metadata().map_err(|_| not())?;
        if !m.is_file() || m.uid() != 0 {
            return Err(not());
        }
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|err| format!("criu/{name}: {err}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const IMG: &str = "/proc/self/fd/8";
    const CG: &str = "/proc/self/fd/6";

    fn base_dump(extra: &[&str]) -> Vec<String> {
        let mut v: Vec<String> = [
            "criu",
            "dump",
            "-t",
            "19277",
            "-D",
            IMG,
            "--leave-running",
            "--tcp-close",
            "--shell-job",
            "--file-locks",
            "--freeze-cgroup",
            CG,
            "-o",
            "-",
            "-v4",
        ]
        .map(String::from)
        .into();
        v.extend(extra.iter().map(|s| s.to_string()));
        v
    }

    fn base_restore(extra: &[&str]) -> Vec<String> {
        let mut v: Vec<String> = [
            "criu",
            "restore",
            "-D",
            IMG,
            "--shell-job",
            "--tcp-close",
            "--leave-stopped",
            "--restore-detached",
            "--manage-cgroups=ignore",
            "-o",
            "-",
            "-v4",
        ]
        .map(String::from)
        .into();
        v.extend(extra.iter().map(|s| s.to_string()));
        v
    }

    /// The external ends of each class the spike passed, as its
    /// `runs/arm/samples/<class>/ends` recorded them.
    fn classes() -> Vec<(&'static str, Vec<ExternalEnd>)> {
        vec![
            ("unpriv", vec![]),
            ("threads", vec![]),
            ("rootshell", vec![]),
            ("service", vec![ExternalEnd::Unix { ino: 673922 }]),
            ("journal", vec![ExternalEnd::Unix { ino: 678913 }]),
            (
                "pipe",
                vec![ExternalEnd::Pipe {
                    ino: 680963,
                    write: true,
                }],
            ),
            (
                "pty",
                vec![ExternalEnd::Tty {
                    rdev: 0x8800,
                    dev: 0x1c,
                }],
            ),
        ]
    }

    #[test]
    fn dump_argv_matches_the_spike() {
        for (class, ends) in classes() {
            let want = match class {
                "service" => base_dump(&["--external", "unix[673922]"]),
                "journal" => base_dump(&["--external", "unix[678913]"]),
                "pty" => base_dump(&["--external", "tty[8800:1c]"]),
                _ => base_dump(&[]),
            };
            assert_eq!(
                dump_argv(19277, Path::new(IMG), Path::new(CG), &ends),
                want,
                "{class}"
            );
        }
        // A foreign-mount file (a sandboxed unit's stdio), in hexadecimal.
        let f = [ExternalEnd::File { mnt_id: 38, ino: 3 }];
        assert_eq!(
            dump_argv(19277, Path::new(IMG), Path::new(CG), &f),
            base_dump(&["--external", "file[26:3]"])
        );
    }

    #[test]
    fn restore_argv_matches_the_spike() {
        for (class, ends) in classes() {
            let inherit: Vec<(RawFd, ExternalEnd)> = ends.iter().map(|e| (5, *e)).collect();
            let want = match class {
                "service" => base_restore(&["--inherit-fd", "fd[5]:socket:[673922]"]),
                "journal" => base_restore(&["--inherit-fd", "fd[5]:socket:[678913]"]),
                "pipe" => base_restore(&["--inherit-fd", "fd[5]:pipe:[680963]"]),
                "pty" => base_restore(&["--inherit-fd", "fd[5]:tty[8800:1c]"]),
                _ => base_restore(&[]),
            };
            assert_eq!(restore_argv(Path::new(IMG), &inherit), want, "{class}");
        }
        let f = [(7, ExternalEnd::File { mnt_id: 38, ino: 3 })];
        assert_eq!(
            restore_argv(Path::new(IMG), &f),
            base_restore(&["--inherit-fd", "fd[7]:file[26:3]"])
        );
    }

    #[test]
    fn the_dump_never_leaves_the_tree_stopped() {
        for (_, ends) in classes() {
            let a = dump_argv(19277, Path::new(IMG), Path::new(CG), &ends);
            assert!(!a.iter().any(|s| s == "--leave-stopped"), "{a:?}");
            assert!(a.iter().any(|s| s == "--leave-running"));
            // The log never names a file: a held task can't write one.
            let o = a.iter().position(|s| s == "-o").unwrap();
            assert_eq!(a[o + 1], "-");
        }
    }

    #[test]
    fn restore_always_ignores_cgroups_and_leaves_stopped() {
        for (_, ends) in classes() {
            let inherit: Vec<(RawFd, ExternalEnd)> = ends.iter().map(|e| (5, *e)).collect();
            let a = restore_argv(Path::new(IMG), &inherit);
            for f in [
                "--manage-cgroups=ignore",
                "--leave-stopped",
                "--restore-detached",
            ] {
                assert_eq!(a.iter().filter(|s| *s == f).count(), 1, "{f} in {a:?}");
            }
            assert!(!a.iter().any(|s| s == "--leave-running"));
        }
    }

    #[test]
    fn each_external_end_gets_one_inherit_fd() {
        let ends = [
            (4, ExternalEnd::Unix { ino: 11 }),
            (
                5,
                ExternalEnd::Pipe {
                    ino: 12,
                    write: false,
                },
            ),
            (
                6,
                ExternalEnd::Tty {
                    rdev: 0x8801,
                    dev: 0x1c,
                },
            ),
        ];
        let a = restore_argv(Path::new(IMG), &ends);
        let got: Vec<&String> = a
            .iter()
            .zip(a.iter().skip(1))
            .filter(|(f, _)| *f == "--inherit-fd")
            .map(|(_, v)| v)
            .collect();
        assert_eq!(
            got,
            ["fd[4]:socket:[11]", "fd[5]:pipe:[12]", "fd[6]:tty[8801:1c]"]
        );
    }

    #[test]
    fn images_are_0600_root_and_never_seen_from_the_box() {
        let d = std::env::temp_dir().join(format!("aegis-box-img-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        let mode = |p: &Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m));
        mode(&d, 0o700).unwrap();
        for f in ["core-4242.img", "pages-1.img", "dump.log"] {
            std::fs::write(d.join(f), "x").unwrap();
            mode(&d.join(f), 0o600).unwrap();
        }
        // criu's own 0644 is tightened.
        mode(&d.join("pages-1.img"), 0o644).unwrap();
        if std::fs::metadata(&d).unwrap().uid() == 0 {
            assert_eq!(seal_images(&d), Ok(()));
            for f in ["core-4242.img", "pages-1.img", "dump.log"] {
                assert_eq!(std::fs::metadata(d.join(f)).unwrap().mode() & 0o7777, 0o600);
            }
        }
        // A link is never followed, nor tightened through.
        std::os::unix::fs::symlink("/etc/shadow", d.join("link.img")).unwrap();
        assert!(seal_images(&d).unwrap_err().contains("link.img"));
        std::fs::remove_file(d.join("link.img")).unwrap();
        mode(&d, 0o755).unwrap();
        assert!(seal_images(&d).is_err());
        std::fs::remove_dir_all(&d).unwrap();
        // The box never sees them: the incidents directory is hidden there.
        assert!(crate::build::HIDDEN
            .iter()
            .any(|h| Path::new(crate::INCIDENTS).starts_with(h)));
    }
}
