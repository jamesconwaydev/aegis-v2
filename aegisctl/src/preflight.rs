// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host checks that run before (or without) aegisd.
//!
//! Every file is read under `root`, so tests point it at a fake tree.

use std::fs;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use aegisctl::config_value;
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Pass,
    Warn,
    Fail,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Check {
    pub check: &'static str,
    pub status: Status,
    pub detail: String,
    pub fix: Option<String>,
}

impl Check {
    pub fn to_json(&self) -> Value {
        let mut v =
            json!({"check": self.check, "status": self.status.as_str(), "detail": self.detail});
        if let Some(f) = &self.fix {
            v["fix"] = json!(f);
        }
        v
    }
}

pub struct Preflight;

/// 0 all pass, 1 any FAIL, 2 only WARN.
pub fn exit_code(checks: &[Check]) -> u8 {
    if checks.iter().any(|c| c.status == Status::Fail) {
        1
    } else if checks.iter().any(|c| c.status == Status::Warn) {
        2
    } else {
        0
    }
}

fn under(root: &Path, abs: &str) -> PathBuf {
    root.join(abs.trim_start_matches('/'))
}

fn read(root: &Path, abs: &str) -> Option<String> {
    fs::read_to_string(under(root, abs))
        .ok()
        .map(|s| s.trim().to_string())
}

fn mk(
    check: &'static str,
    ok: bool,
    bad: Status,
    good: String,
    bad_detail: String,
    fix: &str,
) -> Check {
    if ok {
        Check {
            check,
            status: Status::Pass,
            detail: good,
            fix: None,
        }
    } else {
        Check {
            check,
            status: bad,
            detail: bad_detail,
            fix: Some(fix.into()),
        }
    }
}

fn kernel_ok(rel: &str) -> bool {
    let mut n = rel
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty());
    let major: u32 = n.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor: u32 = n.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (major, minor) >= (6, 12)
}

/// Whether `[general]` sets `mode = "enforce"`.
fn config_enforces(src: &str) -> bool {
    config_value(src, "general", "mode").as_deref() == Some("enforce")
}

/// Whether systemd says the unit is active. Preflight's one probe of
/// systemd, behind a function so tests can fake it.
pub fn systemd_active(unit: &str) -> bool {
    std::process::Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .is_ok_and(|s| s.success())
}

/// Runs criu with one argument; `run_criu` is the real one.
pub type CriuRunner<'a> = dyn Fn(&Path, &str) -> Option<(bool, String)> + 'a;

/// Runs `criu <arg>` from `path` and gives back whether it exited 0 and
/// what it printed, stdout then stderr. None if it couldn't be run.
pub fn run_criu(path: &Path, arg: &str) -> Option<(bool, String)> {
    let o = std::process::Command::new(path).arg(arg).output().ok()?;
    let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&o.stderr));
    Some((o.status.success(), text))
}

/// The box helper's template unit, and the socket a boxed tree's
/// honeypot traffic lands on.
const BOX_UNIT: &str = "/usr/lib/systemd/system/aegis-box@.service";
const HONEYPOT_BOX_UNIT: &str = "aegis-honeypot-box.socket";

/// The honeypot's socket unit and service user, as v0.3 packages them.
const HONEYPOT_UNIT: &str = "aegis-honeypot.socket";
const HONEYPOT_USER: &str = "aegis-honeypot";
/// The honeypot's state directory and the spool in it, which aegisd
/// clears through a root ACL the package sets.
const HONEYPOT_STATE: &str = "/var/lib/aegis-honeypot";
const HONEYPOT_SPOOL: &str = "/var/lib/aegis-honeypot/spool";

/// Whether a `system.posix_acl_*` value gives root (a named user entry
/// for uid 0) rwx that the mask leaves whole. The format: a version 2
/// header, then 8-byte entries of tag, permissions and id, little-endian.
fn acl_grants_root(x: &[u8]) -> bool {
    const USER: u16 = 0x02;
    const MASK: u16 = 0x10;
    if x.get(..4) != Some(&2u32.to_le_bytes()[..]) || !(x.len() - 4).is_multiple_of(8) {
        return false;
    }
    let (mut root, mut mask) = (0, 7);
    for e in x[4..].as_chunks::<8>().0 {
        let (tag, perm) = (
            u16::from_le_bytes([e[0], e[1]]),
            u16::from_le_bytes([e[2], e[3]]),
        );
        match tag {
            USER if e[4..] == [0; 4] => root = perm,
            MASK => mask = perm,
            _ => {}
        }
    }
    root & mask & 7 == 7
}

/// The extended attribute `name` on `path`, if it has one.
fn xattr(path: &Path, name: &str) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let p = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let n = std::ffi::CString::new(name).ok()?;
    let mut buf = vec![0u8; 4096];
    // SAFETY: both strings are NUL-terminated and buf is writable for its
    // length; getxattr writes at most that many bytes.
    let r = unsafe { libc::getxattr(p.as_ptr(), n.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    buf.truncate(usize::try_from(r).ok()?);
    Some(buf)
}

fn on_path(dirs: &[PathBuf], name: &str) -> bool {
    dirs.iter().any(|d| d.join(name).is_file())
}

impl Preflight {
    /// Checks against a fake or real root, with the standard bin dirs and
    /// the default socket, all under `root`.
    #[allow(dead_code)] // the tests use it; main passes its own PATH and socket
    pub fn run(root: &Path) -> Vec<Check> {
        let dirs: Vec<PathBuf> = [
            "/usr/local/sbin",
            "/usr/local/bin",
            "/usr/sbin",
            "/usr/bin",
            "/sbin",
            "/bin",
        ]
        .iter()
        .map(|d| under(root, d))
        .collect();
        Self::run_with(
            root,
            &dirs,
            &under(root, aegis_proto::SOCKET),
            &|_| true,
            &|_, _| None,
        )
    }

    pub fn run_with(
        root: &Path,
        path: &[PathBuf],
        socket: &Path,
        unit_active: &dyn Fn(&str) -> bool,
        criu: &CriuRunner<'_>,
    ) -> Vec<Check> {
        let mut out = Vec::new();

        let rel = read(root, "/proc/sys/kernel/osrelease");
        out.push(mk(
            "kernel",
            rel.as_deref().is_some_and(kernel_ok),
            Status::Fail,
            format!("{} (6.12 or newer needed)", rel.clone().unwrap_or_default()),
            match &rel {
                Some(r) => format!("{r} is older than 6.12"),
                None => "can't read the kernel version".into(),
            },
            "Boot a 6.12+ kernel (Rocky 10 ships one).",
        ));

        let cg = read(root, "/proc/mounts").is_some_and(|m| {
            m.lines().any(|l| {
                let f: Vec<_> = l.split_whitespace().collect();
                f.get(1) == Some(&"/sys/fs/cgroup") && f.get(2) == Some(&"cgroup2")
            })
        });
        out.push(mk(
            "cgroup2",
            cg,
            Status::Fail,
            "cgroup2 mounted at /sys/fs/cgroup".into(),
            "cgroup2 is not mounted at /sys/fs/cgroup".into(),
            "Remove systemd.unified_cgroup_hierarchy=0 from the kernel command line and reboot.",
        ));

        let btf = under(root, "/sys/kernel/btf/vmlinux").exists();
        out.push(mk(
            "btf",
            btf,
            Status::Fail,
            "/sys/kernel/btf/vmlinux present".into(),
            "/sys/kernel/btf/vmlinux is missing".into(),
            "Use a kernel built with CONFIG_DEBUG_INFO_BTF=y (Rocky's is).",
        ));

        let lsm = read(root, "/sys/kernel/security/lsm").filter(|l| !l.is_empty());
        let has_bpf = lsm
            .as_deref()
            .is_some_and(|l| l.split(',').any(|x| x == "bpf"));
        let cur = lsm.clone().unwrap_or_default();
        out.push(mk(
            "bpf-lsm",
            has_bpf,
            Status::Fail,
            format!("bpf is in the LSM list ({cur})"),
            match &lsm {
                Some(_) => format!("bpf is not in the LSM list ({cur})"),
                None => "can't read /sys/kernel/security/lsm".into(),
            },
            &if cur.is_empty() {
                // lsm=bpf alone would drop SELinux and the rest.
                "Read the current list with `cat /sys/kernel/security/lsm`, then run \
                 grubby --update-kernel=ALL --args=\"lsm=<that list>,bpf\" \
                 (reboot required)"
                    .to_string()
            } else {
                format!("grubby --update-kernel=ALL --args=\"lsm={cur},bpf\" (reboot required)")
            },
        ));

        let enforcing = read(root, "/sys/fs/selinux/enforce").as_deref() == Some("1");
        out.push(mk(
            "selinux",
            enforcing,
            Status::Warn,
            "SELinux is enforcing".into(),
            "SELinux is not enforcing, or not readable".into(),
            "setenforce 1, and set SELINUX=enforcing in /etc/selinux/config.",
        ));

        // Enforce mode needs nft; in audit mode it is only advice. A
        // missing or unreadable config counts as audit.
        let cfg = read(root, "/etc/aegis-v2/config.toml").unwrap_or_default();
        let enforce = config_enforces(&cfg);
        out.push(mk(
            "nft",
            on_path(path, "nft"),
            if enforce { Status::Fail } else { Status::Warn },
            "nft found".into(),
            if enforce {
                "nft not found, and the config sets mode = \"enforce\"".into()
            } else {
                "nft not found (needed for enforce mode, from v0.2.0)".into()
            },
            "dnf install nftables",
        ));
        // Only filesystem = "overlay" uses criu or the box. Under refuse
        // (the default) both lines pass without probing, so a v0.3 host's
        // exit code is what it was.
        if config_value(&cfg, "quarantine", "filesystem").as_deref() != Some("overlay") {
            for check in ["criu", "box"] {
                out.push(Check {
                    check,
                    status: Status::Pass,
                    detail: "not used (quarantine.filesystem = \"refuse\")".into(),
                    fix: None,
                });
            }
        } else {
            let bad = if enforce { Status::Fail } else { Status::Warn };
            // `criu check`, not `--all`: the extra checks warn about
            // features a box doesn't use and exit 1 on Rocky 10.
            let found = path.iter().map(|d| d.join("criu")).find(|p| p.is_file());
            let (ok, detail) = match &found {
                None => (false, "criu not found".to_string()),
                Some(p) => {
                    let version = criu(p, "--version")
                        .and_then(|(_, t)| t.lines().next().map(|l| l.trim().to_string()))
                        .unwrap_or_else(|| "version unknown".into());
                    match criu(p, "check") {
                        Some((true, _)) => (true, format!("criu check passed ({version})")),
                        Some((false, t)) => (
                            false,
                            format!(
                                "criu check failed ({version}): {}",
                                t.lines()
                                    .rev()
                                    .find(|l| !l.trim().is_empty())
                                    .unwrap_or("")
                                    .trim()
                            ),
                        ),
                        None => (false, format!("criu couldn't be run ({version})")),
                    }
                }
            };
            out.push(mk(
                "criu",
                ok,
                bad,
                detail.clone(),
                detail,
                "dnf install criu, then run criu check as root and read what it says.",
            ));

            let unit = under(root, BOX_UNIT).is_file();
            let honeypot =
                config_value(&cfg, "quarantine", "network").as_deref() == Some("honeypot");
            let socket_down = honeypot && !unit_active(HONEYPOT_BOX_UNIT);
            let dir = config_value(&cfg, "incidents", "dir");
            let elsewhere = dir
                .as_deref()
                .filter(|d| Path::new(d) != Path::new(aegis_proto::INCIDENTS));
            out.push(if let Some(d) = elsewhere {
                Check {
                    check: "box",
                    // aegisd refuses this config in audit mode too.
                    status: Status::Fail,
                    detail: format!(
                        "[incidents] dir is {d}; a box works only with {}",
                        aegis_proto::INCIDENTS
                    ),
                    fix: Some(
                        "Remove [incidents] dir, or set filesystem = \"refuse\"; aegisd \
                         refuses this config."
                            .into(),
                    ),
                }
            } else if !unit {
                Check {
                    check: "box",
                    status: bad,
                    detail: format!("{BOX_UNIT} is missing"),
                    fix: Some("Install the aegis-v2 package.".into()),
                }
            } else if socket_down {
                Check {
                    check: "box",
                    status: Status::Warn,
                    detail: format!(
                        "{HONEYPOT_BOX_UNIT} is not active, so a boxed tree's traffic reaches nothing"
                    ),
                    fix: Some(format!("systemctl enable --now {HONEYPOT_BOX_UNIT}")),
                }
            } else {
                Check {
                    check: "box",
                    status: Status::Pass,
                    detail: format!("{BOX_UNIT} present"),
                    fix: None,
                }
            });
        }

        // Only network = "honeypot" uses any of this. Under drop (the
        // default) the line passes without probing, so a v0.2 host's exit
        // code is what it was. An enforce-mode config acts on honeypot;
        // an audit one only gets advice.
        if config_value(&cfg, "quarantine", "network").as_deref() != Some("honeypot") {
            out.push(Check {
                check: "honeypot",
                status: Status::Pass,
                detail: "not used (quarantine.network = \"drop\")".into(),
                fix: None,
            });
        } else {
            let port = |k: &str, d: u16| {
                config_value(&cfg, "honeypot", k)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(d)
            };
            let (tcp, dns) = (port("tcp_port", 2580), port("dns_port", 2553));
            let mut missing = Vec::new();
            if !unit_active(HONEYPOT_UNIT) {
                missing.push(format!("{HONEYPOT_UNIT} is not active"));
            }
            if !aegis_proto::honeypot_listening(&under(root, "/proc"), tcp, dns).unwrap_or(false) {
                missing.push(format!(
                    "nothing listens on 0.0.0.0 TCP {tcp} and UDP {dns}"
                ));
            }
            // The package makes both; the honeypot runs as the user, and
            // its settings and spool are shared through the group.
            for (file, what) in [("/etc/passwd", "user"), ("/etc/group", "group")] {
                let there = read(root, file).is_some_and(|p| {
                    p.lines()
                        .any(|l| l.split(':').next() == Some(HONEYPOT_USER))
                });
                if !there {
                    missing.push(format!("{what} {HONEYPOT_USER} does not exist"));
                }
            }
            // What the package's %post sets, and can't report failing:
            // without it, filed sessions are never cleared from the spool.
            let acl = [
                (HONEYPOT_SPOOL, "system.posix_acl_access"),
                (HONEYPOT_SPOOL, "system.posix_acl_default"),
                (HONEYPOT_STATE, "system.posix_acl_default"),
            ];
            if !acl
                .iter()
                .all(|(p, a)| xattr(&under(root, p), a).is_some_and(|x| acl_grants_root(&x)))
            {
                missing.push(format!(
                    "root has no rwx ACL on {HONEYPOT_SPOOL}, so aegisd can't clear it"
                ));
            }
            out.push(mk(
                "honeypot",
                missing.is_empty(),
                if enforce { Status::Fail } else { Status::Warn },
                format!(
                    "{HONEYPOT_UNIT} active, ports {tcp}/{dns} listening, user and group {HONEYPOT_USER} exist, spool ACL set"
                ),
                missing.join("; "),
                "Install the aegis-v2 package, then systemctl enable --now aegis-honeypot.socket. \
                 For the ACL: setfacl -m u:root:rwx,d:u:root:rwx /var/lib/aegis-honeypot/spool \
                 && setfacl -m d:u:root:rwx /var/lib/aegis-honeypot",
            ));
        }

        // A root-only socket answers connect with EACCES for everyone
        // else; the daemon is still there.
        let up = match UnixStream::connect(socket) {
            Ok(_) => true,
            Err(e) => e.kind() == std::io::ErrorKind::PermissionDenied,
        };
        out.push(mk(
            "aegisd",
            up,
            Status::Warn,
            format!("aegisd is answering on {}", socket.display()),
            format!("aegisd is not running (no answer on {})", socket.display()),
            "systemctl enable --now aegisd (after installing the package).",
        ));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    struct Fx {
        root: PathBuf,
        _sock: UnixListener,
    }

    fn put(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    /// A root where everything passes, with a live socket.
    fn fixture(name: &str) -> Fx {
        let root = std::env::temp_dir().join(format!("aegisctl-pf-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        put(
            &root,
            "proc/sys/kernel/osrelease",
            "6.12.0-211.el10.x86_64\n",
        );
        put(
            &root,
            "proc/mounts",
            "cgroup2 /sys/fs/cgroup cgroup2 rw 0 0\n",
        );
        put(&root, "sys/kernel/btf/vmlinux", "");
        put(
            &root,
            "sys/kernel/security/lsm",
            "lockdown,capability,yama,selinux,bpf\n",
        );
        put(&root, "sys/fs/selinux/enforce", "1");
        put(&root, "usr/bin/nft", "");
        put(&root, "usr/bin/criu", "");
        put(
            &root,
            "etc/passwd",
            "root:x:0:0::/root:/bin/bash\naegis-honeypot:x:990:990::/:/sbin/nologin\n",
        );
        put(&root, "etc/group", "root:x:0:\naegis-honeypot:x:990:\n");
        put(
            &root,
            "proc/net/tcp",
            "sl local rem st\n0: 00000000:0A14 00000000:0000 0A 0:0\n",
        );
        put(
            &root,
            "proc/net/udp",
            "sl local rem st\n0: 00000000:09F9 00000000:0000 07 0:0\n",
        );
        let s = under(&root, aegis_proto::SOCKET);
        fs::create_dir_all(s.parent().unwrap()).unwrap();
        Fx {
            _sock: UnixListener::bind(&s).unwrap(),
            root,
        }
    }

    /// The ACLs the package sets on the honeypot's state, as setfacl
    /// writes them: root rwx under a rwx mask, on the spool and as the
    /// default for what is made in it and in the state directory.
    fn set_acls(root: &Path, root_perm: u16) {
        let mut v = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (1u16, 7u16, u32::MAX),
            (2, root_perm, 0),
            (4, 7, u32::MAX),
            (0x10, 7, u32::MAX),
            (0x20, 0, u32::MAX),
        ] {
            v.extend(tag.to_le_bytes());
            v.extend(perm.to_le_bytes());
            v.extend(id.to_le_bytes());
        }
        let spool = under(root, HONEYPOT_SPOOL);
        fs::create_dir_all(&spool).unwrap();
        for (p, a) in [
            (&spool, "system.posix_acl_access"),
            (&spool, "system.posix_acl_default"),
            (&under(root, HONEYPOT_STATE), "system.posix_acl_default"),
        ] {
            use std::os::unix::ffi::OsStrExt;
            let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
            let n = std::ffi::CString::new(a).unwrap();
            // SAFETY: NUL-terminated strings and a buffer of the length given.
            let r =
                unsafe { libc::setxattr(c.as_ptr(), n.as_ptr(), v.as_ptr().cast(), v.len(), 0) };
            assert_eq!(r, 0, "setxattr {a}: {}", std::io::Error::last_os_error());
        }
    }

    #[test]
    fn acls_must_give_root_rwx_through_the_mask() {
        let e = |tag: u16, perm: u16, id: u32| {
            let mut v = tag.to_le_bytes().to_vec();
            v.extend(perm.to_le_bytes());
            v.extend(id.to_le_bytes());
            v
        };
        let acl = |es: &[Vec<u8>]| [2u32.to_le_bytes().to_vec(), es.concat()].concat();
        let base = [e(1, 7, u32::MAX), e(4, 7, u32::MAX), e(0x20, 0, u32::MAX)];
        let ok = acl(&[base.to_vec(), vec![e(2, 7, 0), e(0x10, 7, u32::MAX)]].concat());
        assert!(acl_grants_root(&ok));
        // No named root entry; root's entry cut down by the mask or by
        // itself; another user's entry; a bad header or length.
        assert!(!acl_grants_root(&acl(&base)));
        assert!(!acl_grants_root(&acl(&[
            base.to_vec(),
            vec![e(2, 7, 0), e(0x10, 5, u32::MAX)]
        ]
        .concat())));
        assert!(!acl_grants_root(&acl(&[
            base.to_vec(),
            vec![e(2, 6, 0), e(0x10, 7, u32::MAX)]
        ]
        .concat())));
        assert!(!acl_grants_root(&acl(&[
            base.to_vec(),
            vec![e(2, 7, 990), e(0x10, 7, u32::MAX)]
        ]
        .concat())));
        assert!(!acl_grants_root(&ok[..ok.len() - 1]));
        assert!(!acl_grants_root(&[&[1, 0, 0, 0][..], &ok[4..]].concat()));
        assert!(!acl_grants_root(&[]));
    }

    fn get<'a>(c: &'a [Check], name: &str) -> &'a Check {
        c.iter().find(|c| c.check == name).unwrap()
    }

    #[test]
    fn all_pass_fixture_exits_0() {
        let f = fixture("pass");
        let c = Preflight::run(&f.root);
        assert_eq!(c.len(), 10);
        assert!(c.iter().all(|c| c.status == Status::Pass), "{c:?}");
        assert_eq!(exit_code(&c), 0);
    }

    #[test]
    fn lsm_missing_bpf_fails_with_grubby_hint() {
        let f = fixture("lsm");
        put(
            &f.root,
            "sys/kernel/security/lsm",
            "lockdown,capability,selinux\n",
        );
        let c = Preflight::run(&f.root);
        let l = get(&c, "bpf-lsm");
        assert_eq!(l.status, Status::Fail);
        let fix = l.fix.as_deref().unwrap();
        assert!(fix.contains(
            r#"grubby --update-kernel=ALL --args="lsm=lockdown,capability,selinux,bpf""#
        ));
        assert!(fix.contains("reboot required"));
        assert_eq!(exit_code(&c), 1);
    }

    #[test]
    fn unreadable_lsm_list_never_suggests_a_bare_list() {
        let f = fixture("nolsm");
        fs::remove_file(f.root.join("sys/kernel/security/lsm")).unwrap();
        let c = Preflight::run(&f.root);
        let l = get(&c, "bpf-lsm");
        assert_eq!(l.status, Status::Fail);
        let fix = l.fix.as_deref().unwrap();
        assert!(!fix.contains("lsm=,bpf"), "{fix}");
        assert!(fix.contains("cat /sys/kernel/security/lsm"));
        assert!(fix.contains("lsm=<that list>,bpf"));
        assert!(fix.contains("reboot required"));
    }

    #[test]
    fn kernel_versions() {
        for (s, ok) in [
            ("6.12.0-211.el10.x86_64", true),
            ("6.12", true),
            ("6.13.1", true),
            ("7.0.0", true),
            ("6.11.9", false),
            ("5.14.0-503.el9", false),
            ("6", false),
            ("", false),
            ("garbage", false),
            ("v6.12", true),
            ("6.x", false),
        ] {
            assert_eq!(kernel_ok(s), ok, "{s:?}");
        }
    }

    #[test]
    fn old_kernel_fails() {
        let f = fixture("old");
        put(
            &f.root,
            "proc/sys/kernel/osrelease",
            "5.14.0-503.el9.x86_64\n",
        );
        let c = Preflight::run(&f.root);
        assert_eq!(get(&c, "kernel").status, Status::Fail);
        assert_eq!(exit_code(&c), 1);
    }

    #[test]
    fn warns_alone_exit_2() {
        let f = fixture("warn");
        fs::remove_file(f.root.join("usr/bin/criu")).unwrap();
        fs::remove_file(f.root.join("usr/bin/nft")).unwrap();
        put(&f.root, "sys/fs/selinux/enforce", "0");
        let c = Preflight::run(&f.root);
        // Refuse (no config): criu is not used, whatever the host has.
        assert_eq!(get(&c, "criu").status, Status::Pass);
        // Audit mode never touches nftables: missing it is only a warning.
        assert_eq!(get(&c, "nft").status, Status::Warn);
        assert!(get(&c, "nft").detail.contains("enforce mode"));
        assert_eq!(exit_code(&c), 2);
    }

    #[test]
    fn missing_nft_fails_when_the_config_enforces() {
        let f = fixture("nft-enforce");
        fs::remove_file(f.root.join("usr/bin/nft")).unwrap();
        put(
            &f.root,
            "etc/aegis-v2/config.toml",
            "[scoring]\nmode = \"audit\"\n[general]\nmode = \"enforce\" # on\n",
        );
        let c = Preflight::run(&f.root);
        assert_eq!(get(&c, "nft").status, Status::Fail);
        assert_eq!(exit_code(&c), 1);
        // Unreadable or audit configs stay a warning.
        put(
            &f.root,
            "etc/aegis-v2/config.toml",
            "[general]\nmode = \"audit\"\n",
        );
        assert_eq!(get(&Preflight::run(&f.root), "nft").status, Status::Warn);
    }

    #[test]
    fn honeypot_line_follows_the_network_mode() {
        let f = fixture("hp");
        let sock = under(&f.root, aegis_proto::SOCKET);
        let bin = [under(&f.root, "/usr/bin")];
        let run =
            |active: bool| Preflight::run_with(&f.root, &bin, &sock, &|_| active, &|_, _| None);
        let honey = |extra: &str| {
            put(&f.root, "etc/aegis-v2/config.toml", extra);
            run(true)
        };
        // Drop (the default): not used, passes whatever the host has.
        fs::remove_file(f.root.join("proc/net/tcp")).unwrap();
        put(&f.root, "etc/passwd", "root:x:0:0::/root:/bin/bash\n");
        let c = run(false);
        assert_eq!(get(&c, "honeypot").status, Status::Pass);
        assert!(get(&c, "honeypot").detail.contains("not used"));
        // A v0.2.3-shaped host (no honeypot anything, drop config, enforce
        // or not) keeps the exit code it had before this check existed.
        assert_eq!(exit_code(&c), 0);
        put(
            &f.root,
            "etc/aegis-v2/config.toml",
            "[general]\nmode = \"enforce\"\n",
        );
        assert_eq!(exit_code(&run(false)), 0);
        // With everything in place under honeypot: pass.
        put(
            &f.root,
            "proc/net/tcp",
            "sl local rem st\n0: 00000000:0A14 00000000:0000 0A 0:0\n",
        );
        put(
            &f.root,
            "etc/passwd",
            "aegis-honeypot:x:990:990::/:/sbin/nologin\n",
        );
        set_acls(&f.root, 7);
        assert_eq!(
            get(&honey("[quarantine]\nnetwork = \"honeypot\"\n"), "honeypot").status,
            Status::Pass
        );
        // A %post whose setfacl failed leaves root without it: filing
        // would stop with nothing said.
        set_acls(&f.root, 5);
        put(
            &f.root,
            "etc/aegis-v2/config.toml",
            "[general]\nmode = \"enforce\"\n[quarantine]\nnetwork = \"honeypot\"\n",
        );
        let h = get(&run(true), "honeypot").clone();
        assert_eq!(h.status, Status::Fail);
        assert_eq!(
            h.detail,
            "root has no rwx ACL on /var/lib/aegis-honeypot/spool, so aegisd can't clear it"
        );
        set_acls(&f.root, 7);
        // The group alone missing fails an enforce config: the honeypot
        // can't run as its group, nor read its settings.
        put(&f.root, "etc/group", "root:x:0:\n");
        put(
            &f.root,
            "etc/aegis-v2/config.toml",
            "[general]\nmode = \"enforce\"\n[quarantine]\nnetwork = \"honeypot\"\n",
        );
        let h = get(&run(true), "honeypot").clone();
        assert_eq!(h.status, Status::Fail);
        assert_eq!(h.detail, "group aegis-honeypot does not exist");
        fs::remove_file(f.root.join("proc/net/tcp")).unwrap();
        put(&f.root, "etc/passwd", "root:x:0:0::/root:/bin/bash\n");
        // network = "honeypot" in an audit config is still advice...
        put(
            &f.root,
            "etc/aegis-v2/config.toml",
            "[quarantine]\nnetwork = \"honeypot\"\n",
        );
        let h = get(&run(false), "honeypot").clone();
        assert_eq!(h.status, Status::Warn);
        for want in [
            "not active",
            "nothing listens",
            "user aegis-honeypot does not exist",
            "group aegis-honeypot does not exist",
        ] {
            assert!(h.detail.contains(want), "{want}: {}", h.detail);
        }
        // ...and a failure once the config enforces.
        put(
            &f.root,
            "etc/aegis-v2/config.toml",
            "[general]\nmode = \"enforce\"\n[quarantine]\nnetwork = \"honeypot\"\n",
        );
        assert_eq!(get(&run(false), "honeypot").status, Status::Fail);
    }

    #[test]
    fn box_lines_follow_the_filesystem_mode() {
        use std::cell::{Cell, RefCell};
        let f = fixture("box");
        let sock = under(&f.root, aegis_proto::SOCKET);
        let bin = [under(&f.root, "/usr/bin")];
        let calls = RefCell::new(Vec::new());
        let check_ok = Cell::new(true);
        let socket_up = Cell::new(true);
        let criu = |p: &Path, a: &str| {
            calls.borrow_mut().push(a.to_string());
            assert_eq!(p, f.root.join("usr/bin/criu"));
            Some(if a == "--version" {
                (true, "Version: 4.2\n".to_string())
            } else if check_ok.get() {
                (true, "Looks good.\n".to_string())
            } else {
                (
                    false,
                    "Error (criu/cr-check.c:1): no ptrace\n\n".to_string(),
                )
            })
        };
        let run = || {
            Preflight::run_with(
                &f.root,
                &bin,
                &sock,
                &|u| u != HONEYPOT_BOX_UNIT || socket_up.get(),
                &criu,
            )
        };
        let cfg = |body: &str| put(&f.root, "etc/aegis-v2/config.toml", body);

        // Refuse: both pass whatever the host has, and nothing is run,
        // so the fixture exits 0 as it did under v0.3. (v0.3 warned when
        // criu was missing; the package requires criu, so no installed
        // host is missing it.)
        for body in [
            "",
            "[general]\nmode = \"enforce\"\n[quarantine]\nfilesystem = \"refuse\"\n",
        ] {
            cfg(body);
            let c = run();
            for l in ["criu", "box"] {
                assert_eq!(get(&c, l).status, Status::Pass, "{l}");
                assert!(get(&c, l).detail.contains("not used"), "{l}");
            }
            assert_eq!(exit_code(&c), 0);
        }
        fs::remove_file(f.root.join("usr/bin/criu")).unwrap();
        cfg("");
        assert_eq!(exit_code(&run()), 0);
        assert!(calls.borrow().is_empty());
        put(&f.root, "usr/bin/criu", "");

        // Overlay, enforce: criu check runs, and its failure fails.
        let enforce = "[general]\nmode = \"enforce\"\n[quarantine]\nfilesystem = \"overlay\"\n";
        put(&f.root, BOX_UNIT.trim_start_matches('/'), "");
        cfg(enforce);
        let c = run();
        assert_eq!(get(&c, "criu").detail, "criu check passed (Version: 4.2)");
        assert_eq!(get(&c, "box").status, Status::Pass);
        assert_eq!(exit_code(&c), 0);
        assert_eq!(*calls.borrow(), ["--version", "check"]);
        check_ok.set(false);
        let l = get(&run(), "criu").clone();
        assert_eq!(l.status, Status::Fail);
        assert_eq!(
            l.detail,
            "criu check failed (Version: 4.2): Error (criu/cr-check.c:1): no ptrace"
        );
        // ...and is only a warning in audit mode, which never boxes.
        cfg("[quarantine]\nfilesystem = \"overlay\"\n");
        assert_eq!(get(&run(), "criu").status, Status::Warn);
        check_ok.set(true);
        fs::remove_file(f.root.join("usr/bin/criu")).unwrap();
        cfg(enforce);
        let l = get(&run(), "criu").clone();
        assert_eq!(
            (l.status, l.detail.as_str()),
            (Status::Fail, "criu not found")
        );
        put(&f.root, "usr/bin/criu", "");

        // The box line: the unit file, then in honeypot mode the socket.
        fs::remove_file(under(&f.root, BOX_UNIT)).unwrap();
        let b = get(&run(), "box").clone();
        assert_eq!(b.status, Status::Fail);
        assert!(
            b.detail.contains("aegis-box@.service is missing"),
            "{}",
            b.detail
        );
        put(&f.root, BOX_UNIT.trim_start_matches('/'), "");
        set_acls(&f.root, 7);
        cfg("[general]\nmode = \"enforce\"\n[quarantine]\nfilesystem = \"overlay\"\nnetwork = \"honeypot\"\n");
        assert_eq!(get(&run(), "box").status, Status::Pass);
        socket_up.set(false);
        let b = get(&run(), "box").clone();
        assert_eq!(b.status, Status::Warn);
        assert!(b.detail.contains(HONEYPOT_BOX_UNIT), "{}", b.detail);

        // The helper and the policy know only the default incidents
        // directory: anything else fails the box line, as aegisd refuses it.
        socket_up.set(true);
        cfg(&format!("{enforce}[incidents]\ndir = \"/srv/incidents\"\n"));
        let b = get(&run(), "box").clone();
        assert_eq!(b.status, Status::Fail);
        assert!(b.detail.contains("/srv/incidents"), "{}", b.detail);
        cfg(&format!(
            "{enforce}[incidents]\ndir = \"/var/lib/aegis-v2/incidents\"\n"
        ));
        assert_eq!(get(&run(), "box").status, Status::Pass);
        // aegisd refuses that config in audit mode too, so it fails there.
        cfg("[quarantine]\nfilesystem = \"overlay\"\n[incidents]\ndir = \"/srv/incidents\"\n");
        assert_eq!(get(&run(), "box").status, Status::Fail);
    }

    #[test]
    fn honeypot_ports_come_from_the_config() {
        let f = fixture("hp-ports");
        let sock = under(&f.root, aegis_proto::SOCKET);
        put(
            &f.root,
            "etc/aegis-v2/config.toml",
            "[quarantine]\nnetwork = \"honeypot\"\n[honeypot]\ntcp_port = 3000\ndns_port = 3001\n",
        );
        let c = Preflight::run_with(&f.root, &[], &sock, &|_| true, &|_, _| None);
        assert!(get(&c, "honeypot").detail.contains("TCP 3000 and UDP 3001"));
    }
}
