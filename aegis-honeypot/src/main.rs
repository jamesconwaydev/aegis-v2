// SPDX-License-Identifier: MIT OR Apache-2.0
//! aegis-honeypot: answers whatever a quarantined tree under observation
//! tries to reach, and records it. Started by `aegis-honeypot.socket`,
//! which binds the ports as root and hands over the sockets; this
//! process never holds root or a capability, and refuses to start if it
//! does. `aegis-honeypot-box.socket`, when enabled, passes a second set
//! of the same sockets, made in the `aegis-hp` namespace boxes reach;
//! they're served alike.

mod ca;
mod dispatch;
mod dns;
mod hello;
mod http;
mod mail;
mod pcap;
mod serve;
mod session;
mod shell;
mod smtp;
mod ssh;
mod udp;
mod upload;
mod web;

use std::os::fd::{FromRawFd, RawFd};
use std::path::PathBuf;
use std::process::ExitCode;
use std::rc::Rc;
use std::time::Duration;

use aegis_proto::honeypot::{HoneypotConfig, Protocol};
use anyhow::{bail, Context, Result};
use serde::Deserialize;

use serve::{accept, accept_box, Server};
use session::{Slots, FLOOR};

/// aegisd writes the `[honeypot]` table here, and only that: its own
/// config is root's alone and can hold secrets.
const CONFIG: &str = "/run/aegis-honeypot/config.toml";
/// The unit's StateDirectory, when systemd doesn't say.
const STATE: &str = "/var/lib/aegis-honeypot";

/// Why this process must not run, or None. Root (any uid or gid, or a
/// supplementary group 0) or any capability in the permitted, effective
/// or ambient set refuses; so does a status it can't read those from.
fn refusal(status: &str) -> Option<String> {
    let field = |k: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix(':'))
            .map(str::trim)
    };
    // Real, effective, saved and filesystem uid.
    let uids: Vec<&str> = field("Uid").unwrap_or("").split_whitespace().collect();
    if uids.len() != 4 || uids.contains(&"0") {
        return Some(format!("refusing to run as root (Uid {uids:?})"));
    }
    let gids: Vec<&str> = field("Gid").unwrap_or("").split_whitespace().collect();
    if gids.len() != 4 || gids.contains(&"0") {
        return Some(format!("refusing to run in group root (Gid {gids:?})"));
    }
    match field("Groups") {
        Some(g) if !g.split_whitespace().any(|x| x == "0") => {}
        g => return Some(format!("refusing to run in group root (Groups {g:?})")),
    }
    ["CapPrm", "CapEff", "CapAmb"]
        .into_iter()
        .find_map(|k| match field(k) {
            Some(v) if !v.is_empty() && v.bytes().all(|b| b == b'0') => None,
            v => Some(format!(
                "refusing to run with capabilities ({k} {})",
                v.unwrap_or("missing")
            )),
        })
}

/// The file aegisd writes: `[honeypot]` and nothing else.
fn config(src: &str) -> Result<HoneypotConfig> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct File {
        #[serde(default)]
        honeypot: HoneypotConfig,
    }
    Ok(toml::from_str::<File>(src)?.honeypot)
}

/// The sockets systemd passed (sd_listen_fds(3)).
fn listen_fds(pid: Option<&str>, fds: Option<&str>, me: u32) -> Result<Vec<RawFd>> {
    if pid.and_then(|p| p.parse::<u32>().ok()) != Some(me) {
        bail!("no sockets from systemd; start aegis-honeypot.socket, not the service");
    }
    let n: RawFd = fds
        .and_then(|n| n.parse().ok())
        .filter(|n| (0..=1024).contains(n))
        .context("LISTEN_FDS is not a count from 0 to 1024")?;
    // sd_listen_fds(3): the first passed fd is always 3.
    Ok((3..3 + n).collect())
}

/// An int-valued SOL_SOCKET option of `fd`, or None when it has none.
fn sockopt(fd: RawFd, opt: libc::c_int) -> Option<libc::c_int> {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `v`; a bad fd
    // is only an error.
    let r = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, opt, (&raw mut v).cast(), &mut len) };
    (r == 0).then_some(v)
}

/// Whether `fd` is a listening socket. A unit that passes anything else
/// would have the accept loop failing forever.
fn listening(fd: RawFd) -> bool {
    sockopt(fd, libc::SO_ACCEPTCONN) == Some(1)
}

/// Whether `fd` is a datagram socket, as dns-udp must be.
fn datagram(fd: RawFd) -> bool {
    sockopt(fd, libc::SO_TYPE) == Some(libc::SOCK_DGRAM)
}

/// The local port `fd` is bound to, IPv4 or IPv6.
fn local_port(fd: RawFd) -> Option<u16> {
    // SAFETY: zeroed is a valid sockaddr_storage, and getsockname writes
    // at most `len` bytes into it; a bad fd is only an error.
    let mut sa: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if unsafe { libc::getsockname(fd, (&raw mut sa).cast(), &mut len) } != 0 {
        return None;
    }
    // SAFETY: ss_family says which of the two the storage holds.
    match libc::c_int::from(sa.ss_family) {
        libc::AF_INET => Some(u16::from_be(unsafe {
            (*(&raw const sa).cast::<libc::sockaddr_in>()).sin_port
        })),
        libc::AF_INET6 => Some(u16::from_be(unsafe {
            (*(&raw const sa).cast::<libc::sockaddr_in6>()).sin6_port
        })),
        _ => None,
    }
}

/// Which of the honeypot's sockets `fd` is: `tcp`, `dns-tcp` or
/// `dns-udp`. A socket unit gives every socket it passes the same name,
/// so they're told apart by type and port. A port that isn't in
/// `[honeypot]` means the unit and aegisd's config disagree, and
/// aegisd's redirects would land on nothing: that refuses.
fn role(fd: RawFd, cfg: &HoneypotConfig) -> Result<&'static str> {
    let port = local_port(fd);
    Ok(match (datagram(fd), listening(fd), port) {
        (true, _, Some(p)) if p == cfg.dns_port => "dns-udp",
        (false, true, Some(p)) if p == cfg.dns_port => "dns-tcp",
        (false, true, Some(p)) if p == cfg.tcp_port => "tcp",
        _ => bail!(
            "socket fd {fd} on port {} is none of a listener on tcp_port {}, a \
             listener on dns_port {} or a datagram socket on dns_port; \
             aegis-honeypot.socket's ports must match [honeypot] in aegisd's config",
            port.map_or("unknown".into(), |p| p.to_string()),
            cfg.tcp_port,
            cfg.dns_port
        ),
    })
}

/// The passed sockets by role: tcp, which must be there, then dns-tcp
/// and dns-udp if passed. One of each at most.
fn roles(fds: &[RawFd], cfg: &HoneypotConfig) -> Result<(RawFd, Option<RawFd>, Option<RawFd>)> {
    let mut by_role: Vec<(&str, RawFd)> = Vec::new();
    for &fd in fds {
        let r = role(fd, cfg)?;
        if by_role.iter().any(|&(n, _)| n == r) {
            bail!("two {r} sockets from systemd; check aegis-honeypot.socket");
        }
        by_role.push((r, fd));
    }
    let fd = |r: &str| by_role.iter().find(|&&(n, _)| n == r).map(|&(_, fd)| fd);
    let tcp = fd("tcp").with_context(|| {
        format!(
            "systemd passed no listener on tcp_port {}; check aegis-honeypot.socket",
            cfg.tcp_port
        )
    })?;
    Ok((tcp, fd("dns-tcp"), fd("dns-udp")))
}

/// One set of the honeypot's sockets: tcp, then dns-tcp and dns-udp if
/// passed.
type Set = (RawFd, Option<RawFd>, Option<RawFd>);

/// The name `aegis-honeypot-box.socket` gives its sockets.
const BOX: &str = "box";

/// The passed sockets as two sets: the host's, which must be there, and
/// the ones named `box`, if any, each sorted by `roles`. Without a name
/// for every socket, they're all the host's, as before boxes.
fn sets(fds: &[RawFd], names: Option<&str>, cfg: &HoneypotConfig) -> Result<(Set, Option<Set>)> {
    let names: Vec<&str> = names.map_or_else(Vec::new, |n| n.split(':').collect());
    let named = names.len() == fds.len();
    let (boxed, host): (Vec<_>, Vec<_>) = fds
        .iter()
        .zip(0..)
        .partition(|&(_, i)| named && names[i] == BOX);
    let fds = |v: Vec<(&RawFd, usize)>| v.into_iter().map(|(&fd, _)| fd).collect::<Vec<_>>();
    let host = roles(&fds(host), cfg)?;
    if boxed.is_empty() {
        return Ok((host, None));
    }
    let boxed = roles(&fds(boxed), cfg).context("aegis-honeypot-box.socket")?;
    Ok((host, Some(boxed)))
}

/// systemd's StateDirectory, the first one when it lists several. The
/// CA lives here and the spool beneath it: aegisd walks only the spool.
fn state(dirs: Option<&str>) -> PathBuf {
    let first = dirs
        .and_then(|s| s.split(':').next())
        .filter(|s| !s.is_empty());
    PathBuf::from(first.unwrap_or(STATE))
}

/// What the fake shell says the host is: the real one, its name in
/// short form as a prompt shows it.
fn shell_host(hostname: &str, release: &str, version: &str) -> shell::Host {
    let name = hostname.trim();
    shell::Host {
        name: name.split('.').next().unwrap_or(name).to_string(),
        release: release.trim().to_string(),
        version: version.trim().to_string(),
        arch: std::env::consts::ARCH.to_string(),
    }
}

/// Why a task that should run for good stopped; never, for no task.
async fn ended(task: Option<tokio::task::JoinHandle<()>>) -> String {
    match task {
        Some(t) => t
            .await
            .map_or_else(|e| e.to_string(), |()| "stopped".into()),
        None => std::future::pending().await,
    }
}

fn run() -> Result<()> {
    let status = std::fs::read_to_string("/proc/self/status").context("/proc/self/status")?;
    if let Some(why) = refusal(&status) {
        bail!(why);
    }
    let cfg = std::fs::read_to_string(CONFIG)
        .map_err(anyhow::Error::from)
        .and_then(|s| config(&s))
        .with_context(|| {
            format!("{CONFIG} (aegisd writes it when quarantine.network = \"honeypot\")")
        })?;
    let env = |k| std::env::var(k).ok();
    let ((tcp, dns, dns_udp), boxed) = sets(
        &listen_fds(
            env("LISTEN_PID").as_deref(),
            env("LISTEN_FDS").as_deref(),
            std::process::id(),
        )?,
        env("LISTEN_FDNAMES").as_deref(),
        &cfg,
    )?;
    if let Some(d) = dns_udp {
        udp::pktinfo(d).context("dns-udp: IP_PKTINFO")?;
    }
    if let Some(d) = boxed.and_then(|b| b.2) {
        udp::pktinfo(d).context("box-dns-udp: IP_PKTINFO")?;
    }
    // Once, here: each session checks free space on it before creating
    // anything of its own.
    let state = state(env("STATE_DIRECTORY").as_deref());
    let spool = state.join("spool");
    session::shared_dir(&spool).with_context(|| spool.display().to_string())?;
    let kernel = |f: &str| {
        let p = format!("/proc/sys/kernel/{f}");
        std::fs::read_to_string(&p).with_context(|| p)
    };
    let host = kernel("hostname")?;
    let tls = ca::config(ca::Certs::load(&state, host.trim())?)?;
    let shell = shell_host(&host, &kernel("osrelease")?, &kernel("version")?);
    let mail = format!("mail.{}", shell.name);
    let ssh = ssh::Ssh::load(&state, shell)?;
    let srv = Rc::new(Server {
        spool,
        max_bytes: cfg.max_session_bytes,
        max_time: Duration::from_secs(cfg.session_seconds),
        floor: FLOOR,
        slots: Slots::default(),
        udp_slots: udp::slots(),
        names: Default::default(),
        tls,
        mail,
        ssh,
        ssh_slots: ssh::slots(),
    });

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    tokio::task::LocalSet::new().block_on(&rt, async move {
        let listener = |fd: RawFd| -> Result<tokio::net::TcpListener> {
            // SAFETY: systemd passed this fd to us alone, and nothing else
            // in the process takes ownership of it.
            let l = unsafe { std::net::TcpListener::from_raw_fd(fd) };
            l.set_nonblocking(true)?;
            Ok(tokio::net::TcpListener::from_std(l)?)
        };
        // Nothing redirects to dns-tcp, but a client that finds the port
        // gets DNS.
        // `boxed`: the box set, where only what aegis-hp NATed is served.
        let serve_dns_tcp = |fd: Option<RawFd>, boxed: bool| -> Result<_> {
            fd.map(|d| {
                let l = listener(d)?;
                let (srv, dns) = (srv.clone(), Some(Protocol::Dns));
                Ok(if boxed {
                    tokio::task::spawn_local(accept_box(srv, l, dns))
                } else {
                    tokio::task::spawn_local(accept(srv, l, dns))
                })
            })
            .transpose()
        };
        let serve_dns_udp = |fd: Option<RawFd>, boxed: bool| -> Result<_> {
            fd.map(|d| {
                // SAFETY: as for the listeners.
                let s = unsafe { std::net::UdpSocket::from_raw_fd(d) };
                s.set_nonblocking(true)?;
                let s = tokio::net::UdpSocket::from_std(s)?;
                Ok(tokio::task::spawn_local(udp::serve(srv.clone(), s, boxed)))
            })
            .transpose()
        };
        let (dns_tcp_task, dns_udp_task) =
            (serve_dns_tcp(dns, false)?, serve_dns_udp(dns_udp, false)?);
        // The box set gets the same handlers, so sessions file alike.
        let (box_tcp, box_dns_tcp, box_dns_udp) = match boxed {
            Some((t, d, u)) => {
                let l = listener(t)?;
                let t = tokio::task::spawn_local(accept_box(srv.clone(), l, None));
                (Some(t), serve_dns_tcp(d, true)?, serve_dns_udp(u, true)?)
            }
            None => (None, None, None),
        };
        let tcp = listener(tcp)?;
        // Any of them stopping exits the process, so systemd restarts all
        // of it rather than it running on half-deaf.
        tokio::select! {
            () = accept(srv, tcp, None) => bail!("tcp: stopped"),
            why = ended(dns_tcp_task) => bail!("dns-tcp: {why}"),
            why = ended(dns_udp_task) => bail!("dns-udp: {why}"),
            why = ended(box_tcp) => bail!("box-tcp: {why}"),
            why = ended(box_dns_tcp) => bail!("box-dns-tcp: {why}"),
            why = ended(box_dns_udp) => bail!("box-dns-udp: {why}"),
        }
    })
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aegis-honeypot: {e:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "Name:\taegis-honeypot\nUmask:\t0022\nState:\tS (sleeping)\n\
        Uid:\t991\t991\t991\t991\nGid:\t991\t991\t991\t991\nGroups:\t991 \n\
        CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n\
        CapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\n\
        CapAmb:\t0000000000000000\nNoNewPrivs:\t1\n";

    #[test]
    fn an_unprivileged_status_may_run() {
        assert_eq!(refusal(STATUS), None);
    }

    #[test]
    fn root_or_any_capability_refuses() {
        for (from, to) in [
            ("Uid:\t991\t991\t991\t991", "Uid:\t0\t0\t0\t0"),
            ("Uid:\t991\t991\t991\t991", "Uid:\t991\t0\t991\t991"),
            ("Uid:\t991\t991\t991\t991", "Uid:\t991\t991\t0\t991"),
            ("Gid:\t991\t991\t991\t991", "Gid:\t0\t991\t991\t991"),
            ("Gid:\t991\t991\t991\t991", "Gid:\t991\t991\t991\t0"),
            ("Groups:\t991 ", "Groups:\t991 0 "),
            ("Groups:\t991 ", "Groups:\t0"),
            ("CapPrm:\t0000000000000000", "CapPrm:\t0000000000000400"),
            ("CapEff:\t0000000000000000", "CapEff:\t0000000000002000"),
            ("CapAmb:\t0000000000000000", "CapAmb:\t0000000000000001"),
            // Unreadable is not "no".
            ("CapEff:\t0000000000000000\n", ""),
            ("Uid:\t991\t991\t991\t991\n", ""),
            ("Gid:\t991\t991\t991\t991\n", ""),
            ("Groups:\t991 \n", ""),
            ("CapPrm:\t0000000000000000", "CapPrm:\t"),
        ] {
            let s = STATUS.replace(from, to);
            assert_ne!(s, STATUS);
            assert!(refusal(&s).is_some(), "{to:?}");
        }
        // The bounding set alone grants nothing.
        assert_eq!(refusal(&STATUS.replace("000001ffffffffff", "0")), None);
    }

    #[test]
    fn config_reads_what_aegisd_writes() {
        let want = HoneypotConfig {
            max_session_bytes: 10,
            session_seconds: 20,
            ..HoneypotConfig::default()
        };
        // What aegisd writes; its own test checks it writes this shape.
        let text = "[honeypot]\ntcp_port = 2580\ndns_port = 2553\nmax_session_bytes = 10\n\
                    session_seconds = 20\nmax_tasks = 256\nmax_incidents = 32\n";
        assert_eq!(config(text).unwrap(), want);
        assert_eq!(config("").unwrap(), HoneypotConfig::default());
        // Anything but [honeypot] means the wrong file, so it's refused.
        let e = format!("{:#}", config("[telemetry]\njsonl = \"/x\"\n").unwrap_err());
        assert!(e.contains("telemetry"), "{e}");
    }

    #[test]
    fn only_listening_sockets_are_served() {
        use std::os::fd::AsRawFd;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(listening(l.as_raw_fd()));
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        assert!(!listening(c.as_raw_fd()));
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(!listening(u.as_raw_fd()));
        assert!(!listening(-1));
    }

    #[test]
    fn only_datagram_sockets_are_served_as_dns_udp() {
        use std::os::fd::AsRawFd;
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(datagram(u.as_raw_fd()));
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(!datagram(l.as_raw_fd()));
        assert!(!datagram(-1));
    }

    #[tokio::test]
    async fn a_dns_task_that_stops_is_noticed() {
        use std::time::Duration;
        use tokio::time::timeout;
        let wait = Duration::from_secs(1);
        tokio::task::LocalSet::new()
            .run_until(async {
                let h = tokio::task::spawn_local(async { panic!("boom") });
                let why = timeout(wait, ended(Some(h)))
                    .await
                    .expect("a panic went unnoticed");
                assert!(why.contains("panicked"), "{why}");
                let h = tokio::task::spawn_local(async {});
                let why = timeout(wait, ended(Some(h)))
                    .await
                    .expect("a return went unnoticed");
                assert_eq!(why, "stopped");
                // No socket, no task: nothing to wait for.
                assert!(timeout(Duration::from_millis(10), ended(None))
                    .await
                    .is_err());
            })
            .await;
    }

    #[test]
    fn the_shell_names_the_host_in_short_form() {
        let h = shell_host("web1.example.com\n", "6.12.0\n", "#1 SMP\n");
        assert_eq!(
            (h.name.as_str(), h.release.as_str(), h.version.as_str()),
            ("web1", "6.12.0", "#1 SMP")
        );
        assert_eq!(shell_host("web1", "", "").name, "web1");
    }

    #[test]
    fn spool_sits_under_the_first_state_directory() {
        for (state, want) in [
            (None, "/var/lib/aegis-honeypot/spool"),
            (Some(""), "/var/lib/aegis-honeypot/spool"),
            (Some("/s"), "/s/spool"),
            (Some("/s:/t"), "/s/spool"),
        ] {
            assert_eq!(
                super::state(state).join("spool"),
                PathBuf::from(want),
                "{state:?}"
            );
        }
    }

    #[test]
    fn config_keeps_aegisds_bounds() {
        for (body, msg) in [
            ("[honeypot]\nmax_session_bytes = 0\n", "at least 1"),
            ("[honeypot]\nsession_seconds = 0\n", "at least 1"),
            ("[honeypot]\ntcp_port = 80\n", "1024 to 65535"),
            ("[honeypot]\nbogus = 1\n", "bogus"),
            ("[honeypot\n", ""),
        ] {
            let e = format!("{:#}", config(body).unwrap_err());
            assert!(e.contains(msg), "{body:?}: {e}");
        }
    }

    #[test]
    fn systemd_sockets_start_at_fd_3() {
        assert_eq!(listen_fds(Some("42"), Some("3"), 42).unwrap(), [3, 4, 5]);
        assert!(listen_fds(Some("42"), Some("0"), 42).unwrap().is_empty());
    }

    #[test]
    fn sockets_for_someone_else_or_uncounted_are_refused() {
        for (pid, n) in [
            (None, Some("1")),
            (Some("41"), Some("1")),
            (Some("42"), None),
            (Some("42"), Some("x")),
            (Some("42"), Some("-1")),
            (Some("42"), Some("1025")),
            (Some("42"), Some("2147483647")),
        ] {
            assert!(listen_fds(pid, n, 42).is_err(), "{pid:?} {n:?}");
        }
    }

    #[test]
    fn sockets_are_told_apart_by_type_and_port() {
        use std::os::fd::AsRawFd;
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dns = std::net::TcpListener::bind("[::1]:0")
            .or_else(|_| std::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let dns_port = dns.local_addr().unwrap().port();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let cfg = |tcp_port, dns_port| HoneypotConfig {
            tcp_port,
            dns_port,
            ..HoneypotConfig::default()
        };
        let c = cfg(tcp.local_addr().unwrap().port(), dns_port);
        assert_eq!(role(tcp.as_raw_fd(), &c).unwrap(), "tcp");
        assert_eq!(role(dns.as_raw_fd(), &c).unwrap(), "dns-tcp");
        let c = cfg(c.tcp_port, udp.local_addr().unwrap().port());
        assert_eq!(role(udp.as_raw_fd(), &c).unwrap(), "dns-udp");

        // A unit out of step with [honeypot] is refused, and says so.
        let off = cfg(1, 2);
        for fd in [tcp.as_raw_fd(), udp.as_raw_fd(), -1] {
            let e = format!("{:#}", role(fd, &off).unwrap_err());
            assert!(e.contains("must match [honeypot]"), "{e}");
        }
        // A connected stream on the tcp port is no listener.
        let conn = std::net::TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
        let c = cfg(conn.local_addr().unwrap().port(), 2);
        assert!(role(conn.as_raw_fd(), &c).is_err());
    }

    #[test]
    fn sockets_need_one_tcp_listener_and_no_role_twice() {
        use std::os::fd::AsRawFd;
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let c = HoneypotConfig {
            tcp_port: tcp.local_addr().unwrap().port(),
            dns_port: udp.local_addr().unwrap().port(),
            ..HoneypotConfig::default()
        };
        let (t, u) = (tcp.as_raw_fd(), udp.as_raw_fd());
        assert_eq!(roles(&[t, u], &c).unwrap(), (t, None, Some(u)));
        assert_eq!(roles(&[t], &c).unwrap(), (t, None, None));
        // No tcp listener: nothing to serve redirected connections on.
        let e = format!("{:#}", roles(&[u], &c).unwrap_err());
        assert!(e.contains("no listener on tcp_port"), "{e}");
        let e = format!("{:#}", roles(&[], &c).unwrap_err());
        assert!(e.contains("no listener on tcp_port"), "{e}");
        // The same role twice: a unit that isn't ours.
        let e = format!("{:#}", roles(&[t, u, u], &c).unwrap_err());
        assert!(e.contains("two dns-udp sockets"), "{e}");
        let e = format!("{:#}", roles(&[t, t], &c).unwrap_err());
        assert!(e.contains("two tcp sockets"), "{e}");
    }

    /// The three roles bound on `ip`, the ports as `cfg`'s or, with none,
    /// new ones and the cfg to match.
    fn three(
        ip: &str,
        cfg: Option<&HoneypotConfig>,
    ) -> (
        std::net::TcpListener,
        std::net::TcpListener,
        std::net::UdpSocket,
        HoneypotConfig,
    ) {
        let (tp, dp) = cfg.map_or((0, 0), |c| (c.tcp_port, c.dns_port));
        let t = std::net::TcpListener::bind((ip, tp)).unwrap();
        let u = std::net::UdpSocket::bind((ip, dp)).unwrap();
        let dp = u.local_addr().unwrap().port();
        let d = std::net::TcpListener::bind((ip, dp)).unwrap();
        let c = HoneypotConfig {
            tcp_port: t.local_addr().unwrap().port(),
            dns_port: dp,
            ..HoneypotConfig::default()
        };
        (t, d, u, c)
    }

    const HOST: &str = "aegis-honeypot.socket";

    #[test]
    fn the_box_listeners_are_served_like_the_first_set() {
        use std::os::fd::AsRawFd;
        let (t1, d1, u1, c) = three("127.0.0.1", None);
        let (t2, d2, u2, _) = three("127.0.0.2", Some(&c));
        let (t1, d1, u1) = (t1.as_raw_fd(), d1.as_raw_fd(), u1.as_raw_fd());
        let (t2, d2, u2) = (t2.as_raw_fd(), d2.as_raw_fd(), u2.as_raw_fd());
        let host = (t1, Some(d1), Some(u1));
        let boxed = (t2, Some(d2), Some(u2));
        let names = format!("{HOST}:{HOST}:{HOST}:box:box:box");
        assert_eq!(
            sets(&[t1, d1, u1, t2, d2, u2], Some(&names), &c).unwrap(),
            (host, Some(boxed))
        );
        // In any order systemd passes them.
        let names = format!("box:{HOST}:box:{HOST}:box:{HOST}");
        assert_eq!(
            sets(&[u2, u1, t2, d1, d2, t1], Some(&names), &c).unwrap(),
            (host, Some(boxed))
        );
        // A box set is held to the same rules, and says it's the box's.
        let names = format!("{HOST}:{HOST}:{HOST}:box:box");
        let e = format!(
            "{:#}",
            sets(&[t1, d1, u1, d2, u2], Some(&names), &c).unwrap_err()
        );
        assert!(
            e.starts_with("aegis-honeypot-box.socket: systemd passed no listener"),
            "{e}"
        );
        let names = format!("{HOST}:box:box");
        let e = format!("{:#}", sets(&[t1, t2, t2], Some(&names), &c).unwrap_err());
        assert!(e.contains("two tcp sockets"), "{e}");
    }

    #[test]
    fn without_box_listeners_nothing_changes() {
        use std::os::fd::AsRawFd;
        let (t, d, u, c) = three("127.0.0.1", None);
        let (t, d, u) = (t.as_raw_fd(), d.as_raw_fd(), u.as_raw_fd());
        let names = format!("{HOST}:{HOST}:{HOST}");
        for n in [Some(names.as_str()), None, Some("box"), Some("")] {
            assert_eq!(
                sets(&[t, d, u], n, &c).unwrap(),
                ((t, Some(d), Some(u)), None),
                "{n:?}"
            );
            assert_eq!(
                sets(&[t, d, u], n, &c).unwrap().0,
                roles(&[t, d, u], &c).unwrap()
            );
        }
        // The same refusals, word for word.
        for fds in [&[u][..], &[t, u, u], &[t, t]] {
            let n = vec![HOST; fds.len()].join(":");
            let want = format!("{:#}", roles(fds, &c).unwrap_err());
            assert_eq!(format!("{:#}", sets(fds, Some(&n), &c).unwrap_err()), want);
            assert_eq!(format!("{:#}", sets(fds, None, &c).unwrap_err()), want);
        }
    }
}
