// SPDX-License-Identifier: MIT OR Apache-2.0
//! Each unix socket's peer, from the kernel's `sock_diag` dump: what
//! `ss -x` shows, which `/proc` doesn't.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const NETLINK_SOCK_DIAG: libc::c_int = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const UDIAG_SHOW_PEER: u32 = 4;
const UNIX_DIAG_PEER: u16 = 2;

/// Peer inode by socket inode (0: none), for every unix socket in this
/// network namespace.
pub fn unix_peers() -> io::Result<BTreeMap<u64, u64>> {
    // SAFETY: socket(2) with constant arguments; the fd is ours alone.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            NETLINK_SOCK_DIAG,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd was just returned to us.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    // nlmsghdr, then unix_diag_req: family, protocol, pad, states, ino,
    // show, cookie[2].
    let mut req = [0u8; 40];
    req[0..4].copy_from_slice(&40u32.to_ne_bytes());
    req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    req[16] = libc::AF_UNIX as u8;
    req[20..24].copy_from_slice(&u32::MAX.to_ne_bytes());
    req[28..32].copy_from_slice(&UDIAG_SHOW_PEER.to_ne_bytes());
    req[32..40].fill(0xff);
    // SAFETY: send reads req's 40 bytes.
    if unsafe { libc::send(sock.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut peers = BTreeMap::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        // SAFETY: recv writes at most buf.len() bytes into buf.
        let n = unsafe { libc::recv(sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if parse(&buf[..n as usize], &mut peers)? {
            return Ok(peers);
        }
    }
}

/// A socket's protocol name (`UNIX-STREAM`, `TCP` and so on), through a
/// path to it such as `/proc/<pid>/fd/<n>`.
pub fn sock_proto(p: &Path) -> Option<String> {
    let c = CString::new(p.as_os_str().as_bytes()).ok()?;
    let mut buf = [0u8; 64];
    // SAFETY: NUL-terminated path and name; getxattr writes at most
    // buf.len() bytes into buf.
    let n = unsafe {
        libc::getxattr(
            c.as_ptr(),
            c"system.sockprotoname".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let n = usize::try_from(n).ok()?;
    let s = String::from_utf8_lossy(&buf[..n]);
    Some(s.trim_end_matches('\0').to_string())
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(i..i + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

/// One datagram of the dump into `peers`; true once it says done.
fn parse(mut b: &[u8], peers: &mut BTreeMap<u64, u64>) -> io::Result<bool> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "short sock_diag message");
    while b.len() >= 16 {
        let len = u32_at(b, 0).ok_or_else(bad)? as usize;
        let kind = u16_at(b, 4).ok_or_else(bad)?;
        if len < 16 || len > b.len() {
            return Err(bad());
        }
        match kind {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let e = u32_at(b, 16).ok_or_else(bad)? as i32;
                return Err(io::Error::from_raw_os_error(-e));
            }
            _ => {
                // unix_diag_msg: family, type, state, pad, ino, cookie[2];
                // then attributes.
                let msg = &b[16..len];
                let ino = u32_at(msg, 4).ok_or_else(bad)?;
                // Every socket is listed, with 0 for no peer.
                peers.entry(u64::from(ino)).or_insert(0);
                let mut a = msg.get(16..).unwrap_or_default();
                while a.len() >= 4 {
                    let alen = usize::from(u16_at(a, 0).ok_or_else(bad)?);
                    if alen < 4 || alen > a.len() {
                        break;
                    }
                    if u16_at(a, 2) == Some(UNIX_DIAG_PEER) {
                        if let Some(peer) = u32_at(a, 4) {
                            peers.insert(u64::from(ino), u64::from(peer));
                        }
                    }
                    a = &a[((alen + 3) & !3).min(a.len())..];
                }
            }
        }
        b = &b[((len + 3) & !3).min(b.len())..];
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;

    #[test]
    fn a_socketpair_shows_as_each_others_peer() {
        let (a, b) = UnixStream::pair().unwrap();
        let ino = |s: &UnixStream| {
            let fd: OwnedFd = s.try_clone().unwrap().into();
            let f = std::fs::File::from(fd);
            f.metadata().unwrap().ino()
        };
        let (ia, ib) = (ino(&a), ino(&b));
        let peers = unix_peers().unwrap();
        assert_eq!(peers.get(&ia), Some(&ib));
        assert_eq!(peers.get(&ib), Some(&ia));
        let fd = std::path::PathBuf::from(format!("/proc/self/fd/{}", a.as_raw_fd()));
        assert!(
            sock_proto(&fd).unwrap().starts_with("UNIX"),
            "{:?}",
            sock_proto(&fd)
        );
        assert_eq!(sock_proto(Path::new("/proc/self/exe")), None);
    }

    /// One netlink message: header, unix_diag_msg with `ino`, then an
    /// optional UNIX_DIAG_PEER attribute.
    fn msg(kind: u16, ino: u32, peer: Option<u32>) -> Vec<u8> {
        let mut body = vec![1u8, 1, 1, 0];
        body.extend(ino.to_ne_bytes());
        body.extend([0u8; 8]);
        if let Some(p) = peer {
            body.extend(8u16.to_ne_bytes());
            body.extend(UNIX_DIAG_PEER.to_ne_bytes());
            body.extend(p.to_ne_bytes());
        }
        let mut m = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
        m.extend(kind.to_ne_bytes());
        m.extend([0u8; 10]);
        m.extend(body);
        m
    }

    #[test]
    fn a_dump_lists_every_socket_with_or_without_a_peer() {
        let mut b = msg(SOCK_DIAG_BY_FAMILY, 10, Some(11));
        b.extend(msg(SOCK_DIAG_BY_FAMILY, 12, None));
        let mut peers = BTreeMap::new();
        assert!(!parse(&b, &mut peers).unwrap());
        assert_eq!(peers, BTreeMap::from([(10, 11), (12, 0)]));
        b.extend(msg(NLMSG_DONE, 0, None));
        assert!(parse(&b, &mut BTreeMap::new()).unwrap());
        // A length past the end is an error, not a read past it.
        let mut bad = msg(SOCK_DIAG_BY_FAMILY, 10, None);
        bad[0] = 200;
        assert!(parse(&bad, &mut BTreeMap::new()).is_err());
    }
}
