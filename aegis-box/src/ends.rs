// SPDX-License-Identifier: MIT OR Apache-2.0
//! Stand-ins for the tree's external ends (design §4.4): a pipe,
//! socket or terminal whose other side stays on the host. Restore hands
//! criu the tree's side of a new one; the box init keeps the other side
//! and reads and discards whatever arrives. So a write always succeeds
//! and a read never returns: no EOF, no `SIGPIPE`, which would kill many
//! payloads at once. Nothing the tree writes there is kept.

use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::ExternalEnd;

fn last() -> std::io::Error {
    std::io::Error::last_os_error()
}

fn owned(fd: RawFd) -> std::io::Result<OwnedFd> {
    if fd < 0 {
        return Err(last());
    }
    // SAFETY: a fresh descriptor nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn nonblock(fd: &OwnedFd) -> std::io::Result<()> {
    // SAFETY: fcntl on a descriptor we own.
    let fl = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    // SAFETY: as above.
    if fl < 0 || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK) } < 0 {
        return Err(last());
    }
    Ok(())
}

/// A stand-in for `end`: the tree's side, then the side the box init
/// keeps. Both close on exec. A terminal is a new pty of the devpts that
/// `/dev/ptmx` reaches, so in the box it is the box's own.
pub fn silent(end: &ExternalEnd) -> std::io::Result<(OwnedFd, OwnedFd)> {
    let (tree, kept) = match *end {
        ExternalEnd::Pipe { write, .. } => {
            let mut fds = [0; 2];
            // SAFETY: pipe2 writes two descriptors into fds.
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                return Err(last());
            }
            let (r, w) = (owned(fds[0])?, owned(fds[1])?);
            if write {
                (w, r)
            } else {
                (r, w)
            }
        }
        ExternalEnd::Unix { .. } => {
            let mut fds = [0; 2];
            let ty = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
            // SAFETY: socketpair writes two descriptors into fds.
            if unsafe { libc::socketpair(libc::AF_UNIX, ty, 0, fds.as_mut_ptr()) } != 0 {
                return Err(last());
            }
            (owned(fds[0])?, owned(fds[1])?)
        }
        ExternalEnd::Tty { .. } => {
            let fl = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
            // SAFETY: a static path; the result is ours or -1.
            let master = owned(unsafe { libc::open(c"/dev/ptmx".as_ptr(), fl) })?;
            let unlock: libc::c_int = 0;
            // SAFETY: ioctls on the master we own, with a pointer to ours.
            if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK, &unlock) } != 0 {
                return Err(last());
            }
            // The peer by descriptor, never by a path in /dev/pts.
            // SAFETY: as above; the result is a new descriptor or -1.
            let slave = owned(unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTPEER, fl) })?;
            (slave, master)
        }
        // Its stand-in is that file opened in the box, and the box has
        // no such mount: only a sandboxed unit's tree has one, and those
        // aren't boxed.
        ExternalEnd::File { .. } => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "no stand-in for a file on a mount the box doesn't have",
            ))
        }
    };
    nonblock(&kept)?;
    Ok((tree, kept))
}

/// Waits up to `timeout_ms` for anything on the kept sides, reads and
/// discards up to `DRAIN_MAX` bytes from each, and drops each one whose
/// tree side has gone. With none left it just waits.
/// The most one pass reads from one end.
pub const DRAIN_MAX: usize = 65536;

pub fn drain(kept: &mut Vec<OwnedFd>, timeout_ms: i32) {
    let mut p: Vec<libc::pollfd> = kept
        .iter()
        .map(|f| libc::pollfd {
            fd: f.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    // SAFETY: an array of pollfds we own, with its length.
    let n = unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, timeout_ms) };
    if n <= 0 {
        return;
    }
    let mut buf = [0u8; DRAIN_MAX];
    let mut gone = Vec::new();
    for (i, pf) in p.iter().enumerate() {
        if pf.revents == 0 {
            continue;
        }
        // SAFETY: borrowed for the read; ManuallyDrop leaves it open.
        let mut f = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(pf.fd) });
        // One read each, at most `buf`: a writer that never stops can't
        // keep the init from reaping or from the other ends.
        let open = loop {
            match f.read(&mut buf) {
                Ok(0) => break false,
                Ok(_) => break true,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    break pf.revents & libc::POLLIN != 0;
                }
                // A pipe's write end, or a pty with no slave: done.
                Err(_) => break false,
            }
        };
        if !open {
            gone.push(i);
        }
    }
    for i in gone.into_iter().rev() {
        kept.remove(i);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    fn readable(fd: &OwnedFd, ms: i32) -> i32 {
        let mut p = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN | libc::POLLHUP,
            revents: 0,
        };
        // SAFETY: one pollfd we own.
        unsafe { libc::poll(&mut p, 1, ms) }
    }

    #[test]
    fn a_silent_end_swallows_writes_and_never_reads_ready() {
        let mut ends = vec![
            ExternalEnd::Pipe {
                ino: 1,
                write: true,
            },
            ExternalEnd::Unix { ino: 2 },
        ];
        if std::path::Path::new("/dev/ptmx").exists() {
            ends.push(ExternalEnd::Tty {
                rdev: 0x8800,
                dev: 0x1c,
            });
        }
        for end in ends {
            let (tree, kept) = silent(&end).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let s = stop.clone();
            let init = std::thread::spawn(move || {
                let mut k = vec![kept];
                while !s.load(Ordering::Relaxed) {
                    drain(&mut k, 20);
                }
                k
            });
            let (tx, rx) = std::sync::mpsc::channel();
            let mut w = File::from(tree.try_clone().unwrap());
            std::thread::spawn(move || {
                let r = (0..256).try_for_each(|_| w.write_all(&[b'x'; 4096]));
                let _ = tx.send(r.is_ok());
            });
            let wrote = rx.recv_timeout(Duration::from_secs(10));
            assert_eq!(wrote, Ok(true), "{end:?}: 1 MiB never went through");
            assert_eq!(readable(&tree, 300), 0, "{end:?}: readable");
            stop.store(true, Ordering::Relaxed);
            let k = init.join().unwrap();
            assert_eq!(k.len(), 1, "{end:?}: the kept side was dropped");
        }
        // A pipe the tree reads: the box keeps its write end and writes nothing.
        let (tree, kept) = silent(&ExternalEnd::Pipe {
            ino: 3,
            write: false,
        })
        .unwrap();
        let mut k = vec![kept];
        drain(&mut k, 50);
        assert_eq!(k.len(), 1);
        assert_eq!(readable(&tree, 300), 0);
        // Once the tree's side is gone, the kept side goes too.
        drop(tree);
        drain(&mut k, 50);
        assert!(k.is_empty());
    }

    #[test]
    fn a_foreign_mount_file_has_no_stand_in() {
        assert!(silent(&ExternalEnd::File { mnt_id: 38, ino: 3 }).is_err());
    }

    #[test]
    fn one_pass_reads_at_most_its_share_of_a_busy_end() {
        let (tree, kept) = silent(&ExternalEnd::Pipe {
            ino: 4,
            write: true,
        })
        .unwrap();
        // SAFETY: fcntl on a pipe we own: room for 1 MiB.
        let sz = unsafe { libc::fcntl(tree.as_raw_fd(), libc::F_SETPIPE_SZ, 1 << 20) };
        assert!(sz >= 1 << 20);
        let mut w = File::from(tree);
        w.write_all(&vec![b'x'; 1 << 20]).unwrap();
        let mut k = vec![kept];
        drain(&mut k, 50);
        let mut left: libc::c_int = 0;
        // SAFETY: FIONREAD into an int we own.
        unsafe { libc::ioctl(k[0].as_raw_fd(), libc::FIONREAD, &mut left) };
        assert_eq!(left as usize, (1 << 20) - DRAIN_MAX);
        assert_eq!(k.len(), 1);
    }
}
