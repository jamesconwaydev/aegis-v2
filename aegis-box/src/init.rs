// SPDX-License-Identifier: MIT OR Apache-2.0
//! `aegis-box init`: PID 1 of a box (design §4.5). It reaps, keeps the
//! far ends of the tree's stand-in ends and discards what arrives there,
//! and exits once the box has held something and is empty again. It installs no
//! signal handlers, so nothing in the box can signal it; if it dies, the
//! kernel kills the whole box, which fails closed.

use std::os::fd::{FromRawFd, OwnedFd, RawFd};

/// Runs the init, keeping the far ends `kept` of the tree's stand-in
/// ends (`ends::silent`); returns the exit code.
pub fn main(kept: &[RawFd]) -> i32 {
    if std::process::id() != 1 {
        eprintln!("aegis-box init: runs only as PID 1 of a box");
        return 2;
    }
    // SAFETY: the helper handed these over across exec, to us alone.
    let mut kept: Vec<OwnedFd> = kept
        .iter()
        .map(|&f| unsafe { OwnedFd::from_raw_fd(f) })
        .collect();
    let mut held = false;
    loop {
        // Waits up to a second, discarding whatever the tree wrote.
        crate::ends::drain(&mut kept, 1000);
        loop {
            // SAFETY: reaps any child of ours; the status isn't wanted.
            match unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) } {
                p if p > 0 => held = true,
                0 => {
                    held = true;
                    break;
                }
                _ if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) => {}
                // No children. A process entered from outside isn't one, so look.
                _ => {
                    if others() {
                        held = true;
                    } else if held {
                        return 0;
                    }
                    break;
                }
            }
        }
    }
}

/// Whether the box's PID namespace holds anything but this init. An
/// unreadable /proc counts as occupied: the init never leaves on a guess.
fn others() -> bool {
    std::fs::read_dir("/proc").map_or(true, |rd| {
        rd.filter_map(Result::ok).any(|e| {
            e.file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
                .is_some_and(|p| p != 1)
        })
    })
}
