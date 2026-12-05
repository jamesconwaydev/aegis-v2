// SPDX-License-Identifier: MIT OR Apache-2.0
//! `merge::plan` on a walk and a host made from the bytes: paths from a
//! small table (nested, opaque-looking, with control characters), every
//! kind and file type, the flags, box-only changes, seeded paths, host
//! entries of every type with a ctime either side of the baseline, and
//! any mix of approvals, confirmations and --allow-privileged. Nothing
//! may be written, made or deleted unless it was approved; never for a
//! device; a conflict only once confirmed; privileged bits only with
//! --allow-privileged; and the dry-run text must be inert.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use aegisctl::boxfs::{Change, FileType, Kind, Walk};
use aegisctl::merge::{plan, render, Approve, Conflict, HostStat, HostView, Opts, Step};
use libfuzzer_sys::fuzz_target;

const BASE: u64 = 1_000;

const PATHS: [&str; 16] = [
    "/a",
    "/a/b",
    "/a/b/c",
    "/d",
    "/d/x",
    "/d/y",
    "/e\u{1b}[2J",
    "/e\u{1b}[2J/f\n",
    "/g h",
    "/g h/i",
    "/l",
    "/l/m",
    "/a/z",
    "/d/x/q",
    "/\u{202e}",
    "/a/b/zz",
];

const TYPES: [FileType; 8] = [
    FileType::File,
    FileType::Dir,
    FileType::Symlink,
    FileType::Char,
    FileType::Block,
    FileType::Fifo,
    FileType::Socket,
    FileType::Unknown,
];

const KINDS: [Kind; 5] = [
    Kind::Added,
    Kind::Modified,
    Kind::Deleted,
    Kind::Replaced,
    Kind::Meta,
];

fn parent(p: &[u8]) -> Option<&[u8]> {
    let i = p.iter().rposition(|&b| b == b'/')?;
    Some(if i == 0 { b"/" } else { &p[..i] })
}

struct Fake(BTreeMap<Vec<u8>, HostStat>);

impl HostView for Fake {
    fn stat(&self, p: &[u8]) -> Result<Option<HostStat>, Conflict> {
        let mut up = Vec::new();
        let mut a = p;
        while let Some(q) = parent(a).filter(|q| *q != b"/") {
            up.push(q);
            a = q;
        }
        for q in up.iter().rev() {
            match self.0.get(*q).map(|s| s.file_type) {
                Some(FileType::Dir) => {}
                Some(FileType::Symlink) => return Err(Conflict::SymlinkOnPath),
                _ => return Err(Conflict::ParentGone),
            }
        }
        Ok(self.0.get(p).copied())
    }
    fn list(&self, p: &[u8], max: usize) -> Result<Vec<Vec<u8>>, Conflict> {
        Ok(self
            .0
            .keys()
            .filter(|k| parent(k) == Some(p))
            .map(|k| k[p.len() + 1..].to_vec())
            .take(max + 1)
            .collect())
    }
}

fn mask(lo: u8, hi: u8) -> BTreeSet<Vec<u8>> {
    let m = u16::from_le_bytes([lo, hi]);
    (0..16)
        .filter(|i| m & (1 << i) != 0)
        .map(|i| PATHS[i].as_bytes().to_vec())
        .collect()
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 7 + 16 {
        return;
    }
    let (head, rest) = data.split_at(7);
    let (hosts, changes) = rest.split_at(16);
    let approve = match head[0] % 3 {
        0 => Approve::None,
        1 => Approve::All,
        _ => Approve::Paths(mask(head[1], head[2])),
    };
    let opts = Opts {
        allow_privileged: head[0] & 0x80 != 0,
        confirmed_conflicts: mask(head[3], head[4]),
    };
    let mut host = BTreeMap::new();
    for (i, b) in hosts.iter().enumerate() {
        if b & 7 == 0 {
            continue;
        }
        let t = TYPES[(b & 7) as usize - 1];
        let ctime = BASE - 1 + u64::from((b >> 3) % 3);
        host.insert(
            PATHS[i].as_bytes().to_vec(),
            HostStat {
                ctime_ns: ctime,
                file_type: t,
                btime_ns: (b & 0x40 != 0).then_some(ctime),
            },
        );
    }
    let host = Fake(host);
    let mut walk = Walk {
        hidden: mask(head[5], head[6]),
        ..Walk::default()
    };
    for c in changes.chunks_exact(3).take(64) {
        let p = PATHS[(c[0] & 15) as usize].as_bytes().to_vec();
        let kind = KINDS[(c[1] % 5) as usize];
        let file_type = TYPES[(c[1] / 5 % 8) as usize];
        let box_only = c[2] & 8 != 0;
        walk.changes.push(Change {
            kind,
            tree_path: if box_only {
                [b"/run/box-only", &p[..]].concat()
            } else {
                p.clone()
            },
            host_path: (!box_only).then(|| p.clone()),
            file_type,
            size: 1,
            device: c[2] & 1 != 0,
            setid: c[2] & 2 != 0,
            fcaps: c[2] & 4 != 0,
            src: [b"u/0", &p[..]].concat(),
            meta: Default::default(),
        });
    }
    let steps = plan(&walk, &host, BASE, &approve, &opts);
    let mut named: BTreeMap<&[u8], usize> = BTreeMap::new();
    for c in &walk.changes {
        if let Some(h) = c.host_path.as_deref() {
            *named.entry(h).or_default() += 1;
        }
    }
    // Directories the plan made, and those it replaced whole, so far.
    let mut made: BTreeSet<&[u8]> = BTreeSet::new();
    let mut replaced: BTreeSet<&[u8]> = BTreeSet::new();
    for s in &steps {
        let p = s.path();
        if matches!(s, Step::Skip { .. }) {
            continue;
        }
        assert!(
            !(matches!(s, Step::Delete { .. }) && walk.hidden.contains(p)),
            "deletes a seeded path {s:?}"
        );
        assert!(named.get(p).copied().unwrap_or(0) <= 1, "two changes name it {s:?}");
        let up = parent(p);
        match host.stat(p) {
            Err(Conflict::SymlinkOnPath) => panic!("through a link {s:?}"),
            Err(Conflict::ParentGone) => {
                assert!(up.is_some_and(|u| made.contains(u)), "no parent {s:?}")
            }
            _ => {}
        }
        let under = up.is_some_and(|u| replaced.contains(u));
        let added = walk
            .changes
            .iter()
            .any(|c| c.host_path.as_deref() == Some(p) && c.kind == Kind::Added);
        if added && matches!(host.stat(p), Ok(Some(_))) {
            assert!(
                under || opts.confirmed_conflicts.contains(p),
                "over a host entry, unconfirmed {s:?}"
            );
        }
        if let Step::Mkdir { .. } = s {
            made.insert(p);
            let kind = walk
                .changes
                .iter()
                .find(|c| c.host_path.as_deref() == Some(p))
                .map(|c| c.kind);
            if kind == Some(Kind::Replaced)
                || (kind == Some(Kind::Added) && under && matches!(host.stat(p), Ok(Some(_))))
            {
                replaced.insert(p);
            }
        }
        let approved = match &approve {
            Approve::None => false,
            Approve::All => true,
            Approve::Paths(a) => a.contains(p),
        };
        assert!(approved, "unapproved {s:?}");
        assert!(!p.starts_with(b"/run/box-only"), "box only {s:?}");
        for c in walk.changes.iter().filter(|c| c.host_path.as_deref() == Some(p)) {
            let special = !matches!(
                c.file_type,
                FileType::File | FileType::Dir | FileType::Symlink
            );
            assert!(
                !(c.device || (special && c.kind != Kind::Deleted)),
                "a device {s:?}"
            );
            assert!(
                opts.allow_privileged || !(c.setid || c.fcaps),
                "privileged {s:?}"
            );
        }
        if let Ok(Some(h)) = host.stat(p) {
            assert!(
                !matches!(h.file_type, FileType::Char | FileType::Block),
                "touches a host device {s:?}"
            );
            assert!(
                h.ctime_ns <= BASE || opts.confirmed_conflicts.contains(p),
                "an unconfirmed conflict {s:?}"
            );
        }
        if let Step::Write {
            privileged: true, ..
        } = s
        {
            assert!(opts.allow_privileged, "{s:?}");
        }
    }
    let out = render(&steps);
    assert!(
        out.chars().all(|c| c == '\n' || !c.is_control()),
        "{out:?}"
    );
});
