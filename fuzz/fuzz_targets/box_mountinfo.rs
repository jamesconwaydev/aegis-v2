// SPDX-License-Identifier: MIT OR Apache-2.0
//! A tree's `/proc/<pid>/mountinfo`, as the helper reads it to plan the
//! box: the tree's root can mount what it likes, at paths it names.
#![no_main]

use std::collections::BTreeSet;

use aegis_box::mounts::{parse, plan, record, Planned, FRESH_FS, MAX_LINES, OVERLAY_FS};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(m) = parse(&String::from_utf8_lossy(data)) else {
        return;
    };
    assert!(m.len() <= MAX_LINES);
    // Every mount marked used, then none: the same overlays or a refusal.
    let all: BTreeSet<u32> = m.iter().map(|m| m.id).collect();
    let used = plan(&m, &all);
    let p = plan(&m, &BTreeSet::new()).unwrap();
    let mut n = 0;
    for (mount, w) in &p {
        match w {
            Planned::Keep => {
                assert!(mount.read_only() || FRESH_FS.contains(&mount.fstype.as_str()))
            }
            Planned::Overlay { n: k } => {
                assert_eq!(*k, n);
                assert!(OVERLAY_FS.contains(&mount.fstype.as_str()));
                n += 1;
            }
            _ => {}
        }
    }
    if let Ok(u) = used {
        assert_eq!(u, p);
    }
    let r = record(&p, &m);
    assert_eq!(r.uppers.len(), n as usize);
});
