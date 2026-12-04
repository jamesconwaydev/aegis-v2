// SPDX-License-Identifier: MIT OR Apache-2.0
//! A tree's `/proc/<pid>/mountinfo`, as the helper reads it to plan the
//! box: the tree's root can mount what it likes, at paths it names.
#![no_main]

use std::collections::BTreeSet;

use aegis_box::mounts::{parse, plan, record, Planned, MAX_LINES, OVERLAY_FS};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let Ok(m) = parse(&text) else {
        return;
    };
    // The oracle: each line's per-mount options, split from the raw text
    // with no help from `parse` or `Mount`.
    let raw_ro: Vec<bool> = text
        .lines()
        .map(|l| l.split(' ').nth(5).unwrap_or("").split(',').any(|o| o == "ro"))
        .collect();
    assert_eq!(raw_ro.len(), m.len());
    assert!(m.len() <= MAX_LINES);
    // Every mount marked used, then none: the same overlays or a refusal.
    let all: BTreeSet<u32> = m.iter().map(|m| m.id).collect();
    let used = plan(&m, &all);
    let p = plan(&m, &BTreeSet::new()).unwrap();
    let mut n = 0;
    for (i, (mount, w)) in p.iter().enumerate() {
        match w {
            Planned::Keep => assert!(raw_ro[i], "kept a writable mount: {mount:?}"),
            Planned::Overlay { n: k } => {
                assert_eq!(*k, n);
                assert!(!raw_ro[i] && OVERLAY_FS.contains(&mount.fstype.as_str()));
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
