// SPDX-License-Identifier: MIT OR Apache-2.0
//! `box/mounts.json` and `box/seeded.json` as diff and merge read them,
//! from an incident directory a root user can write.
#![no_main]

use aegis_proto::boxed::{Mounts, Seeded};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = serde_json::from_slice::<Mounts>(data) {
        let back = serde_json::to_vec(&m).unwrap();
        assert_eq!(serde_json::from_slice::<Mounts>(&back).unwrap(), m);
    }
    if let Ok(s) = serde_json::from_slice::<Seeded>(data) {
        let back = serde_json::to_vec(&s).unwrap();
        assert_eq!(serde_json::from_slice::<Seeded>(&back).unwrap(), s);
    }
});
