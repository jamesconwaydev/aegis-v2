// SPDX-License-Identifier: MIT OR Apache-2.0
//! A `box/result.json` or `box/job.json` as the other side finds it: the
//! helper's answer may be cut short by a crash, and either file is in a
//! directory a root user can write.
#![no_main]

use aegis_proto::boxed::{cut_error, BoxResult, Job, MAX_ERROR};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = serde_json::from_slice::<BoxResult>(data) {
        let back = serde_json::to_vec(&r).unwrap();
        assert_eq!(serde_json::from_slice::<BoxResult>(&back).unwrap(), r);
        if let Some(e) = &r.error {
            let c = cut_error(e);
            assert!(c.len() <= MAX_ERROR && !c.chars().any(char::is_control));
            assert_eq!(cut_error(&c), c);
        }
        let _ = r.check();
    }
    if let Ok(j) = serde_json::from_slice::<Job>(data) {
        let back = serde_json::to_vec(&j).unwrap();
        assert_eq!(serde_json::from_slice::<Job>(&back).unwrap(), j);
        if j.check().is_ok() {
            assert!(j.incident.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        }
    }
});
