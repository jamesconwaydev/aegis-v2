// SPDX-License-Identifier: MIT OR Apache-2.0
//! The honeypot's `ca.pem` as the box helper reads it before seeding a
//! box: written by the unprivileged honeypot, so hostile.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(ca) = aegis_box::seed::parse(data) {
        // What is appended is one certificate, and reads back the same.
        assert_eq!(ca.pem.matches("-----BEGIN ").count(), 1);
        assert_eq!(aegis_box::seed::parse(ca.pem.as_bytes()), Ok(ca));
    }
});
