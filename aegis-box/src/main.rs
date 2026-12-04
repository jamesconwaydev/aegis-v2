// SPDX-License-Identifier: MIT OR Apache-2.0
//! aegis-box: the root helper that moves one quarantined tree into a
//! box. Started by systemd as `aegis-box@<incident>.service`; nothing
//! else should run it.

fn main() {
    eprintln!("usage: aegis-box <incident>  (run by aegis-box@<incident>.service)");
    std::process::exit(2);
}
