// SPDX-License-Identifier: MIT OR Apache-2.0
//! aegis-box: the root helper that moves one quarantined tree into a
//! box. Started by systemd as `aegis-box@<incident>.service`; nothing
//! else should run it.

use std::path::Path;

use aegis_box::{build, cmd, init, Cmd, INCIDENTS};

fn main() {
    let args: Option<Vec<String>> = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string().ok())
        .collect();
    let code = match args.as_deref().and_then(cmd) {
        Some(Cmd::Run(id)) => {
            build::run_job(Path::new(INCIDENTS), &id, &mut build::System::default())
        }
        Some(Cmd::Init(fds)) => init::main(&fds),
        Some(Cmd::Stop(id)) => {
            let r = std::env::var("SERVICE_RESULT").unwrap_or_default();
            build::stop_job(Path::new(INCIDENTS), &id, &r, &mut build::System::default())
        }
        None => {
            eprintln!("usage: aegis-box run|stop <incident> | aegis-box init [fd...]");
            2
        }
    };
    std::process::exit(code);
}
