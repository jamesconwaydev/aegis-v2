// SPDX-License-Identifier: MIT OR Apache-2.0
//! Human-readable output. Colour only on a terminal, and never with NO_COLOR.

use std::io::IsTerminal;

use aegis_proto::honeypot::{ShowHoneypot, MAX_SHOWN};
use aegis_proto::{IncidentSummary, Response};
use aegisctl::boxfs::BoxView;
use aegisctl::table;
use serde_json::Value;

use crate::preflight::{Check, Status};

pub fn use_colour() -> bool {
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn paint(s: &str, code: &str, on: bool) -> String {
    if on {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub use aegis_proto::clean;

fn duration(s: u64) -> String {
    let (d, h, m) = (s / 86400, s % 86400 / 3600, s % 3600 / 60);
    match (d, h) {
        (0, 0) => format!("{m}m {}s", s % 60),
        (0, _) => format!("{h}h {m}m"),
        _ => format!("{d}d {h}h {m}m"),
    }
}

pub fn status(r: &Response) -> Option<String> {
    let Response::Status {
        version,
        mode,
        uptime_s,
        events_total,
        dropped_events,
        probes,
        incidents_open,
        incident_errors,
        incident_dropped,
        verify_skipped,
        deferred_overflow,
        incident_suppressed,
        enforce_dropped,
        network,
        incidents_observing,
        honeypot_down,
        hold_device_errors,
        filesystem,
        incidents_boxed,
        telemetry_dropped: t,
    } = r
    else {
        return None;
    };
    let kv = |k: &str, v: String| vec![k.to_string(), v];
    let mut rows = vec![
        kv("version", version.clone()),
        kv("mode", mode.clone()),
        kv("uptime", duration(*uptime_s)),
        kv("events", events_total.to_string()),
        kv("dropped events", dropped_events.to_string()),
        kv("quarantine network", network.clone()),
        kv("quarantine filesystem", filesystem.clone()),
        kv("open incidents", incidents_open.to_string()),
        kv("observing incidents", incidents_observing.to_string()),
        kv("running boxes", incidents_boxed.to_string()),
        kv("honeypot down fallbacks", honeypot_down.to_string()),
        kv("hold device list errors", hold_device_errors.to_string()),
        kv("incident write errors", incident_errors.to_string()),
        kv("incidents dropped", incident_dropped.to_string()),
        kv("verifications skipped", verify_skipped.to_string()),
        kv("defer queue overflows", deferred_overflow.to_string()),
        kv(
            "incident repeats not recorded",
            incident_suppressed.to_string(),
        ),
        kv("enforce jobs dropped", enforce_dropped.to_string()),
        kv("telemetry dropped: journald", t.journald.to_string()),
        kv(
            "telemetry dropped: otlp queue full",
            t.otlp_queue_full.to_string(),
        ),
        kv(
            "telemetry dropped: otlp export failed",
            t.otlp_export_failed.to_string(),
        ),
        kv(
            "telemetry dropped: otlp disconnected",
            t.otlp_disconnected.to_string(),
        ),
        kv(
            "telemetry dropped: webhook queue full",
            t.webhook_queue_full.to_string(),
        ),
        kv(
            "telemetry dropped: webhook failed",
            t.webhook_failed.to_string(),
        ),
    ];
    let mut out = table(&rows);
    rows = probes
        .iter()
        .map(|p| vec![p.name.clone(), p.hook.clone()])
        .collect();
    out += "\nprobes\n";
    out += &table(
        &rows
            .iter()
            .map(|r| [vec![String::new()], r.clone()].concat())
            .collect::<Vec<_>>(),
    );
    Some(out)
}

pub fn incidents(list: &[IncidentSummary]) -> String {
    if list.is_empty() {
        return "No incidents.\n".into();
    }
    let mut rows = vec![[
        "ID", "VERDICT", "STATE", "SCORE", "ROOT PID", "CREATED", "UPDATED",
    ]
    .map(String::from)
    .to_vec()];
    for i in list {
        rows.push(vec![
            i.id.clone(),
            i.verdict.clone(),
            i.state.clone().unwrap_or_else(|| "-".into()),
            format!("{:.1}", i.max_score),
            i.root_tgid.to_string(),
            i.created.clone(),
            i.updated.clone(),
        ]);
    }
    table(&rows)
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("-")
}

fn n(v: &Value, k: &str) -> f64 {
    v.get(k).and_then(Value::as_f64).unwrap_or(0.0)
}

fn clock_ns(clock: libc::clockid_t) -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid out-pointer.
    unsafe { libc::clock_gettime(clock, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// Wall-clock UTC for a monotonic timestamp, given the two clocks now.
fn wall(ts: u64, real_now: u64, mono_now: u64) -> String {
    let ns = real_now.saturating_sub(mono_now.saturating_sub(ts));
    let secs = ns / 1_000_000_000;
    let z = secs / 86400 + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as u64;
    let r = secs % 86400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        r / 3600,
        r % 3600 / 60,
        r % 60
    )
}

/// Probe timestamps are CLOCK_MONOTONIC ns since boot. Convert with the
/// clocks as they read now; approximate if the host has suspended since.
/// Only meaningful for the boot the incident was recorded in.
fn when(ts: Option<u64>, same_boot: Option<bool>) -> String {
    let Some(ts) = ts else { return "-".into() };
    match same_boot {
        Some(true) => wall(
            ts,
            clock_ns(libc::CLOCK_REALTIME),
            clock_ns(libc::CLOCK_MONOTONIC),
        ),
        Some(false) => format!("boot+{}s (previous boot)", ts / 1_000_000_000),
        None => format!("boot+{}s (boot unknown)", ts / 1_000_000_000),
    }
}

pub fn current_boot_id() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
}

fn proc_line(p: &Value) -> String {
    format!(
        "{} ({}) uid {}",
        s(p, "exe"),
        s(p, "comm"),
        p.get("uid").and_then(Value::as_u64).unwrap_or(0)
    )
}

pub fn incident(v: &Value, cur_boot: Option<&str>) -> String {
    let same_boot = match (v.get("boot_id").and_then(Value::as_str), cur_boot) {
        (Some(b), Some(c)) if !b.is_empty() => Some(b == c),
        _ => None,
    };
    let mut o = String::new();
    let kv = [
        ("id", s(v, "id").to_string()),
        ("verdict", s(v, "verdict").to_string()),
        ("mode", s(v, "mode").to_string()),
        (
            "score",
            format!("{:.1} (peak {:.1})", n(v, "score"), n(v, "max_score")),
        ),
        ("created", s(v, "created").to_string()),
        ("updated", s(v, "updated").to_string()),
        (
            "root process",
            v.get("root").map_or("-".into(), |r| {
                format!(
                    "pid {}  {}  {}",
                    r["tgid"],
                    proc_line(r),
                    s(r, "verification")
                )
            }),
        ),
    ];
    o += &table(&kv.map(|(k, v)| vec![k.to_string(), v]));
    let empty = vec![];
    let members = v
        .get("process_tree")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    o += &format!("\nmembers ({})\n", members.len());
    let rows: Vec<_> = members
        .iter()
        .map(|p| {
            vec![
                String::new(),
                p["tgid"].to_string(),
                s(p, "exe").to_string(),
                s(p, "verification").to_string(),
            ]
        })
        .collect();
    o += &table(&rows);
    let ev = v
        .get("evidence")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    o += &format!(
        "\nevidence ({}{})\n",
        ev.len(),
        if v["evidence_truncated"] == true {
            ", truncated"
        } else {
            ""
        }
    );
    let mut rows = vec![["", "TIME", "SIGNAL", "BASE", "MOD", "REASON"]
        .map(String::from)
        .to_vec()];
    for e in ev {
        rows.push(vec![
            String::new(),
            when(e.get("ts_ns").and_then(Value::as_u64), same_boot),
            s(e, "signal").to_string(),
            format!("{:.1}", n(e, "base")),
            format!("{:.2}", n(e, "modifier")),
            s(e, "reason").to_string(),
        ]);
    }
    o += &table(&rows);
    let acts = v.get("actions").and_then(Value::as_array).unwrap_or(&empty);
    if !acts.is_empty() {
        o += &format!("\nactions ({})\n", acts.len());
        let rows: Vec<_> = acts
            .iter()
            .map(|a| {
                let detail = [
                    a.get("unit").and_then(Value::as_str).map(String::from),
                    a.get("nft_handle")
                        .and_then(Value::as_u64)
                        .map(|h| format!("nft handle {h}")),
                    a.get("detail").and_then(Value::as_str).map(String::from),
                    a.get("error")
                        .and_then(Value::as_str)
                        .map(|e| format!("error: {e}")),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("  ");
                vec![
                    String::new(),
                    s(a, "ts").to_string(),
                    s(a, "kind").to_string(),
                    if a["ok"] == true { "ok" } else { "failed" }.to_string(),
                    detail,
                ]
            })
            .collect();
        o += &table(&rows);
    }
    let groups = v
        .get("honeypot")
        .and_then(|h| serde_json::from_value::<Vec<ShowHoneypot>>(h.clone()).ok())
        .unwrap_or_default();
    let unread = v["honeypot_unread"].as_u64().unwrap_or(0);
    if !groups.is_empty() || unread > 0 {
        o += &honeypot(&groups, unread);
    }
    if v["honeypot_cap_reached"] == true {
        o += "  filing stopped at its cap; later sessions were not kept\n";
    }
    o
}

fn sessions(n: u64) -> String {
    format!("{n} session{}", if n == 1 { "" } else { "s" })
}

/// What the honeypot saw, by protocol. Every string is the observed
/// tree's, so it goes through `table`, and only `MAX_SHOWN` lines a
/// protocol, whatever the daemon sent.
fn honeypot(groups: &[ShowHoneypot], unread: u64) -> String {
    let all = groups.iter().map(|g| g.sessions).sum::<u64>() + unread;
    let mut o = format!("\nhoneypot ({})\n", sessions(all));
    for g in groups {
        o += &format!("  {} ({})\n", clean(&g.protocol), sessions(g.sessions));
        let rows: Vec<_> = g
            .lines
            .iter()
            .take(MAX_SHOWN)
            .map(|l| {
                vec![
                    String::new(),
                    String::new(),
                    l.kind.clone(),
                    l.value.clone(),
                ]
            })
            .collect();
        o += &table(&rows);
        let more = g.more + g.lines.len().saturating_sub(MAX_SHOWN) as u64;
        if more > 0 {
            o += &format!("    and {more} more\n");
        }
    }
    if unread > 0 {
        o += &format!("  and {unread} more sessions not read\n");
    }
    o
}

/// One line per timeline record: time, process, signals, score, tier.
/// A line of enforcement actions takes the same columns: "enforcement",
/// what was done (a failed step marked so), no score, and the verdict.
pub fn timeline(lines: &[Value], incident: Option<&Value>) -> String {
    // Records carry only tgid; the incident knows the names.
    let name = |tgid: &Value| {
        let p = incident?
            .get("process_tree")?
            .as_array()?
            .iter()
            .find(|p| &p["tgid"] == tgid)?;
        Some(s(p, "comm").to_string())
    };
    let rows: Vec<_> = lines
        .iter()
        .map(|l| {
            if l["truncated"] == true {
                return vec![s(l, "ts").to_string(), s(l, "note").to_string()];
            }
            if let Some(n) = l
                .get("honeypot_cap_reached")
                .and_then(|c| c["sessions"].as_u64())
            {
                return vec![
                    s(l, "ts").to_string(),
                    "honeypot".into(),
                    format!("filing stopped at {n} sessions"),
                    "-".into(),
                    "-".into(),
                ];
            }
            if let Some(h) = l.get("honeypot_session").filter(|h| h.is_object()) {
                let name = h["dns_name"]
                    .as_str()
                    .map(|n| format!(" ({n})"))
                    .unwrap_or_default();
                return vec![
                    s(l, "ts").to_string(),
                    "honeypot".into(),
                    format!("{} to {}{name}", s(h, "protocol"), s(h, "dst")),
                    "-".into(),
                    "-".into(),
                ];
            }
            // A process added to the incident: the box init, named by
            // its pid on the host.
            if let Some(m) = l.get("member").filter(|m| m.is_object()) {
                let who = match name(&m["tgid"]) {
                    Some(c) => format!("{c} ({})", m["tgid"]),
                    None => format!("pid {}", m["tgid"]),
                };
                return vec![
                    s(l, "ts").to_string(),
                    who,
                    "joined".into(),
                    "-".into(),
                    "-".into(),
                ];
            }
            if let Some(acts) = l["actions"].as_array() {
                let done: Vec<String> = acts
                    .iter()
                    .map(|a| {
                        let k = s(a, "kind").replace('_', " ");
                        if a["ok"] == true {
                            k
                        } else {
                            format!("{k} (failed)")
                        }
                    })
                    .collect();
                return vec![
                    s(l, "ts").to_string(),
                    "enforcement".into(),
                    done.join(", "),
                    "-".into(),
                    s(l, "verdict").to_string(),
                ];
            }
            let sig: Vec<&str> = l["evidence"]
                .as_array()
                .map(|a| a.iter().map(|e| s(e, "signal")).collect())
                .unwrap_or_default();
            vec![
                s(l, "ts").to_string(),
                match name(&l["tgid"]) {
                    Some(c) => format!("{c} ({})", l["tgid"]),
                    None => format!("pid {}", l["tgid"]),
                },
                if sig.is_empty() {
                    "-".into()
                } else {
                    sig.join(",")
                },
                format!("{:.1}", n(l, "score")),
                s(l, "tier").to_string(),
            ]
        })
        .collect();
    if rows.is_empty() {
        "No timeline records.\n".into()
    } else {
        table(&rows)
    }
}

/// What a release or kill reports, safe to print.
pub fn done(msg: &str) -> String {
    clean(msg) + "\n"
}

/// Whether aegisd tried to box the incident: then `show` has a box
/// section.
pub fn tried_box(v: &Value) -> bool {
    v["actions"]
        .as_array()
        .is_some_and(|a| a.iter().any(|a| a["kind"] == "box" && a["ok"] == true))
}

fn mib(n: u64) -> String {
    format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64)
}

/// `incidents show`'s box section: the box's state, how full its image
/// is, how many paths it changed, and how much of that was merged. No
/// file is compared here; `incidents diff` says what each change is.
pub fn box_section(id: &str, b: &BoxView) -> String {
    let image = match &b.image {
        Ok((used, size)) => format!("{} used of {}", mib(*used), mib(*size)),
        Err(e) => e.clone(),
    };
    let changes = match &b.changes {
        Ok(w) => {
            let n = w.changes.len();
            let mut s = format!("{n} path{}", if n == 1 { "" } else { "s" });
            if w.unread > 0 {
                s += &format!(", {} unreadable", w.unread);
            }
            if w.cut {
                s += ", and more not counted";
            }
            if w.stale {
                s += "; the image's log wasn't replayed, so the newest may be missing";
            }
            if n > 0 || w.cut {
                s += &format!("; `aegisctl incidents diff {id}` lists them");
            }
            s
        }
        Err(e) => e.clone(),
    };
    let merge = match &b.merge_log {
        Ok(None) => "none".into(),
        Ok(Some(l)) => l.to_string(),
        Err(e) => e.clone(),
    };
    let rows = [
        ("state", b.state.to_string()),
        ("image", image),
        ("changes", changes),
        ("merge log", merge),
    ]
    .map(|(k, v)| vec![String::new(), k.to_string(), v]);
    format!("\nbox\n{}", table(&rows))
}

pub fn preflight(checks: &[Check], colour: bool) -> String {
    let mut o = String::new();
    let w = checks.iter().map(|c| c.check.len()).max().unwrap_or(0);
    for c in checks {
        let code = match c.status {
            Status::Pass => "32",
            Status::Warn => "33",
            Status::Fail => "31",
        };
        // Pad before painting, so the escape codes don't skew columns.
        let tag = paint(c.status.as_str(), code, colour);
        o += &format!("{:<w$}  {tag}  {}\n", c.check, clean(&c.detail));
        if let (Some(f), false) = (&c.fix, c.status == Status::Pass) {
            o += &format!("{:<w$}        fix: {}\n", "", clean(f));
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegisctl::boxfs::{Change, FileType, Kind, Walk, MAX_ENTRIES};
    use serde_json::json;

    #[test]
    fn render_release_done() {
        assert_eq!(
            done("released AEG-1: thawed, network restored"),
            "released AEG-1: thawed, network restored\n"
        );
        assert_eq!(done("killed\x1b[2J"), "killed\\x1b[2J\n");
    }

    #[test]
    fn incident_list_shows_the_state_or_a_dash() {
        let row = |state: Option<&str>| IncidentSummary {
            id: "AEG-1".into(),
            created: "c".into(),
            updated: "u".into(),
            verdict: "quarantined".into(),
            max_score: 95.0,
            root_tgid: 7,
            actions: 4,
            state: state.map(String::from),
        };
        let o = incidents(&[row(Some("released")), row(None)]);
        let lines: Vec<Vec<&str>> = o.lines().map(|l| l.split_whitespace().collect()).collect();
        assert_eq!(lines[0][1..3], ["VERDICT", "STATE"]);
        assert_eq!(lines[1][1..3], ["quarantined", "released"]);
        assert_eq!(lines[2][1..3], ["quarantined", "-"]);
    }

    #[test]
    fn incident_list_shows_boxed() {
        let o = incidents(&[IncidentSummary {
            id: "AEG-1".into(),
            created: "c".into(),
            updated: "u".into(),
            verdict: "quarantined".into(),
            max_score: 95.0,
            root_tgid: 7,
            actions: 9,
            state: Some("boxed".into()),
        }]);
        let row: Vec<&str> = o.lines().nth(1).unwrap().split_whitespace().collect();
        assert_eq!(row[1..3], ["quarantined", "boxed"]);
    }

    fn change(kind: Kind, tree: &str, host: Option<&str>) -> Change {
        Change {
            kind,
            tree_path: tree.as_bytes().to_vec(),
            host_path: host.map(|h| h.as_bytes().to_vec()),
            file_type: FileType::File,
            size: 1,
            device: false,
            setid: false,
            fcaps: false,
            src: Vec::new(),
            meta: Default::default(),
        }
    }

    #[test]
    fn the_box_section_shows_state_image_use_changes_and_merge_log() {
        let w = Walk {
            changes: vec![
                change(Kind::Added, "/a", Some("/a")),
                change(Kind::Added, "/b", Some("/b")),
                change(Kind::Modified, "/c", Some("/c")),
                change(Kind::Meta, "/d", Some("/d")),
            ],
            ..Walk::default()
        };
        let b = BoxView {
            state: "running",
            image: Ok((12 << 20, 512 << 20)),
            changes: Ok(w.clone()),
            merge_log: Ok(Some(aegisctl::merge::LogSummary {
                merged: 2,
                skipped: 1,
                conflicts: 1,
                failed: 0,
                unlabelled: 0,
                cut: false,
            })),
        };
        let o = box_section("AEG-1", &b);
        assert_eq!(
            o,
            "\nbox\n  state      running\n  image      12.0 MiB used of 512.0 MiB\n  \
             changes    4 paths; `aegisctl incidents diff AEG-1` lists them\n  \
             merge log  2 merged, 1 skipped, 1 conflict\n"
        );
        let cut = BoxView {
            state: "ended",
            image: Err("no box image".into()),
            changes: Ok(Walk {
                cut: true,
                unread: 2,
                ..w
            }),
            merge_log: Ok(None),
        };
        let o = box_section("AEG-1", &cut);
        assert!(
            o.contains("  state      ended\n  image      no box image\n"),
            "{o}"
        );
        assert!(
            o.contains("4 paths, 2 unreadable, and more not counted; `aegisctl"),
            "{o}"
        );
        assert!(o.ends_with("  merge log  none\n"), "{o}");
        assert_inert(&o);
    }

    #[test]
    fn a_non_root_show_says_how_to_see_the_changes() {
        let id = "AEG-20261204-101500-0123456789abcdef";
        let v = aegisctl::boxfs::view(std::path::Path::new("/nonexistent"), id, 1000);
        let o = box_section(id, &v);
        assert!(
            o.contains(&format!("sudo aegisctl incidents diff {id}")),
            "{o}"
        );
    }

    #[test]
    fn only_an_incident_aegisd_tried_to_box_has_a_box_section() {
        let mut v = incident_json();
        assert!(!tried_box(&v));
        v["actions"] = json!([{"kind":"box","ok":false,"error":"too many boxes"}]);
        assert!(!tried_box(&v));
        v["actions"] = json!([{"kind":"hold","ok":true},{"kind":"box","ok":true}]);
        assert!(tried_box(&v));
    }

    /// An image root with `u/0`, and an empty host, on /dev/shm if there.
    fn upper_fx(name: &str) -> std::path::PathBuf {
        let shm = std::path::Path::new("/dev/shm");
        let tmp = if shm.is_dir() {
            shm.to_path_buf()
        } else {
            std::env::temp_dir()
        };
        let b = tmp.join(format!("aegisctl-render-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&b);
        std::fs::create_dir_all(b.join("img/u/0")).unwrap();
        std::fs::create_dir_all(b.join("host")).unwrap();
        b
    }

    fn walk_fx(b: &std::path::Path) -> Walk {
        let m = aegis_proto::boxed::Mounts {
            uppers: vec![aegis_proto::boxed::UpperMount {
                n: 0,
                mount_point: "/".into(),
                dev: "253:0".into(),
                fs_root: "/".into(),
                host_path: Some("/".into()),
            }],
        };
        let u = aegisctl::boxfs::Upper::at(&b.join("img")).unwrap();
        aegisctl::boxfs::walk(&u, &m, &Default::default(), &b.join("host"))
    }

    #[test]
    fn names_with_control_characters_are_escaped_in_text_and_exact_in_json() {
        use std::os::unix::ffi::OsStrExt;
        let b = upper_fx("names");
        let names: [&[u8]; 4] = [b"a\x1bb", b"c\nd", "e\u{202e}f".as_bytes(), b"g\xffh"];
        for n in names {
            std::fs::write(b.join("img/u/0").join(std::ffi::OsStr::from_bytes(n)), "").unwrap();
        }
        let w = walk_fx(&b);
        let t = aegisctl::boxfs::text(&w);
        assert_inert(&t);
        // A header and one line a name: nothing smuggled in.
        assert_eq!(t.lines().count(), 5, "{t}");
        for shown in ["/a\\x1bb", "/c\\x0ad", "/e\\u{202e}f", "/g\\xffh"] {
            assert!(t.lines().any(|l| l.ends_with(shown)), "{shown}: {t}");
        }
        let j = serde_json::to_value(&w).unwrap();
        let got: Vec<&Value> = j["changes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| &c["tree_path"])
            .collect();
        for want in [json!("/a\u{1b}b"), json!("/c\nd"), json!("/e\u{202e}f")] {
            assert!(got.contains(&&want), "{want}: {j}");
        }
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn show_counts_paths_and_compares_nothing() {
        let b = upper_fx("count");
        std::fs::write(b.join("host/same"), "s").unwrap();
        std::fs::write(b.join("img/u/0/same"), "s").unwrap();
        std::fs::write(b.join("img/u/0/new"), "n").unwrap();
        let m = aegis_proto::boxed::Mounts {
            uppers: vec![aegis_proto::boxed::UpperMount {
                n: 0,
                mount_point: "/".into(),
                dev: "253:0".into(),
                fs_root: "/".into(),
                host_path: Some("/".into()),
            }],
        };
        let u = aegisctl::boxfs::Upper::at(&b.join("img")).unwrap();
        let w = aegisctl::boxfs::walk_paths(&u, &m, &Default::default(), &b.join("host"));
        // Never read, so never found to be the same bytes.
        assert!(w.changes.iter().all(|c| c.kind != Kind::Meta), "{w:?}");
        assert!(!w.compare_capped);
        let v = BoxView {
            state: "ended",
            image: Ok((1, 2)),
            changes: Ok(w),
            merge_log: Ok(None),
        };
        let o = box_section("AEG-1", &v);
        assert!(
            o.contains("changes    2 paths; `aegisctl incidents diff AEG-1` lists them"),
            "{o}"
        );
        assert!(!o.contains("added") && !o.contains("modified"), "{o}");
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn a_name_cannot_pass_for_the_host_path_or_an_escape() {
        use std::os::unix::ffi::OsStrExt;
        let b = upper_fx("ambig");
        let names: [&[u8]; 6] = [
            "evil\u{2800}(box\u{2800}only)".as_bytes(),
            b"x -> fake",
            b"y (box only)",
            b"lit\\x1bb",
            b"esc\x1bb",
            b"q\"uote",
        ];
        for n in names {
            std::fs::write(b.join("img/u/0").join(std::ffi::OsStr::from_bytes(n)), "").unwrap();
        }
        let t = aegisctl::boxfs::text(&walk_fx(&b));
        assert_inert(&t);
        let col = t.lines().next().unwrap().find("PATH").unwrap();
        let paths: Vec<&str> = t.lines().skip(1).map(|l| &l[col..]).collect();
        assert!(paths.contains(&"\"/x -> fake\""), "{t}");
        assert!(paths.contains(&"\"/y (box only)\""), "{t}");
        // A Braille blank prints as a space but isn't whitespace.
        assert!(paths.contains(&"\"/evil\u{2800}(box\u{2800}only)\""), "{t}");
        // A backslash in the name is doubled; a real ESC is \x1b.
        assert!(paths.contains(&"/lit\\\\x1bb"), "{t}");
        assert!(paths.contains(&"/esc\\x1bb"), "{t}");
        // No space, no quotes: a quote stands as itself.
        assert!(paths.contains(&"/q\"uote"), "{t}");
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn the_entry_cap_cuts_and_says_so() {
        let b = upper_fx("cap");
        let u = b.join("img/u/0");
        for i in 0..=MAX_ENTRIES {
            std::fs::File::create(u.join(format!("{i:06}"))).unwrap();
        }
        let w = walk_fx(&b);
        assert!(w.cut);
        assert_eq!(w.changes.len(), MAX_ENTRIES);
        let t = aegisctl::boxfs::text(&w);
        let last = t.lines().last().unwrap();
        assert!(
            last.contains(&format!("stopped at {MAX_ENTRIES} entries")),
            "{last}"
        );
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn monotonic_to_wall() {
        // Booted at Unix 1_000_000_000 s; event 10 s in, now 100 s in.
        let s = wall(10_000_000_000, 1_000_000_100_000_000_000, 100_000_000_000);
        assert_eq!(s, "2001-09-09T01:46:50Z");
    }

    fn incident_json() -> Value {
        json!({"id":"AEG-1","verdict":"would_quarantine","mode":"audit","score":90.0,"max_score":95.0,
            "created":"c","updated":"u","boot_id":"boot-a",
            "root":{"tgid":7,"exe":"\u{1b}[2J\nFAKE","comm":"x\u{202e}y","uid":0,"verification":"un\u{9b}verified"},
            "process_tree":[{"tgid":7,"exe":"\u{1b}[2J\nFAKE","comm":"c","verification":"unverified"}],
            "evidence":[{"signal":"TmpExec","base":25.0,"modifier":1.0,"reason":"r\u{7}\nFAKE ROW","ts_ns":5_000_000_000u64},
                        {"signal":"NoTs","base":1.0,"modifier":1.0,"reason":"-"}]})
    }

    #[test]
    fn hostile_text_has_no_control_chars_or_extra_rows() {
        let v = incident_json();
        let o = incident(&v, Some("boot-a"));
        assert!(!o.chars().any(|c| c.is_control() && c != '\n'), "{o:?}");
        assert!(!o.contains('\u{202e}'));
        assert!(o.contains("\\x1b[2J\\x0aFAKE"));
        // 7 summary rows, 3 for members, 5 for evidence: nothing smuggled in.
        assert_eq!(o.lines().count(), 15, "{o}");
        assert!(!o.lines().any(|l| l.trim_start().starts_with("FAKE")));
        let t = timeline(
            &[json!({"ts":"t\u{1b}","tgid":7,"tier":"x\ny","score":1.0})],
            Some(&v),
        );
        assert_eq!(t.lines().count(), 1);
        assert!(!t.contains('\u{1b}'));
    }

    #[test]
    fn evidence_time_depends_on_boot() {
        let v = incident_json();
        let prev = incident(&v, Some("boot-b"));
        assert!(prev.contains("boot+5s (previous boot)"), "{prev}");
        let unk = incident(
            &json!({"evidence":[{"ts_ns":2_000_000_000u64}]}),
            Some("boot-b"),
        );
        assert!(unk.contains("boot+2s (boot unknown)"), "{unk}");
        let same = incident(&v, Some("boot-a"));
        assert!(same.contains('Z') && !same.contains("boot+"));
        // the evidence row without ts_ns shows "-"
        assert!(
            same.lines()
                .any(|l| l.contains("NoTs") && l.contains("  -  ")),
            "{same}"
        );
    }

    #[test]
    fn status_shows_every_counter() {
        let r = Response::Status {
            version: "0.1.0".into(),
            mode: "audit".into(),
            uptime_s: 93784,
            events_total: 15401,
            dropped_events: 3,
            probes: vec![aegis_proto::ProbeStatus {
                name: "p".into(),
                hook: "h".into(),
            }],
            incidents_open: 1,
            incident_errors: 4,
            incident_dropped: 5,
            verify_skipped: 6,
            deferred_overflow: 7,
            incident_suppressed: 12,
            enforce_dropped: 13,
            network: "honeypot".into(),
            incidents_observing: 2,
            honeypot_down: 16,
            hold_device_errors: 17,
            filesystem: "overlay".into(),
            incidents_boxed: 18,
            telemetry_dropped: aegis_proto::TelemetryDropped {
                journald: 8,
                otlp_queue_full: 9,
                otlp_export_failed: 10,
                otlp_disconnected: 11,
                webhook_queue_full: 14,
                webhook_failed: 15,
            },
        };
        let o = status(&r).unwrap();
        for (k, v) in [
            ("uptime", "1d 2h 3m"),
            ("events", "15401"),
            ("dropped events", "3"),
            ("incident write errors", "4"),
            ("incidents dropped", "5"),
            ("verifications skipped", "6"),
            ("defer queue overflows", "7"),
            ("incident repeats not recorded", "12"),
            ("enforce jobs dropped", "13"),
            ("quarantine network", "honeypot"),
            ("observing incidents", "2"),
            ("honeypot down fallbacks", "16"),
            ("hold device list errors", "17"),
            ("quarantine filesystem", "overlay"),
            ("running boxes", "18"),
            ("journald", "8"),
            ("otlp queue full", "9"),
            ("otlp export failed", "10"),
            ("otlp disconnected", "11"),
            ("webhook queue full", "14"),
            ("webhook failed", "15"),
        ] {
            assert!(
                o.lines()
                    .any(|l| l.contains(k) && l.trim_end().ends_with(v)),
                "{k}: {o}"
            );
        }
    }

    #[test]
    fn timeline_shows_the_truncation_marker() {
        let t = timeline(
            &[
                json!({"ts":"t1","tgid":7,"tier":"throttle","score":60.0,"evidence":[{"signal":"TmpExec"}]}),
                json!({"ts":"t2","truncated":true,"note":"timeline truncated at 10000 lines"}),
            ],
            None,
        );
        assert!(
            t.lines()
                .nth(1)
                .unwrap()
                .contains("timeline truncated at 10000 lines"),
            "{t}"
        );
    }

    #[test]
    fn timeline_shows_enforcement_lines() {
        let t = timeline(
            &[
                json!({"ts":"t1","tgid":7,"tier":"quarantine","score":110.0,"evidence":[{"signal":"tmp_exec"}]}),
                json!({"ts":"t2","verdict":"quarantined","actions":[
                    {"kind":"hold","ok":true},{"kind":"scope","ok":true},
                    {"kind":"freeze","ok":true},{"kind":"nft_drop","ok":true}]}),
                json!({"ts":"t3","verdict":"would_quarantine","actions":[
                    {"kind":"attach","ok":false,"error":"boom"}]}),
            ],
            None,
        );
        let l: Vec<&str> = t.lines().collect();
        assert!(!t.contains("pid null"), "{t}");
        let words = |l: &str| l.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(
            words(l[1]),
            "t2 enforcement hold, scope, freeze, nft drop - quarantined"
        );
        assert_eq!(
            words(l[2]),
            "t3 enforcement attach (failed) - would_quarantine"
        );
    }

    #[test]
    fn incident_table_is_aligned() {
        let o = incident(&incident_json(), Some("boot-a"));
        let l = o.lines().find(|l| l.starts_with("verdict")).unwrap();
        let m = o.lines().find(|l| l.starts_with("created")).unwrap();
        assert_eq!(l.find("would"), m.rfind('c'));
    }

    const HOSTILE: [&str; 3] = ["\u{1b}]0;pwn\u{7}", "\u{1b}[2J", "\u{9b}31m"];

    /// No control character but the newlines, no C1, no invisible mark.
    fn assert_inert(o: &str) {
        assert!(
            !o.chars()
                .any(|c| c != '\n' && clean(&c.to_string()) != c.to_string()),
            "{o:?}"
        );
    }

    fn honeypot_json() -> Value {
        let kinds = [
            "dst", "name", "query", "sni", "ja4", "login", "command", "request", "header",
            "upload", "helo", "mail", "payload",
        ];
        let lines: Vec<Value> = kinds
            .iter()
            .flat_map(|k| {
                HOSTILE.map(|h| json!({"kind": format!("{k}{h}"), "value": format!("v{h}\nFAKE")}))
            })
            .collect();
        let mut v = incident_json();
        v["honeypot"] = json!([
            {"protocol": "ssh\u{1b}[2J", "sessions": 3, "lines": lines, "more": 4},
            {"protocol": "dns", "sessions": 1, "lines": [{"kind": "name", "value": "c2.example"}]},
        ]);
        v
    }

    #[test]
    fn honeypot_section_escapes_every_field_and_says_what_is_left() {
        let o = incident(&honeypot_json(), Some("boot-a"));
        assert_inert(&o);
        assert!(o.contains("\nhoneypot (4 sessions)\n"), "{o}");
        assert!(o.contains("  ssh\\x1b[2J (3 sessions)\n"), "{o}");
        // 39 lines sent, MAX_SHOWN shown: the rest join the 4 not sent.
        let more = 39 - MAX_SHOWN + 4;
        assert!(o.contains(&format!("    and {more} more\n")), "{o}");
        assert!(
            o.contains("  dns (1 session)\n    name  c2.example\n"),
            "{o}"
        );
        assert!(!o.lines().any(|l| l.trim_start().starts_with("FAKE")));
    }

    #[test]
    fn an_incident_without_honeypot_sessions_shows_no_section() {
        let o = incident(&incident_json(), Some("boot-a"));
        assert!(!o.contains("honeypot"));
        let mut v = incident_json();
        v["honeypot"] = json!("from a daemon that means something else by it");
        assert_eq!(incident(&v, Some("boot-a")), o);
    }

    #[test]
    fn timeline_names_a_member_that_joined() {
        let line = json!({"ts":"t1","member":{"tgid":5001,"start_time_ns":12}});
        let inc = json!({"process_tree":[{"tgid":5001,"comm":"aegis-box"}]});
        let words = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
        let t = timeline(std::slice::from_ref(&line), Some(&inc));
        assert!(!t.contains("null"), "{t}");
        assert_eq!(words(&t), "t1 aegis-box (5001) joined - -");
        let t = timeline(&[line], None);
        assert_eq!(words(&t), "t1 pid 5001 joined - -");
    }

    #[test]
    fn timeline_shows_honeypot_sessions() {
        let t = timeline(
            &[
                json!({"ts":"t1","honeypot_session":{"session":"1-0000000a","protocol":"http",
                "dst":"1.2.3.4:80","dns_name":"c2.example\u{1b}[2J","payloads":1}}),
            ],
            None,
        );
        assert_inert(&t);
        let words = t.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(
            words,
            "t1 honeypot http to 1.2.3.4:80 (c2.example\\x1b[2J) - -"
        );
    }

    #[test]
    fn a_filing_cap_is_said() {
        let mut v = honeypot_json();
        v["honeypot_cap_reached"] = json!(true);
        let o = incident(&v, Some("boot-a"));
        assert!(
            o.ends_with("  filing stopped at its cap; later sessions were not kept\n"),
            "{o}"
        );
        let t = timeline(
            &[json!({"ts":"t1","honeypot_cap_reached":{"sessions":4096}})],
            None,
        );
        let words = t.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(words, "t1 honeypot filing stopped at 4096 sessions - -");
    }

    #[test]
    fn sessions_aegisd_could_not_read_are_counted() {
        let mut v = honeypot_json();
        v["honeypot_unread"] = json!(5);
        let o = incident(&v, Some("boot-a"));
        assert!(o.contains("\nhoneypot (9 sessions)\n"), "{o}");
        assert!(o.ends_with("  and 5 more sessions not read\n"), "{o}");
        let mut v = incident_json();
        v["honeypot_unread"] = json!(2);
        let o = incident(&v, Some("boot-a"));
        assert!(
            o.ends_with("\nhoneypot (2 sessions)\n  and 2 more sessions not read\n"),
            "{o}"
        );
    }
}
