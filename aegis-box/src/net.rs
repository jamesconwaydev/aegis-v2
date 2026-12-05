// SPDX-License-Identifier: MIT OR Apache-2.0
//! A box's way to the honeypot, in honeypot mode (design §4.8): a veth
//! pair with one end in the box and the other in the `aegis-hp` network
//! namespace, which has no way out. A table of the box's own there sends
//! its TCP to the honeypot's TCP port and its UDP 53 to the DNS port,
//! source-NATed to the incident's address, and drops everything else
//! that comes in on its interface. Nothing forwards. In drop mode a box
//! has its loopback and nothing else.

use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::path::Path;

use aegis_proto::boxed::Job;

use crate::{run_prog, run_prog_with};

/// The namespace `aegis-honeypot-netns.service` makes.
pub const NETNS: &str = "aegis-hp";
pub const NETNS_PATH: &str = "/run/netns/aegis-hp";
/// The box's end, as the box sees it.
pub const BOX_IF: &str = "eth0";
/// The address of the `aegis-hp` end on every box's link: the box's
/// gateway. The same on each link is fine; nothing routes to it.
pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(169, 254, 77, 1);

/// The `aegis-hp` end of incident `id`'s veth: `aeb` and the id's last
/// 12 hex characters, 15 in all, inside IFNAMSIZ.
pub fn veth_name(id: &str) -> String {
    format!("aeb{}", &id[id.len().saturating_sub(12)..])
}

/// The box end's address for the incident address `addr`
/// (`127.77.x.y`): `10.77.x.y`, so each box's replies route back to its
/// own link in `aegis-hp`.
pub fn box_addr(addr: Ipv4Addr) -> Ipv4Addr {
    let [_, _, x, y] = addr.octets();
    Ipv4Addr::new(10, 77, x, y)
}

/// The name of the box's nft tables in `aegis-hp`.
pub fn table(ifname: &str) -> String {
    format!("aegis_{ifname}")
}

/// The nft text loaded inside `aegis-hp` for one box: its own tables,
/// which touch only traffic in on `ifname`, so boxes don't meet. Only
/// the box's own source address is accepted: a packet another box's
/// address is forged on is dropped before its conntrack entry is
/// confirmed, so it can't land in that box's sessions.
pub fn hp_rules(ifname: &str, addr: Ipv4Addr, tcp: u16, dns: u16) -> String {
    let t = table(ifname);
    let own = box_addr(addr);
    format!(
        "table ip {t} {{
\tchain hp_raw {{
\t\ttype filter hook prerouting priority raw; policy accept;
\t\tiifname \"{ifname}\" ip saddr != {own} counter drop
\t}}
\tchain hp_pre {{
\t\ttype nat hook prerouting priority dstnat; policy accept;
\t\tiifname \"{ifname}\" meta l4proto tcp counter dnat to {addr}:{tcp}
\t\tiifname \"{ifname}\" udp dport 53 counter dnat to {addr}:{dns}
\t}}
\tchain hp_snat {{
\t\ttype nat hook input priority 100; policy accept;
\t\tiifname \"{ifname}\" counter snat to {addr}
\t}}
\tchain hp_in {{
\t\ttype filter hook input priority filter; policy accept;
\t\tiifname \"{ifname}\" ip saddr {own} ip daddr {addr} tcp dport {tcp} counter accept
\t\tiifname \"{ifname}\" ip saddr {own} ip daddr {addr} udp dport {dns} counter accept
\t\tiifname \"{ifname}\" counter drop
\t}}
\tchain hp_fwd {{
\t\ttype filter hook forward priority filter; policy drop;
\t}}
}}
table ip6 {t} {{
\tchain hp_in {{
\t\ttype filter hook input priority filter; policy accept;
\t\tiifname \"{ifname}\" counter drop
\t}}
\tchain hp_fwd {{
\t\ttype filter hook forward priority filter; policy drop;
\t}}
}}
"
    )
}

/// What honeypot mode needs from the job, or why it can't be had.
pub fn honeypot(job: &Job) -> Result<Option<(Ipv4Addr, u16, u16)>, String> {
    if job.network != "honeypot" {
        return Ok(None);
    }
    match (job.addr, job.tcp_port, job.dns_port) {
        (Some(a), t, d) if t != 0 && d != 0 => Ok(Some((a, t, d))),
        _ => Err("honeypot mode without an address or both ports".into()),
    }
}

/// Runs a program: its name, its arguments and its stdin, if any.
pub(crate) type Run<'a> =
    &'a mut dyn FnMut(&str, &[String], Option<&[u8]>) -> Result<String, String>;

fn real(prog: &str, args: &[String], input: Option<&[u8]>) -> Result<String, String> {
    match input {
        Some(i) => run_prog_with(prog, args, i),
        None => run_prog(prog, args),
    }
}

/// The veth for the box whose init is `init_pid`, started at
/// `init_start_ns`, and its table in `aegis-hp` (whose path is `netns`).
/// A missing namespace fails before anything is made.
pub fn setup(
    netns: &Path,
    id: &str,
    init_pid: u32,
    init_start_ns: u64,
    job: &Job,
) -> Result<(), String> {
    setup_with(netns, id, init_pid, init_start_ns, job, &mut real)
}

pub(crate) fn setup_with(
    netns: &Path,
    id: &str,
    init_pid: u32,
    init_start_ns: u64,
    job: &Job,
    run: Run,
) -> Result<(), String> {
    let Some((addr, tcp, dns)) = honeypot(job)? else {
        return Ok(());
    };
    if !netns.exists() {
        return Err(format!(
            "the {NETNS} network namespace is missing ({}): enable \
             aegis-honeypot-netns.service",
            netns.display()
        ));
    }
    // The box's namespace held open, then the pid checked to be the init
    // still: a pid used again can't stand in for it after this.
    let ns = std::fs::File::open(format!("/proc/{init_pid}/ns/net"))
        .map_err(|e| format!("the box's network namespace: {e}"))?;
    if crate::build::start_time_ns(init_pid)? != init_start_ns {
        return Err(format!("process {init_pid} isn't the box init any more"));
    }
    // The helper's pid, not /proc/self: ip and nsenter resolve it.
    let box_ns = format!("/proc/{}/fd/{}", std::process::id(), ns.as_raw_fd());
    let v = veth_name(id);
    let own = box_addr(addr);
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    // Made straight into the two namespaces: no end is ever on the host.
    run(
        "ip",
        &s(&[
            "link", "add", "name", &v, "netns", NETNS, "type", "veth", "peer", "name", BOX_IF,
            "netns", &box_ns,
        ]),
        None,
    )?;
    let mut hp_ip = |a: &[&str]| run("ip", &s(&[&["-n", NETNS], a].concat()), None);
    hp_ip(&[
        "addr",
        "add",
        &format!("{GATEWAY}/32"),
        "peer",
        &format!("{own}/32"),
        "dev",
        &v,
    ])?;
    let localnet = format!("net.ipv4.conf.{v}.route_localnet=1");
    let rp = format!("net.ipv4.conf.{v}.rp_filter=1");
    let sysctl = ["netns", "exec", NETNS, "sysctl", "-qw", &localnet, &rp];
    run("ip", &s(&sysctl), None)?;
    let rules = hp_rules(&v, addr, tcp, dns);
    let nft = ["netns", "exec", NETNS, "nft", "-f", "-"];
    run("ip", &s(&nft), Some(rules.as_bytes()))?;
    run("ip", &s(&["-n", NETNS, "link", "set", &v, "up"]), None)?;
    let net = format!("--net={box_ns}");
    let mut in_box = |a: &[&str]| run("nsenter", &s(&[&[net.as_str(), "ip"], a].concat()), None);
    in_box(&[
        "addr",
        "add",
        &format!("{own}/32"),
        "peer",
        &format!("{GATEWAY}/32"),
        "dev",
        BOX_IF,
    ])?;
    in_box(&["link", "set", BOX_IF, "up"])?;
    in_box(&[
        "route",
        "add",
        "default",
        "via",
        &GATEWAY.to_string(),
        "dev",
        BOX_IF,
    ])?;
    drop(ns);
    Ok(())
}

/// The box's tables in `nft list tables` output.
fn tables_in(listing: &str, ifname: &str) -> Vec<(String, String)> {
    let t = table(ifname);
    listing
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            match (w.next(), w.next(), w.next(), w.next()) {
                (Some("table"), Some(fam @ ("ip" | "ip6")), Some(n), None) if n == t => {
                    Some((fam.to_string(), t.clone()))
                }
                _ => None,
            }
        })
        .collect()
}

/// Whether link `v` is in `aegis-hp`. Not being able to look counts as
/// yes: fail closed.
fn link_in_hp(v: &str, run: Run) -> bool {
    let a = ["-n", NETNS, "-o", "link", "show"].map(String::from);
    match run("ip", &a, None) {
        Ok(out) => links_in(&out).any(|l| l == v),
        Err(_) => true,
    }
}

/// The link names in `ip -o link show` output (`<n>: <name>[@peer]: ...`).
fn links_in(out: &str) -> impl Iterator<Item = &str> {
    out.lines().filter_map(|l| {
        let name = l.split(": ").nth(1)?;
        Some(name.split('@').next().unwrap_or(name))
    })
}

fn hp_tables(v: &str, run: Run) -> Result<Vec<(String, String)>, String> {
    let a = ["netns", "exec", NETNS, "nft", "list", "tables"].map(String::from);
    run("ip", &a, None).map(|l| tables_in(&l, v))
}

/// What of incident `id`'s network is left in `aegis-hp`, if anything.
pub fn leftover(netns: &Path, id: &str) -> Option<String> {
    if !netns.exists() {
        return None;
    }
    let v = veth_name(id);
    if link_in_hp(&v, &mut real) {
        return Some(format!("veth {v} in {NETNS}"));
    }
    match hp_tables(&v, &mut real) {
        Ok(t) if t.is_empty() => None,
        Ok(_) => Some(format!("table {} in {NETNS}", table(&v))),
        // Unreadable counts as there: fail closed.
        Err(e) => Some(format!("the {NETNS} ruleset, unreadable ({e})")),
    }
}

/// Takes incident `id`'s veth and tables out of `aegis-hp`. The veth goes
/// with the box's namespace anyway; this is for a box half made. Looks
/// first, so a second run does nothing. Returns what it couldn't do.
pub fn teardown(netns: &Path, id: &str) -> Vec<String> {
    teardown_with(netns, id, &mut real)
}

pub(crate) fn teardown_with(netns: &Path, id: &str, run: Run) -> Vec<String> {
    let mut failed = Vec::new();
    if !netns.exists() {
        return failed;
    }
    let v = veth_name(id);
    if link_in_hp(&v, run) {
        let a = ["-n", NETNS, "link", "del", "dev", &v].map(String::from);
        let r = run("ip", &a, None);
        if link_in_hp(&v, run) {
            // Its tables are all that filter it: they stay while it does.
            failed.push(
                r.err()
                    .unwrap_or_else(|| format!("veth {v} is still in {NETNS}")),
            );
            failed.push(format!("the tables of {v} kept while it is there"));
            return failed;
        }
    }
    match hp_tables(&v, run) {
        Ok(ts) => {
            for (fam, t) in ts {
                let a = ["netns", "exec", NETNS, "nft", "delete", "table", &fam, &t];
                if let Err(e) = run("ip", &a.map(String::from), None) {
                    failed.push(e);
                }
            }
        }
        Err(e) => failed.push(e),
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "AEG-20261203-101500-0123456789abcdef";

    #[test]
    fn hp_rules_match_the_spike() {
        // The spike's ruleset (variant snat), its interface, address and
        // ports filled in; the drop scoped to the box's own interface so
        // boxes' tables don't drop each other's traffic, and IPv6 from it
        // dropped too.
        let want = "table ip aegis_aeb456789abcdef {
\tchain hp_raw {
\t\ttype filter hook prerouting priority raw; policy accept;
\t\tiifname \"aeb456789abcdef\" ip saddr != 10.77.0.5 counter drop
\t}
\tchain hp_pre {
\t\ttype nat hook prerouting priority dstnat; policy accept;
\t\tiifname \"aeb456789abcdef\" meta l4proto tcp counter dnat to 127.77.0.5:2580
\t\tiifname \"aeb456789abcdef\" udp dport 53 counter dnat to 127.77.0.5:2553
\t}
\tchain hp_snat {
\t\ttype nat hook input priority 100; policy accept;
\t\tiifname \"aeb456789abcdef\" counter snat to 127.77.0.5
\t}
\tchain hp_in {
\t\ttype filter hook input priority filter; policy accept;
\t\tiifname \"aeb456789abcdef\" ip saddr 10.77.0.5 ip daddr 127.77.0.5 tcp dport 2580 counter accept
\t\tiifname \"aeb456789abcdef\" ip saddr 10.77.0.5 ip daddr 127.77.0.5 udp dport 2553 counter accept
\t\tiifname \"aeb456789abcdef\" counter drop
\t}
\tchain hp_fwd {
\t\ttype filter hook forward priority filter; policy drop;
\t}
}
table ip6 aegis_aeb456789abcdef {
\tchain hp_in {
\t\ttype filter hook input priority filter; policy accept;
\t\tiifname \"aeb456789abcdef\" counter drop
\t}
\tchain hp_fwd {
\t\ttype filter hook forward priority filter; policy drop;
\t}
}
";
        let got = hp_rules(&veth_name(ID), Ipv4Addr::new(127, 77, 0, 5), 2580, 2553);
        assert_eq!(got, want);
    }

    #[test]
    fn hp_rules_never_forward_and_drop_everything_else() {
        let ifname = veth_name(ID);
        let r = hp_rules(&ifname, Ipv4Addr::new(127, 77, 1, 2), 2580, 2553);
        let lines: Vec<&str> = r.lines().map(str::trim).collect();
        // No forward accept anywhere; every forward chain drops.
        let fwd: Vec<usize> = (0..lines.len())
            .filter(|&i| lines[i].contains("hook forward"))
            .collect();
        assert_eq!(fwd.len(), 2);
        for i in fwd {
            assert!(lines[i].ends_with("policy drop;"), "{}", lines[i]);
            assert_eq!(lines[i + 1], "}", "a forward chain has a rule");
        }
        // Before conntrack, anything not from the box's own address goes.
        let raw = lines
            .iter()
            .position(|l| l.contains("hook prerouting priority raw;"))
            .expect("a raw prerouting chain");
        assert_eq!(
            lines[raw + 1],
            format!("iifname \"{ifname}\" ip saddr != 10.77.1.2 counter drop")
        );
        assert_eq!(lines[raw + 2], "}");
        // Each family's input chain ends in a drop for the interface.
        let drop = format!("iifname \"{ifname}\" counter drop");
        for (i, l) in lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.contains("hook input priority filter"))
        {
            let end = i + lines[i..].iter().position(|x| *x == "}").unwrap();
            assert_eq!(lines[end - 1], drop, "{l}");
        }
        // Only TCP, and UDP to 53, are redirected; only to the two ports
        // is anything accepted.
        let dnat: Vec<&&str> = lines.iter().filter(|l| l.contains("dnat")).collect();
        assert_eq!(dnat.len(), 2);
        assert!(dnat[0].contains("meta l4proto tcp") && dnat[0].ends_with(":2580"));
        assert!(dnat[1].contains("udp dport 53 ") && dnat[1].ends_with(":2553"));
        let accepts: Vec<&&str> = lines.iter().filter(|l| l.ends_with("accept")).collect();
        assert_eq!(accepts.len(), 2);
        assert!(accepts[0].contains("tcp dport 2580"));
        assert!(accepts[1].contains("udp dport 2553"));
        // Every rule is the box's interface's alone.
        for l in lines.iter().filter(|l| l.contains("counter")) {
            assert!(l.starts_with(&format!("iifname \"{ifname}\" ")), "{l}");
        }
    }

    #[test]
    fn veth_names_fit_and_differ_per_incident() {
        let other = "AEG-20261203-101500-fedcba9876543210";
        assert_eq!(veth_name(ID), "aeb456789abcdef");
        assert!(veth_name(ID).len() <= 15 && veth_name(other).len() <= 15);
        assert_ne!(veth_name(ID), veth_name(other));
        assert_eq!(table(&veth_name(ID)), "aegis_aeb456789abcdef");
    }

    #[test]
    fn each_box_has_its_own_address_on_its_link() {
        assert_eq!(
            box_addr(Ipv4Addr::new(127, 77, 1, 2)),
            Ipv4Addr::new(10, 77, 1, 2)
        );
        assert_ne!(
            box_addr(Ipv4Addr::new(127, 77, 0, 1)),
            box_addr(Ipv4Addr::new(127, 77, 1, 1))
        );
    }

    #[test]
    fn only_the_boxs_own_tables_are_found() {
        let v = veth_name(ID);
        let listing = "table ip aegis_aeb456789abcdef\ntable ip6 aegis_aeb456789abcdef\n\
                       table ip aegis_aebfedcba987654\ntable inet aegis_aeb456789abcdef\n\
                       table ip aegis_aeb456789abcdef x\n";
        let t = tables_in(listing, &v);
        assert_eq!(
            t,
            [
                ("ip".to_string(), "aegis_aeb456789abcdef".to_string()),
                ("ip6".to_string(), "aegis_aeb456789abcdef".to_string())
            ]
        );
    }

    /// Whether every accept in `rules` is for `own` as the source only.
    fn accepts_only_from(rules: &str, own: Ipv4Addr) -> bool {
        let accepts: Vec<&str> = rules.lines().filter(|l| l.ends_with("accept")).collect();
        !accepts.is_empty()
            && accepts
                .iter()
                .all(|l| l.contains(&format!(" ip saddr {own} ")))
    }

    #[test]
    fn only_the_boxs_own_source_is_accepted() {
        let addr = Ipv4Addr::new(127, 77, 1, 2);
        let r = hp_rules(&veth_name(ID), addr, 2580, 2553);
        assert!(accepts_only_from(&r, Ipv4Addr::new(10, 77, 1, 2)), "{r}");
        // Another box's address is no source here.
        assert!(!accepts_only_from(&r, Ipv4Addr::new(10, 77, 1, 3)));
        // A rule set without the match fails the check.
        let open = r.replace(" ip saddr 10.77.1.2", "");
        assert!(!accepts_only_from(&open, Ipv4Addr::new(10, 77, 1, 2)));
    }

    /// A runner that records each call as one line and answers with
    /// `answer`.
    fn recorder<'a>(
        calls: &'a mut Vec<String>,
        answer: impl Fn(&str) -> Result<String, String> + 'a,
    ) -> impl FnMut(&str, &[String], Option<&[u8]>) -> Result<String, String> + 'a {
        move |prog, args, _| {
            let line = format!("{prog} {}", args.join(" "));
            let r = answer(&line);
            calls.push(line);
            r
        }
    }

    fn hp_job() -> Job {
        let mut j: Job = serde_json::from_str(
            r#"{"op":"migrate","incident":"AEG-20261203-101500-0123456789abcdef",
            "root":{"tgid":1,"start_time_ns":1},"procs":[],"scope":"x","network":"honeypot",
            "addr":"127.77.0.5","tcp_port":2580,"dns_port":2553,"overlay_mb":512,
            "memory_high_mb":1,"max_tasks":1,"keep_images":false,"baseline_unix_ns":1}"#,
        )
        .unwrap();
        j.incident = ID.into();
        j
    }

    #[test]
    fn setup_checks_the_init_then_reaches_the_box_by_its_namespace() {
        let ns = std::env::temp_dir().join(format!("aegis-box-netns-{}", std::process::id()));
        std::fs::write(&ns, "").unwrap();
        let me = std::process::id();
        let start = crate::build::start_time_ns(me).unwrap();
        let mut calls = Vec::new();
        setup_with(
            &ns,
            ID,
            me,
            start,
            &hp_job(),
            &mut recorder(&mut calls, |_| Ok(String::new())),
        )
        .unwrap();
        let fd = format!("/proc/{me}/fd/");
        let add = &calls[0];
        assert!(
            add.starts_with("ip link add name aeb456789abcdef netns aegis-hp"),
            "{add}"
        );
        assert!(add.contains(&format!("peer name eth0 netns {fd}")), "{add}");
        let sysctl = calls.iter().find(|c| c.contains("sysctl")).unwrap();
        assert!(
            sysctl.contains("net.ipv4.conf.aeb456789abcdef.rp_filter=1"),
            "{sysctl}"
        );
        assert!(sysctl.contains("net.ipv4.conf.aeb456789abcdef.route_localnet=1"));
        let entered: Vec<&String> = calls.iter().filter(|c| c.starts_with("nsenter")).collect();
        assert_eq!(entered.len(), 3);
        for c in entered {
            assert!(c.starts_with(&format!("nsenter --net={fd}")), "{c}");
            assert!(!c.contains(" -t "), "{c}");
        }
        // A pid that isn't the init started then: nothing is run.
        let mut calls = Vec::new();
        let r = setup_with(
            &ns,
            ID,
            me,
            start + 1,
            &hp_job(),
            &mut recorder(&mut calls, |_| Ok(String::new())),
        );
        assert!(r.unwrap_err().contains("isn't the box init"));
        assert!(calls.is_empty(), "{calls:?}");
        std::fs::remove_file(&ns).unwrap();
    }

    #[test]
    fn a_veth_that_wont_go_keeps_its_tables() {
        let ns = std::env::temp_dir().join(format!("aegis-box-netns-td-{}", std::process::id()));
        std::fs::write(&ns, "").unwrap();
        let tables = "table ip aegis_aeb456789abcdef\ntable ip6 aegis_aeb456789abcdef\n";
        let there = "1: lo: <LOOPBACK,UP>\n7: aeb456789abcdef@if2: <BROADCAST>\n";
        let deleted = |calls: &[String]| calls.iter().any(|c| c.contains("delete table"));
        // The link stays after its delete: the tables stay too.
        let mut calls = Vec::new();
        let failed = teardown_with(
            &ns,
            ID,
            &mut recorder(&mut calls, |c| match c {
                c if c.ends_with("link show") => Ok(there.into()),
                c if c.contains("link del") => Err("ip: busy".into()),
                _ => Ok(tables.into()),
            }),
        );
        assert!(!failed.is_empty());
        assert!(!deleted(&calls), "{calls:?}");
        // Not being able to look counts as there.
        let mut calls = Vec::new();
        let failed = teardown_with(
            &ns,
            ID,
            &mut recorder(&mut calls, |c| match c {
                c if c.ends_with("link show") => Err("ip: cannot open netns".into()),
                _ => Ok(tables.into()),
            }),
        );
        assert!(!failed.is_empty());
        assert!(!deleted(&calls), "{calls:?}");
        // Gone, or never there: the tables go.
        let mut calls = Vec::new();
        let failed = teardown_with(
            &ns,
            ID,
            &mut recorder(&mut calls, |c| match c {
                c if c.ends_with("link show") => Ok("1: lo: <LOOPBACK,UP>\n".into()),
                _ => Ok(tables.into()),
            }),
        );
        assert!(failed.is_empty(), "{failed:?}");
        assert_eq!(
            calls.iter().filter(|c| c.contains("delete table")).count(),
            2
        );
        assert!(!calls.iter().any(|c| c.contains("link del")));
        std::fs::remove_file(&ns).unwrap();
    }
}
