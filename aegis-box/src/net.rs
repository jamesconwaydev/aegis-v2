// SPDX-License-Identifier: MIT OR Apache-2.0
//! A box's way to the honeypot, in honeypot mode (design §4.8): a veth
//! pair with one end in the box and the other in the `aegis-hp` network
//! namespace, which has no way out. A table of the box's own there sends
//! its TCP to the honeypot's TCP port and its UDP 53 to the DNS port,
//! source-NATed to the incident's address, and drops everything else
//! that comes in on its interface. Nothing forwards. In drop mode a box
//! has its loopback and nothing else.

use std::net::Ipv4Addr;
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
/// which touch only traffic in on `ifname`, so boxes don't meet.
pub fn hp_rules(ifname: &str, addr: Ipv4Addr, tcp: u16, dns: u16) -> String {
    let t = table(ifname);
    format!(
        "table ip {t} {{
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
\t\tiifname \"{ifname}\" ip daddr {addr} tcp dport {tcp} counter accept
\t\tiifname \"{ifname}\" ip daddr {addr} udp dport {dns} counter accept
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

/// The veth for the box whose init is `init_pid`, and its table in
/// `aegis-hp` (whose path is `netns`). A missing namespace fails before
/// anything is made.
pub fn setup(netns: &Path, id: &str, init_pid: u32, job: &Job) -> Result<(), String> {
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
    let v = veth_name(id);
    let pid = init_pid.to_string();
    let own = box_addr(addr);
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    // Made straight into the two namespaces: no end is ever on the host.
    run_prog(
        "ip",
        &s(&[
            "link", "add", "name", &v, "netns", NETNS, "type", "veth", "peer", "name", BOX_IF,
            "netns", &pid,
        ]),
    )?;
    let hp_ip = |a: &[&str]| run_prog("ip", &s(&[&["-n", NETNS], a].concat()));
    hp_ip(&[
        "addr",
        "add",
        &format!("{GATEWAY}/32"),
        "peer",
        &format!("{own}/32"),
        "dev",
        &v,
    ])?;
    let sysctl = format!("net.ipv4.conf.{v}.route_localnet=1");
    run_prog(
        "ip",
        &s(&["netns", "exec", NETNS, "sysctl", "-qw", &sysctl]),
    )?;
    run_prog_with(
        "ip",
        &s(&["netns", "exec", NETNS, "nft", "-f", "-"]),
        hp_rules(&v, addr, tcp, dns).as_bytes(),
    )?;
    hp_ip(&["link", "set", &v, "up"])?;
    let in_box = |a: &[&str]| run_prog("nsenter", &s(&[&["-t", &pid, "-n", "ip"], a].concat()));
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

fn link_in_hp(v: &str) -> bool {
    let a = ["-n", NETNS, "-o", "link", "show", "dev", v].map(String::from);
    run_prog("ip", &a).is_ok()
}

fn hp_tables(v: &str) -> Result<Vec<(String, String)>, String> {
    let a = ["netns", "exec", NETNS, "nft", "list", "tables"].map(String::from);
    run_prog("ip", &a).map(|l| tables_in(&l, v))
}

/// What of incident `id`'s network is left in `aegis-hp`, if anything.
pub fn leftover(netns: &Path, id: &str) -> Option<String> {
    if !netns.exists() {
        return None;
    }
    let v = veth_name(id);
    if link_in_hp(&v) {
        return Some(format!("veth {v} in {NETNS}"));
    }
    match hp_tables(&v) {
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
    let mut failed = Vec::new();
    if !netns.exists() {
        return failed;
    }
    let v = veth_name(id);
    if link_in_hp(&v) {
        let a = ["-n", NETNS, "link", "del", "dev", &v].map(String::from);
        if let Err(e) = run_prog("ip", &a) {
            if link_in_hp(&v) {
                failed.push(e);
            }
        }
    }
    match hp_tables(&v) {
        Ok(ts) => {
            for (fam, t) in ts {
                let a = ["netns", "exec", NETNS, "nft", "delete", "table", &fam, &t];
                if let Err(e) = run_prog("ip", &a.map(String::from)) {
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
\t\tiifname \"aeb456789abcdef\" ip daddr 127.77.0.5 tcp dport 2580 counter accept
\t\tiifname \"aeb456789abcdef\" ip daddr 127.77.0.5 udp dport 2553 counter accept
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
}
