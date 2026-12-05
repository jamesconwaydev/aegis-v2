// SPDX-License-Identifier: MIT OR Apache-2.0
//! `cargo xtask rpm`: release binaries, then rpmbuild, both in the
//! container. Leaves aegis-v2-<ver>.<arch>.rpm and the noarch
//! aegis-v2-selinux RPM in dist/rpm/, then checks what they ship.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, ensure, Context as _, Result};

use crate::{build, in_container, root, Arch};

pub fn rpm(engine: &str, arch: Arch) -> Result<()> {
    build(engine, arch, true)?;
    // The licence texts of every crate in the binaries, for %license.
    // --frozen keeps cargo-about to the crate sources already fetched,
    // so the file depends on Cargo.lock alone and not on what a crate's
    // git repo says today.
    // rpmbuild's own tree stays in the container; only the RPMs come out.
    // The spec takes its Version from Cargo.toml, so the two can't drift.
    let version = env!("CARGO_PKG_VERSION");
    let script = format!(
        "cargo fetch --locked \
         && cargo about generate --frozen --fail --workspace \
            -c packaging/about.toml -o dist/{arch}/THIRD-PARTY-LICENSES \
            packaging/about.hbs \
         && rpmbuild -bb --target {arch} \
         --define '_topdir /tmp/rpmbuild' \
         --define '_sourcedir /src' \
         --define 'aegis_bindir /src/dist/{arch}' \
         --define 'aegis_version {version}' \
         --define '_rpmdir /src/dist/rpm' \
         --define '_build_name_fmt %%{{NAME}}-%%{{VERSION}}-%%{{RELEASE}}.%%{{ARCH}}.rpm' \
         packaging/aegis-v2.spec"
    );
    in_container(engine, arch, &script)?;
    check(engine, arch)?;
    println!("built dist/rpm/");
    Ok(())
}

/// The release the policy check compares aegisd_t against, and its
/// commit: a tag can be moved, a commit can't.
const BASELINE: &str = "v0.3.0";
const BASELINE_COMMIT: &str = "a17f5130e60aa5b6e8983f8f16cdf84973cf92a9";
const HELPER: &str = "/usr/libexec/aegis-v2/aegis-box";
const PIN: &str = "/etc/aegis-v2/allowlist.d/01-aegis-box.toml";
const HELPER_UNIT: &str = "/usr/lib/systemd/system/aegis-box@.service";
const BOX_UNITS: [&str; 3] = [
    HELPER_UNIT,
    "/usr/lib/systemd/system/aegis-honeypot-netns.service",
    "/usr/lib/systemd/system/aegis-honeypot-box.socket",
];

/// What aegisd_t may do that it couldn't in the baseline, rule by rule
/// as `sesearch -A` prints them once split to one permission each.
/// Anything new and not here fails the build.
const ACCEPTED: &[&str] = &[
    // Start the helper, stop it at its limit or before a teardown, and
    // read its state. Its unit file's getattr, for the config check, is
    // already in aegisd_t's read of non-security files, so the built
    // policy folds that rule away.
    "allow aegisd_t aegis_box_unit_file_t:service start;",
    "allow aegisd_t aegis_box_unit_file_t:service status;",
    "allow aegisd_t aegis_box_unit_file_t:service stop;",
    // domain_kill_all_domains: SIGKILL to an original that outlives its
    // cutover, and the capability for another user's process.
    "allow aegisd_t aegisd_t:capability kill;",
    "allow aegisd_t domain:process sigkill;",
    // The v0.3 fix for a scope whose unit file moved to
    // /run/systemd/transient after a daemon-reload (#105).
    "allow aegisd_t systemd_unit_file_t:service start;",
    "allow aegisd_t systemd_unit_file_t:service status;",
    "allow aegisd_t systemd_unit_file_t:service stop;",
    // Every domain may send SIGCHLD to every other, so declaring
    // aegis_box_t adds it for aegisd_t too.
    "allow domain aegis_box_t:process sigchld;",
];

/// aegisd_t's attributes that the baseline didn't give it. A new one can
/// widen it as much as a rule can (a role, MCS or constraint exemption),
/// and `sesearch -A` never shows it. None is accepted.
const ACCEPTED_ATTRIBUTES: &[&str] = &[];

/// Who may enter aegis_box_t, as `sesearch -A -t aegis_box_t -c process`
/// prints each source and the condition after its rule ("" for none).
/// Anything else, or the same source under another condition, fails
/// the build.
const ENTER_BY_TRANSITION: &[(&str, &str)] = &[
    // systemd starting the unit: the one rule this module adds.
    ("init_t", ""),
    // Unconfined domains may transition to themselves.
    ("aegis_box_t", ""),
    // The base policy lets unconfined_t enter any domain. On Rocky's
    // targeted policy every default login runs in it, root or not, so
    // any such user can run the helper in aegis_box_t. That's no wider
    // than unconfined_t already is, and DAC is unchanged; aegisd never
    // takes aegis_box_t as an SELinux exclusion, so it skips no scoring.
    ("unconfined_t", ""),
];
const ENTER_BY_DYNTRANSITION: &[(&str, &str)] = &[
    // criu's restorer, putting a restored task back in its own context.
    ("aegis_box_t", ""),
    // The base policy's unconfined_t (any default login, see above),
    // only behind the unconfined_dyntrans_all boolean, off by default.
    ("unconfined_t", "[ unconfined_dyntrans_all ]:True"),
];

/// Runs the shipped-files and policy checks over the RPMs just built.
fn check(engine: &str, arch: Arch) -> Result<()> {
    let version = env!("CARGO_PKG_VERSION");
    let dir = root().join("dist/check");
    // The container made dist/ as its own root, which a Linux host user
    // can't write in; the baseline's sources go under target/ and the
    // container copies them over. What it extracts keeps the RPM's modes,
    // so it opens dist/check up for the host to read.
    let base = root().join("target/rpm-check").join(BASELINE);
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).with_context(|| format!("{}", base.display()))?;
    for f in ["aegis.te", "aegis.fc", "aegis.if"] {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(root())
            .args(["show", &format!("{BASELINE_COMMIT}:selinux/{f}")])
            .output()
            .context("git show")?;
        ensure!(
            out.status.success(),
            "git show {BASELINE_COMMIT}:selinux/{f}: {} (the checkout needs {BASELINE}'s \
             commit; fetch the full history)",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        std::fs::write(base.join(f), out.stdout)?;
    }
    // In a throwaway container, so the policy store it changes goes
    // with it: the baseline module in, aegisd_t's rules out, then the
    // shipped module over it, and the same again.
    let script = format!(
        "set -eu; c=dist/check; rm -rf $c && mkdir -p $c/x \
         && cp -r target/rpm-check/{BASELINE} $c/ \
         && main=$(ls dist/rpm/aegis-v2-{version}-*.{arch}.rpm) \
         && sel=$(ls dist/rpm/aegis-v2-selinux-{version}-*.noarch.rpm) \
         && rpm -qp --dump $main > $c/dump \
         && rpm -qp --scripts --triggers --filetriggers $main > $c/scripts \
         && (cd $c/x && rpm2cpio /src/$main | cpio -idm --quiet \
             && rpm2cpio /src/$sel | cpio -idm --quiet) \
         && sha256sum < $c/x{HELPER} | cut -c1-64 > $c/helper.sha256 \
         && make -s -C $c/{BASELINE} -f /usr/share/selinux/devel/Makefile aegis.pp > /dev/null \
         && p=$(ls /etc/selinux/targeted/policy/policy.*) \
         && semodule -n -i $c/{BASELINE}/aegis.pp 2> /dev/null \
         && sesearch -A -s aegisd_t $p > $c/old.rules \
         && seinfo -x -t aegisd_t $p > $c/old.attrs \
         && semodule -n -i $c/x/usr/share/selinux/packages/targeted/aegis.pp 2> /dev/null \
         && sesearch -A -s aegisd_t $p > $c/new.rules \
         && seinfo -x -t aegisd_t $p > $c/new.attrs \
         && seinfo --permissive $p > $c/permissive \
         && sesearch -A -t aegis_box_t -c process -p transition $p > $c/transition.rules \
         && sesearch -A -t aegis_box_t -c process -p dyntransition $p > $c/dyntransition.rules \
         && sesearch -A -s aegisd_t -t aegis_box_unit_file_t -c service $p > $c/unit.rules \
         && sesearch -T -D aegis_box_t $p > $c/enter.rules \
         && chmod -R a+rX $c"
    );
    in_container(engine, arch, &script)?;
    let read =
        |p: &str| std::fs::read_to_string(dir.join(p)).with_context(|| format!("dist/check/{p}"));
    let x = |p: &str| read(&format!("x{p}"));
    ships_the_helper_and_three_units(&read("dump")?)?;
    no_box_unit_is_enabled(&read("dump")?, &read("scripts")?)?;
    no_sandboxing_directive(&x(HELPER_UNIT)?)?;
    pin_names_the_helper(&x(PIN)?, read("helper.sha256")?.trim())?;
    aegisd_gains_only_the_accepted(&read("old.rules")?, &read("new.rules")?)?;
    aegisd_may_only_start_stop_and_ask(&read("unit.rules")?)?;
    only_init_enters_the_helper(&read("enter.rules")?)?;
    attributes_unchanged(&read("old.attrs")?, &read("new.attrs")?)?;
    nothing_of_ours_is_permissive(&read("permissive")?)?;
    only_these_enter(
        &read("transition.rules")?,
        "transition",
        ENTER_BY_TRANSITION,
    )?;
    only_these_enter(
        &read("dyntransition.rules")?,
        "dyntransition",
        ENTER_BY_DYNTRANSITION,
    )?;
    println!("checked dist/rpm/: the helper, its units, its pin and its policy");
    Ok(())
}

/// `rpm -qp --dump` as path to mode.
fn modes(dump: &str) -> BTreeMap<&str, &str> {
    dump.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            Some((*f.first()?, *f.get(4)?))
        })
        .collect()
}

fn ships_the_helper_and_three_units(dump: &str) -> Result<()> {
    let m = modes(dump);
    ensure!(
        m.get(HELPER) == Some(&"0100755"),
        "{HELPER} isn't shipped as 0755: {:?}",
        m.get(HELPER)
    );
    for u in BOX_UNITS.iter().chain([&PIN]) {
        ensure!(m.contains_key(u), "{u} isn't shipped");
    }
    Ok(())
}

/// No preset file, no `.wants/` or `.requires/` link, and no scriptlet
/// or trigger but the erase ones that names a box unit: each is off
/// until the admin turns it on.
fn no_box_unit_is_enabled(dump: &str, scripts: &str) -> Result<()> {
    if let Some(p) = modes(dump)
        .keys()
        .find(|p| p.contains("system-preset") || p.contains(".wants/") || p.contains(".requires/"))
    {
        bail!("{p} is shipped");
    }
    let mut section = "";
    for l in scripts.lines() {
        if scriptlet_header(l) {
            section = l;
            continue;
        }
        let erase = ["preuninstall", "postuninstall", "preuntrans", "postuntrans"]
            .iter()
            .any(|k| section.starts_with(k));
        ensure!(
            erase || !names_a_box_unit(l),
            "{section} names a box unit: {l}"
        );
    }
    Ok(())
}

/// rpm's own header for a scriptlet or trigger, as `rpm -q --scripts
/// --triggers --filetriggers` prints it: `<kind> scriptlet (using
/// <interpreter>):`, or for a trigger `... (using <interpreter>) -- <on>`.
fn scriptlet_header(l: &str) -> bool {
    let Some((kind, rest)) = l.split_once(" scriptlet (using ") else {
        return false;
    };
    let Some((interp, tail)) = rest.split_once(')') else {
        return false;
    };
    !kind.is_empty()
        && kind.bytes().all(|b| b.is_ascii_lowercase())
        && !interp.is_empty()
        && (tail == ":" || tail.starts_with(" -- "))
}

/// Whether a script line names a box unit, by its name or by a glob
/// that matches it, or presets every unit.
fn names_a_box_unit(l: &str) -> bool {
    let names: Vec<&str> = BOX_UNITS
        .iter()
        .filter_map(|u| u.rsplit('/').next())
        .collect();
    l.contains("preset-all")
        || names.iter().any(|n| l.contains(n))
        || l.split_whitespace()
            .map(|w| w.trim_matches(|c| c == '\'' || c == '"'))
            .filter(|w| w.contains(['*', '?', '[']))
            .any(|g| names.iter().any(|n| glob(g.as_bytes(), n.as_bytes())))
}

/// Shell-style `*` and `?`; a `[` set is taken to match any one byte,
/// which only errs towards a match.
fn glob(p: &[u8], s: &[u8]) -> bool {
    match p.split_first() {
        None => s.is_empty(),
        Some((b'*', rest)) => (0..=s.len()).any(|i| glob(rest, &s[i..])),
        Some((b'[', _)) => {
            let rest = p
                .iter()
                .position(|&b| b == b']')
                .map_or(&p[1..], |i| &p[i + 1..]);
            !s.is_empty() && glob(rest, &s[1..])
        }
        Some((&c, rest)) => s.first().is_some_and(|&b| c == b'?' || c == b) && glob(rest, &s[1..]),
    }
}

/// The only sections and keys the helper's unit may have: the ones it
/// has. Any other key, sandboxing or not, could cross fork into the
/// box init and bind the restored tree for good, so a new one has to be
/// added here, on purpose, after asking whether it does.
const UNIT_KEYS: &[(&str, &[&str])] = &[
    ("[Unit]", &["Description", "Documentation"]),
    (
        "[Service]",
        &[
            "Type",
            "ExecStart",
            "TimeoutStartSec",
            "KillMode",
            "ExecStopPost",
        ],
    ),
];

fn no_sandboxing_directive(unit: &str) -> Result<()> {
    let mut keys: &[&str] = &[];
    for l in unit.lines().map(str::trim) {
        if l.is_empty() || l.starts_with(['#', ';']) {
            continue;
        }
        if l.starts_with('[') {
            keys = match UNIT_KEYS.iter().find(|(s, _)| *s == l) {
                Some((_, k)) => k,
                None => bail!("{HELPER_UNIT} has a section it never had: {l}"),
            };
            continue;
        }
        let key = l.split('=').next().unwrap_or("").trim();
        ensure!(
            keys.contains(&key),
            "{HELPER_UNIT} sets {key}, which isn't one of its own keys: {l}"
        );
    }
    Ok(())
}

/// The drop-in pins the helper by the hash of the binary beside it in
/// the RPM and forgives it memfd use, and names nothing else.
fn pin_names_the_helper(dropin: &str, sha256: &str) -> Result<()> {
    let t: toml::Table = dropin.parse().context("the pin drop-in")?;
    let want: toml::Table = format!(
        "[allowlist]\nmemfd_callers = [\"{HELPER}\"]\n\
         [allowlist.pinned]\n\"{HELPER}\" = \"{sha256}\"\n"
    )
    .parse()?;
    ensure!(sha256.len() == 64, "not a SHA-256: {sha256:?}");
    ensure!(
        t == want,
        "the pin drop-in isn't exactly the helper's path and hash {sha256}: {t:?}"
    );
    Ok(())
}

/// `sesearch -A` lines, one permission each, keeping any condition.
fn rules(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for l in text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("allow "))
    {
        let (rule, cond) = l.split_once(';').unwrap_or((l, ""));
        let (head, perms) = match rule.split_once('{') {
            Some((h, p)) => (h.trim(), p.trim_end_matches('}').trim()),
            None => match rule.rsplit_once(' ') {
                Some((h, p)) => (h.trim(), p),
                None => continue,
            },
        };
        for p in perms.split_whitespace() {
            out.insert(format!("{head} {p};{cond}"));
        }
    }
    out
}

fn aegisd_gains_only_the_accepted(old: &str, new: &str) -> Result<()> {
    let old = rules(old);
    let gained: BTreeSet<String> = rules(new).difference(&old).cloned().collect();
    let accepted: BTreeSet<String> = ACCEPTED.iter().map(|s| s.to_string()).collect();
    ensure!(
        gained == accepted,
        "aegisd_t's rules since {BASELINE} aren't the accepted set.\n  new and not accepted: \
         {:?}\n  accepted and missing: {:?}",
        gained.difference(&accepted).collect::<Vec<_>>(),
        accepted.difference(&gained).collect::<Vec<_>>()
    );
    Ok(())
}

fn aegisd_may_only_start_stop_and_ask(text: &str) -> Result<()> {
    let got = rules(text);
    let want: BTreeSet<String> = ACCEPTED
        .iter()
        .filter(|r| r.contains("aegis_box_unit_file_t:service"))
        .map(|s| s.to_string())
        .collect();
    ensure!(
        got == want,
        "aegisd_t's service rules on the helper's unit: {got:?}"
    );
    Ok(())
}

fn only_init_enters_the_helper(text: &str) -> Result<()> {
    let got: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    ensure!(
        got == ["type_transition init_t aegis_box_exec_t:process aegis_box_t;"],
        "transitions into aegis_box_t: {got:?}"
    );
    Ok(())
}

/// `seinfo -x -t <type>`'s attribute list.
fn attributes(text: &str) -> BTreeSet<String> {
    text.lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix("type "))
        .map(|l| {
            l.trim_end_matches(';')
                .split(',')
                .skip(1)
                .map(|a| a.trim().to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn attributes_unchanged(old: &str, new: &str) -> Result<()> {
    let (old, new) = (attributes(old), attributes(new));
    ensure!(!new.is_empty(), "no attributes read for aegisd_t");
    let accepted: BTreeSet<String> = ACCEPTED_ATTRIBUTES.iter().map(|s| s.to_string()).collect();
    let gained: BTreeSet<String> = new.difference(&old).cloned().collect();
    ensure!(
        gained == accepted,
        "aegisd_t's attributes since {BASELINE}: gained {gained:?}, accepted {accepted:?}"
    );
    Ok(())
}

fn nothing_of_ours_is_permissive(text: &str) -> Result<()> {
    let ours: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("aegis"))
        .collect();
    ensure!(ours.is_empty(), "permissive: {ours:?}");
    Ok(())
}

/// The sources of `sesearch -A -t aegis_box_t -c process -p <perm>` are
/// exactly `want`.
fn only_these_enter(text: &str, perm: &str, want: &[(&str, &str)]) -> Result<()> {
    let got: BTreeSet<(&str, &str)> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("allow "))
        .filter_map(|l| {
            let (rule, cond) = l.split_once(';')?;
            Some((rule.split_whitespace().next()?, cond.trim()))
        })
        .collect();
    let want: BTreeSet<(&str, &str)> = want.iter().copied().collect();
    ensure!(
        got == want,
        "domains with {perm} into aegis_box_t: {got:?}, expected {want:?}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_netns_unit_mounts_nothing() {
        // `ip netns exec` and `ip -n` mount a fresh sysfs over /sys, which
        // SELinux refuses on a stock host; nsenter enters the namespace
        // alone.
        let unit =
            std::fs::read_to_string(crate::root().join("packaging/aegis-honeypot-netns.service"))
                .unwrap();
        let exec: Vec<&str> = unit.lines().filter(|l| l.starts_with("Exec")).collect();
        assert!(
            exec.iter()
                .all(|l| !l.contains("netns exec") && !l.contains("ip -n ")),
            "{exec:?}"
        );
        assert!(
            exec.iter()
                .any(|l| l
                    .starts_with("ExecStart=/usr/bin/nsenter --net=/run/netns/aegis-hp sysctl")),
            "{exec:?}"
        );
    }

    const SPEC: &str = include_str!("../../packaging/aegis-v2.spec");

    /// Every spec section whose header is `name` (any subpackage), each
    /// up to the next header.
    fn section(spec: &str, name: &str) -> String {
        const HEADERS: &[&str] = &[
            "%package",
            "%description",
            "%prep",
            "%build",
            "%install",
            "%check",
            "%pre",
            "%post",
            "%preun",
            "%postun",
            "%posttrans",
            "%files",
            "%changelog",
        ];
        let mut out = String::new();
        let mut on = false;
        for l in spec.lines() {
            let head = l.split_whitespace().next().unwrap_or("");
            if HEADERS.contains(&head) {
                on = head == name;
                continue;
            }
            if on {
                out += l;
                out.push('\n');
            }
        }
        assert!(!out.is_empty(), "no {name}");
        out
    }

    fn dump(entries: &[(&str, &str)]) -> String {
        entries
            .iter()
            .map(|(p, m)| format!("{p} 10 1700000000 abc {m} root root 0 0 0 X\n"))
            .collect()
    }

    fn full() -> Vec<(&'static str, &'static str)> {
        let mut v = vec![(HELPER, "0100755"), (PIN, "0100644")];
        v.extend(BOX_UNITS.iter().map(|u| (*u, "0100644")));
        v
    }

    #[test]
    fn the_rpm_ships_the_helper_and_three_units() {
        // The spec installs and lists each.
        let files = section(SPEC, "%files");
        for p in [
            "%{_libexecdir}/aegis-v2/aegis-box",
            "%{_unitdir}/aegis-box@.service",
            "%{_unitdir}/aegis-honeypot-netns.service",
            "%{_unitdir}/aegis-honeypot-box.socket",
            "%{_sysconfdir}/aegis-v2/allowlist.d/01-aegis-box.toml",
        ] {
            assert!(files.lines().any(|l| l.ends_with(p)), "%files lacks {p}");
        }
        // And the check on the built RPM holds it to that.
        ships_the_helper_and_three_units(&dump(&full())).unwrap();
        let mut v = full();
        v[0].1 = "0100644";
        assert!(ships_the_helper_and_three_units(&dump(&v)).is_err());
        for i in 1..v.len() {
            let mut v = full();
            v.remove(i);
            assert!(ships_the_helper_and_three_units(&dump(&v)).is_err());
        }
    }

    #[test]
    fn no_box_unit_is_enabled_by_preset() {
        for s in ["%post", "%posttrans"] {
            let body = section(SPEC, s);
            for u in ["aegis-box@", "aegis-honeypot-netns", "aegis-honeypot-box"] {
                assert!(!body.contains(u), "{s} names {u}");
            }
        }
        assert!(!SPEC.contains(".preset"));
        let scripts = "postinstall scriptlet (using /bin/sh):\n\
                       systemctl preset aegisd.service\n\
                       preuninstall scriptlet (using /bin/sh):\n\
                       systemctl disable aegis-honeypot-box.socket\n";
        no_box_unit_is_enabled(&dump(&full()), scripts).unwrap();
        let bad = scripts.replace("aegisd.service", "aegis-honeypot-netns.service");
        assert!(no_box_unit_is_enabled(&dump(&full()), &bad).is_err());
        for link in [
            "/usr/lib/systemd/system-preset/80-aegis.preset",
            "/usr/lib/systemd/system/multi-user.target.wants/aegis-honeypot-netns.service",
            "/usr/lib/systemd/system/sockets.target.requires/aegis-honeypot-box.socket",
        ] {
            let mut v = full();
            v.push((link, "0100644"));
            assert!(
                no_box_unit_is_enabled(&dump(&v), scripts).is_err(),
                "{link}"
            );
        }
        // Any scriptlet or trigger but the erase ones may not name one.
        for head in [
            "preinstall scriptlet (using /bin/sh):",
            "pretrans scriptlet (using /bin/sh):",
            "triggerin scriptlet (using /bin/sh) -- systemd",
            "filetriggerin scriptlet (using /bin/sh) -- /usr/lib/systemd/system",
        ] {
            let bad = format!("{scripts}{head}\nsystemctl enable aegis-box@.service\n");
            assert!(
                no_box_unit_is_enabled(&dump(&full()), &bad).is_err(),
                "{head}"
            );
        }
        // Only rpm's own header lines start a section: a body line that
        // looks like one doesn't make what follows an erase scriptlet.
        let fake = "postinstall scriptlet (using /bin/sh):\n\
                    preuninstall scriptlet comes later\n\
                    systemctl enable aegis-box@.service\n";
        assert!(no_box_unit_is_enabled(&dump(&full()), fake).is_err());
        // A glob that matches a box unit counts as naming it.
        for g in [
            "systemctl enable 'aegis-*'",
            "systemctl preset aegis-honeypot-*.socket",
            "systemctl enable --now *",
            "systemctl preset-all",
        ] {
            let bad = format!("postinstall scriptlet (using /bin/sh):\n{g}\n");
            assert!(no_box_unit_is_enabled(&dump(&full()), &bad).is_err(), "{g}");
        }
        let fine = "postinstall scriptlet (using /bin/sh):\nsystemctl preset 'aegisd*'\n";
        no_box_unit_is_enabled(&dump(&full()), fine).unwrap();
    }

    #[test]
    fn the_helper_unit_has_no_sandboxing_directive() {
        no_sandboxing_directive(include_str!("../../packaging/aegis-box@.service")).unwrap();
        for d in [
            "NoNewPrivileges=yes",
            "SystemCallFilter=@system-service",
            "CapabilityBoundingSet=CAP_SYS_ADMIN",
            "PrivateTmp=yes",
            "ProtectSystem=strict",
            "RestrictNamespaces=yes",
            "  MemoryDenyWriteExecute = yes",
            "SecureBits=noroot",
            "ReadOnlyPaths=/",
            "ReadWritePaths=/var",
            "InaccessiblePaths=/home",
            "BindPaths=/a:/b",
            "BindReadOnlyPaths=/a",
            "TemporaryFileSystem=/tmp",
            "RootDirectory=/srv",
            "RootImage=/x.img",
            "SELinuxContext=system_u:system_r:unconfined_service_t:s0",
            "User=nobody",
            "Group=nobody",
            "SupplementaryGroups=wheel",
            "UMask=0077",
            "LimitNOFILE=1024",
            "NoExecPaths=/",
            "Environment=LD_PRELOAD=/x.so",
        ] {
            let u = format!("[Service]\n# NoNewPrivileges is fine in a comment\n{d}\n");
            assert!(no_sandboxing_directive(&u).is_err(), "{d}");
        }
        // Only the two sections it has.
        let install = "[Install]\nWantedBy=multi-user.target\n";
        let unit = include_str!("../../packaging/aegis-box@.service");
        assert!(no_sandboxing_directive(&format!("{unit}{install}")).is_err());
    }

    #[test]
    fn the_shipped_pin_names_the_helper_and_its_hash() {
        let sha = "ab".repeat(32);
        let tmpl = include_str!("../../packaging/allowlist.d/01-aegis-box.toml.in");
        assert!(tmpl.contains("@AEGIS_BOX_SHA256@"));
        let shipped = tmpl.replace("@AEGIS_BOX_SHA256@", &sha);
        pin_names_the_helper(&shipped, &sha).unwrap();
        // Another binary's hash, a name match alone, or a second path fail.
        assert!(pin_names_the_helper(&shipped, &"cd".repeat(32)).is_err());
        let unpinned = format!("[allowlist]\nmemfd_callers = [\"{HELPER}\"]\n");
        assert!(pin_names_the_helper(&unpinned, &sha).is_err());
        let more = shipped.replace(
            &format!("[\"{HELPER}\"]"),
            &format!("[\"{HELPER}\", \"/usr/sbin/criu\"]"),
        );
        assert!(pin_names_the_helper(&more, &sha).is_err());
    }

    // As sesearch 4.7 prints them.
    const OLD: &str = "\
allow aegisd_t aegisd_t:capability { dac_read_search sys_admin sys_ptrace };
allow aegisd_t aegisd_t:process { fork getcap sigchld sigkill signal };
allow aegisd_t domain:process getattr;
allow aegisd_t self:tcp_socket { connect create }; [ aegisd_can_network_connect ]:True
";
    const NEW: &str = "\
allow aegisd_t aegis_box_unit_file_t:service { start status stop };
allow aegisd_t aegisd_t:capability { dac_read_search kill sys_admin sys_ptrace };
allow aegisd_t aegisd_t:process { fork getcap sigchld signal };
allow aegisd_t domain:process { getattr sigkill };
allow aegisd_t self:tcp_socket { connect create }; [ aegisd_can_network_connect ]:True
allow aegisd_t systemd_unit_file_t:service { start status stop };
allow domain aegis_box_t:process sigchld;
";

    #[test]
    fn aegisd_gains_exactly_the_accepted_rules() {
        aegisd_gains_only_the_accepted(OLD, NEW).unwrap();
        // One permission more, anywhere, fails; so does one missing.
        let more = NEW.replace(
            "{ start status stop };\nallow aegisd_t aegisd_t",
            "{ reload start status stop };\nallow aegisd_t aegisd_t",
        );
        assert!(aegisd_gains_only_the_accepted(OLD, &more).is_err());
        let cond = format!(
            "{NEW}allow aegisd_t self:udp_socket create; [ aegisd_can_network_connect ]:True\n"
        );
        assert!(aegisd_gains_only_the_accepted(OLD, &cond).is_err());
        let less = NEW.replace("allow domain aegis_box_t:process sigchld;\n", "");
        assert!(aegisd_gains_only_the_accepted(OLD, &less).is_err());
        // The helper's unit: start, stop and status, nothing more.
        let unit = "allow aegisd_t aegis_box_unit_file_t:service { start status stop };\n";
        aegisd_may_only_start_stop_and_ask(unit).unwrap();
        let reload = unit.replace("start", "reload start");
        assert!(aegisd_may_only_start_stop_and_ask(&reload).is_err());
    }

    #[test]
    fn aegisd_gains_no_attribute_and_nothing_of_ours_is_permissive() {
        let old = "\nTypes: 1\n   type aegisd_t, daemon, domain, syslog_client_type;\n";
        attributes_unchanged(old, old).unwrap();
        let more = old.replace("domain,", "domain, can_change_process_role,");
        assert!(attributes_unchanged(old, &more).is_err());
        assert!(attributes_unchanged(old, "").is_err());
        let perm = "\nPermissive Types: 2\n   bootupd_t\n   dhcpc_hook_t\n";
        nothing_of_ours_is_permissive(perm).unwrap();
        let ours = format!("{perm}   aegisd_t\n");
        assert!(nothing_of_ours_is_permissive(&ours).is_err());
    }

    #[test]
    fn only_the_listed_domains_may_enter_the_helper() {
        // As sesearch 4.7 prints them on Rocky 10.
        let tr = "allow aegis_box_t aegis_box_t:process transition;\n\
                  allow init_t aegis_box_t:process transition;\n\
                  allow unconfined_t domain:process transition;\n";
        only_these_enter(tr, "transition", ENTER_BY_TRANSITION).unwrap();
        let extra = format!("{tr}allow httpd_t aegis_box_t:process transition;\n");
        assert!(only_these_enter(&extra, "transition", ENTER_BY_TRANSITION).is_err());
        let attr = format!("{tr}allow initrc_domain daemon:process transition;\n");
        assert!(only_these_enter(&attr, "transition", ENTER_BY_TRANSITION).is_err());
        let dy = "allow aegis_box_t domain:process dyntransition;\n\
                  allow unconfined_t domain:process dyntransition; [ unconfined_dyntrans_all ]:True\n";
        only_these_enter(dy, "dyntransition", ENTER_BY_DYNTRANSITION).unwrap();
        let extra = format!("{dy}allow sshd_t domain:process dyntransition;\n");
        assert!(only_these_enter(&extra, "dyntransition", ENTER_BY_DYNTRANSITION).is_err());
        // unconfined_t's only behind its boolean: unconditional, or
        // behind another, fails.
        let bare = dy.replace(" [ unconfined_dyntrans_all ]:True", "");
        assert!(only_these_enter(&bare, "dyntransition", ENTER_BY_DYNTRANSITION).is_err());
        let other = dy.replace("unconfined_dyntrans_all", "secure_mode");
        assert!(only_these_enter(&other, "dyntransition", ENTER_BY_DYNTRANSITION).is_err());
        let both = format!("{dy}allow unconfined_t aegis_box_t:process dyntransition;\n");
        assert!(only_these_enter(&both, "dyntransition", ENTER_BY_DYNTRANSITION).is_err());
    }

    #[test]
    fn only_init_t_enters_the_helper_domain() {
        only_init_enters_the_helper(
            "type_transition init_t aegis_box_exec_t:process aegis_box_t;\n",
        )
        .unwrap();
        let more = "type_transition init_t aegis_box_exec_t:process aegis_box_t;\n\
                    type_transition initrc_t aegis_box_exec_t:process aegis_box_t;\n";
        assert!(only_init_enters_the_helper(more).is_err());
        assert!(only_init_enters_the_helper("").is_err());
    }
}
