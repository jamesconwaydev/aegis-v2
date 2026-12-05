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
/// prints the sources. Anything else fails the build.
const ENTER_BY_TRANSITION: &[&str] = &[
    // systemd starting the unit: the one rule this module adds.
    "init_t",
    // Unconfined domains may transition to themselves.
    "aegis_box_t",
    // The base policy's root shell may enter any domain; it's root.
    "unconfined_t",
];
const ENTER_BY_DYNTRANSITION: &[&str] = &[
    // criu's restorer, putting a restored task back in its own context.
    "aegis_box_t",
    // The base policy's root shell, behind the unconfined_dyntrans_all
    // boolean, off by default.
    "unconfined_t",
];

/// Runs the shipped-files and policy checks over the RPMs just built.
fn check(engine: &str, arch: Arch) -> Result<()> {
    let version = env!("CARGO_PKG_VERSION");
    let dir = root().join("dist/check");
    let base = dir.join(BASELINE);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&base)?;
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
        "set -eu; c=dist/check; mkdir -p $c/x \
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
         && sesearch -T -D aegis_box_t $p > $c/enter.rules"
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
    // `rpm --scripts --triggers` heads each one "<kind> scriptlet (...)".
    let mut section = "";
    for l in scripts.lines() {
        if l.split_whitespace().nth(1) == Some("scriptlet") {
            section = l;
            continue;
        }
        let erase = ["preuninstall", "postuninstall", "preuntrans", "postuntrans"]
            .iter()
            .any(|k| section.starts_with(k));
        let named = BOX_UNITS
            .iter()
            .any(|u| l.contains(u.rsplit('/').next().unwrap_or(u)));
        ensure!(erase || !named, "{section} names a box unit: {l}");
    }
    Ok(())
}

/// Anything in the helper's unit that would cross fork into the box
/// init and so bind the restored tree for good: the plan's list, what
/// systemd says implies NoNewPrivileges, every mount namespace and
/// root change, and every change of credentials, label, umask or
/// rlimit. Each is a key prefix.
const SANDBOXING: &[&str] = &[
    "NoNewPrivileges",
    "SystemCall",
    "CapabilityBoundingSet",
    "AmbientCapabilities",
    "SecureBits",
    "Private",
    "Protect",
    "Restrict",
    "MemoryDenyWriteExecute",
    "LockPersonality",
    "DynamicUser",
    "ReadOnlyPaths",
    "ReadWritePaths",
    "InaccessiblePaths",
    "BindPaths",
    "BindReadOnlyPaths",
    "TemporaryFileSystem",
    "RootDirectory",
    "RootImage",
    "SELinuxContext",
    "User",
    "Group",
    "SupplementaryGroups",
    "UMask",
    "Limit",
];

fn no_sandboxing_directive(unit: &str) -> Result<()> {
    for l in unit.lines().map(str::trim) {
        if l.starts_with(['#', ';']) {
            continue;
        }
        let key = l.split('=').next().unwrap_or("").trim();
        if let Some(s) = SANDBOXING.iter().find(|s| key.starts_with(*s)) {
            bail!("{HELPER_UNIT} sets {key}, a {s} directive: {l}");
        }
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
fn only_these_enter(text: &str, perm: &str, want: &[&str]) -> Result<()> {
    let got: BTreeSet<&str> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("allow "))
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    let want: BTreeSet<&str> = want.iter().copied().collect();
    ensure!(
        got == want,
        "domains with {perm} into aegis_box_t: {got:?}, expected {want:?}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        ] {
            let u = format!("[Service]\n# NoNewPrivileges is fine in a comment\n{d}\n");
            assert!(no_sandboxing_directive(&u).is_err(), "{d}");
        }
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
