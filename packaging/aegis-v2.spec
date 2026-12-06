# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Built by `cargo xtask rpm`, which compiles aegisd, aegisctl,
# aegis-honeypot and aegis-box first and runs rpmbuild with _sourcedir at the
# repository root and aegis_bindir at dist/<arch>. It also defines
# aegis_version from the workspace version in Cargo.toml.

# The binaries come prebuilt from cargo; there's no debuginfo to split.
%global debug_package %{nil}
%global selinuxtype targeted
# rpm strips the binaries once they're installed, which changes the
# helper's hash, so its pin is filled in after that, last of all.
%global __spec_install_post %{__spec_install_post}\
sed -i "s/@AEGIS_BOX_SHA256@/$(sha256sum < $RPM_BUILD_ROOT%{_libexecdir}/aegis-v2/aegis-box | cut -c1-64)/" $RPM_BUILD_ROOT%{_sysconfdir}/aegis-v2/allowlist.d/01-aegis-box.toml\
grep -Eq '"[0-9a-f]{64}"$' $RPM_BUILD_ROOT%{_sysconfdir}/aegis-v2/allowlist.d/01-aegis-box.toml
%{!?aegis_version:%{error:aegis_version is unset; build with cargo xtask rpm}}

Name:           aegis-v2
Version:        %{aegis_version}
Release:        1%{?dist}
Summary:        Runtime threat detection for Rocky Linux, built on eBPF
# Aegis itself, the GPL-2.0-only eBPF object aegisd embeds, then every
# licence of the crates statically linked in (THIRD-PARTY-LICENSES has
# their texts). Refresh it when Cargo.lock changes:
#   cargo tree -p aegisd -p aegisctl -p aegis-honeypot -p aegis-box -e normal,no-proc-macro \
#     --target x86_64-unknown-linux-gnu --prefix none -f '{l}' | sort -u
License:        (MIT OR Apache-2.0) AND GPL-2.0-only AND Apache-2.0 AND BSD-3-Clause AND CDLA-Permissive-2.0 AND ISC AND MIT AND (Apache-2.0 OR ISC OR MIT) AND (MIT OR Unlicense) AND Zlib
URL:            https://github.com/jamesconwaydev/aegis-v2
ExclusiveArch:  x86_64 aarch64

BuildRequires:  selinux-policy-devel
BuildRequires:  systemd-rpm-macros
Requires:       nftables
Requires:       criu
Requires:       iproute
Requires:       (%{name}-selinux = %{version}-%{release} if selinux-policy-%{selinuxtype})
%{?systemd_requires}
%{?sysusers_requires_compat}
Requires(post): acl

%description
aegisd watches every exec, fork, ptrace, memfd and outbound connect
through eBPF, scores each process for risk, and records an incident
when one crosses the line. In enforce mode it also throttles or
quarantines the process tree. aegisctl asks it what it has seen, and
releases or kills what it holds. aegis-honeypot, off until you enable
aegis-honeypot.socket, answers what a quarantined tree tries to reach
and records it. aegis-box, used only with filesystem = "overlay", moves
a quarantined tree into a box with criu; its units are off until you
enable them.

%package selinux
Summary:        SELinux policy module for aegisd
License:        MIT OR Apache-2.0
BuildArch:      noarch
Requires:       selinux-policy-%{selinuxtype}
Requires(post): selinux-policy-%{selinuxtype}
# What %%selinux_requires_min asks for, without its BuildRequires on
# pkgconfig(systemd), which the build image doesn't carry.
Requires(post): selinux-policy-base >= %{_selinux_policy_version}
Requires(post): libselinux-utils
Requires(post): policycoreutils

%description selinux
Confines aegisd to the aegisd_t domain: the BPF and perf access its
probes need, read access to /proc and to executables, the rpm
database, its own state, socket and log directories, and the systemd
and nftables calls enforce mode makes. Outbound network for OTLP and
webhooks sits behind the aegisd_can_network_connect boolean, off by
default. aegis-honeypot runs in aegis_honeypot_t: it serves the sockets
systemd passes it on its two ports, and can open no network socket of
its own. The box helper runs unconfined in aegis_box_t, entered only
from systemd; aegisd may start, stop and ask about its unit and nothing
more.

%prep

%build
cp %{_sourcedir}/selinux/aegis.{te,fc,if} %{_sourcedir}/selinux/aegis_honeypot_ports.cil .
%make_build -f %{_datadir}/selinux/devel/Makefile aegis.pp

%install
install -Dpm 0755 %{aegis_bindir}/aegisd %{buildroot}%{_sbindir}/aegisd
install -Dpm 0755 %{aegis_bindir}/aegisctl %{buildroot}%{_bindir}/aegisctl
install -Dpm 0755 %{aegis_bindir}/aegis-honeypot \
    %{buildroot}%{_libexecdir}/aegis-v2/aegis-honeypot
install -Dpm 0755 %{aegis_bindir}/aegis-box \
    %{buildroot}%{_libexecdir}/aegis-v2/aegis-box
install -Dpm 0644 %{_sourcedir}/packaging/aegisd.service \
    %{buildroot}%{_unitdir}/aegisd.service
install -Dpm 0644 -t %{buildroot}%{_unitdir} \
    %{_sourcedir}/packaging/aegis-honeypot.socket \
    %{_sourcedir}/packaging/aegis-honeypot.service \
    %{_sourcedir}/packaging/aegis-box@.service \
    %{_sourcedir}/packaging/aegis-honeypot-netns.service \
    %{_sourcedir}/packaging/aegis-honeypot-box.socket
install -Dpm 0644 %{_sourcedir}/packaging/aegis-honeypot.sysusers \
    %{buildroot}%{_sysusersdir}/aegis-honeypot.conf
install -Dpm 0644 %{_sourcedir}/packaging/aegis-honeypot.tmpfiles \
    %{buildroot}%{_tmpfilesdir}/aegis-honeypot.conf
install -Dpm 0755 %{_sourcedir}/packaging/freeze-quarantine \
    %{buildroot}%{_libexecdir}/aegis-v2/freeze-quarantine
install -Dpm 0644 %{_sourcedir}/packaging/config.toml \
    %{buildroot}%{_sysconfdir}/aegis-v2/config.toml
install -Dpm 0644 %{_sourcedir}/packaging/allowlist.d/00-default.toml \
    %{buildroot}%{_sysconfdir}/aegis-v2/allowlist.d/00-default.toml
# The helper's pin, its hash filled in by __spec_install_post above.
install -Dpm 0644 %{_sourcedir}/packaging/allowlist.d/01-aegis-box.toml.in \
    %{buildroot}%{_sysconfdir}/aegis-v2/allowlist.d/01-aegis-box.toml
install -dm 0700 %{buildroot}%{_sharedstatedir}/aegis-v2
install -dm 0700 %{buildroot}%{_localstatedir}/log/aegis-v2
# Here before either service starts: aegisd's unit opens the spool to
# it by path, which must exist when aegisd starts.
install -dm 0770 %{buildroot}%{_sharedstatedir}/aegis-honeypot/spool
install -Dpm 0644 -t %{buildroot}%{_datadir}/selinux/packages/%{selinuxtype} \
    aegis.pp aegis_honeypot_ports.cil
install -Dpm 0644 -t %{buildroot}%{_licensedir}/%{name} \
    %{_sourcedir}/LICENSE-APACHE %{_sourcedir}/LICENSE-MIT \
    %{_sourcedir}/LICENSE-GPL-2.0 %{aegis_bindir}/THIRD-PARTY-LICENSES

# rpm here only reads the sysusers file once the files are in, too late
# for the honeypot directories' owner, so the user is made first.
%pre
%sysusers_create_compat %{_sourcedir}/packaging/aegis-honeypot.sysusers

%post
%systemd_post aegisd.service aegis-honeypot.socket aegis-honeypot.service
%tmpfiles_create aegis-honeypot.conf
# aegisd (root, without CAP_DAC_OVERRIDE) clears filed sessions from the
# honeypot's spool. A named-user ACL lets it, inherited by everything
# the honeypot makes there; on the state directory too, so a spool the
# honeypot has to make again gets it. Keys are 0600 or tighter, so the
# mask leaves root nothing on them.
setfacl -m u:root:rwx,d:u:root:rwx %{_sharedstatedir}/aegis-honeypot/spool || :
setfacl -m d:u:root:rwx %{_sharedstatedir}/aegis-honeypot || :
# Tells you now, not at first start, if the kernel can't run aegisd.
%{_bindir}/aegisctl preflight || :

%preun
# On erase, say up front that trees enforce mode moved will be left in
# place. dnf doesn't pause, so this is for next time, not a prompt.
if [ $1 -eq 0 ] && [ -n "$(systemctl list-units --all --plain --no-legend 'aegis-incident-*' 2>/dev/null)" ]; then
    echo "aegis-v2: aegis-incident-* scopes exist; removal will leave them in place." >&2
    echo "aegis-v2: next time, kill or release them with aegisctl before removing." >&2
fi
# The same for what boxed trees wrote: never deleted, by this or rpm.
# Under the default incidents directory and any [incidents] dir set in
# the config.
if [ $1 -eq 0 ]; then
    custom=$(sed -n '/^\[incidents\]/,/^\[/s/^[[:space:]]*dir[[:space:]]*=[[:space:]]*"\(.*\)"[[:space:]]*$/\1/p' %{_sysconfdir}/aegis-v2/config.toml 2>/dev/null | head -n 1)
    for base in %{_sharedstatedir}/aegis-v2/incidents ${custom:+"$custom"}; do
        for img in "$base"/*/box/upper.img; do
            [ -e "$img" ] || continue
            echo "aegis-v2: $base holds unmerged changes from boxed trees (*/box/upper.img); removal leaves them." >&2
            echo "aegis-v2: next time, merge or discard them with aegisctl before removing." >&2
            break 2
        done
    done
fi
%systemd_preun aegisd.service aegis-honeypot.socket aegis-honeypot.service aegis-honeypot-box.socket aegis-honeypot-netns.service

%postun
%systemd_postun_with_restart aegisd.service aegis-honeypot.service
%systemd_postun aegis-honeypot.socket aegis-honeypot-box.socket aegis-honeypot-netns.service
# On erase, enforce mode's slices and nftables table outlive the package.
# Clean them up only when no incident scope is left: stopping the slice
# would kill a held tree, and deleting the table would free a
# quarantined one's network. Otherwise leave both and say how to finish.
if [ $1 -eq 0 ]; then
    if [ -z "$(systemctl list-units --all --plain --no-legend 'aegis-incident-*' 2>/dev/null)" ]; then
        systemctl stop aegis.slice 2>/dev/null || :
        nft delete table inet aegis 2>/dev/null || :
    else
        echo "aegis-v2: left aegis-incident-* scopes, aegis.slice and the inet aegis table in place." >&2
        echo "aegis-v2: to thaw, end or clean them up, see" >&2
        echo "aegis-v2: https://github.com/jamesconwaydev/aegis-v2/blob/v%{version}/docs/installation.md#uninstall" >&2
    fi
    systemctl daemon-reload 2>/dev/null || :
fi

# The selinux-policy macros: install or remove the module, then relabel
# whatever its file contexts changed.
%pre selinux
%selinux_relabel_pre -s %{selinuxtype}

%post selinux
%selinux_modules_install -s %{selinuxtype} %{_datadir}/selinux/packages/%{selinuxtype}/aegis.pp %{_datadir}/selinux/packages/%{selinuxtype}/aegis_honeypot_ports.cil

%postun selinux
%selinux_modules_uninstall -s %{selinuxtype} aegis aegis_honeypot_ports

%posttrans selinux
%selinux_relabel_post -s %{selinuxtype}
# A running aegisd only enters aegisd_t on its next start, and the
# honeypot aegis_honeypot_t.
systemctl try-restart aegisd.service aegis-honeypot.service 2>/dev/null || :

%files
%license %{_licensedir}/%{name}
%{_sbindir}/aegisd
%{_bindir}/aegisctl
%{_unitdir}/aegisd.service
%{_unitdir}/aegis-honeypot.socket
%{_unitdir}/aegis-honeypot.service
# The box units. None is preset: each stays off until you enable it.
%{_unitdir}/aegis-box@.service
%{_unitdir}/aegis-honeypot-netns.service
%{_unitdir}/aegis-honeypot-box.socket
%{_sysusersdir}/aegis-honeypot.conf
%{_tmpfilesdir}/aegis-honeypot.conf
%dir %{_libexecdir}/aegis-v2
%{_libexecdir}/aegis-v2/freeze-quarantine
%{_libexecdir}/aegis-v2/aegis-honeypot
%{_libexecdir}/aegis-v2/aegis-box
# config.toml may hold an OTLP bearer token.
%dir %attr(0750,root,root) %{_sysconfdir}/aegis-v2
%dir %{_sysconfdir}/aegis-v2/allowlist.d
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/aegis-v2/config.toml
%config(noreplace) %{_sysconfdir}/aegis-v2/allowlist.d/00-default.toml
# Not config: it pins the helper this package ships, so it must change
# with it on every upgrade.
%{_sysconfdir}/aegis-v2/allowlist.d/01-aegis-box.toml
%dir %attr(0700,root,root) %{_sharedstatedir}/aegis-v2
%dir %attr(0700,root,root) %{_localstatedir}/log/aegis-v2
# The honeypot's CA and SSH keys, and its spool, which aegisd clears
# through the ACL set at install. rpm counts that ACL as a mode change,
# so the spool is exempt from the mode check in rpm -V.
%dir %attr(0750,aegis-honeypot,aegis-honeypot) %{_sharedstatedir}/aegis-honeypot
%verify(not mode) %dir %attr(0770,aegis-honeypot,aegis-honeypot) %{_sharedstatedir}/aegis-honeypot/spool

%files selinux
%{_datadir}/selinux/packages/%{selinuxtype}/aegis.pp
%{_datadir}/selinux/packages/%{selinuxtype}/aegis_honeypot_ports.cil

%changelog
* Sat Dec 05 2026 James Conway <148910373+jamesconwaydev@users.noreply.github.com> - 0.4.0-1
- Add the box: with filesystem = "overlay", a quarantined tree is
  moved with CRIU into an overlay box that has no network, or only the
  honeypot.
- Add aegisctl incidents diff, merge and discard for what the box
  changed.
- Ship the aegis-box helper, its units and the aegis_box_t SELinux
  domain.
- Give aegisd CAP_KILL, and SIGKILL on every domain, to finish a
  cutover.

* Wed Dec 02 2026 James Conway <148910373+jamesconwaydev@users.noreply.github.com> - 0.3.0-1
- Add honeypot mode: an observed quarantine answered by aegis-honeypot
  on loopback, with sessions filed into the incident.
- Ship aegis-honeypot, its socket and service units, its user and the
  aegis_honeypot_t SELinux domain.
- Refuse raw, tun/tap, macvtap, kvm and vhost access to held processes.

* Wed Oct 28 2026 James Conway <148910373+jamesconwaydev@users.noreply.github.com> - 0.2.3-1
- Fix a start-time overflow that hid live processes on hosts up for
  more than about 5.8 years.
- Keep drop rules through an nftables reload that lands mid-job, and
  for trees moved but not frozen.

* Wed Oct 28 2026 James Conway <148910373+jamesconwaydev@users.noreply.github.com> - 0.2.2-1
- Update webpki-root-certs to 1.0.11 (RUSTSEC-2026-0383).

* Wed Oct 28 2026 James Conway <148910373+jamesconwaydev@users.noreply.github.com> - 0.2.1-1
- Put a quarantined tree's drop rule back within about 10 seconds when
  an nftables reload removes it, and find rules by cgroup on release.
- Add a STATE column to incidents list, retry a freeze that didn't take,
  and wait for the enforcer on shutdown.

* Wed Oct 28 2026 James Conway <148910373+jamesconwaydev@users.noreply.github.com> - 0.2.0-1
- Enforce mode: throttle and quarantine a process tree, with release
  and kill through aegisctl.
- Hold a caught tree in the kernel with BPF LSM programs until it is
  frozen, and refuse any debugger on aegisd.
- Read the environment in the kernel at exec for the injection checks.
- Webhooks, and OTLP metrics beside the logs.
- SELinux policy 0.2.0: aegisd may run busctl, systemctl and nft.
- On erase, stop the aegis slices, remove the nftables table and
  reload systemd, unless an aegis-incident-* scope is left, released
  ones included, which is kept and warned about.

* Wed Oct 21 2026 James Conway <148910373+jamesconwaydev@users.noreply.github.com> - 0.1.1-1
- List a member that joined at an exec under the image it runs.
- Record signals by their weight key, not a Rust debug string.
- Update rustls-webpki and webpki-roots (RUSTSEC-2026-0381, -0382).

* Mon Oct 19 2026 James Conway <148910373+jamesconwaydev@users.noreply.github.com> - 0.1.0-1
- First package: aegisd, aegisctl, the systemd unit and the SELinux module.
