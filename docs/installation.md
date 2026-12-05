# Installation

Installing Aegis v0.3 from the release RPMs and starting it takes
about five minutes.

## Requirements

- Rocky Linux 10 (or another EL10 build) on x86_64 or aarch64
- Kernel 6.12 or newer with BTF, which Rocky 10 ships
- The BPF LSM enabled; Rocky 10.2 enables it by default
- cgroup v2
- Root

`aegisctl preflight` checks all of this. [Preflight](preflight.md) has
each check and its fix.

## Install the RPMs

Each release on the [releases page][releases] carries three RPMs and a
`SHA256SUMS` file:

| File                                           | Contents               |
| ---------------------------------------------- | ---------------------- |
| `aegis-v2-<version>-1.el10.x86_64.rpm`         | aegisd, aegisctl, unit |
| `aegis-v2-<version>-1.el10.aarch64.rpm`        | the same, for aarch64  |
| `aegis-v2-selinux-<version>-1.el10.noarch.rpm` | the SELinux module     |

[releases]: https://github.com/jamesconwaydev/aegis-v2/releases

Download the one for your architecture and the SELinux module, check
them, and install both:

```sh
sha256sum --ignore-missing -c SHA256SUMS
dnf install ./aegis-v2-0.3.0-1.el10.x86_64.rpm \
    ./aegis-v2-selinux-0.3.0-1.el10.noarch.rpm
```

From v0.2.0, each release also carries a signature over `SHA256SUMS`,
build provenance for every file, and an SBOM of the Rust dependencies in
SPDX and CycloneDX. If you want proof the RPMs came from this
repository's Release workflow, and not just that they downloaded intact,
check both before you install:

```sh
id='^https://github\.com/jamesconwaydev/aegis-v2/\.github/workflows/release\.yml@refs/tags/v'
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
    --certificate-identity-regexp "$id" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify aegis-v2-0.3.0-1.el10.x86_64.rpm \
    --repo jamesconwaydev/aegis-v2
```

`dnf` pulls in `nftables` and `criu`, which the package requires, and
`acl`, which its post-install step uses. `criu` brings `libnet` and
`protobuf-c` with it. Enforce mode uses `nftables`; `criu` waits for
live migration in v0.4.0 (see the [roadmap](roadmap.md)).
When `selinux-policy-targeted` is installed, as it is on every stock
Rocky host, `aegis-v2` requires the matching `aegis-v2-selinux`, so
install the two together.

The package's post-install step runs `aegisctl preflight` and prints the
result. It never changes your boot configuration. If a check fails, fix
it before you start the daemon.

## What the package installs

| Path                                          | Purpose                   |
| --------------------------------------------- | ------------------------- |
| `/usr/sbin/aegisd`                            | the daemon                |
| `/usr/bin/aegisctl`                           | the CLI                   |
| `/usr/lib/systemd/system/aegisd.service`      | the systemd unit          |
| `/usr/libexec/aegis-v2/freeze-quarantine`     | freezes observed trees    |
| `/usr/libexec/aegis-v2/aegis-honeypot`        | the honeypot              |
| `/usr/lib/systemd/system/aegis-honeypot.*`    | its socket and service    |
| `/var/lib/aegis-honeypot/`                    | its CA, keys and spool    |
| `/usr/libexec/aegis-v2/aegis-box`             | the box helper            |
| `/etc/aegis-v2/config.toml`                   | main config, mode 0600    |
| `/etc/aegis-v2/allowlist.d/00-default.toml`   | default allowlist         |
| `/etc/aegis-v2/allowlist.d/01-aegis-box.toml` | the helper's pin          |
| `/var/lib/aegis-v2/`                          | incident store, mode 0700 |
| `/var/log/aegis-v2/`                          | optional JSONL log, 0700  |
| `/usr/share/licenses/aegis-v2/`               | licence texts             |

The box adds three units in `/usr/lib/systemd/system`: the helper's
`aegis-box@.service`, and `aegis-honeypot-netns.service` and
`aegis-honeypot-box.socket`, which let a box reach the honeypot.

`config.toml` and `00-default.toml` are marked `%config(noreplace)`, so
an upgrade keeps your edits. `01-aegis-box.toml` isn't: it pins the
helper by the hash of the build beside it, so every upgrade replaces it.
Put your own rules in a [later drop-in](configuration.md#drop-ins).

The package also creates the `aegis-honeypot` user and group, and
`/run/aegis-honeypot` at every boot. `aegis-honeypot.socket` stays off
until you turn on [honeypot mode](honeypot.md#turning-it-on).

No box unit is enabled or started by the package, and with the default
`filesystem = "refuse"` none ever runs: installing v0.4 adds no running
unit, network namespace or socket.

## Turning on the box

The box is off by default. To use it, set `filesystem = "overlay"` in
`[quarantine]` (see [configuration](configuration.md#quarantine)) and
reload aegisd. There's nothing to enable for the helper itself:
`aegis-box@.service` is a template aegisd starts once per migration,
`aegis-box@<incident>.service`, and it exits when its job is done. The
box's init, which the helper forks, stays behind as the box's PID 1, in
the helper's unconfined SELinux domain, until the box ends.
`[incidents] dir` must stay at its default; aegisd refuses the config
otherwise.

With `network = "honeypot"` as well, a box reaches the honeypot through
a network namespace of its own, which two units provide. Enable them,
then restart the honeypot so it picks up the new sockets:

```sh
systemctl enable --now aegis-honeypot-netns.service aegis-honeypot-box.socket
systemctl restart aegis-honeypot.service
```

Without them, a migration in honeypot mode fails and the tree stays
quarantined, frozen and cut off. [Honeypot mode](honeypot.md#turning-it-on)
has the details. `aegisctl preflight` checks both: its `box` line looks
for criu and the helper's unit, and, in honeypot mode, for the socket.

The helper runs unconfined, for reasons
[SELinux](selinux.md#the-box-helper-aegis_box_t) gives, and only
systemd starts it.

## Start the daemon

```sh
systemctl enable --now aegisd
aegisctl status
```

`status` shows `mode audit`, lists 47 programs (nine probes, the 15
hold programs and the 23 of the box policy), and has an `events`
counter that climbs. If it says
aegisd isn't running, see
[troubleshooting](troubleshooting.md#aegisd-wont-start).

## Baseline in audit mode

Leave it alone for 48 to 72 hours of normal work: deploys, backups,
cron jobs, whatever the host usually does. Then:

```sh
aegisctl incidents list
```

Each incident is either worth investigating or a false positive.
[Scoring](scoring.md#baselining-a-host) explains how to tell, and how to
allowlist the second kind.

## The systemd unit

The unit runs aegisd as root with only seven capabilities:

| Capability            | Why                                             |
| --------------------- | ----------------------------------------------- |
| `CAP_BPF`             | load the probes                                 |
| `CAP_PERFMON`         | open the tracepoints                            |
| `CAP_SYS_ADMIN`       | attach the BPF LSM programs                     |
| `CAP_SYS_PTRACE`      | read `/proc/<pid>/exe` and pid 1's root         |
| `CAP_DAC_READ_SEARCH` | open and hash any executable, whatever its mode |
| `CAP_NET_ADMIN`       | enforce mode: let `nft` add the egress block    |
| `CAP_KILL`            | the box: kill an original outliving its cutover |

In enforce mode aegisd asks systemd, over D-Bus, to move, freeze, thaw
and kill a process tree, so it never writes to the cgroup tree itself
and `ProtectControlGroups=yes` stays on. `nft` talks to the kernel over
netlink, which is why `AF_NETLINK` is among the allowed socket families.

It also sets `NoNewPrivileges=yes` and `ProtectSystem=strict`, so the
filesystem is read-only to aegisd apart from `/var/lib/aegis-v2`,
`/run/aegis-v2` and `/var/log/aegis-v2`, plus, for honeypot mode,
`/run/aegis-honeypot` and the honeypot's spool. `ExecStopPost` runs
`freeze-quarantine` whenever aegisd stops, so a tree it was observing
in honeypot mode is frozen, not left running without its hold.
`Type=notify` means `systemctl start` returns once the probes are
attached and the socket is listening.

A config error exits with status 78, and the unit won't restart on that
status, since restarting can't fix a bad file. Any other failure
restarts after 5 seconds, including the probe event stream ending
unexpectedly, which makes aegisd exit non-zero.

## Upgrade

Install the newer RPMs the same way. The package restarts aegisd after
an upgrade, and the SELinux package relabels anything its file contexts
changed.

Until that restart, the running aegisd still holds the old helper's
pin from `01-aegis-box.toml`. A migration that starts in the moment
between the new files landing and the restart runs a helper that
verifies as `modified`, so its memfds score. Upgrade between
migrations, or with `filesystem = "refuse"`, to keep that window
empty.

## Uninstall

If aegisd ever ran in enforce mode, deal with what it moved first,
while `aegisctl` is still installed:

```sh
aegisctl incidents list
aegisctl incidents kill <id>      # a quarantined tree you want gone
aegisctl incidents release <id>   # a tree you want to keep running
```

Do that for every incident whose verdict is `throttled` or
`quarantined`. A throttled one can only be released.

A boxed tree's changes live in its incident, in
`/var/lib/aegis-v2/incidents/<id>/box/upper.img`. Merge what you want
to keep with `aegisctl incidents merge <id>` first. Removal warns when
any image is left and never deletes one.

Then remove it:

```sh
systemctl disable --now aegisd aegis-honeypot.socket \
    aegis-honeypot-box.socket aegis-honeypot-netns.service
dnf remove aegis-v2 aegis-v2-selinux
rm -rf /var/lib/aegis-v2 /var/log/aegis-v2   # only if you want the incidents gone
rm -rf /var/lib/aegis-honeypot               # the honeypot's CA and keys
```

The `aegis-honeypot` user and group stay, as users made by a package
usually do. `userdel aegis-honeypot` removes both.

If you edited `/etc/aegis-v2/config.toml`, `dnf remove` keeps your copy
as `/etc/aegis-v2/config.toml.rpmsave`, which is how rpm treats any
edited config file. For a clean slate, also run:

```sh
rm -rf /etc/aegis-v2
userdel aegis-honeypot
```

`dnf remove` leaves incidents and logs in place, because aegisd created
them at run time and the RPM doesn't own them. When no incident scope is
left, it also stops `aegis.slice`, deletes the `inet aegis` nftables
table and reloads systemd.

A released tree doesn't leave its scope. It stays in its
`aegis-incident-*` scope until its last process exits, and while any
such scope exists, removal leaves the scopes, `aegis.slice` and the
`inet aegis` table alone and prints a warning. After a release that's
expected and harmless: release already removed that tree's nftables
rule, and the empty table and the slice are gone at the next boot.
Stopping the slice instead would kill every tree still in it, and
deleting the table would give a quarantined one its network back
without anyone deciding to.

### If you already removed it

Stopping aegisd lifted the kernel holds, but a quarantined tree is still
frozen and cut off, and a throttled one still runs under its limits.
List what's left:

```sh
systemctl list-units --all 'aegis-incident-*'
```

`aegis-incident-<id>-q.scope` is a quarantine, `aegis-incident-<id>.scope`
a throttle. For each one, decide:

```sh
# End it. SIGKILL reaches a frozen tree too.
systemctl kill --signal=SIGKILL aegis-incident-<id>-q.scope

# Or let it go: thaw it now; its network comes back with the table below.
systemctl thaw aegis-incident-<id>-q.scope

# Or lift a throttle's limits.
systemctl set-property --runtime aegis-incident-<id>.scope CPUQuota= MemoryHigh=infinity
```

Once nothing frozen is left that should stay cut off, remove the
nftables rules:

```sh
nft delete table inet aegis
```

If that says there's no such table, nothing ever needed one: aegisd only
creates it for the first quarantine. Carry on.

Leave `aegis.slice` alone if any scope you kept is still listed: it's
harmless, and gone at the next boot. Only if every scope left is one you
want ended, stop the slice, which kills everything under it:

```sh
systemctl stop aegis.slice
```

## Where to go next

- [Configuration](configuration.md) for every setting.
- [Telemetry](telemetry.md) to ship incidents to journald, a file or an
  OTLP collector.
