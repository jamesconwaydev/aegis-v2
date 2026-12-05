# Development

Aegis ships to Rocky Linux 10, so that's where it gets compiled. You don't need
a Rocky box for it, though. Every build runs inside a Rocky 10 container, and
your machine only has to supply two things: Rust (through
[rustup](https://rustup.rs)) and either podman or docker.

## Building

```sh
cargo xtask build --release                 # your machine's architecture
cargo xtask build --arch x86_64 --release   # the other one
```

The binaries land in `dist/<arch>/aegisd`, `dist/<arch>/aegisctl`,
`dist/<arch>/aegis-honeypot` and `dist/<arch>/aegis-box`. The honeypot and
the box helper each build in a cargo run of their own, so a dependency
feature one needs can't hide behind one of aegisd's.
Drop `--release` for a debug build.

The first run builds the image, which takes a few minutes. After that a clean
build is about 15 seconds on aarch64 and a minute on emulated x86_64.

You don't have to remember to rebuild the image when the Containerfile
changes. Each image carries a hash of the Containerfile it was built from,
and xtask rebuilds when that no longer matches. To force a fresh one anyway:

```sh
cargo xtask container --arch aarch64
```

## Choosing podman or docker

xtask uses podman if it can find it, then docker. The one exception is
building the other architecture on a Mac, covered below. To pick one yourself:

```sh
export AEGIS_CONTAINER_ENGINE=docker
```

On macOS, check the podman machine's memory before anything else. It starts at
2 GiB, and a Rust build runs out long before that's enough. Give it 8:

```sh
podman machine stop
podman machine set --memory 8192 --cpus 8
podman machine start
```

## x86_64 on Apple Silicon

x86_64 builds run the x86_64 image under emulation (`--platform linux/amd64`).
Cross-compiling would be faster, but it needs an x86_64 glibc and gcc sysroot
in the image and a linker setup to match. Emulation needs none of that.

There's one catch. Podman's machine emulates with qemu, and rustc segfaults
under it (`qemu: uncaught target signal 11`). Docker Desktop runs x86_64
through Rosetta instead, and rustc is fine there.

So on a Mac, xtask picks docker first whenever `--arch` isn't your own
architecture. Force podman with `AEGIS_CONTAINER_ENGINE` and it warns you
before the crash.

On an x86_64 Linux host it's the other way round: x86_64 builds natively, and
aarch64 is the emulated one.

## What's in the image

`build/Containerfile` starts from Rocky 10.2, pinned by digest, and adds:

- gcc, clang and llvm, plus the RPM tooling (`rpm-build`,
  `selinux-policy-devel`, `systemd-rpm-macros`)
- Rust 1.99.1 with `rust-src`, clippy and rustfmt, for userspace
- a Rust nightly with `rust-src` (`AEGIS_EBPF_TOOLCHAIN`), for the eBPF
  crate and the fuzz targets
- `bpf-linker` v0.12.0 from upstream's release binaries, checked against
  a sha256 committed in the Containerfile

Everything is pinned, so the image you build next month matches today's.
Moving a version is a deliberate edit:

- **Stable:** change `RUST_STABLE` and `rust-toolchain.toml` together.
- **Nightly:** change `AEGIS_EBPF_TOOLCHAIN`. `aegisd/build.rs` reads it and
  hands it to aya-build, and the build fails if it's unset.
- **bpf-linker:** change `BPF_LINKER` and both hashes. The release page lists
  each asset's sha256.

The nightly and bpf-linker have to agree on LLVM, so bump them together and
build both architectures before you push.

That last one comes as a binary because building it from source needs a system
LLVM matching the one inside rustc nightly, and Rocky doesn't ship it. The
release binary bundles the right LLVM.

## How the eBPF crate gets built

You never build `aegis-ebpf` directly. `aegisd/build.rs` hands it to
[`aya-build`](https://crates.io/crates/aya-build), which runs nightly cargo
with `-Z build-std=core` for the BPF target and leaves the object in
`OUT_DIR`. This is the wiring from
[aya-template](https://github.com/aya-rs/aya-template), with the crates
renamed.

It also means `cargo build` on a Mac fails in `aegisd`'s build script: there's
no `bpf-linker`, and nothing to load the result into anyway. Formatting works
on the host. Run clippy and the tests in the container:

```sh
podman run --rm -v "$PWD:/src:z" -w /src \
  -v aegis-cargo-aarch64:/usr/local/cargo/registry \
  -v aegis-target-aarch64:/target -e CARGO_TARGET_DIR=/target \
  aegis-build:rocky10-aarch64 \
  sh -c 'cargo clippy --all-targets -- -D warnings && cargo test'
```

## Running it on aarch64

aegisd only does anything on a kernel with BTF and the BPF LSM switched
on, and your Mac has neither. For aarch64 there's a Rocky 10 VM under
[Lima](https://lima-vm.io):

```sh
brew install lima
limactl create --name aegis-rocky10 --cpus 2 --memory 4 template:rocky-10
limactl start aegis-rocky10
```

Check the BPF LSM is active before you trust a result. `bpf` has to be in
the list:

```sh
limactl shell aegis-rocky10 cat /sys/kernel/security/lsm
```

Then build, copy the binary in, and run it as root:

```sh
cargo xtask build --release
limactl copy dist/aarch64/aegisd aegis-rocky10:/tmp/aegisd
limactl shell aegis-rocky10 sudo /tmp/aegisd --dump-events
```

`--dump-events` is a hidden debug flag. It prints every probe event as a
JSON line until you press Ctrl-C, then reports how many the ring buffer
dropped.

One difference from a real Rocky box: Lima's image boots with SELinux
permissive, so a policy denial won't show up here. Test anything
SELinux-sensitive on an enforcing x86_64 host as well.

`limactl stop aegis-rocky10` when you're done; `limactl delete` throws
it away.

## How the probes find kernel fields

The eBPF crate reads a handful of kernel struct fields, such as
`task_struct.real_parent` and `linux_binprm.file`. Their offsets move
between kernel builds and between architectures, and Rust has no CO-RE
to relocate them. So nothing is baked in: at startup aegisd reads the
offsets from `/sys/kernel/btf/vmlinux` and patches them into the
object's `OFFSETS` global before loading it. Adding a field means adding
it to `KernelOffsets` in `aegis-common` and looking it up in
`aegisd/src/ebpf.rs`.

## Packaging

```sh
cargo xtask rpm --arch x86_64
```

That's a release build, then rpmbuild, both in the container. You get
two RPMs in `dist/rpm/`: `aegis-v2-0.3.0-1.el10.x86_64.rpm` and the
noarch `aegis-v2-selinux-0.3.0-1.el10.noarch.rpm`. The spec is
`packaging/aegis-v2.spec`, and the units, the honeypot's sysusers and
tmpfiles entries and the `freeze-quarantine` script sit beside it in
`packaging/`. The policy module lives in `selinux/`, with the
honeypot's port labels in `aegis_honeypot_ports.cil`, because a `.te`
module can't carry them.

Then it checks what it built, and fails if any check does: the RPM
ships the helper at `/usr/libexec/aegis-v2/aegis-box` mode 0755 and the
three box units, presets and enables none of them, the helper's unit
sets no sandboxing directive, and `01-aegis-box.toml` pins exactly the
helper's path by the hash of the binary in the same RPM. For the policy
it loads v0.3.0's module and then the new one into a throwaway store,
and diffs `sesearch -A -s aegisd_t` between them: what's new must be
exactly the list in `xtask/src/rpm.rs`, and `init_t` must be the only
domain that enters `aegis_box_t`. It also diffs aegisd_t's attributes
(`seinfo -x -t aegisd_t`), checks that no aegis type is permissive, and
holds the domains with `transition` or `dyntransition` into
`aegis_box_t` to the list in the same file. The check reads v0.3.0's
policy by commit with `git show`, so it needs the full history.

What it can't see is a type from another module joining an attribute
`aegisd_t` already has rules on: that widens aegisd as surely as a new
rule, and stays a review item for every policy change.

Every crate compiled into the binaries ships its licence text in
`/usr/share/licenses/aegis-v2/THIRD-PARTY-LICENSES`. cargo-about writes
that file during the build, from `packaging/about.toml`. The spec's
`License:` tag lists the same licences by hand, so when `Cargo.lock`
brings in a new one, update the tag; the comment above it has the
command that lists them.

Test a policy change on an enforcing x86_64 host, not under Lima. Install
both RPMs, start the daemon, put it through its paces, then look for
denials:

```sh
dnf install ./*.rpm
systemctl enable --now aegisd
ps -eZ | grep aegisd            # should say aegisd_t
ausearch -m AVC -ts recent      # should say <no matches>
```

`semodule -DB` turns off the policy's dontaudit rules while you hunt
for a denial that's hiding; `semodule -B` turns them back on. Never
commit a `permissive aegisd_t;` line.

## End-to-end tests

`cargo xtask e2e` checks the whole thing on a real Rocky 10 host. It
builds the RPMs and the `aegis-sim` attack simulator for the host's
architecture (on your machine, never on the host), installs them over
SSH, runs every scenario in `tests/e2e/scenarios.toml`, and checks what
aegisd recorded.

```sh
cargo xtask e2e --host root@203.0.113.10 --key ~/.ssh/test-host
```

For the Lima VM, export its SSH config and run as the login user with
sudo:

```sh
limactl show-ssh --format=config aegis-rocky10 > lima.ssh
cargo xtask e2e --host lima-aegis-rocky10 --ssh-config lima.ssh --sudo
```

Use a disposable host, and mark it as one first:

```sh
ssh root@203.0.113.10 touch /etc/aegis-e2e-host
```

The harness refuses a host without `/etc/aegis-e2e-host` unless you pass
`--yes-wipe`, because it reinstalls aegis-v2, deletes
`/var/lib/aegis-v2` between scenarios, installs `gdb`, `podman`,
`python3-pip` and `strace` if they're missing, and turns SELinux
enforcing for the run. Afterwards
it removes the packages it added, the aegis RPMs and
`/var/lib/aegis-v2`, and puts SELinux back how it found it. It also
removes the `aegis-honeypot` user and group, `/run/aegis-honeypot` and
`/var/lib/aegis-honeypot`, each only if the host didn't have it before
the run. `--keep` leaves everything installed. `--only <name>`, as
often as you like, runs just those scenarios.

Each scenario runs over a fresh SSH connection, with the incident store
cleared first. It passes when:

- its command exits 0,
- `aegisctl incidents list --json` shows exactly what `expect` says:
  `none`, or one incident with `would_throttle`, `would_quarantine`,
  `throttled` or `quarantined`,
- its `check`, if it has one, passes once the verdict settles,
- in enforce mode, no incident recorded a failed action, read after the
  harness has released or killed it,
- no SELinux denial was logged since the scenario started, from any
  domain: aegisd's, the box helper's, the tree's or anyone else's. A
  grant (`avc: granted`, as a policy load logs) doesn't count.
  `ausearch` must find some audit event in that window, or the check
  fails: an empty answer means the log isn't being read, and
- `/etc` hashes the same before and after, in enforce mode too.

The same denial check runs once more over the whole run, installs
included. Don't poke the host while a run is going: a denial you cause
fails it.

A scenario with `mode = "enforce"` switches aegisd to enforce mode and
reloads before it starts. Afterwards, pass or fail, the harness kills
each quarantined, observed or boxed incident, releases each throttled
one, puts the config back, and sweeps away leftover scopes and the
`inet aegis` table. After a box scenario it also stops each
`aegis-box@` run, which takes down what that helper built, then removes
anything of a box still there: a mount or loop device under
`/var/lib/aegis-v2/incidents`, the `aegis-hp` namespace and its units,
the io_uring setting `box-unboxable` changed, and the second procfs
`box-escape-proc2` mounts. The scenario fails if
any of that does, or if any of it is still there afterwards.

"No incident" has to hold for 8 seconds, past aegisd's 6-second hold on
signals, and an expected incident has 15 seconds to appear.

There are fifty-two scenarios. Twelve run in audit mode: five attack
simulations (`tmp-dropper`, `memfd-exec`, `ptrace-daemon`, `port-scan`,
`chain`), five benign workloads that must not trip anything
(`dnf-install`, `gdb-attach`, `pip-download`, `podman-run`,
`ssh-login`), and a pair for the injection check. `preload-memfd` pins
`aegis-sim`, lists it as a memfd caller, and runs it with `LD_PRELOAD`,
which must still quarantine; `pinned-memfd` does the same without the
preload, which must not.

Eleven run in enforce mode. `quarantine-memfd-enforce` and
`quarantine-chain-enforce` check that the whole tree lands frozen in its
quarantine scope, and the first that an nftables rule drops its traffic;
`throttle-ptrace-enforce` that a tracer lands in its throttle scope with
its CPU limit. `release-enforce` and `kill-enforce` check that release
thaws a tree, and that kill ends it and removes its rule;
`reload-kill-enforce` and `reload-release-enforce` do the same after a
`systemctl daemon-reload`. `nft-reload-enforce` reloads nftables
under a quarantined tree, gives its old rule handle to a stranger, and
checks that the tree's rule is back within one 10-second check and that
release takes out that rule and leaves the stranger's. `dnf-install-enforce`,
`podman-run-enforce` and `ssh-login-enforce` must still trip nothing.

Ten more run in enforce mode with `network = "honeypot"`, with the
honeypot's socket started for them. Each quarantines `aegis-sim
beacon`, which memfd-execs itself (85) and, once observed, calls out
every way a payload might: DNS, HTTP by name, HTTPS with and without
checking the certificate, an SSH login and a command, SMTP with AUTH, a
raw port. It also tries what must stay refused: IPv6, a unix socket, a
socket from before the hold, `clone3` into another cgroup, a file
write, a packet socket, `/dev/net/tun`, a renamed macvtap node and a
write to a fanotify descriptor. Every address it uses is a
documentation or benchmarking range, or a name under `.example`, so a
run that isn't redirected fails instead of reaching anyone.

- `honeypot-capture` checks every session is filed (the HTTP one
  labelled with its name), the pcap and STIX export are valid, a
  witness nft table saw nothing leave for anywhere but the honeypot,
  every refusal held, and release takes every rule.
- `honeypot-forkbomb` checks `pids.max` stops a fork bomb, and that
  release unholds every child the kernel held.
- `honeypot-kill` checks kill clears both chains, and
  `honeypot-kill-exited` that kill still ends a tree that has already
  exited.
- `honeypot-expiry` sets a 30-second window and checks the tree is then
  frozen, with its drop rule and no redirect.
- `honeypot-nft-reload` reloads nftables mid-observation: the rules come
  back within one check, and a sniffer on the real interface sees none
  of the queries the tree sent while they were gone.
- `honeypot-restart` restarts aegisd and checks the tree is frozen.
- `honeypot-down-socket`, `honeypot-down-service` and
  `honeypot-down-wedged` stop the socket, make the service fail at
  every start, and make it start but never accept. Each tree must end
  up in drop quarantine, and the last two also check the reason it
  gives and the count in `aegisctl status`.

### Box scenarios

Nineteen run in enforce mode with `filesystem = "overlay"`, so a
quarantined tree is copied into a box and runs on there. Each sim runs
from `/tmp` and gets itself quarantined with a `memfd_create` and a
loopback scan (85 in all), never by running from a memfd, which the box
refuses. Then it waits to find itself in a box and does its steps. It
writes one line per step to a memfd, its report, and the checks read
that through `/proc/<pid>/fd` of the copy: a file would be one more
change in the box, and the copy's stdout goes nowhere. The helpers the
checks share are `box_prelude` at the top of `scenarios.toml`. With
`network = "honeypot"` the harness starts `aegis-honeypot-netns.service`
and both socket units, then the honeypot itself, as the enable steps in
the honeypot's units do: it makes its CA at start, and a box built
before the CA exists doesn't trust it.

- `box-write-then-beacon` is the design's opening story. Once boxed it
  drops and runs a script in `/tmp`, appends to `/etc/crontab`, appends
  through a descriptor it opened before the quarantine, writes through
  a shared mapping it had, looks up a name and POSTs over HTTPS with
  the certificate checked. All of that stays in the box: the host's
  files hash as before, `incidents diff --json` lists exactly those four
  changes, the box has a loopback and nothing else, and its loopback
  scan still lands on the incident's timeline under the copy's pid.
  `box-write-then-beacon-honeypot` runs it with `network = "honeypot"`:
  the name resolves, the POST goes through against the box's own CA,
  and both are filed into the incident.
- `box-threads` checks sixteen threads, a descriptor and a mapping all
  come across and write.
- `box-escape` runs as root in the box and tries each way out in the
  design's list: mounts, `/proc/sys`, `core_pattern`, a device node for
  the root disk, `/dev/kvm`, D-Bus and systemd's private socket, the
  clock, `bpf()`, `init_module`, a host process, a cgroup file, a user
  namespace, netlink and an address change. Every one must be refused.
  Those that need a capability must fail on the permission check
  itself, EPERM or EACCES; any other error reads as an escape.
  `box-escape-proc2` runs it again with a second procfs mounted on the
  host, as a chroot has one, and checks the box has only an empty
  directory there.
- `box-expiry` sets a 30-second window and checks the box is then
  frozen, its copy still there. `box-restart` restarts aegisd and checks
  the same.
- `box-kill-clean` and `box-kill-clean-honeypot` kill the box and check
  no mount, loop device, veth, nft table, unit or marker of it is left,
  only its image.
- `box-two-at-once` builds a second box while the first runs, kills
  the first, and checks its merge dry run works and its discard leaves
  no loop device while the second box still runs; then kills the
  second, and checks nothing of either is left.
- `box-exits` lets the copy finish and exit on its own, and checks the
  next tick records the box gone and tears it down.
- `box-full-image` gives the box the smallest image, 300 MiB, and checks
  the writer gets `ENOSPC` while the box runs on.
- `box-merge` kills the box, checks `merge --dry-run` changes nothing,
  then merges one file and checks its owner, mode and SELinux label on
  the host. `box-merge-conflict` changes that file on the host first
  and checks the merge skips it and exits 1.
- `box-unboxable` holds an io_uring and `box-unboxable-memfd` runs from
  a memfd. `box-httpd-child` has a child in `httpd_t`, and
  `box-shell-tty` runs under a pty from a shell without `setsid`, so
  its terminal belongs to the shell's session. The helper must
  refuse each at its check, saying why, before any dump, and the tree
  stays held and frozen. Rocky turns io_uring off for everyone, so
  `box-unboxable` sets `kernel.io_uring_disabled` to 1 for the run.
- `box-service` boxes a tree a unit started, in `unconfined_service_t`,
  and checks the copy keeps that domain.

### Which hosts

The gate for a release is two hosts, every scenario passing and no
denial: the aarch64 Lima VM above, and a native x86_64 Rocky 10 host.
A third, the emulated x86_64 Lima VM, `aegis-rocky10-x86`, catches what
differs on x86_64 when you have no native host to hand: syscall
numbers, struct layouts, the BPF verifier. It runs under QEMU without
hardware help, so it's slow. Every scenario has to pass there except a
box scenario that runs criu and fails only there while passing on the
native host: that one is noted with its log and doesn't block a
release. The four the helper refuses before criu runs
(`box-unboxable`, `box-unboxable-memfd`, `box-httpd-child`,
`box-shell-tty`) must pass.

```sh
limactl show-ssh --format=config aegis-rocky10-x86 > lima-x86.ssh
cargo xtask e2e --host lima-aegis-rocky10-x86 --ssh-config lima-x86.ssh --sudo
```

### Adding a scenario

Adding a scenario means adding a `[[scenario]]` with a `name`, a shell
`run` command and an `expect`, plus `mode = "enforce"` and a `check`
(a shell snippet run under `set -e`) when it needs them. `set` takes
config lines for that scenario only, such as
`set = ['network = "honeypot"']`, and `may_fail` lists the action kinds
it expects to fail, such as `["observe"]`. A scenario that sets
`filesystem = "overlay"` gets `box_prelude` put in front of its `run`
and `check`. `aegis-sim --help` lists the simulators.

## Fuzzing

Some of what aegisd reads, it doesn't control. The config is hand-edited.
Any root process can write to the control socket. A crash or a full disk
can leave an incident file half-written, and a watched process gets a say
in what its own `/proc` files contain. The honeypot reads nothing but
what a hostile client sends it. Each of those parsers has a fuzz
target in `fuzz/`, and none of them may panic, hang or eat memory,
whatever bytes it's handed:

| Target | What it feeds |
| --- | --- |
| `config` | `Config::load_checked`: `config.toml` plus one drop-in |
| `proto_request` | a socket line into `Request`; `is_incident_id`, `clean` |
| `incident_store` | `incident.json` and `timeline.jsonl` into `IncidentStore` |
| `proc_parsers` | `parse_stat`, `env_taint`, `is_service_cgroup`, `in_unit` |
| `nft_listing` | `Nft::echoed_handle`, `Nft::unresolved`, `Nft::handles` |
| `dispatch` | a honeypot client's first bytes into `by_bytes`; `by_port` |
| `dns_message` | a honeypot DNS message into `answer`, asked twice |
| `client_hello` | a honeypot TLS hello into the hello parser and JA4 |
| `http_head` | a honeypot HTTP request into `head` and `chunk_size` |
| `shell_split` | a line typed at the honeypot shell into `split` and `run` |
| `scp_sink` | a honeypot scp upload into the sink, whole and in two |
| `sftp_packet` | honeypot SFTP packets into the server, whole and in two |
| `smtp_command` | honeypot SMTP lines and AUTH answers; the end of a message |
| `spool_session` | a `session.json` from the honeypot's spool into `parse` |
| `pcap_index` | a filed `stream.pcap` into `index`, as `incidents pcap` does |
| `box_result` | `box/result.json`, `box/job.json` into `BoxResult`, `Job` |
| `box_mounts` | `box/mounts.json`, `box/seeded.json` into `Mounts`, `Seeded` |
| `box_mountinfo` | a tree's mountinfo into `parse`, `plan` and `record` |
| `box_ca` | the honeypot's `ca.pem` into `seed::parse`, as a box is seeded |
| `upper_walk` | a box's upper layer, built from the bytes, into `walk` |
| `merge_plan` | a walk and a host, built from the bytes, into `merge::plan` |

The fuzz crate sits outside the workspace, because cargo-fuzz needs
nightly. Its `rust-toolchain.toml` pins the same nightly the image
already carries for the eBPF crate (CI fails if the two drift apart), so
all you add is cargo-fuzz. It goes into its own volume, so only the first
run compiles it. To give one target five minutes:

```sh
arch=aarch64
podman run --rm -v "$PWD:/src:z" -w /src/fuzz \
    -v aegis-cargo-$arch:/usr/local/cargo/registry \
    -v aegis-target-$arch:/target -e CARGO_TARGET_DIR=/target/fuzz \
    -v aegis-fuzz-tools-$arch:/tools \
    aegis-build:rocky10-$arch sh -c '
        export PATH=/tools/bin:$PATH
        command -v cargo-fuzz >/dev/null ||
            cargo install cargo-fuzz --locked --version 0.13.2 --root /tools
        cp ../Cargo.lock . &&
        cargo fuzz run config corpus/config seeds/config -- -max_total_time=300'
```

For x86_64, set `arch=x86_64`. On a Mac, swap `podman run` for
`docker run --platform linux/amd64`, for the reason in
[x86_64 on Apple Silicon](#x86_64-on-apple-silicon).

The `cp` gives the fuzz crate the workspace's own lockfile, so it fuzzes
the dependency versions that ship. It isn't committed in `fuzz/`.

`cargo fuzz list` names the rest. `seeds/<target>` holds a handful of
real inputs to start from; what the fuzzer learns piles up in
`corpus/<target>`, which git ignores.

When it finds a crash, it saves the input under `artifacts/<target>/` and
prints the command that replays it. That crash is a bug. Fix it, and add
the input to a unit test beside the code it broke, one that fails
without your fix.

On a pull request that touches Rust, ClusterFuzzLite builds the same
targets and fuzzes them for five minutes between them
(`.github/workflows/cflite_pr.yml`). Under `--cfg fuzzing`,
`aegisd/build.rs` skips the probes, so that build needs no BPF
toolchain.

## Licences and CI

`deny.toml` says which licences a dependency may carry, and the list is
permissive only. A new crate under anything else fails `cargo deny
check` until someone reads its licence and adds it, to `deny.toml` and
to `packaging/about.toml` alike. `aegis-ebpf` is the one GPL-2.0-only
exception: it runs in the kernel, and no userspace binary links it.

Every pull request runs seven checks, and main won't take a merge
until all of them pass: `fmt`, `clippy`, `test`, `deny`, `ebpf-build`,
`rpm` and `docs`. A change that only touches `docs/` or Markdown skips
the Rust jobs, and a skipped job counts as passing. If the step that
decides breaks, every job runs. Pushing again
cancels the run it replaces, and every job has a timeout, so nothing
runs on after it's useful.

A PR that touches Rust also gets fuzzed (see [Fuzzing](#fuzzing)). That
check isn't required for a merge, but a crash it reports is a bug to fix
before one.

Pushing a `v*.*.*` tag builds the x86_64 and aarch64 RPMs and publishes
a GitHub release with a `SHA256SUMS` file. The notes come from that
version's section of `CHANGELOG.md`, so write it before you tag. With
no section, the release fails before anything builds. The tag has to
match the version in `Cargo.toml` and point at a commit on main. The
RPM takes its version from `Cargo.toml` too, so bumping a release means
`Cargo.toml`, a new `%changelog` entry in the spec, and the CHANGELOG
section.

To try all of that without publishing, run the Release workflow by hand
from the Actions tab (or `gh workflow run release.yml`). It runs every
check and builds both RPMs, and stops short of the release.

## Caches

Two named volumes per architecture keep rebuilds quick:

- `aegis-cargo-<arch>` holds the crate registry
- `aegis-target-<arch>` holds the target directory

The target directory sits in a volume rather than in `./target` because a bind
mount through the macOS VM is slow, and it would mix Linux artifacts with your
host's. If a build gets into a strange state, delete both and start over:

```sh
podman volume rm aegis-cargo-aarch64 aegis-target-aarch64
```

## Minimum Rust version

The workspace pins `rust-version = "1.98"`, because `aya-build` 0.2.1 won't
build on anything older. Raise it when a dependency does.

## Who owns dist/

The container runs as root. With podman, or Docker Desktop on a Mac, that root
maps back to you and `dist/` is yours. Rootful docker on Linux maps nothing, so
`dist/<arch>/` comes out owned by root. Use podman there, or take it back
after a build:

```sh
sudo chown -R "$(id -u):$(id -g)" dist
```
