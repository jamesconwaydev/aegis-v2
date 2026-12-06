# Troubleshooting

Start with these two commands. Most problems show up in one of them.

```sh
aegisctl preflight
journalctl -u aegisd -n 50
```

## aegisd won't start

### `systemctl status aegisd` shows exit status 78

The config is invalid. The journal has the file, line and column:

```sh
journalctl -u aegisd -n 5
aegisd --check-config
```

Fix the file, then `systemctl start aegisd`. The unit doesn't retry on
status 78, because the same file would fail the same way.

The most common cause is `mode = "enforce"` on a host without the BPF
LSM or `nft`. The error says which; fix that, or set the mode back to
`"audit"`.

### It fails while loading the probes

The journal shows something like `loading eBPF object`, `attaching ...`
or a missing program. Run `aegisctl preflight`:

- **`bpf-lsm` FAIL:** the BPF LSM isn't enabled, and the exec probes
  can't attach without it. Apply the `grubby` command the check prints
  and reboot. See [preflight](preflight.md#bpf-lsm).
- **`btf` FAIL:** the kernel has no BTF, so aegisd can't find the struct
  offsets it needs.
- **`kernel` FAIL:** the kernel is older than 6.12.

aegisd attaches all its probes and hold programs or none, and won't run
with a partial set.

### It keeps restarting with `probe event stream ended`

The kernel side stopped delivering events, and aegisd exited non-zero
so systemd would restart it. If it happens again, report it with the
journal around the restart and your kernel version.

### `another aegisd is running`

A second copy is running, often one started by hand for testing while
the service is also up. Stop one of them. The lock is
`/run/aegis-v2/aegisd.lock`, and it's released when its process exits;
don't delete it.

### `/run/aegis-v2 must be owned by uid 0 and not group or world writable`

Something changed the socket directory's ownership or mode. The unit
creates it as root, 0700. Remove the directory and start the service
again, so systemd recreates it.

### `strace` or `gdb` on aegisd fails with `Operation not permitted`

That's on purpose. While aegisd runs, a BPF LSM program refuses every
other process, root included, an attach-level ptrace access to it:
`strace -p`, `gdb -p`, `/proc/<pid>/mem` and `process_vm_readv`. It
applies in audit mode too. To see what aegisd is doing, use
`journalctl -u aegisd`, `aegisctl status`, or run it in the foreground
with `--debug` on a test host. See the
[threat model](threat-model.md#self-protection).

## aegisctl can't reach the daemon

- `aegisd is not running (no socket at /run/aegis-v2/aegisd.sock)`:
  check `systemctl status aegisd`.
- `aegisctl must run as root`: the socket only answers root. Use `sudo`.
- `no reply from aegisd within 30 s`: the daemon is alive but not
  answering. Check the journal, and report it as a bug with the output.

## Nothing shows up in `incidents list`

That's normal on a quiet host: most activity scores below 50, and
below-threshold decisions aren't recorded. To see that probes are
working, check that `events` in `aegisctl status` is climbing.

To see every scoring decision, including the ones that stay below the
threshold, run aegisd with `--debug` for a while. One way:

```sh
systemctl stop aegisd
aegisd --debug     # Ctrl-C when done
systemctl start aegisd
```

Each decision prints a line such as:

<!-- markdownlint-disable MD013 -->
```text
aegisd: debug: tgid 4242 comm x score 25.0 tier Log: exec from a temp directory (/tmp/x)
```
<!-- markdownlint-enable MD013 -->

Also check `incidents list` only shows incidents updated in the last 30
days. `incidents show <id>` finds older ones on disk.

## Too many incidents

Work through them as [scoring](scoring.md#baselining-a-host) describes.
Look at each incident's evidence and member verification:

- **A tool you trust, marked `unverified`:** aegisd only checks binaries
  an allowlist entry or pin names, so this is expected for anything not
  listed yet. Add its path to the list for the signal that fired, and
  pin its SHA-256 too if no RPM package owns it.
- **A tool you trust, marked `modified`:** the file no longer matches
  its package or pin. Find out why before you allowlist anything: `rpm
  -V <package>` shows what changed.
- **Evidence that says `allowlist withheld:`:** see the next section.

### Allowlisted, but it still scores

- The binary must verify. Check the incident's `verification` for that
  process.
- The path must be exact and absolute. Allowlists match the resolved
  path the kernel executed, such as `/usr/bin/python3.12`, not the
  symlink you typed. A symlink at a listed or pinned path never
  verifies.
- Look for `allowlist withheld:` in the evidence reason. It means the
  binary verified but the process wasn't trusted:
  - `LD_PRELOAD, LD_AUDIT or LD_LIBRARY_PATH is set`: the process was
    started with one of those loader variables. On a host that
    sets `LD_LIBRARY_PATH` globally (in `/etc/environment` or a profile
    script, say), every allowlisted tool hits this. Remove the global
    setting, or expect these incidents.
  - `its environment could not be read`: the kernel couldn't read the
    environment at exec, it was longer than 32 KiB, or no answer came
    within 1 second. For a process that was already running when aegisd
    started, the answer is a read of `/proc/<pid>/environ`, often lost
    because the process exited first. If it happens for every one of
    those until a restart, see
    [stuck environment reads](#every-allowlisted-process-loses-its-allowlist).
  - `it was the target of a ptrace attach`: a debugger attached to it,
    or to its parent before the fork. The mark clears at the next exec.
- For `excluded_parent_processes`, only the immediate parent of the
  process doing the exec counts.
- For `scan_binaries`, the scanner must run as root and from a terminal.
- After a reload, check the journal for `configuration reloaded`. A
  failed reload keeps the old config and says why.

### Every allowlisted process loses its allowlist

If every allowlisted process that was running before aegisd started
shows `its environment could not be read` until aegisd restarts,
`/proc` environment reads are stuck. A read of a process
whose memory is backed by something that never answers, such as a hung
FUSE filesystem, can block for good, and after 16 of those every
further read is refused. That gives false positives, not missed
detections. `systemctl restart aegisd` clears it.

### An allowlisted RPM binary stays unverified

If the RPM database was broken or unreadable when aegisd checked a
binary, rpm can answer "not owned", and aegisd caches that. Fix the
database (`rpm --rebuilddb`), then `systemctl reload aegisd`, which
empties the cache.

### Binaries on btrfs or overlayfs never verify

On btrfs subvolumes and overlayfs, the device number the kernel reports
for an executed file doesn't match what `stat` reports, so aegisd can't
confirm it's the same file. Those binaries stay `unverified`, and
allowlists don't apply to them. There's no workaround yet; XFS and
ext4 aren't affected. See the [threat model](threat-model.md).

### A process lost its score after the host resumed from suspend

On a host that suspends, the 60-second process sweep can drop processes
that were alive across the suspend, along with their scores. This is a
known limitation, and servers rarely suspend.

## Counters in `aegisctl status`

These should stay at 0. Each one that grows means something was lost.

- **dropped events:** the 4 MiB ring buffer was full. Expect it only
  in huge bursts of execs or connects.
- **incidents dropped:** the incident writer fell 256 decisions behind.
  Check disk latency on `/var/lib`.
- **incident write errors:** an incident write failed. The journal has
  the error; check disk space.
- **verifications skipped:** 1,024 verifications were already in
  flight. Check that `rpm -qf /usr/bin/bash` returns quickly.
- **defer queue overflows:** a process had 64 signals waiting on
  verification, or 8,192 were waiting in all. Report it, with the
  incident.
- **honeypot down fallbacks:** trees that got drop quarantine because
  the honeypot was down; see
  [the honeypot keeps failing](#the-honeypot-keeps-failing).
- **hold device list errors:** aegisd couldn't read the device numbers
  a held tree may not open, or couldn't load them into the kernel. The
  journal has the error. tun, kvm, vhost-net and vhost-vsock stay
  refused either way.
- **telemetry dropped: journald:** journald was away or its buffer was
  full. Check `systemctl status systemd-journald`.
- **telemetry dropped: otlp ... or webhook ...:** see
  [telemetry](telemetry.md#failure-handling) and
  [webhooks](telemetry.md#retries-and-drops).

`incident repeats not recorded` is different: it counts decisions inside
an open incident that added nothing new, and it grows in normal use.

## Telemetry

### The JSONL file is never created

The journal says `telemetry jsonl <path>: Permission denied` or
`Read-only file system`. The path has to be under `/var/log/aegis-v2`.
Telemetry changes also need `systemctl restart aegisd`, not a reload.

### The JSONL file grows forever

aegisd doesn't rotate it. Set up logrotate with `copytruncate`; see
[telemetry](telemetry.md#json-lines).

### OTLP records never arrive

1. Check the boolean: `getsebool aegisd_can_network_connect` must be
   `on`. Without it the journal shows a connection error and `ausearch
   -m AVC -ts recent` shows the denial.
2. Check the journal for `otlp export failing, dropping records:`,
   followed by the reason.
3. Check the endpoint. aegisd posts to `<endpoint>/v1/logs` with a JSON
   body, so the collector needs its OTLP/HTTP receiver enabled.
4. For `https://`, the collector's certificate must chain to a CA in the
   system trust store.
5. Restart after any telemetry change.

An endpoint with `user:pass@` in it is rejected at load; put credentials
in `[telemetry.otlp.headers]`.

## A quarantined tree got its network back

Check that the table is still there:

```sh
nft list table inet aegis
```

If it isn't, something flushed the ruleset: `systemctl reload
nftables`, a firewall tool, or `nft flush ruleset`. You don't need to
do anything. Within about 10 seconds aegisd puts the table back, with a
drop rule for each tree that's still quarantined, and the trees stay
frozen and held in the meantime. One that was moved but never frozen
gets its rule back as well. Until then only its held processes are
blocked, so a child that aegisd moved but hadn't held yet can reach
the network. `aegisctl incidents show <id>` then lists an `nft_drop`
re-added after the table was removed.

Still no rule after half a minute? Look in the journal
(`journalctl -u aegisd`) for the `nft` error. A quarantined tree
that's no longer frozen gets no rule back: its processes have all
exited, or something thawed it outside `aegisctl`. See the
[threat model](threat-model.md#reloading-nftables-opens-a-gap-of-about-ten-seconds).

## Honeypot mode

### The `honeypot` preflight line fails

The detail says which part is missing:

- `aegis-honeypot.socket is not active` or `nothing listens on 0.0.0.0
  TCP 2580 and UDP 2553`: run `systemctl enable --now
  aegis-honeypot.socket`. If it's enabled but failed, see
  [the honeypot keeps failing](#the-honeypot-keeps-failing).
- `user aegis-honeypot does not exist`, or the group: the package makes
  both. Put them back with
  `systemd-sysusers /usr/lib/sysusers.d/aegis-honeypot.conf`.
- `root has no rwx ACL on /var/lib/aegis-honeypot/spool`: the package
  sets that ACL at install, and without it aegisd can't clear the
  spool. The fix line has the two `setfacl` commands.

It's a `FAIL` with an enforce config and a `WARN` with an audit one.

### Quarantined trees are frozen, not observed

`aegisctl incidents list` says `quarantined` where you expected
`observing`. Usually `incidents show` has a failed `observe` action
whose error says why. One that failed while the tree was being opened
reads `not observed, frozen as with network = "drop": <why>`; one the
10-second check recorded on a tree already observed reads
`<why>; frozen as with network = "drop"`. The reasons:

- `the honeypot is not listening`: the socket isn't up, or its ports
  aren't the ones in `[honeypot]`.
- `the honeypot is not accepting`: connections were queueing on two
  checks running. The service is stuck or out of file descriptors.

aegisd only observes a tree it holds all of, and a process in it that
isn't held ends or prevents the observation:

- A tree being quarantined for the first time that has an unheld child,
  such as one it forked before the quarantine that never scored, gets
  drop quarantine. Its failed `observe` reads
  `not observed, frozen as with network = "drop":` and then
  `a process in the tree could not be held`, and the journal carries
  the same text after `enforcement failed:`.
  The honeypot did nothing wrong here, so `honeypot down fallbacks`
  doesn't count it. The `aegis.enforce.actions` metric does, as
  `result="failed"`, like any other failed action.
- A tree already observed that gains a process aegisd can't hold is
  frozen, with a `honeypot_close` that says
  `a process in the tree could not be held`.

A tree also gets drop quarantine without a failed `observe` when 32
trees are observed already (`max_incidents`); the journal says so. And
a tree observed but later frozen has a `honeypot_close` saying why,
`observation window ended` being the usual one.

### The honeypot keeps failing

```sh
systemctl status aegis-honeypot.socket aegis-honeypot.service
journalctl -u aegis-honeypot -n 20
```

The service gives up after three failed starts in a minute and takes
the socket down with it (`service-start-limit-hit`). Fix the cause, then:

```sh
systemctl reset-failed aegis-honeypot.socket aegis-honeypot.service
systemctl start aegis-honeypot.socket
```

What the journal tends to say:

- `/run/aegis-honeypot/config.toml (aegisd writes it when
  quarantine.network = "honeypot")`: aegisd isn't in honeypot mode, or
  hasn't started. Set the mode and reload.
- `... aegis-honeypot.socket's ports must match [honeypot] in aegisd's
  config`: you moved the ports in one place only. See
  [changing the settings](honeypot.md#changing-the-settings).
- `refusing to run as root` or `with capabilities`: something overrode
  the unit's `User=` or `CapabilityBoundingSet=`. The honeypot won't run
  privileged.

Each time the honeypot is down, every observed tree falls back to drop
quarantine, and `honeypot down fallbacks` in `aegisctl status` goes up
by one per tree.

### Sessions don't show up in the incident

aegisd files sessions every 10 seconds, and a session only once it
closes, so give it a moment. A DNS session closes 5 seconds after the
last query from that port. Then look in both journals:

- `aegis-honeypot: /var/lib/aegis-honeypot/spool is low on space or
  inodes; not recording`: the spool needs 1 GiB and 10,000 inodes free,
  plus room for every open session.
- `aegisd: honeypot spool: N sessions rejected and deleted, first ...`:
  a session failed a check, which the line names. It's counted as
  `rejected` in the `aegis.honeypot.sessions` metric.
- `aegisd: honeypot spool: N sessions for no observed address deleted`:
  nothing was observed on that address, such as a session that came in
  after the observation's grace ran out.
- `aegisd: <id>: 4096 honeypot sessions filed; later ones are deleted`:
  the incident's filing cap.

### A tool fails inside an observed tree

Expected, mostly. An observed tree can't write files, so anything that
writes a temp file, a log or a download before it calls out stops
there. HTTPS clients that check certificates fail the handshake, and
IPv6 goes nowhere. [Honeypot mode](honeypot.md#limits) lists what it
can't do.

## The box

### A tree wasn't boxed

With `filesystem = "overlay"`, `aegisctl incidents list` says
`quarantined` where you expected `boxed`. The tree fell back, and the
incident says why. Look at its actions:

```sh
sudo aegisctl incidents show <id>
```

The first failed one is the reason. A failed `box` means aegisd never
started the helper, and the tree got what v0.3.0 would have given it
for your `network` setting. A failed `box_check`, `box_build`,
`box_dump`, `box_restore` or `box_verify` means the helper tried and
stopped there, and the tree is back where it was before: held, frozen
and cut off. The helper's own log has more, criu's last lines
included:

```sh
sudo journalctl -u aegis-box@<id>
```

What the error tends to say:

- `[box] max_incidents`: that many boxes are running already. Kill
  one you're done with, or raise the setting.
- `don't fit under [box] max_memory_mb`, or `the host has ... MiB
  available`: the tree is too big for a box, or the host too short of
  memory for a second copy right now.
- `a process in the tree could not be held`: aegisd boxes only a tree
  it holds all of.
- `a member runs confined (httpd_t, pid ...)`: a process is in a
  confined SELinux domain. Only `unconfined_t` and
  `unconfined_service_t` trees are boxed.
- `the tree has its own mount namespace, as a sandboxed service does`:
  a service with `PrivateTmp=` or any other mount sandboxing. Not
  boxed in v0.4.0.
- `runs from a memfd`, `has an io_uring`, `is being traced`, `has SysV
  shared memory mapped`, `runs in a container`: classes the box can't
  take; [the box](box.md#what-doesnt) lists them all.
- `has ... as its controlling terminal, in session ..., which is led
  from outside the tree`: a command started from an interactive shell
  without `setsid`. It can't be boxed; one that detached itself can.
- `the tree uses "...", a mount the box leaves out`: a kernel
  filesystem mounted away from its usual place, or a mount under one of
  the paths the box hides.
- `there isn't room for the image, the dump and 1 GiB to spare`: free
  space on `/var/lib/aegis-v2`.
- `criu: No such file or directory`: criu is gone. `dnf install criu`.
- An error naming `aegis-honeypot-netns.service`: honeypot mode needs
  the box's namespace and socket; see
  [turning on the box](installation.md#turning-on-the-box).

Every one of these leaves the tree contained. Release it or kill it as
you would any quarantine, unless the failed stage says
`not resumable`: then criu had its hands on the original, and only
kill works.

### A box froze before its window ended

Its `box_close` says why. `memory bound` means the tree grew to a
quarter past its `memory.high`. That bound is set once, at quarantine,
from the tree's resident size then: half as much again, at least 128 MiB
more, and at most `[box] max_memory_mb`. So raising `max_memory_mb` only
helps a tree whose bound was cut short by it, which `job.json`'s
`memory_high_mb` shows: if it equals `max_memory_mb`, the ceiling capped
it. A small tree that grew a lot after it was caught gets the same bound
whatever the ceiling. `filesystem mode changed` or `audit mode` means a
reload. Nothing in a frozen box was killed; `diff` still works.

### Merge or discard says the image is still mounted

Right after `aegisctl incidents kill`, the helper is still unmounting
the box's image. Give it a second and run the command again. If it
keeps saying so, `systemctl status aegis-box@<id>` shows whether the
teardown failed.

## A tree is still frozen after uninstalling

Removing the package while a tree was quarantined or throttled leaves
its scope, and the `inet aegis` table, in place, and `aegisctl` is gone.
[Installation](installation.md#if-you-already-removed-it) has the
commands to thaw it, end it, and clean up.

## SELinux denials

```sh
ausearch -m AVC -ts recent | grep aegis
```

Any denial from `aegisd_t` is a bug; please report it with that output.
See [SELinux](selinux.md#hunting-a-denial).

## Still stuck

Open an issue with your Rocky and kernel versions, the Aegis version,
the `aegisctl preflight --json` and `aegisctl status --json` output, and
the relevant journal lines.
