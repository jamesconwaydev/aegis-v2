# The box

From v0.4.0.

A quarantine in v0.3 refuses every file write. That's safe, and it
costs you the evidence: a payload that drops its second stage before it
calls home stops at the write, and you never see the file or the call.
The box is for that payload. aegisd freezes the caught tree as it
always has, then a helper copies it with criu into a sandbox of its
own and lets the copy carry on. The copy reads your real files and
writes to a scratch image in its incident directory. When it's over,
`aegisctl incidents diff` shows you everything it wrote, and you
discard it, or merge back the parts you want.

It's off by default, and it only runs in enforce mode.

## Should you turn it on?

Turn it on when you'd rather watch a caught tree finish its work than
stop it where it stands, and when the hosts you'd watch it on can
afford the trade below.

The trade is privilege. To copy a tree, criu runs as root in an
unconfined SELinux domain and parses everything the tree had in memory.
The tree is hostile by then, and a bug in criu that it can trigger is
root on your host. The [threat model](threat-model.md#the-box) has the
rest of what a box does and doesn't contain.

And it doesn't take every tree. A packaged service such as httpd,
nginx or php-fpm runs sandboxed by systemd, with a mount namespace of
its own, and v0.4.0 doesn't box those. Nor anything running in a
confined SELinux domain. What a box takes is a tree running
unconfined: a payload dropped in `/tmp` that detached from the shell
that started it, or a script an unsandboxed service ran.
[What gets boxed](#what-gets-boxed) has the full list.

To turn it on, set the mode and reload:

```toml
[general]
mode = "enforce"

[quarantine]
filesystem = "overlay"
```

```sh
sudo systemctl reload aegisd
sudo aegisctl preflight
```

The `criu` and `box` lines of `preflight` should both say `PASS`. For
the honeypot inside a box, two units come first; see
[installation](installation.md#turning-on-the-box).

## Two settings, four combinations

Where a tree's writes go and what answers its network are separate
settings, `filesystem` and `network` under `[quarantine]`:

| `filesystem` | `network`    | A quarantined tree is...                     |
| ------------ | ------------ | -------------------------------------------- |
| `"refuse"`   | `"drop"`     | frozen and cut off, as in v0.2 (the default) |
| `"refuse"`   | `"honeypot"` | observed: run on, held, its writes refused   |
| `"overlay"`  | `"drop"`     | copied into a box with no network and run on |
| `"overlay"`  | `"honeypot"` | copied into a box that talks to the honeypot |

`"overlay"` with `"drop"` runs the tree, though `"drop"` on its own
means frozen. A frozen tree writes nothing, though,
so a box that froze it would show you nothing; this one lets it run
in a network namespace that holds a loopback and nothing else. It can
write, fork and talk to itself over that loopback. Nothing it sends
leaves the box.

With `"honeypot"`, the box gets a path to the
[honeypot](honeypot.md#in-a-box) and nowhere else, and the honeypot's
CA is added to the box's own CA bundle, so HTTPS clients that check
certificates against the system bundle complete the handshake. One that
brings its own bundle, or pins a certificate, still fails.

## What happens to a caught tree

1. aegisd holds the tree and decides whether to try it for a box:
   room under `[box]`, memory for a second copy. A tree it turns away
   gets what v0.3.0 would have given it.
2. aegisd moves the tree into its `-q` scope, freezes it and drops its
   traffic, exactly as a v0.2 quarantine does. The incident says
   `quarantined`. That's the floor: anything that goes wrong after this
   leaves the tree exactly here. Then aegisd starts
   `aegis-box@<id>.service`.
3. The helper checks the tree, builds the box, and has criu dump the
   frozen tree and restore a copy inside the box, stopped. It checks
   every copy against its original: same PID inside the box, same uid,
   gid and SELinux label, in the box's namespaces and scope.
4. aegisd puts the box's scope in the kernel's box policy, kills the
   original, and only then lets the copy run. The incident says
   `boxed`.
5. After `auto_expire_seconds` (an hour by default) the box is frozen.
   Nothing in it is killed. If every process in it exits before then,
   aegisd sees the empty box at its next 10-second tick, records a
   `box_close` "gone" and tears the box down. The image stays.

The two copies never run at once. The original stays frozen until its copy
is checked and contained, and the copy stays stopped until the original
is dead. Each step is an action on the incident;
[incidents](incidents.md#the-box) lists them, what each failure leaves
behind, and what happens when aegisd restarts mid-way.

From then on, `aegisctl incidents show <id>` has a box section, and
`aegisctl incidents diff <id>` lists what the copy changed, while it
runs and after. Whatever runs in the box belongs to the incident:
it's scored, and lands on the incident's timeline, but it's never
given a scope of its own. The box already contains it.

When you're done:

```sh
sudo aegisctl incidents kill <id>
sudo aegisctl incidents diff <id>
sudo aegisctl incidents discard <id>
```

Or merge the changes you want before the discard;
[merging and discarding a box](merge.md) covers both. The kill returns
once the box is empty, and the helper unmounts the image a moment
later; until it has, merge and discard say the image is still mounted.
Give it a second and run them again.

## What gets boxed

What comes across, inside the box:

- Every process and thread of the tree, with its PID as the tree saw
  it, its credentials and its SELinux label.
- Its open files and shared file mappings. Each now points into the
  box, so a write through a descriptor it opened before the quarantine
  lands in the box, not your file.
- Its pipes and unix sockets between its own processes.
- Its terminal, and pipes and unix sockets to processes outside the
  tree (a shell's pty, a service's journald stream, a pipe cron reads).
  Each becomes a silent peer: writes are taken and thrown away, and
  reads never return. That beats a closed end, which kills most
  programs on their next write. Nothing written there is kept.

Its TCP connections come back closed.

Aegis's own directories don't come across. `/etc/aegis-v2`,
`/var/lib/aegis-v2` and `/var/lib/aegis-honeypot` are empty inside
the box, so a root tree can't read your telemetry tokens, other
incidents or the honeypot's CA key.

### What doesn't

A tree the box can't take stays at the floor of step 2: held, frozen
and cut off, as a v0.2 quarantine is, and you can release or kill it
as one. The failed action says why, naming the process. These aren't
boxed:

- **Containers.** A process with its own PID or user namespace, or a
  root filesystem that isn't the host's.
- **Sandboxed services.** Any tree with a mount namespace of its
  own. That's most packaged services: httpd, nginx and php-fpm all set
  `PrivateTmp=`.
- **Confined trees.** Any process in an SELinux domain other than
  `unconfined_t` or `unconfined_service_t`, such as `httpd_t` or
  `staff_t`. criu restores a process's label before its credentials,
  and a confined domain can't then become its own user again. With
  SELinux disabled, this check is skipped.
- **More than one root, or mixed namespaces.** A tree with more than
  one root, whose processes don't share one set of namespaces, or with
  a network namespace of its own.
- **A traced process.** One under a debugger.
- **A terminal session led from outside the tree.** A command started
  from an interactive shell, or from a script running on a terminal,
  has that terminal as its controlling terminal, and the session's
  leader is the shell, which isn't in the tree. criu restores a
  terminal only through its session's leader, so the check refuses
  such a tree, naming the process, the terminal and the session. A
  payload that detaches itself (`setsid`, a double fork) has no
  controlling terminal and is boxed.
- **A process running from a memfd.** An executable with no file
  behind it.
- **io_uring and SysV shared memory.**
- **A device the box doesn't have.** The box has `null`, `zero`,
  `full`, `random`, `urandom`, `tty`, `ptmx` and its own ptys.
- **A file on a filesystem the box doesn't mount.** cgroupfs, bpffs,
  tracefs, debugfs, securityfs, configfs and efivarfs. Or one on
  procfs, sysfs, devtmpfs, devpts, mqueue or selinuxfs mounted
  anywhere but its usual place, such as a chroot's `/proc` or an rbind
  of `/proc`, or on any mount under one of those three hidden directories: the
  box leaves those out, and the check names the mount. Or a file on a
  writable mount the box can't overlay. It overlays XFS, ext4, btrfs,
  tmpfs and NFSv4 directories; a writable mount of anything else, or a
  single file bound read-write, is left out of the box, which is fine
  unless the tree has something open there. So is a mount that
  disappears between the helper's look at the tree and its building of
  the box, such as `/run/user/<uid>` at a logout: the helper leaves it
  out and says so in its journal, `aegis-box: <mount>: gone since the
  plan, left out`. If the tree still had something on it, the restore
  fails and the tree stays at the floor.
- **Descriptors criu can't move.** Anything but files, pipes, TCP, UDP
  and unix sockets, eventfd, epoll, timerfd, signalfd and inotify. A
  namespace held open as a file, a unix socket the kernel's socket
  table doesn't list, and a datagram or seqpacket unix socket to a
  process outside the tree are refused too.
- **Mappings criu can't move.** A mapping of a kernel object rather
  than a file, or of a file on a mount the tree's namespace doesn't
  show.
- **A PID below 100.** The box keeps those for itself.
- **No room on disk.** The incident filesystem can't hold the dump,
  the image and 1 GiB to spare.

The helper checks all of that from `/proc` before anything is dumped,
so criu never touches a tree it can't take.

aegisd turns a few more away before it starts the helper at all:
`[box] max_incidents` boxes running already, a process in the tree it
couldn't hold, no free honeypot address, or a tree too big. Too big
means its resident memory plus 128 MiB is over `[box] max_memory_mb`,
or the host hasn't that much available, and 256 MiB more, for a second
copy right now. Those trees get what v0.3.0 would have given them for
your `network` setting, observed by the honeypot included.

Processes that left the tree before the freeze aren't in it, and aren't
in the box. That's the gap the
[threat model](threat-model.md#children-of-a-caught-tree) already
describes.

One more thing changes under a boxed service's feet: systemd. A
service's main process killed at cutover is a service that died, so
systemd restarts it under its `Restart=` policy, outside the box. With
`Restart=no` the unit goes inactive.

## Limits

A box gets a size-capped image, a soft memory limit and a task cap,
and no hard memory limit, on purpose.

| What             | Bound                               | Default  |
| ---------------- | ----------------------------------- | -------- |
| bytes written    | the image, `overlay_max_size_mb`    | 512 MiB  |
| memory           | `memory.high`, as below             | 1024 MiB |
| processes        | `pids.max`, `[box] max_tasks`       | 256      |
| CPU              | the `[throttle]` CPU quota          | 25%      |
| how long it runs | `auto_expire_seconds`, then frozen  | 3600 s   |
| boxes at once    | `[box] max_incidents`               | 4        |

The memory row's ceiling is `[box] max_memory_mb`. Past
`max_incidents`, a new quarantine gets v0.3's behaviour.

A full image looks like a full disk to the tree: `ENOSPC`.

The memory bound is `memory.high`, never `memory.max`, because an OOM
kill in the box would lose a process nobody chose to kill. A box gets
the tree's resident size plus half again, at least 128 MiB more and at
most `max_memory_mb`. Past `memory.high` the kernel reclaims from the
box and slows whatever is allocating. That slows a tree but doesn't
stop one, so aegisd reads the box's memory every 10 seconds, and at
`memory.high` plus a quarter it freezes the box, with a `box_close`
that says "memory bound". The copies stay frozen and whole, their
writes intact.

What's left is the host itself running short. Before a migration aegisd
asks for the box's `memory.high` and 256 MiB more to be available,
since the original and the copy are both in memory until cutover. That
makes running out unlikely; it can't make it impossible, and if the
whole host runs out, the kernel's OOM killer may pick a boxed process.

## What a box changes for the tree

Some of what the tree sees is different, and a careful one can tell:

- Its parent saw it killed (the original, at cutover).
- PID 1 is `aegis-box init`, not systemd, and the rest of the host's
  processes are gone from `ps`.
- `/proc/self/cgroup` reads `0::/`, `/proc/1/exe` is a memfd,
  `/etc/aegis-v2`, `/var/lib/aegis-v2` and `/var/lib/aegis-honeypot`
  are empty directories, and a dozen `/proc` and `/sys` paths a
  container runtime masks are masked here too.
- `/proc/self/mountinfo` shows overlays, and the network interface and
  its addresses aren't the host's.
- A process with a `SIGCONT` handler sees one, once, when the box opens.
- A capability the box refuses fails, though `/proc/self/status` says
  it has it.
- Host daemons stop answering on their sockets: D-Bus, systemd and
  journald are out of reach.
- The pause between the freeze and the box opening is long enough to
  measure: a few hundred milliseconds for a small tree on a test VM,
  and more the bigger the tree.

And some of what it reads can be stale. The box overlays your live
filesystem: a file the host changes while the box runs may read old or
inconsistent inside it. The rpm database is the usual case. Its
journal files are copied into the box on the first query, so after the
host's next dnf transaction, `rpm` and `dnf` inside the box can give
wrong answers, such as a package that isn't installed. Your host's
database isn't touched.

## The files in `box/`

Each incident that was tried for a box has a `box/` directory beside
its `incident.json`, root-only:

| File          | By         | What it is                                  |
| ------------- | ---------- | ------------------------------------------- |
| `job.json`    | aegisd     | the migration aegisd asked for              |
| `result.json` | the helper | how it went                                 |
| `mounts.json` | the helper | each overlay and the host path it maps to   |
| `seeded.json` | the helper | in honeypot mode, what the helper seeded    |
| `upper.img`   | the helper | the image the tree's writes land in         |
| `upper/`      | the helper | where that image is mounted while it runs   |
| `criu/`       | criu       | the dump; deleted after cutover by default  |
| `merge.log`   | aegisctl   | every merge operation and skip              |

`criu/` holds everything the tree had in memory, secrets included.
aegisd deletes it once the original is gone, unless
`[box] keep_images = true`.

Each side reads the other's JSON as hostile: a regular file owned by
root, 64 KiB at most, never through a link, and every field checked.
Every key is always present, `null` where it has no value.

### `job.json`

```json
{
  "op": "migrate",
  "incident": "AEG-20261205-232007-f7d5d7d051804bf3",
  "root": { "tgid": 372141, "start_time_ns": 26830421116540 },
  "procs": [{ "tgid": 372141, "start_time_ns": 26830421116540 }],
  "scope": "aegis-incident-AEG-20261205-232007-f7d5d7d051804bf3-q.scope",
  "network": "honeypot",
  "addr": "127.77.0.1",
  "tcp_port": 2580,
  "dns_port": 2553,
  "overlay_mb": 512,
  "memory_high_mb": 132,
  "max_tasks": 256,
  "keep_images": false,
  "baseline_unix_ns": 1796512807343481363
}
```

- `op`: `migrate`. A kill rewrites it as `teardown`, which asks the
  helper to take down what it built.
- `incident`: the incident id.
- `root`: the tree's root process, as `tgid` and `start_time_ns`.
- `procs`: every process in the `-q` scope, the root included.
- `scope`: the `-q` scope's unit name.
- `network`: `drop` or `honeypot`.
- `addr`: the incident's honeypot address, or `null`.
- `tcp_port`, `dns_port`: the honeypot's ports, 0 with `drop`.
- `overlay_mb`: the image's size, `overlay_max_size_mb`.
- `memory_high_mb`: the box's `memory.high`.
- `max_tasks`: the box's `pids.max`.
- `keep_images`: whether to keep `criu/` after cutover.
- `baseline_unix_ns`: the wall clock just before the freeze. Merge
  counts a host file changed after it as a conflict.

`start_time_ns` is the kernel's start time for the process, in
`CLOCK_MONOTONIC` nanoseconds. The helper checks each process against
it before it touches anything, so a recycled pid is never dumped.

### `result.json`

<!-- markdownlint-disable MD013 -->
```json
{
  "ok": true,
  "stage": null,
  "error": null,
  "init_pid": 372196,
  "init_start_time_ns": 26830700000000,
  "cgroup_id": 480089,
  "root_exe_sha256": "68aadc553d605e5a749367ce1abcbde55a9c193be8ef652d860066a5a833bedf",
  "ms": { "build": 74, "check": 14, "dump": 240, "restore": 57, "verify": 0 },
  "resumable": true
}
```
<!-- markdownlint-enable MD013 -->

- `ok`: whether the copy is built, restored and checked.
- `stage`: where a failure happened: `check`, `build`, `dump`,
  `restore`, `verify`, `teardown` or `timeout`. `null` on success.
- `error`: why, on one line of at most 512 bytes. `null` on success.
- `init_pid`, `init_start_time_ns`: the box's first process, as the
  host sees it. 0 on a failure.
- `cgroup_id`: the `-b` scope's cgroup id, its key in the box policy.
  0 on a failure.
- `root_exe_sha256`: the root's executable, hashed before the dump.
- `ms`: milliseconds spent in each stage.
- `resumable`: whether the original may ever run again.

`resumable` is `false` once criu has had its hands on the original and
might have left code in it. Then aegisd won't release it, only kill
it. `root_exe_sha256` is what `merge --allow` pins.

### `mounts.json`

<!-- markdownlint-disable MD013 -->
```json
{
  "uppers": [
    { "n": 0, "mount_point": "/", "dev": "252:3", "fs_root": "/", "host_path": "/" },
    { "n": 1, "mount_point": "/dev/shm", "dev": "0:27", "fs_root": "/", "host_path": "/dev/shm" },
    { "n": 2, "mount_point": "/run", "dev": "0:29", "fs_root": "/", "host_path": "/run" },
    { "n": 3, "mount_point": "/boot", "dev": "252:2", "fs_root": "/", "host_path": "/boot" }
  ]
}
```
<!-- markdownlint-enable MD013 -->

One entry per overlay, under `uppers`: `n` numbers its layer in the
image (`u/<n>`), `mount_point` is where the tree saw it, `dev` the
backing device as `major:minor`, `fs_root` the directory within that
filesystem, and `host_path` the host path that names the same
directory, or `null` if none does. `diff` and `merge` map every change
through it.

### `seeded.json`

```json
{
  "paths": [
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/directory-hash/bb9f4c75.0"
  ]
}
```

Honeypot mode only: the paths the helper wrote into the box itself,
under `paths`, which are where it added the honeypot's CA. `diff`
leaves them out and `merge` never merges them. With `drop` there's no
`seeded.json`.

## When a box doesn't happen

Start with the incident:

```sh
sudo aegisctl incidents show <id>
```

The first failed action is the reason: a failed `box` if aegisd didn't
try, or a failed `box_check`, `box_build`, `box_dump`, `box_restore` or
`box_verify` if the helper did. Its `error` is the same text as
`result.json`'s. The helper's own log has the detail, criu's included:

```sh
sudo journalctl -u aegis-box@<id>
```

[Troubleshooting](troubleshooting.md#a-tree-wasnt-boxed) goes through
the common ones.
