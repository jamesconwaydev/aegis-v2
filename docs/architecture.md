# Architecture

Follow one event from the kernel to an incident on disk. Written for
contributors, and for operators who want to know what's running on
their host.

## Components

| Piece            | What it is                                         |
| ---------------- | -------------------------------------------------- |
| `aegis-ebpf`     | The eBPF programs. GPL-2.0-only.                   |
| `aegis-common`   | The event layout shared by kernel and userspace.   |
| `aegisd`         | The root daemon: loads the probes, scores, records |
| `aegis-proto`    | The control-socket protocol.                       |
| `aegisctl`       | The admin CLI.                                     |
| `aegis-honeypot` | The honeypot for observed trees (from v0.3.0).     |
| `aegis-box`      | The box helper, which runs criu (from v0.4.0).     |
| `aegis-sim`      | Attack simulators for the e2e tests. Never shipped |
| `xtask`          | Build, RPM and e2e automation.                     |

The RPM installs `aegisd`, `aegisctl` and, in `/usr/libexec/aegis-v2`,
`aegis-honeypot` and `aegis-box`. The eBPF object is compiled into
`aegisd`, so there's nothing else to deploy.

## Data flow

```mermaid
flowchart TD
    subgraph kernel
        E1["lsm/bprm_check_security<br/>lsm/bprm_committed_creds"]
        E2["tp_btf/sched_process_fork<br/>tp_btf/sched_process_exec<br/>sched/sched_process_exit"]
        E3["syscalls/sys_enter_ptrace<br/>syscalls/sys_exit_ptrace<br/>syscalls/sys_enter_memfd_create"]
        E4["sock/inet_sock_set_state"]
        RB[("EVENTS ring buffer<br/>4 MiB")]
        E1 & E2 & E3 & E4 --> RB
    end
    RB --> L["aegisd event loop"]
    L --> PT["process table"]
    L --> V["verifier<br/>(4 threads)"]
    V --> L
    L --> EN["/proc environment reads<br/>(up to 16 threads)"]
    EN --> L
    L --> SC["scorer + scan detector"]
    SC --> W["incident writer thread"]
    SC --> TS["telemetry sinks"]
    SC -->|enforce mode| EF["enforcer thread"]
    EF --> SD["systemd · nft · HELD map"]
    W --> D[("/var/lib/aegis-v2/incidents")]
    L <--> IPC["control socket"]
    IPC <--> CTL["aegisctl"]
```

## Kernel side

At startup aegisd attaches nine probes, the fifteen
[hold](#the-hold) programs and the 23 of the
[box policy](#the-box-policy), and fails to start unless all of them
attach. It also loads the honeypot's egress guard, which it attaches
later, one scope at a time. The last five probes are ordinary tracepoints; `aegisctl
status` shows them with a `tracepoint/` prefix.

| Probe               | Hook                              | Emits       |
| ------------------- | --------------------------------- | ----------- |
| `aegis_exec_check`  | `lsm/bprm_check_security`         | nothing     |
| `aegis_exec`        | `lsm/bprm_committed_creds`        | Exec        |
| `aegis_fork`        | `tp_btf/sched_process_fork`       | Fork        |
| `aegis_exec_env`    | `tp_btf/sched_process_exec`       | ExecEnv     |
| `aegis_exit`        | `sched/sched_process_exit`        | Exit        |
| `aegis_ptrace`      | `syscalls/sys_enter_ptrace`       | nothing     |
| `aegis_ptrace_exit` | `syscalls/sys_exit_ptrace`        | Ptrace      |
| `aegis_memfd`       | `syscalls/sys_enter_memfd_create` | MemfdCreate |
| `aegis_connect`     | `sock/inet_sock_set_state`        | Connect     |

Two of them are BPF LSM programs, which is why the BPF LSM has to be
enabled (see [preflight](preflight.md#bpf-lsm)). They only observe:
both return 0, and the kernel's decision is never changed. Only the
hold programs ever refuse anything.

### The hold

Fifteen more BPF LSM programs check one map, `HELD`, keyed by a
process's tgid. Each entry holds its leader's start time and, for an
open hold, the cgroup id of the scope it may use the network from. A
task that isn't in it costs one map lookup and is let through. A held
task is refused:

| Hook                                   | Refused for a held task          |
| -------------------------------------- | -------------------------------- |
| `task_alloc`                           | fork and clone (`-EAGAIN`)       |
| `socket_connect`, `socket_sendmsg`     | connect and send                 |
| `socket_create`                        | any socket but IPv4, IPv6, unix  |
| `sb_mount`, `move_mount`               | mounts                           |
| `bpf`                                  | any `bpf()` call                 |
| `kernel_module_request`                | module loading                   |
| `kernel_read_file`, `kernel_load_data` | module loading                   |
| `ptrace_access_check`                  | ptrace as tracer                 |
| `file_permission`                      | writes through any fd            |
| `file_open`                            | tun, macvtap, kvm, vhost devices |
| `userns_create`                        | new user namespaces              |
| `task_kill`                            | any signal to aegisd             |

`file_open` tells devices apart by number. The fixed ones are compiled
in; macvtap, ipvtap, vhost-vdpa and vhost-scsi get theirs when the
driver loads, so aegisd copies them from `/proc/devices` and
`/proc/misc` into the `HOLD_DEVS` map at start and before each
quarantine. It's the one hold program that runs on every file open on
the host, at the cost of the `HELD` lookup.

An open hold, honeypot mode's, changes four answers. `task_alloc` lets
it fork, but refuses `CLONE_INTO_CGROUP`. `socket_connect` and
`socket_sendmsg` let it use an IPv4 or IPv6 socket in the host's
network namespace whose cgroup is the one in its entry, which is only
true of sockets made inside its scope. `file_permission` lets it write
to a socket (which `socket_sendmsg` then judges) or an eventfd. The
fork tracepoint copies a held parent's entry, open or not, to each new
child before it first runs.

`ptrace_access_check` has a second job that doesn't depend on `HELD`:
it refuses a ptrace attach to aegisd from any other process, root's
included. aegisd writes its own tgid into the `AEGISD` map before
anything attaches.

The exit tracepoint deletes a process's `HELD` entry, so a recycled pid
starts unheld. aegisd refuses to hold tgids 0 to 2, itself, or a key
with no start time.

### The box policy

From v0.4.0, 23 more BPF LSM programs contain a tree copied into a
[box](box.md). They check one map, `BOXED`, keyed by the cgroup id of
each armed `-b` scope, and a task is boxed if its cgroup's ancestor at
that scope's depth is in it. So whatever is born in the box is boxed,
a sub-cgroup changes nothing, and there's no per-process entry for a
fork to race. Each program first reads a count of armed boxes, so with
no box running each costs one array lookup.

| Hook                          | Refused for a boxed task     |
| ----------------------------- | ---------------------------- |
| `capable`                     | a set of capabilities        |
| `sb_mount`, `move_mount`      | mounts of every kind         |
| `sb_umount`, `sb_remount`     | unmounts, remounts           |
| `sb_pivotroot`                | `pivot_root`                 |
| `bpf`                         | any `bpf()` call             |
| `kernel_module_request`       | module loading               |
| `kernel_read_file`            | modules, kexec images        |
| `kernel_load_data`            | modules, kexec images        |
| `key_alloc`, `key_permission` | keyrings                     |
| `uring_override_creds`        | io_uring personalities       |
| `uring_sqpoll`                | io_uring SQPOLL              |
| `userns_create`               | new user namespaces          |
| `socket_create`               | sockets but IPv4, IPv6, unix |
| `unix_stream_connect`         | unix sockets from outside    |
| `unix_may_send`               | unix sockets from outside    |
| `file_open`                   | block, most char devices     |
| `inode_mknod`                 | device nodes, but 0:0        |
| `ptrace_access_check`         | anything outside the box     |
| `task_kill`                   | anything outside the box     |
| `task_alloc`                  | `CLONE_INTO_CGROUP`          |

`capable` refuses only when the task acts with its own credentials.
overlayfs makes whiteouts and opaque markers, and copies files up,
with the mounter's credentials in the writing task's context, and a
rule keyed only by cgroup would break unlink and rename in the box.
The [threat model](threat-model.md#the-box) lists the capabilities.

### Exec

Exec uses two hooks so that the reported path is the file the user ran,
not its interpreter, and only for execs that succeed.

1. `bprm_check_security` runs once per binary-format rewrite. On the
   first one, the file named in the `execve`, the probe resolves its
   real path with `bpf_d_path`, notes its inode and device, and flags it
   if it lives on tmpfs, under `/tmp/`, `/var/tmp/` or `/dev/shm/`, or
   is a memfd.
2. `bprm_committed_creds` runs once the exec can no longer fail. It
   emits the event with the record from step 1, so a failed exec never
   produces an event.

If no record matches (tracing started mid-exec), the commit hook
classifies its own file and sets the `EXEC_FALLBACK` flag. For a script
that's the interpreter.

Paths are carried in a 256-byte field. A longer path is truncated and
flagged `PATH_TRUNCATED`.

### ptrace

The entry tracepoint notes the request and target of every
`PTRACE_ATTACH` or `PTRACE_SEIZE`. The exit tracepoint emits the event
only if the call returned 0, so an attach the kernel refused never
reaches aegisd.

### Connect

`inet_sock_set_state` fires twice per outbound TCP connect: once at
`SYN_SENT` and once for the outcome (established, or the socket error).
The outcome often fires in softirq context, so the probe keeps the first
event's process details and reuses them. Only TCP is observed.

### Kernel struct offsets

The probes read fields such as `task_struct.real_parent`. Rust eBPF has
no CO-RE, so at startup aegisd reads each offset from
`/sys/kernel/btf/vmlinux` and patches it into the object before loading.
A kernel update needs no rebuild.

### Lost events

When the ring buffer is full, the probe counts the event in a per-CPU
`DROPPED` map instead of writing it. `aegisctl status` shows the total
as `dropped events`.

## Userspace

### Process table

aegisd keeps a table of live processes, keyed by thread-group id and
start time, so a recycled pid never inherits an old process's score. A
process first seen mid-life (one that predates aegisd) gets its
executable and SELinux domain from `/proc`, once its start time
confirms the pid hasn't been reused. Every 60 seconds aegisd sweeps out
processes the kernel has reaped but whose exit event was lost.

### Verification

aegisd only verifies executables that an allowlist entry or a pin
names. Every other exec stays `unverified`, with no `rpm` call and no
hashing: a verdict could only ever matter for those paths.

For an allowlisted or pinned exec, on up to four threads, off the event
loop, aegisd:

1. opens the same path under pid 1's root (`/proc/1/root`) without
   following a final symlink and without blocking, and checks it's a
   regular file and the very inode the kernel executed. A FIFO, a
   device or a symlink at that path is `unverified`;
2. if the path is pinned in the config, compares its SHA-256 with the
   pin: `pinned` on a match, `modified` otherwise;
3. otherwise runs `/usr/bin/rpm -qf` for an owner and `rpm -qf --dump`
   for the recorded size, mode and SHA-256, and compares:
   `rpm_owned:<package>` or `modified`;
4. returns `unverified` for anything else.

"Not owned" counts only when rpm exits 1 with its own `is not owned by
any package` line and nothing on stderr. A timeout (2 seconds per call),
a spawn failure, any other exit code or any other message is
indeterminate: `unverified`, and not cached, so the next exec asks
again.

Verdicts are cached per file identity (device, inode, size, mtime and
ctime), so a rewritten file is checked again. The cache is emptied on
reload. At startup and on reload, every allowlisted path is verified
ahead of time so the first exec of it is a cache hit.

### Environment checks

A verified binary can still run someone else's code, through the
dynamic loader or a debugger. So for a process whose executable is
allowlisted or pinned, or whose SELinux type is in
`excluded_selinux_domains`, aegisd waits for its environment before it
trusts it. `LD_PRELOAD`, `LD_AUDIT` or `LD_LIBRARY_PATH` in it marks the
process as tainted, and so does an environment that can't be read.

For every exec, the `sched_process_exec` tracepoint reads the new
image's environment (`mm->env_start` to `env_end`) before any of the
image's code runs, 256 bytes at a time up to 32 KiB, and sends the
verdict as its own event. Only the flags cross to userspace, never the
environment. Past 32 KiB, or on a failed read, it counts as unreadable.

A process that was running before aegisd started has no exec to catch,
so aegisd reads its `/proc/<pid>/environ` instead. Those reads run on
their own threads, at most 16 at once, because a process can make one
block for good. One that finds a different image, or reads empty,
counts as unreadable, as does any read refused because 16 are already
running.

Either way the answer must land within 1 second, and at most 256 can
be awaited at once. Past either limit the process counts as tainted.

A process that a host-side tracer attached to with ptrace is tainted
too. Its children inherit the mark at fork, and its next exec clears
it.

A tainted process gets no allowlist modifier at all; see
[scoring](scoring.md#when-an-allowlist-is-withheld).

### Holding signals

A signal that needs a verdict or an environment still being read
is held for up to 6 seconds, then scored with whatever is known by
then: `unverified` for a missing verdict, tainted for a missing
environment. That's two `rpm` calls at their timeout plus the hash.
Without the hold, `runc` copying itself into a memfd would score before
its verification landed. At most 64 signals are held per process and
8,192 in all; past either cap a signal scores at once, and counts as a
defer queue overflow.

### Scoring and incidents

The scorer turns signals into a per-process score and a tier; see
[scoring](scoring.md). A decision at throttle or above goes two ways,
and a third in enforce mode:

- to the **incident writer**, a separate thread fed by a 256-slot
  queue, which writes the incident to disk with `fsync`. If the queue
  is full the decision is dropped and counted (`incidents dropped` in
  `aegisctl status`), and the next decision records in its place.
- to the **telemetry sinks**, from the event loop. Each sink is best
  effort and never blocks the loop. See [telemetry](telemetry.md).
- in enforce mode, to the **enforcer**, below.

Once an incident is open, a decision only goes either way when it adds
something: the incident's tier rose, a process showed a signal kind for
the first time, or 60 seconds have passed since the incident last
recorded. The rest are counted as `incident repeats not recorded`. See
[incidents](incidents.md#how-an-incident-forms).

### Enforcer

One thread carries out enforce mode, fed by a 256-slot queue the event
loop fills without waiting. A full queue drops the job and counts it
(`enforce jobs dropped`); a dropped throttle or quarantine also goes to
telemetry as `enforcement failed: queue full, nothing was done`. For
each job the enforcer waits up to
5 seconds for the incident to be on disk, and does nothing to a tree
that has no record. It checks the mode again just before acting, so a
reload to audit stops jobs still in flight.

What it acts on is the incident's live members and everything below
them, never pid 1, kthreadd, aegisd, or an ancestor of the tree.

- **Throttle:** systemd `StartTransientUnit` moves the tree into
  `aegis-incident-<id>.scope` under `aegis-throttle.slice`, with the
  `[throttle]` CPU quota and `MemoryHigh`.
- **Quarantine:** write the job's pids into `HELD`, walk
  `/proc/<tgid>/task/*/children` down from them for children aegisd
  never saw fork, move all of it into `aegis-incident-<id>-q.scope`
  under `aegis-quarantine.slice`, freeze it, walk once more and attach
  anything new, then add an nftables rule in the `inet aegis` table that
  drops the scope's traffic by cgroup. Walked children aren't held:
  `/proc` gives start times to the clock tick, and a hold has to match
  the kernel's to the nanosecond.
- **Children forked later:** for 30 seconds after the decision, the
  event loop turns each fork by a covered process into a job of its
  own, which holds the child and attaches it to the frozen scope, or to
  the throttle scope. These jobs may take at most half the queue, so
  they can't crowd out an escalation. A release or kill request stops
  them for that incident.
- **Release:** remove the holds while the tree is still frozen, thaw
  it, then delete its nftables rule, found by the scope's cgroup in
  `nft -a list chain inet aegis out` rather than by the recorded
  handle. Kill looks the rule up before SIGKILL, while the cgroup still
  exists. A throttle's limits are lifted instead.
- **Re-assert:** every 10 seconds the event loop queues a job that
  checks each tree still quarantined in this boot, and still frozen,
  has its rule. So does a tree moved into its -q scope whose freeze
  failed, while any of it is left in the scope. Any missing after a
  ruleset flush is added again, with the table and chain if they went
  too. With nothing quarantined it never runs `nft`. In audit mode it
  only restores a rule enforce mode added; a rule whose first attempt
  failed is added late only in enforce mode.
- **Earlier boot:** release or kill of an incident whose `boot_id`
  isn't this boot's runs nothing and records `expired`.
- **Honeypot mode:** a quarantine is held and moved as above, into a
  scope with the `[throttle]` limits and `pids.max`. Then, instead of
  the freeze: pick an address in `127.77.0.0/16`, attach the `aegis_guard`
  cgroup_skb program to the scope, add the drop rule, add two accept
  rules to `out` and two DNAT rules to a `nat_out` chain (type nat, hook
  output), check the honeypot listens in `/proc/net`, and write the
  scope's cgroup id into each held process's `HELD` entry. Any step that
  fails freezes the tree instead. The 10-second job also checks the
  honeypot is up, ends observations whose window has passed, and files
  finished sessions from the honeypot's spool into their incidents.
  [Honeypot mode](honeypot.md#what-happens-to-a-quarantined-tree) has
  the order and the reasons.

The enforcer calls `busctl`, `systemctl` and `nft` by absolute path,
with separate arguments and no shell, and a 5-second timeout each.
Every step is recorded in the incident's `actions` with its unit name
or nft handle, and every failure goes to telemetry. Release and kill
read those records back, so they work after a daemon restart and in
audit mode. The verdict becomes `throttled` or `quarantined` only when
the step it names worked, and then one record announces it to
telemetry, with a reason starting `enforcement done:`.

### The box helper

aegisd never runs criu, and gains nothing to build a box: its one new
capability, `CAP_KILL`, is for killing an original that outlives its
cutover. With
`filesystem = "overlay"`, a quarantine first does everything a drop
quarantine does, then writes `box/job.json` in the incident directory
and starts `aegis-box@<id>.service` with `systemctl start --no-block`.
The enforcer doesn't wait on it: a watcher thread polls for
`box/result.json`, and stops the unit after 120 seconds.

The helper runs as root in `aegis_box_t`, an unconfined domain, from a
unit with no sandboxing, because whatever it set there would cross into
the restored tree. It checks the tree from `/proc`, builds an XFS image
and the box's mounts, runs `criu dump` on the frozen tree and
`criu restore` inside the box's new namespaces, under a first process
of its own, `aegis-box init`, that stays as the box's PID 1. It checks
each copy against its original and writes the result. aegisd then
arms the policy, kills the original, and sends the box `SIGCONT`.
[The box](box.md#the-files-in-box) has the files' fields, and
[incidents](incidents.md#the-box) the actions each step records.

### Control socket

`aegisctl` talks to aegisd over `/run/aegis-v2/aegisd.sock`, a Unix
socket with mode 0600 in a 0700 directory. aegisd checks each peer's uid
with `SO_PEERCRED` and answers only root. The protocol is one JSON
request per line and one JSON response per line, with requests capped
at 64 KiB, 16 connections at a time, and idle clients dropped after
30 seconds. A lock file beside the socket stops a second aegisd from
starting.

### Reload and shutdown

`SIGHUP` (`systemctl reload aegisd`) re-reads the config. A bad file is
logged and the old config stays. The mode, scoring, thresholds,
allowlists, `[quarantine]` and `[honeypot]` apply at once, and aegisd
rewrites the honeypot's settings file. Telemetry, `[throttle]` and the
incident directory take effect at the next restart. The verdict cache
is emptied, so every allowlisted path is verified again.

On `SIGTERM`, aegisd scores every held signal, gives the enforcer up
to 5 seconds to finish the job it's on and anything still queued,
freezes every tree it was observing, detaches the probes, lets the
incident writer finish its queue, removes the socket, and exits 0.
Detaching the hold programs lifts every hold; a frozen scope and its
nftables rule stay. If the probe event stream ends for any other
reason, aegisd exits non-zero, and systemd restarts it.

Those last-moment scores are recorded but never enforced. An
escalation they cause is written down, and nothing is done to the tree
for it.

### The honeypot

`aegis-honeypot` is a separate binary on a single-threaded tokio
runtime. `aegis-honeypot.socket` binds `0.0.0.0:2580` and `0.0.0.0:2553`
(TCP and UDP) with `BindToDevice=lo` as root and passes the sockets in;
the service runs as `aegis-honeypot` with no capabilities, in a network
namespace of its own, and refuses to start as root or with any
capability. It reads `[honeypot]` from `/run/aegis-honeypot/config.toml`,
which aegisd writes, and refuses a passed socket on a port the file
doesn't name.

For each TCP connection it reads the original destination with
`SO_ORIGINAL_DST` and the incident address with `getsockname`, and
drops anything not on `127.77.0.0/16`. DNS over UDP gets its incident
address from `IP_PKTINFO`, and the reply goes out from that address.
Each session writes `session.json`, `stream.pcap` and payloads under
`/var/lib/aegis-honeypot/spool/<address>/<id>/`, then renames the
directory into `done/`.

aegisd never trusts what it finds there. It opens each file without
following links and checks it's a regular file the honeypot user owns,
reads `session.json` through a 64 KiB cap into a strict schema, checks
each payload's SHA-256 against its name, copies the lot into a hidden
directory in the incident, and renames it into place, so a session is
filed whole or not at all. Then it deletes the spool copy, through a
named-user ACL for root that the package sets on the spool.

## Where to go next

- [Scoring](scoring.md) for the rules the scorer applies.
- [Development](development.md) to build and test it yourself.
