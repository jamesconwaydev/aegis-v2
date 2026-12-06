# Threat model

Read this before you rely on Aegis v0.4.

## What it's for

Aegis v0.4 detects common post-exploitation behaviour on a Rocky Linux
10 host and records it as incidents:

- running a dropped payload from a temp directory
- running code that only exists in memory (`memfd_create` and exec)
- attaching a debugger to pid 1 or a system service
- scanning the network outward

In audit mode, the default, that's all it does. Nothing it does changes
the host.

In enforce mode it also acts on the incident's process tree. At the
throttle tier it moves the tree into a scope with CPU and memory limits.
At the quarantine tier it holds the tree's processes in the kernel,
moves the tree into its own scope, freezes it and drops its traffic.
[Below](#children-of-a-caught-tree) is exactly which processes get
which. With `network = "honeypot"` (from v0.3.0) the quarantined tree
isn't frozen at once: it keeps running for an observation window with
its network sent to a local honeypot, and is frozen when the window
ends. [Honeypot mode](#honeypot-mode) below covers what that does and
doesn't contain. With `filesystem = "overlay"` (from v0.4.0) the frozen
tree is copied into a box and the copy runs on there, its writes kept
in an image; [the box](#the-box) below covers that. It never
kills anything unless you run `aegisctl incidents kill`. It never acts
on pid 1, on aegisd, or on any ancestor of the tree, so the shell or
service a payload came from is left alone.

The end-to-end tests check that `/etc` is byte-for-byte unchanged
across every scenario, enforce mode included.

## What it trusts

- **The kernel.** Events come from eBPF programs in the kernel. A kernel
  compromise defeats Aegis.
- **The RPM database and pins.** A binary counts as verified if its
  content matches the RPM database or an admin's SHA-256 pin. Someone
  who can rewrite the RPM database as root can make a binary verify.
- **Root's config.** `/etc/aegis-v2` is root-only. Whoever can edit it
  can allowlist anything.

## What it never trusts

- **Process names.** `comm` and `argv[0]` are recorded but never used to
  decide anything. Allowlists take absolute paths, and a path only
  counts when the file the kernel executed is that path on the host and
  verifies.
- **A lookalike in a chroot or container.** A process that runs its own
  `/usr/bin/dnf` inside a chroot doesn't get the host's verdict: aegisd
  checks the executed inode against the host's file.
- **A verified binary that may be running foreign code.** A process
  started with `LD_PRELOAD`, `LD_AUDIT` or `LD_LIBRARY_PATH`, one whose
  environment can't be read, and one a host-side debugger attached to
  get no allowlist credit, however well their binary verifies. These
  checks are best effort; see
  [below](#the-injection-checks-are-best-effort).
- **Text from processes.** Paths and names may contain anything.
  Incidents store exact bytes in base64 beside a lossy UTF-8 copy,
  journald fields use the binary-safe encoding, and the journald
  message and `aegisctl` escape control, line-separator and
  bidirectional characters before they're shown.

## Self-protection

aegisd runs confined: seven capabilities, a read-only filesystem apart
from its own directories, and its own SELinux domain. The control socket
answers root only.

That protects the host from a compromised aegisd. It mostly doesn't
protect aegisd from root, with one exception in both modes and a second
in enforce mode:

- **No debugger gets in**, in either mode. While aegisd runs, the
  kernel refuses any other process, root included, an attach-level
  ptrace access to it:
  `strace -p`, `gdb -p`, reading or writing `/proc/<pid>/mem`, and
  `process_vm_readv` or `process_vm_writev` all fail with `EPERM`.
  Read-level access still works, so `ps`, `/proc/<pid>/status` and
  `/proc/<pid>/maps` do too.
- **A held process can't signal it**, in enforce mode, where processes
  get held. Only held processes are refused; root and systemd aren't.

Root can still stop, restart or kill aegisd, through systemd or a
signal, and that unloads every probe and hold program with it. Root can
also edit the config or remove the package. The guard stops someone
reading or steering a running aegisd from the inside, not someone
turning it off.

## Known limitations

These are known, and some are planned to change. None of them is a
secret.

### A root attacker can stop it

An attacker with root who hasn't been caught yet can stop aegisd,
unload its probes, or edit its config. Aegis isn't a rootkit defence.
Ship its telemetry off the host (OTLP, or journald forwarding) so the
record of what happened before it stopped survives.

### Scripts run through a shell aren't execs

`sh /tmp/x`, or a shebang-less script that `execvp` hands to `/bin/sh`
when the kernel refuses it (`ENOEXEC`), isn't an exec of `/tmp/x`. The
kernel executed the shell, which then read the file. Aegis sees the
shell, not the script, and scores no temp-directory exec. A script with
a `#!` line run directly is caught.

### The injection checks are best effort

Allowlist credit is withheld from a process that shows `LD_PRELOAD`,
`LD_AUDIT` or `LD_LIBRARY_PATH`, or that a debugger attached to. The
kernel reads the environment at every exec, when the new image is in
place but before any of its code has run. A preloaded library can't
scrub its own entry before that read, because it hasn't been loaded
yet. The checks can still be beaten:

- A process can exec onward with a clean environment, and the next
  image starts out trusted.
- Only the first 32 KiB of the environment is read. A longer one counts
  as unreadable, so it fails closed: the process gets no allowlist
  credit.
- Processes already running when aegisd starts never exec in front of
  it, so their environment is read from `/proc/<pid>/environ`, as v0.1
  read every process's. That read sees the process's memory as it is
  now, and a library already loaded could have scrubbed its
  `LD_PRELOAD` entry by then.
- A ptrace attach is only seen when another process attaches to the
  target. `PTRACE_TRACEME`, or a seize set up before the exec, isn't
  seen.

They stop careless injection and inherited environments. An attacker
who knows about them still has the gaps above.

### Environment reads can get stuck

This only touches processes that were running before aegisd started,
the ones whose environment comes from `/proc/<pid>/environ`. That read
can block for good, for example when a process's memory is backed by a
hung FUSE filesystem. aegisd runs at most 16 reads at once. Once 16 are
stuck, every later one is refused, and those processes count as
untrusted until aegisd restarts. That causes false positives, not
missed detections.

### A broken RPM database sticks

If the RPM database is broken when aegisd checks a binary, rpm can
answer "not owned", and aegisd caches that. Allowlisted binaries stay
`unverified`, and lose their allowlist credit, until a reload
(`systemctl reload aegisd`) or a restart empties the cache.

### Some scans aren't detected

The egress scan signal counts connects per process. A scan spread
across many processes, one connection each, never crosses the
threshold in any of them. It also comes from TCP state changes only, so
UDP traffic, UDP scans included, isn't observed.

### btrfs subvolumes and overlayfs stay unverified

Verification compares the device and inode the kernel executed with the
file at the same path on the host. On btrfs subvolumes and overlayfs
the device numbers don't match, so binaries there are always
`unverified`, and allowlists never apply to them. Rocky's default
filesystem, XFS, isn't affected.

### Containers

Every binary is verified against the file at the same path under the
host's root (pid 1's). A process inside a container runs a file from
the container's image, which is a different file, so it's always
`unverified` and allowlists don't apply to it. The container runtimes
themselves (`podman`, `crun`, `runc`) run from the host and verify
normally.

The `ptrace` target pid is looked up in the host's pid namespace. A
tracer inside a container names a pid in its own namespace, so Aegis
may judge the wrong process, or none, as the target.

### Hosts that suspend

aegisd sweeps its process table every 60 seconds, matching each entry's
start time against `/proc`. On a host that suspends and resumes,
processes that were alive across the suspend can fail that match and
lose their accumulated score. Servers rarely suspend.

### Scores just under a threshold

Scores decay continuously, including in the moment between two
signals. Weights that add up exactly to a threshold land just under it.
See [scoring](scoring.md#tuning-notes).

### Lost events

Under a heavy burst, such as thousands of execs a second, the 4 MiB
ring buffer can fill. Events that don't fit are counted, not queued, and
show in `aegisctl status` as `dropped events`. A signal in a dropped
event is missed.

### Signals are held for up to 6 seconds

A signal waiting on its binary's verification or its environment read
is held for up to 6 seconds. Anything still unknown then scores as
`unverified` or untrusted, which errs towards scoring, never towards
forgiving. On a busy host, an allowlisted process that exits before its
environment is read loses its allowlist credit the same way.

### Paths are capped at 256 bytes

Longer paths are truncated in events and incidents. A truncated path is
never verified, and a path too long to render at all scores as a
temp-directory exec.

### Enforce mode acts after the fact

The hold starts when aegisd writes the process into the kernel's hold
map, not at the moment the score crosses the line. Between the two,
the event travels to userspace, is scored, the incident is written to
disk, and the enforcer takes the job: usually a few milliseconds, in
which the tree can still fork, connect and write.

### Children of a caught tree

A tree can fork in that gap, and aegisd chases what it forks in three
ways:

- **Fork events.** For 30 seconds after a throttle or quarantine
  decision, every child a covered process forks gets a job of its own,
  unless its fork jobs fill their half of the enforcer's queue (128
  jobs), when the rest are dropped and counted. Under a quarantine
  it's held and attached to the frozen scope, where it stops. Under a
  throttle it joins the throttle scope.
- **A `/proc` walk.** When aegisd quarantines a tree, it also moves and
  freezes any child it finds in `/proc`, including children whose fork
  it never saw.
- **A second walk** after the freeze, which attaches anything new to
  the frozen scope.

A child is held (writes, connects and forks refused) only once aegisd
sees its fork event. If the event was lost (say, an attacker flooded
the ring buffer), that child is frozen and cut off from the network
like the rest of the tree. It isn't held, though, so for the few
milliseconds before the freeze it can still act. A process that child
forks before the move and then orphans, by exiting so the process is
reparented out of the tree, can stay outside the scope, whether or not
its own fork event arrives. So can anything past the walk's
1,024-process limit. Closing this needs a kernel-side change and is
planned.

A throttle never walks `/proc`, so it relies on fork jobs alone. The 30
seconds start at the decision, not the move. If aegisd's enforcer falls
more than 30 seconds behind, or a throttled tree's fork jobs are
dropped because they filled their half of the queue, the processes it
starts in that time may stay outside its limits. A quarantine isn't
affected: its walk runs when its job does.

### A failed move isn't retried

If aegisd can't move a tree into its quarantine scope, it doesn't try
again. The tree stays held but not frozen, and the incident stays
`would_quarantine` with the error recorded. Later processes that join
the tree are held the same way. A restart doesn't retry the move, and it
lifts the holds, so after one the tree runs free. Kill it yourself, or
release it.

### Writes before the hold reach the disk

Once held, a process can't write through any file descriptor. Whatever
it wrote before that is on disk, and a shared writable memory mapping
it already had isn't a write the hook sees, so data written through one
before the freeze lands too. The box doesn't change that: it copies a
tree that's already frozen, so what it wrote before the hold is on
disk, not in the box.

### A restart lifts the holds

The hold map lives in the kernel only while aegisd's programs are
loaded. Restart aegisd and every hold is gone. The freeze and the
nftables rule stay, because systemd and nftables keep them, so a
quarantined tree is still frozen and cut off. `aegisctl incidents
release` and `kill` read the recorded actions and still work.

A tree observed in honeypot mode isn't frozen, so it's frozen when
aegisd stops: by aegisd itself on `SIGTERM`, while the holds still
apply, and by the unit's `ExecStopPost` (`freeze-quarantine`) after any
stop, crashes included. After a crash that leaves a moment between
aegisd's exit and the freeze in which the tree runs without its hold
or its egress guard. nftables still redirects and drops its traffic,
but it can write files and fork. At its next start aegisd records each of those
observations as ended.

After a reboot there's nothing left to release: the scope, the freeze
and the nftables rule went with the old boot. Release or kill of an
incident from an earlier boot touches nothing on the host and records
it as ended.

### Reloading nftables opens a gap of about ten seconds

Reloading nftables (`systemctl reload nftables`, or any
`nft flush ruleset`) takes aegisd's `inet aegis` table with it, and
every quarantined tree's drop rule too. aegisd checks every 10 seconds
and puts back the table and each missing rule. So for up to 10 seconds
a quarantined tree has no drop rule, and up to 20 if a check found the
enforcer's queue full and was dropped. A check also waits its turn
behind whatever the enforcer is already doing. Through all of it the
tree stays frozen and held, so it can't use the network unless
something thaws it. Each rule put back is recorded on its incident as
an `nft_drop` that says why. This is a poll, not a watch on nftables.

The check also covers a tree that was moved into its quarantine scope
but never frozen, because both freeze attempts failed. Its incident
stays `would_quarantine`, yet it got a drop rule, and it gets that rule
back after a reload for as long as any of its processes are left in
the scope. Its held processes can't connect anyway, but not every
member is held: a child the walk found is moved into the scope
unheld, and only its own fork job holds it later. If that job is lost,
the rule is the one thing stopping it. The rule is also all that's
left if aegisd restarts, since the holds go with it.

In audit mode the check only puts back a rule that enforce mode added.
If a quarantine's own rule failed, enforce mode adds it late on a
check. Audit mode never does, because that would be a new action.

Release and kill no longer trust the handle they recorded, since a
reload lets nftables hand that number to someone else's rule. They look
the rule up by the tree's cgroup in the live table and delete that one
only. Kill looks before it sends SIGKILL, because once the scope
empties nftables shows the rule by a bare cgroup id, not the path.
Release of a scope that's already gone falls back to the recorded
handle, but only when that handle's rule shows such a bare id.

A reload can also land in the middle of one of these jobs, in the few
milliseconds between nft calls. If the check's add fails and the table
turns out to be gone, aegisd recreates it and adds the rule again
rather than reporting a failed enforcement. If a release or kill's
delete fails and the rule is no longer listed, that's recorded as "the
rule was already gone", because the network is back either way. A
failure with the rule still in place is still an error.

### Incident scopes are delegated

Both incident scopes, `aegis-incident-<id>.scope` and
`aegis-incident-<id>-q.scope`, are started with `Delegate=yes`.
systemd only lets a process join a running scope that way, and
newcomers join by that call, `AttachProcessesToUnit`. It changes less
than it sounds:

- The scope's cgroup stays root-owned. A process in it that isn't root
  can't create cgroups, change limits, thaw, or move itself out, any
  more than it could before.
- A process running as root inside a throttled or quarantined tree can
  create sub-cgroups under the scope, or leave it, as root always could;
  that sits under [a root attacker can stop it](#a-root-attacker-can-stop-it).
  Delegation only means systemd leaves those sub-cgroups alone.
- Limits, freezing and kill are hierarchical. CPU and memory limits
  bind the whole subtree, a frozen scope freezes every cgroup below it,
  and a kill reaches every process under it, sub-cgroups included.

### A frozen process looks frozen

Freezing is a cgroup state, and anything that inspects the process can
see it: `systemctl status`, the scope's `cgroup.events`, a process
listing that shows its cgroup. If an attacker has a second foothold
outside the tree, it can tell the first one was caught.

### A released process stays in the quarantine slice

`aegisctl incidents release` lifts the tree's holds, thaws it and
removes its nftables rule, but leaves it in its scope under
`aegis-quarantine.slice`. Its CPU and memory accounting stays there,
and the limits of the unit it came from no longer apply to it.

A throttled tree is the same, in `aegis-throttle.slice`, and releasing
a throttle doesn't move it back either. What that costs you is the
service's hold on its own workers. Say aegisd throttled an httpd
worker. That worker now lives in `aegis-incident-<id>.scope`, not in
`httpd.service`, so `systemctl restart httpd` stops every other worker
and leaves this one running. Stop the incident's scope to end it:

```sh
systemctl list-units 'aegis-incident-*'
systemctl stop aegis-incident-<id>.scope
```

A quarantined tree's scope ends in `-q.scope`.

### Honeypot mode

`network = "honeypot"` trades some containment for evidence: the tree
runs on, inside its scope, for up to `auto_expire_seconds` (an hour by
default). Several layers keep it from reaching anything but the
honeypot, and each one fails closed:

- **The open hold.** A held process may connect and send only on an
  IPv4 or IPv6 socket created inside its scope, in the host's network
  namespace. Unix sockets, netlink, sockets from before the hold and
  sockets in another namespace stay refused. Only IPv4, IPv6 and unix
  sockets can be created at all. Writes to files stay refused.
- **nftables.** Accept and DNAT rules send the scope's TCP and its DNS
  to the honeypot's address; a drop rule takes everything else.
- **The egress guard,** an eBPF program on the scope's cgroup. It drops
  every packet that isn't IPv4 TCP or UDP to `127.77.0.0/16` on the
  honeypot's two ports, so a ruleset flush that takes the DNAT rules
  sends the tree's traffic nowhere, rather than to the real network.
  aegisd puts the rules back within about 10 seconds.
- **The honeypot,** which runs as its own user with no capabilities, in
  a network namespace with only a loopback in it, and in an SELinux
  domain that can't open a network socket of its own.

None of this is a defence against root. A tree running as root is held
like any other, and the hold narrows what it can do a long way, but
[a root attacker can stop it](#a-root-attacker-can-stop-it) still
frames everything here. The gaps:

- Writes are refused, so a tool that writes a file before it calls
  out fails, and you never see the call.
- HTTPS clients that verify certificates see a handshake failure.
  The honeypot's CA is never trusted on the host, and shouldn't be.
- IPv6 is dropped, not answered, and so is UDP to any port but 53,
  and ICMP. DNS answers AAAA questions empty, so most clients fall back
  to IPv4.
- Sockets opened before the hold stay refused, not captured.
- Local services reached over TCP are answered by the honeypot. A
  tree that expects its local database sees a fake.
- It still runs. Until the window ends it can read any file its
  user can, and use CPU and memory up to the `[throttle]` caps, with
  `pids.max` at `max_tasks`.
- Stealth is best effort. The tree can see its cgroup's name, and
  netlink answering `EPERM` tells it something is watching. `getpeername`
  shows the address it meant to reach, because the redirect is undone
  on the way back, but the fake shell and the timing aren't a real
  host's.
- A tree can take the honeypot down for everyone. One that crashes
  it three times in a minute, or keeps it from accepting for two checks
  running, sends every observed tree to drop quarantine. They all stay
  contained; the observations are lost. See
  [when the honeypot is down](honeypot.md#when-the-honeypot-is-down).
- A ruleset flush opens the honeypot to local users for up to about
  10 seconds. A rule normally drops anything sent to `127.77.0.0/16`
  except from an observed scope. Without it, a local process could
  connect to an incident address and have a session filed into that
  incident. That's evidence you can't trust, not a way out.
- A held tree may write to an eventfd. curl's resolver, Go and
  tokio wake a thread that way, and refusing it broke them. An eventfd
  write adds to a counter only processes holding that eventfd can read;
  it never reaches a network device. The kernel's own eventfd users
  (KVM, vhost, VFIO) fire on an eventfd that's already readable when
  it's registered, and any process may create one that way, so the
  write gives the tree nothing it didn't already have.

### The box

`filesystem = "overlay"` lets a caught tree run on, as a copy, inside
a box: its own mount, PID, network, IPC, UTS and cgroup namespaces, a
root filesystem that overlays the host's, and a kernel policy keyed to
its scope. [The box](box.md) describes what it does. This is what it
costs and what it doesn't contain.

None of it is a defence against root.
[A root attacker can stop it](#a-root-attacker-can-stop-it): a kernel
exploit, a bug in criu, or root on the host outside the box defeats
the box, as each defeats the hold.

**criu runs as root, unconfined, on a hostile tree's state.** To copy
a tree, the helper runs criu with every capability, in `aegis_box_t`,
an unconfined SELinux domain, with no seccomp filter and no
`NoNewPrivileges`, since any of those would carry over into the
restored tree for good. criu then reads and rebuilds everything the
tree had: its memory, descriptors, sockets, credentials and labels.
The tree is hostile by then. A bug in criu that the tree can trigger
is root on the host. What stays tight is who can start the helper:
only systemd, as `aegis-box@<id>.service`, and only `aegisd_t` and
root may ask it to. aegisd never runs criu. For the box it gains one
capability, `CAP_KILL`, and SELinux `sigkill` on every domain. Both
are there to kill an original that outlives its cutover, whoever owns
it. Nothing aegisd gained lets it build a box or run criu.
[SELinux](selinux.md#the-box-helper-aegis_box_t) has the policy.

**How it compares with the hold.** For a root tree, the box is
stronger in some ways and weaker in others.

- Stronger: a boxed process can't reach a host process, a host socket
  or a cgroup file at all, and nothing depends on catching each fork,
  since whatever is born in the box's scope is boxed. The PID
  namespace is the first line: a host process isn't there to name, and
  a pidfd for one, passed in, fails with `EINVAL` before the policy is
  asked. The policy is the second line.
- Weaker: a held tree is frozen or, in honeypot mode, can't fork
  unheld or write. A boxed tree runs, forks and writes, so it has far
  more of the kernel to attack.

The policy refuses a boxed process mounts of every kind, `bpf()`,
modules and kexec, keyrings, io_uring credentials and polling threads,
new user namespaces, any socket but IPv4, IPv6 and unix, unix connects
and sends to a socket made outside its box, block devices and every
character device but the box's few, device nodes, ptrace and signals
to anything outside its box, and `CLONE_INTO_CGROUP`. Root in the box
keeps its capabilities on paper, but the policy refuses
`CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_BOOT`,
`CAP_SYS_TIME`, `CAP_SYS_PACCT`, `CAP_SYS_TTY_CONFIG`, `CAP_SYS_NICE`,
`CAP_NET_ADMIN`, `CAP_MKNOD`, `CAP_SYSLOG`, `CAP_AUDIT_CONTROL`,
`CAP_MAC_ADMIN`, `CAP_MAC_OVERRIDE`, `CAP_BPF`, `CAP_PERFMON`,
`CAP_CHECKPOINT_RESTORE` and `CAP_WAKE_ALARM` whenever the process
acts with its own credentials, and `CAP_DAC_READ_SEARCH` in the two
calls that open a file by handle. The overlay acts with its mounter's
credentials when it makes a whiteout or copies a file up, and the
policy lets that through.

What a boxed tree can still do, or what it costs you:

- **It runs.** Until its window ends it can read whatever its user
  could read on the host, root's files included for a root tree, and
  use CPU and memory up to its limits. The box hides only Aegis's own
  config and state, `/etc/aegis-v2`, `/var/lib/aegis-v2` and
  `/var/lib/aegis-honeypot` (the honeypot's CA key and captured
  sessions among them), and masks the `/proc` and `/sys` paths a
  container runtime masks by default. A procfs or sysfs mounted
  anywhere else on the host is left out of the box, so the masks
  can't be walked around through a second copy.
- **A dump can crash the original.** The tree was judged hostile
  already; for a false positive, the cost is what `kill` would have
  cost. While criu dumps the tree, its scope is thawed, because criu
  needs it to be, for the length of the dump (under a second in
  testing). The tasks stay stopped under ptrace and held throughout,
  and run only criu's code.
- **No hard memory limit.** Past its `memory.high` a box is slowed,
  then frozen early; Aegis never OOM-kills it. If the whole host runs
  out of memory, the kernel may still kill a boxed process, and that
  process is lost.
- **After a crash of aegisd, a moment without the policy.** The policy
  lives in the kernel only while aegisd's programs are loaded.
  `freeze-quarantine` freezes every box after any stop, but between
  aegisd's exit and that freeze a box runs without its policy. An
  unprivileged tree is still held by the namespaces and the overlay.
  A root tree in that moment can mount or make a device node, which is
  a way out. An observed tree in honeypot mode has the same moment, so
  this is no worse; [a restart lifts the holds](#a-restart-lifts-the-holds)
  describes it.
- **Core dumps leave the box.** The kernel hands a crashing process's
  core to the host's `core_pattern` helper, systemd-coredump on Rocky,
  which runs on the host and writes the core there. A boxed process
  that crashes, or makes itself crash, gets its memory written to the
  host's coredump store.
- **FIFOs on read-only mounts still open.** A mount the tree had
  read-only stays in the box as it was, and writing to a FIFO doesn't
  need a writable filesystem. If a host process reads a FIFO on such a
  mount, a boxed process can write to it.
- **Live files read stale.** The box overlays your live filesystem. A
  file the host changes while the box runs may read old or
  inconsistent inside it; `rpm` and `dnf` in a box can give wrong
  answers after the host's next transaction. The host is never
  touched by it.
- **Some trees aren't boxed,** and stay frozen as in v0.2:
  containers, sandboxed services, confined SELinux domains and the
  rest of the list in [the box](box.md#what-doesnt). Processes that
  left the tree before the freeze were never in it.
- **A changed file on a filesystem only the tree had** can be read in
  `diff` but not merged, and two views of one host directory become two
  overlays that can disagree. Both need a mount namespace of the tree's
  own, which v0.4.0 doesn't box, so neither happens yet.
- **Connections and outside ends.** Established TCP connections come
  back closed. Pipes, terminals and sockets to processes outside the
  tree are replaced by a silent peer that takes writes and never
  answers.
- **Stealth is best effort, and worse than the hold's.** The
  original's parent sees it killed at cutover. PID 1 in the box isn't
  systemd, the host's other processes vanish from `ps`, `mountinfo`
  shows overlays, and the interface and addresses aren't the host's.
  `/proc/self/cgroup` reads `0::/`, `/proc/1/exe` is a memfd, and
  Aegis's own directories are empty.
  A `SIGCONT` handler fires once, when the box opens. A capability the
  policy refuses fails though `/proc/self/status` lists it. Host
  daemons stop answering on their sockets. The pause while it moves is
  long enough to measure: hundreds of milliseconds for a small tree,
  more for a big one.
- **A boxed service is restarted outside the box.** Killing a service's
  main process at cutover looks to systemd like a crash, so it restarts
  the unit under its `Restart=` policy, on the host. A unit with
  `Restart=no` goes inactive.
- **HTTPS with its own trust.** In honeypot mode the honeypot's CA is
  added to the box's system bundle. Clients with a bundle of their own
  (certifi, pinned certificates) still fail the handshake.
- **Nothing watches the honeypot's box listeners.** If the honeypot is
  down, a box talks to nothing. It stays contained; what it sent isn't
  recorded.
- **Merge trusts the clock.** A host change whose ctime is at or
  before the incident's baseline, because the clock was stepped back,
  isn't seen as a conflict. Hard links in the box merge as separate
  files.
- **Kept images hold secrets.** With `[box] keep_images = true`,
  `box/criu/` keeps everything the tree had in memory. Box images and
  incidents are never deleted for you.

### Devices and sockets a held tree can't use

Both holds, drop mode's and the honeypot's, refuse a held process:

- any socket but IPv4, IPv6 or unix: packet, netlink, vsock, XDP and
  the rest get `EPERM`. Sockets the kernel makes for itself aren't
  checked.
- opening tun/tap (10:200), `/dev/kvm` (10:232), `/dev/vhost-net`
  (10:238) and `/dev/vhost-vsock` (10:241), by device number, whatever
  the node is called.
- opening macvtap, ipvtap and vhost-vdpa devices, and vhost-scsi. The
  kernel numbers those when the driver loads, so aegisd reads them from
  `/proc/devices` and `/proc/misc` at start and again before each
  quarantine. If it can't, the fixed four stay refused and
  `hold device list errors` in `aegisctl status` counts it.

Most of these can put packets on the wire past the socket hooks,
nftables and the guard, and the rest are the same kind of device.
What's left:

- A driver loaded after a tree is held isn't refused to that tree
  until the next quarantine job reads the list again.
- VFIO, uio and RDMA devices aren't covered. Each needs hardware
  bound to it on the host first.
- A vhost-net descriptor opened before the hold, with its backend
  already set, keeps sending: the kernel's vhost worker does the
  sending, and it isn't held. It's the same class as a socket opened
  before the hold, except that this one isn't refused. Setting it up
  takes root's network capabilities.

### OTLP

OTLP endpoints that carry credentials in the URL are rejected; put them
in `[telemetry.otlp.headers]`. Failed exports aren't retried.

### The JSONL file doesn't rotate

Use logrotate with `copytruncate`. See
[telemetry](telemetry.md#json-lines).

## Reporting a bypass

A way to evade detection, forge a verified binary, or tamper with
incidents is a security issue. Report it privately, as
[SECURITY.md](../SECURITY.md) describes, not as a public issue.
