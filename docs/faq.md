# FAQ

## Does Aegis block anything?

Only if you ask it to. It starts in audit mode, which changes nothing
on the host: its verdicts, `would_throttle` and `would_quarantine`, say
what it would have done. Set `mode = "enforce"` and it does it. A
throttled tree runs slowly; a quarantined one is held, frozen and cut
off from the network until you release or kill it. In
[honeypot mode](honeypot.md) it's watched for a while first, talking to
a fake internet, then frozen.

## Why start in audit mode?

So it learns what normal looks like on your hosts before anything acts
on it. A few days of audit mode turns up the tools that need
allowlisting, which means enforce mode doesn't freeze your own backup
job. It's also a working detector on its own: an incident is worth
reading whether or not anything was stopped.

## It quarantined something I need. Now what?

```sh
aegisctl incidents release <id>
```

That lifts the holds, thaws the tree and gives it its network back.
Then allowlist what caught it, so it doesn't happen again. The process
stays in its quarantine scope until it exits; see the
[threat model](threat-model.md#a-released-process-stays-in-the-quarantine-slice).

A boxed tree is different: its original was killed when the copy took
over, so there's nothing on the host to give back. Kill the box, then
merge what it wrote that you want to keep; see
[merging and discarding a box](merge.md).

## How is it different from Falco or Tracee?

Those emit an alert per rule match. Aegis adds signals up per process
and across a process tree, with decay, so a single odd event stays
quiet and a chain of them becomes one incident with all its evidence.
Its allowlists also require the binary to verify against the RPM
database or a pin, never a name. And in enforce mode it acts on what it
finds, where they report it. It has five signals; Falco and Tracee ship
far larger rule sets.

## Which distributions does it support?

Rocky Linux 10, x86_64 and aarch64. Other EL10 rebuilds with a 6.12
kernel, BTF and the BPF LSM should work, but aren't tested. It needs the
BPF LSM, cgroup v2 and kernel 6.12 or newer; `aegisctl preflight` checks
all of these.

## Does it work in containers?

aegisd runs on the host and sees processes inside containers too, since
the probes are in the kernel. Binaries inside containers never verify,
so allowlists don't apply to them. A tree in a container is never
copied into a [box](box.md); it's held and frozen like any other. See
the [threat model](threat-model.md#containers).

## How much does it cost to run?

Overhead hasn't been measured yet, so there are no numbers to quote.
Measuring it is on the roadmap for v1.0.0. aegisd does its own work in
one event loop, with up to four threads verifying binaries, up to 16
reading the environments of processes that predate it, one writing
incidents, one carrying out enforce mode's actions, one sending OTLP
batches when that sink is on, and one per webhook.

## Will an update to a package cause false positives?

It shouldn't. After an update, the new binary is a new file, so aegisd
verifies it again against the updated RPM database. A pinned binary is
different: if you replace it, update the pin, or it verifies as
`modified`.

## Can I watch what a caught process does next?

Yes, from v0.3.0. Set `network = "honeypot"` under `[quarantine]`,
reload aegisd, then start `aegis-honeypot.socket`. A quarantined tree
then keeps running for an hour by default, everything it sends goes to
a local honeypot, and the incident fills up with the names it looked
up, the logins it tried, the commands it ran and what it sent. [Honeypot mode](honeypot.md)
covers it.

## Can I see what a caught process would have written?

Yes, from v0.4.0. Set `filesystem = "overlay"` under `[quarantine]`
and reload aegisd. A quarantined tree is then frozen, copied into a box
with criu, and the copy runs on. It reads your files, and everything it
writes lands in an image in the incident directory.
`aegisctl incidents diff <id>` lists the changes, and you discard them
or merge back the ones you want. [The box](box.md) covers it, including
which trees it can't take.

## Is the box safe to run?

Safer than letting the tree run, and less safe than freezing it. The
copy runs in its own namespaces, over an overlay, under a kernel policy
that refuses it mounts, devices, host processes and host sockets, and
its writes never reach your files. But criu, which makes the copy, runs
as root and unconfined while it reads the caught tree's state, so a
criu bug the tree can trigger is root on your host. And a copy that
runs has more of the kernel to attack than a frozen tree. The
[threat model](threat-model.md#the-box) lists the rest.

## Is the honeypot safe to run?

It's built to fail closed. The tree's traffic is redirected by
nftables, backed by an eBPF guard on its scope that drops anything not
bound for the honeypot, and its hold still refuses file writes, unix
sockets and most devices. The honeypot runs as its own user with no
capabilities and can't open a network socket. A tree that takes the
honeypot down only gets itself and every other observed tree frozen.
The [threat model](threat-model.md#honeypot-mode) lists what's left.

## Where's the web UI?

There isn't one. Use `aegisctl`, journald, or ship OTLP logs to the
tools you already have.

## Can I change the weights?

Yes, under `[scoring.weights]` in the config, and reload. Prefer an
allowlist when you're trying to silence one tool; a weight change
affects every process. See [scoring](scoring.md#baselining-a-host).

## How do I validate a config change before applying it?

```sh
aegisd --check-config
```

It exits 0 if the config and drop-ins are valid, or 78 with the file,
line and column of the problem.

## Does it send anything anywhere?

Only what you configure. journald is always on and local. The JSONL
file, OTLP export and webhooks are off until you turn them on, and
SELinux blocks
network access until you enable `aegisd_can_network_connect`. aegisd
never contacts anything else.

## Why does the package require `criu` and `nftables`?

Enforce mode uses `nftables` to cut a quarantined tree off the network,
and in honeypot mode to redirect it. `criu` copies a quarantined tree
into a box with `filesystem = "overlay"`. With the default, `"refuse"`,
nothing runs it.

## Why is the eBPF code GPL?

The kernel only lets GPL-compatible eBPF programs use many of its
helpers. The eBPF crate is `GPL-2.0-only`; everything in userspace is
`MIT OR Apache-2.0`.
