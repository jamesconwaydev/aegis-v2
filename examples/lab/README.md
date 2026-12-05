# Lab: one incident, start to finish

`run.sh` stages a small attack chain on a test VM and shows how Aegis
turns it into one incident. Nothing in it is malware. The "payload" is a
copy of the host's own bash and strace, run from a temp directory, and
nothing leaves the host.

![The lab running on a Rocky Linux 10 test VM with the box on](../../assets/lab.gif)

## Run it

You need a VM you don't mind poking, not a production host. It should
run Rocky Linux 10 with Aegis installed and running in audit mode (see
[installation](../../docs/installation.md)), plus strace:

```console
# dnf install strace
# examples/lab/run.sh
```

It takes about 15 seconds. `PACE=0` drops the pauses between steps. The
script reads like a shell script because it is one, so read it first.
To watch enforce mode do it for real, see
[in enforce mode](#in-enforce-mode); to watch the caught tree call
home, [in honeypot mode](#in-honeypot-mode); and to watch it write
where the host never sees it, [in a box](#in-a-box). The GIF above is that last
one.

## What it does

1. Starts `sleep 300` as a throwaway service,
   `aegis-lab-target-<random>.service`. That puts it in `system.slice`,
   which is what makes Aegis treat it as a system daemon.
2. Copies `/usr/bin/bash` and `/usr/bin/strace` into a fresh
   `/tmp/aegis-lab.XXXXXX` directory.
3. Runs the bash copy. Exec from a temp directory: **25**.
4. That bash connects to 30 closed ports on `127.0.0.1`, in-process,
   without forking. Ten refused connects inside two seconds is an egress
   scan: **+40**, so the process is at 65, past the throttle line of 50.
   Aegis opens a `would_throttle` incident with the bash copy as root.
5. The bash copy starts the strace copy as a child (another exec from
   `/tmp`), which attaches to the sleep. Two seconds later the bash copy
   stops it, and it detaches. A ptrace attach to a system daemon:
   **+45**. The child is in the same
   incident, which is scored per signal kind across its members:
   25 + 40 + 45 = **110**, past the quarantine line of 80. The verdict
   becomes `would_quarantine`.
6. Prints `aegisctl incidents list`, `timeline` and `show` for the new
   incident, and the evidence directory.

On exit, including Ctrl-C, it stops the service and deletes the temp
directory. The incident stays in `/var/lib/aegis-v2/incidents/`.

In audit mode nothing is throttled or quarantined. The verdicts say what
enforce mode would do.

## In enforce mode

Put aegisd in enforce mode first (`mode = "enforce"` in
`/etc/aegis-v2/config.toml`, then `systemctl reload aegisd`), and tell
the script:

```console
# MODE=enforce examples/lab/run.sh
```

It refuses to run if aegisd's mode doesn't match `MODE`, so you can't
freeze something by accident. This time the scan at 65 throttles the
bash copy, and the attach at 110 quarantines the tree: the copies of
bash and strace are held, moved into `aegis-incident-<id>-q.scope`,
frozen, and cut off by an nftables rule. The incident's verdict reads
`quarantined`. The script prints the scope's `FreezerState`, the
processes in it, and the `inet aegis` table, then the incident as
before.

The bash copy never prints its last line, because it's frozen before
it gets there. On exit the script runs `aegisctl incidents kill` on the
incident, so nothing is left frozen. Put the mode back to `"audit"`
when you're done.

## In honeypot mode

Here the quarantine doesn't freeze the tree. It keeps running, held,
and everything it sends goes to the honeypot. You need enforce mode,
`network = "honeypot"` under `[quarantine]` with aegisd reloaded, and
then the honeypot's socket (see
[honeypot mode](../../docs/honeypot.md#turning-it-on)):

```console
# systemctl reload aegisd
# systemctl enable --now aegis-honeypot.socket
# MODE=enforce NETWORK=honeypot examples/lab/run.sh
```

The script refuses if aegisd's network mode doesn't match `NETWORK`, or
the socket isn't running. The scan and the attach go as before, and at
110 the tree is quarantined, but its `FreezerState` reads `running`.
Once the strace copy is done, the bash copy calls home, all from
inside itself, no new process:

- it looks up `c2.example`, and the honeypot answers `198.18.0.1`;
- it opens a connection there on port 80 and sends
  `GET /stage2.sh`, which gets a 200;
- it sends `hello` to port 4444 on `203.0.113.7`.

None of that leaves the host. `c2.example` and `203.0.113.7` are
reserved for documentation, and the tree's traffic goes to the
honeypot on loopback anyway. The script waits for aegisd to file the
three sessions (it looks every 10 seconds), then shows the incident as
before, now with its `STATE` at `observing`, a `honeypot` row per
session in the timeline, and a `honeypot` section at the end of `show`:
the DNS question and its answer, the HTTP request with its headers,
and the raw connection. It finishes by writing the incident's merged
pcap with `aegisctl incidents pcap`.

The bash copy then waits, still observed, until the script kills the
incident on exit. Those network steps only run in honeypot mode, and
each checks first that the bash copy is in its quarantine scope. In
audit mode the payload ends after the attach, and in drop mode it's
frozen before it gets there.

## In a box

This time the quarantine copies the tree into a box and lets the copy
run, and what it writes never reaches the host. You need enforce mode
with `filesystem = "overlay"` under `[quarantine]`, `network` left at
`"drop"`, and aegisd reloaded (see [the box](../../docs/box.md)):

```console
# systemctl reload aegisd
# MODE=enforce FILESYSTEM=overlay examples/lab/run.sh
```

The script refuses if aegisd's filesystem mode doesn't match
`FILESYSTEM`. The scan and the attach go as before, and at 110 the
tree is held, frozen and cut off. Then the helper copies it with criu
into `aegis-incident-<id>-b.scope`, aegisd kills the original, and the
copy runs on: `STATE` says `boxed`, and the box's `FreezerState` reads
`running`. The script shows the box's processes, the box's first
process among them.

Once the bash copy finds itself in the box, it writes two files, from
inside itself, no new process:

- `stage2.sh`, a second stage, in the script's temp directory;
- `/etc/profile.d/aegis-lab.sh`, a login hook that would run it.

The script prints `aegisctl incidents diff`, which lists both as
`added`, then looks for them on the host and finds neither. The
incident follows as before, with a box section at the end of `show`.
Then it does what you would: kills the box, runs
`aegisctl incidents merge --dry-run`, which prints the two writes a
merge would make and makes none, and deletes the box with
`aegisctl incidents discard`.

In this mode the payload starts in a session of its own, as a payload
that detaches from its terminal does. A tree whose terminal session is
led by a shell outside it, such as this script, can't be restored in a
box; [the box](../../docs/box.md#what-doesnt) says why.

## A captured run

[`incident.json`](incident.json) and [`timeline.jsonl`](timeline.jsonl)
came from one run on a Rocky Linux 10.2 test VM with Aegis v0.1.1, and
are unedited.

The timeline has three lines, one per decision that changed something:
the scan that opened the incident at 65, the child's exec from `/tmp`
that joined it, and the ptrace attach that took it to 110. The bash
copy's own exec, at 25, sits below the throttle line, so it's in the
evidence but never got a timeline line of its own.
