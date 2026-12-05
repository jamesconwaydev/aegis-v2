# SELinux

The `aegis-v2-selinux` package confines aegisd to its own SELinux
domain, `aegisd_t`, so that even a compromised daemon can only reach
what it needs. From v0.3.0 it also confines the honeypot, in
`aegis_honeypot_t`. From v0.4.0 the box helper has a domain of its own,
`aegis_box_t`, which is [unconfined on purpose](#the-box-helper-aegis_box_t).
The policy is written to run with SELinux enforcing, and the release is
tested that way with no denials.

## What the package does

On install it loads the `aegis` policy module, and a small
`aegis_honeypot_ports` module that labels the honeypot's ports, and
relabels the paths in its file contexts. On removal it unloads both. A running aegisd
picks up the new domain at its next start; the package restarts it for
you if it's running.

Check it:

```sh
semodule -l | grep aegis              # aegis, aegis_honeypot_ports
ps -eZ | grep aegisd                  # ...:aegisd_t:...
getsebool aegisd_can_network_connect  # off
```

## Types

| Type              | Labels                                  |
| ----------------- | --------------------------------------- |
| `aegisd_t`        | the running daemon                      |
| `aegisd_exec_t`   | `/usr/sbin/aegisd`                      |
| `aegis_etc_t`     | `/etc/aegis-v2` and everything under it |
| `aegis_var_lib_t` | `/var/lib/aegis-v2` (incidents)         |
| `aegis_var_run_t` | `/run/aegis-v2` (socket and lock file)  |
| `aegis_log_t`     | `/var/log/aegis-v2` (the JSONL file)    |

And for the honeypot:

| Type                       | Labels                                      |
| -------------------------- | ------------------------------------------- |
| `aegis_honeypot_t`         | the running honeypot                        |
| `aegis_honeypot_exec_t`    | `/usr/libexec/aegis-v2/aegis-honeypot`      |
| `aegis_honeypot_var_lib_t` | `/var/lib/aegis-honeypot` (CA and SSH keys) |
| `aegis_honeypot_spool_t`   | `/var/lib/aegis-honeypot/spool`             |
| `aegis_honeypot_var_run_t` | `/run/aegis-honeypot` (its settings)        |
| `aegis_honeypot_port_t`    | TCP 2580 and 2553, UDP 2553                 |

And for the box helper:

| Type                    | Labels                                         |
| ----------------------- | ---------------------------------------------- |
| `aegis_box_t`           | the helper, criu under it, and each box's init |
| `aegis_box_exec_t`      | `/usr/libexec/aegis-v2/aegis-box`              |
| `aegis_box_unit_file_t` | `/usr/lib/systemd/system/aegis-box@.service`   |

Rocky 10 labels `/usr/sbin` as if it were `/usr/bin`, so the module also
labels `/usr/bin/aegisd`.

## What `aegisd_t` may do

- **Load and run the probes:** BPF maps and programs, perf events for
  the tracepoints, and the capabilities `bpf`, `perfmon` and `sys_admin`.
- **Read the kernel's BTF** from sysfs and tracepoint ids from tracefs.
- **Inspect every process:** `/proc/<pid>/stat`, `exe`, `cgroup`,
  `attr/current` and `root`, with `sys_ptrace` to read other users'
  entries.
- **Read and hash executables:** any non-security file, with
  `dac_read_search` to open files whatever their mode. Shadow files,
  keys and other security types stay out of reach.
- **Query the RPM database:** run `rpm` inside `aegisd_t` and read the
  database, read-only.
- **Read its config**, and manage its incidents, socket, lock file and
  log directory.
- **Log to journald** and notify systemd.
- **Act on an incident, in enforce mode:** run `busctl` and `systemctl`
  inside `aegisd_t` to ask systemd for a transient scope, then to
  freeze, thaw or kill it. systemd checks those calls as `start`,
  `stop` and `status` on `init_t`, or, once a `systemctl daemon-reload`
  has written the scope a unit file, on that file's label,
  `systemd_unit_file_t`. `nft` runs in its own domain,
  `iptables_t`, to add and remove the egress block.
- **Kill an original that outlives its box's cutover,** with
  `filesystem = "overlay"`: `sigkill`, and nothing else, on any domain,
  with the `kill` capability for another user's process. aegisd sends
  it through a pidfd, only after checking that the process is still the
  one it dumped.
- **Start, stop and ask about the box helper,** with
  `filesystem = "overlay"`: `start`, `stop` and `status` on
  `aegis_box_unit_file_t`, and `getattr` on that file, which is how the
  config check sees the unit is installed. The `sigkill` above reaches
  the helper, criu and each box's init too, since it covers every
  domain. aegisd can't enter `aegis_box_t` or run criu. It writes each
  box's `box/job.json`, reads the helper's `box/result.json` and
  `criu.pid`, and deletes the criu images after a cutover. The box's
  image, `box/upper.img`, sits in its own state directory, so the
  policy would let it read that too; it never opens it.
- **Honeypot mode:** read `/proc/net/tcp` and `/proc/net/udp` to see
  whether the honeypot listens, write its settings into
  `/run/aegis-honeypot`, and read, list and delete in its spool. It
  can't write a file there.

It can't open network sockets, apart from Unix ones, unless you turn on
the boolean below.

## What `aegis_honeypot_t` may do

Very little, on purpose. systemd binds the honeypot's sockets and hands
them over, so the honeypot itself:

- **serves the sockets it was given:** accept, read and write on TCP
  and UDP sockets on `aegis_honeypot_port_t`. The bind check runs
  against its domain, because systemd creates the sockets in its label.
- **can't create, bind, listen on or connect a network socket** of its
  own. Whatever a quarantined tree talks it into, it reaches nothing.
- **keeps its state:** the CA and SSH host key in
  `/var/lib/aegis-honeypot`, and its sessions in the spool;
- **reads** its settings in `/run/aegis-honeypot`, and the kernel's
  hostname, release and version for the fake shell;
- **logs** to journald.

The unit adds its own walls: no capabilities, its own user, a private
network namespace with only a loopback in it, and `IPAddressDeny=any`.

## What `aegisd_t` gained in v0.4.0

Against v0.3.0's policy, these and no others:

- `start`, `stop` and `status` on the helper's unit, and `getattr` on
  its unit file;
- `sigkill` on every domain, and the `kill` capability, for an original
  that outlives its cutover;
- `start`, `stop` and `status` on `systemd_unit_file_t`, the fix for a
  scope systemd checks against its unit file after a `daemon-reload`.

The design asked for `start` and `status` alone. The helper has to be
stopped at its time limit and before a teardown, and the original's
kill has to land in whatever domain it runs, so the first two grew to
this. `cargo xtask rpm` compares `sesearch -A -s aegisd_t` on the built
policy with v0.3.0's and fails the build on any rule outside this list.

## The box helper: `aegis_box_t`

`aegis-box`, run as `aegis-box@<incident>.service`, moves a quarantined
tree into a box with criu. It runs in `aegis_box_t`, and that domain is
unconfined. So does each box's init, the box's PID 1, which the helper
forks: it stays in `aegis_box_t`, unconfined, for as long as the box
lives. The restored processes under it go back to their own contexts.

v0.4 boxes only trees that run unconfined: every member in
`unconfined_t` or `unconfined_service_t`. criu's restorer sets each
task's SELinux label before its credentials, and a confined domain,
such as `staff_t`, has no right to `setuid` back to its own user, so
its restore would fail. The helper refuses such a tree at its first
check, before anything is dumped, naming the domain and the process,
and the tree stays quarantined as v0.3 would leave it. So does a tree
whose context can't be read. The check holds in permissive mode too, so
`setenforce` doesn't change what's boxed; only with SELinux disabled
(no selinuxfs mounted), when there are no labels to restore, is it
skipped. The policy grants nothing extra for this: criu never touches a
confined tree.

That's deliberate. criu has to ptrace a tree in any domain, open its
files read-write, mount, and recreate a root process's credentials,
then set each restored process back to its own SELinux context. Write
that out as rules and you get unconfined minus very little, and the
first unusual tree breaks it. The unit file has no sandboxing either,
for the same reason in a different place: anything set there crosses
`fork` into the restored tree and binds it for good.

So the confinement is in who can start it:

- **systemd enters it.** This module adds one transition into
  `aegis_box_t`, from `init_t`, on `aegis_box_exec_t`. The base policy
  also lets `unconfined_t` enter any domain, and the helper's own
  domain may transition to itself. On Rocky's targeted policy every
  default login runs in `unconfined_t`, root or not, so any such user
  can run the helper binary in `aegis_box_t` with `runcon`. That gives
  them nothing their own unconfined domain didn't already have, and
  file permissions are unchanged, but from there they could switch to
  any other domain. So aegisd never treats `aegis_box_t` as an
  exclusion: like `unconfined_t`, it's ignored in
  `excluded_selinux_domains`, and listing it prints a warning. A
  confined process that runs the binary doesn't get the domain. The RPM
  build fails if any other domain may enter it.
- **aegisd and root ask for it.** The unit file has its own type, and
  this module lets `aegisd_t` start it, nothing else. The base policy
  already lets some domains start any unit. On Rocky 10, `sesearch -A
  -t aegis_box_unit_file_t -c service -p start` lists, besides
  `aegisd_t`: `init_t`; the unconfined domains, through
  `files_unconfined_type` (root at a shell can run `systemctl start
  aegis-box@<id>.service`, as with any unit); `logrotate_t`;
  `pegasus_openlmi_admin_t`; the D-Bus daemons `system_dbusd_t`,
  `sysadm_dbusd_t`, `staff_dbusd_t`, `user_dbusd_t` and
  `xguest_dbusd_t`; and the login domains `staff_t` and `user_t`, whose
  requests systemd still sends to polkit, which wants root. No other
  domain has the permission: a start from `httpd_t` or
  `NetworkManager_t` is denied.
- **An override changes the label.** A full copy of the unit at
  `/etc/systemd/system/aegis-box@.service` is labelled
  `systemd_unit_file_t`, so any domain allowed to start ordinary units
  can start it. Use a drop-in directory instead if you must change it.
- **It only does what its job file says,** and checks that first: the
  incident id comes from its instance name, and every process it's told
  to dump must still be the same process, in that incident's scope,
  frozen.

The cost, stated plainly: a hostile tree's state is read by criu as
root in an unconfined domain, so a criu bug the tree can trigger is root
on the host. `filesystem = "refuse"`, the default, never starts the
helper.

The helper needs the `deny_ptrace` boolean off, as it is by default.
With it on, criu can't attach and every migration fails at its dump,
leaving the tree quarantined as v0.3 would.

## The one boolean

`aegisd_can_network_connect`, off by default, lets aegisd make outbound
TCP connections to any port and resolve names over DNS. It also allows
reading the system's certificates. The OTLP sink needs it:

```sh
setsebool -P aegisd_can_network_connect 1
```

Leave it off if you don't use OTLP.

## Talking to aegisd from another domain

The module exports one interface, `aegis_stream_connect(domain)`, for a
policy that wants to let another confined domain use the control socket.
Root's usual `unconfined_t` shell needs nothing extra.

## Moving the honeypot's ports

The policy labels TCP 2580 and 2553 and UDP 2553 only. If you move the
ports in `[honeypot]`, label the new ones, or the socket unit can't
bind them:

```sh
semanage port -a -t aegis_honeypot_port_t -p tcp <tcp_port>
semanage port -a -t aegis_honeypot_port_t -p tcp <dns_port>
semanage port -a -t aegis_honeypot_port_t -p udp <dns_port>
```

[Honeypot mode](honeypot.md#changing-the-settings) has the rest of the
move.

## Hunting a denial

```sh
ausearch -m AVC -ts recent | grep aegis
```

Run over ssh or from a script, `ausearch` reads its standard input
instead of the audit log and finds nothing. Add `--input-logs` there.

Some harmless denials are hidden with `dontaudit` rules: rpm trying to
open its database read-write before falling back to read-only, its
SELinux plugin looking at the policy store, and `busctl` and
`systemctl` asking for a forced socket buffer size they can do without.
To see everything while you investigate:

```sh
semodule -DB     # disable dontaudit rules
semodule -B      # turn them back on when you're done
```

Please report a real denial as a bug, with the `ausearch` output. Don't
work around it with `semanage permissive -a aegisd_t`, or
`aegis_honeypot_t`: that removes the confinement entirely. `aegis_box_t`
is unconfined already, so a denial naming it as the source is a bug in
the policy.

## Without SELinux

aegisd runs fine with SELinux permissive or disabled, but it's no longer
confined. `aegisctl preflight` warns about that. The `aegis-v2` package
only requires `aegis-v2-selinux` when the targeted policy is installed.
