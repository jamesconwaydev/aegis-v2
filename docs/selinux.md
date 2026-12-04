# SELinux

The `aegis-v2-selinux` package confines aegisd to its own SELinux
domain, `aegisd_t`, so that even a compromised daemon can only reach
what it needs. From v0.3.0 it also confines the honeypot, in
`aegis_honeypot_t`. The policy is written to run with SELinux enforcing, and
the release is tested that way with no denials.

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
`aegis_honeypot_t`: that removes the confinement entirely.

## Without SELinux

aegisd runs fine with SELinux permissive or disabled, but it's no longer
confined. `aegisctl preflight` warns about that. The `aegis-v2` package
only requires `aegis-v2-selinux` when the targeted policy is installed.
