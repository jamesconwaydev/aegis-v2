# Honeypot mode

A quarantine in drop mode freezes the tree and cuts it off, so all you
learn is what it did before the hold. Honeypot mode, from v0.3.0, lets
it keep running, for an hour by default, with every connection it makes
answered by a fake internet on loopback. Where it calls home, what it logs in with,
what it types once it's in, what it tries to download: all of that
lands in the incident. Then it's frozen, exactly as drop mode would
have done at the start.

It's off by default, and it only applies in enforce mode.

## What you get

For each quarantined tree it observes, Aegis files every session the
honeypot answered into the incident:

- the names the tree looked up, and the address each one was given;
- every destination it connected to, with the name it looked up for it;
- SSH logins (user and password, or the public key's fingerprint), the
  commands typed, and files sent up with scp or sftp;
- HTTP and HTTPS requests: method, path, headers and body;
- the TLS server name (SNI) and the client's JA4 fingerprint;
- SMTP logins, envelopes and the messages themselves;
- a pcap per session, and a SHA-256 for every payload kept.

`aegisctl incidents show` lists it, `aegisctl incidents pcap` merges the
packets into one capture for Wireshark, and `aegisctl incidents stix`
turns it into a STIX 2.1 bundle. See [aegisctl](aegisctl.md#incidents-pcap-id).

## Turning it on

The `aegis-v2` package ships the honeypot, `aegis-honeypot`, with its
socket unit switched off. Set the network mode in
`/etc/aegis-v2/config.toml` first:

```toml
[general]
mode = "enforce"

[quarantine]
network = "honeypot"
```

Check it and reload, then start the socket:

```sh
aegisd --check-config
systemctl reload aegisd
systemctl enable --now aegis-honeypot.socket
aegisctl preflight
```

The order matters. aegisd writes the honeypot's settings file only in
honeypot mode, and the honeypot won't start without it. A connection
that arrives before the reload makes it fail, and three failures in a
minute take the socket down with it.

The socket binds TCP 2580 and DNS on 2553 (TCP and UDP), on loopback
only, and starts the service when the first connection arrives.
`--check-config` warns that nothing is listening on the two ports
until the socket is up; that's expected at this point. The
`honeypot` line in [preflight](preflight.md#honeypot) checks the socket,
the ports, the `aegis-honeypot` user and group, and the ACL that lets
aegisd clear the spool. `aegisctl status` then says `honeypot` on its
`quarantine network` row.

`network = "honeypot"` in audit mode does nothing: audit mode never
quarantines anything.

### Changing the settings

The `[honeypot]` table is in [configuration](configuration.md#honeypot).
In honeypot mode, aegisd hands it to the honeypot in
`/run/aegis-honeypot/config.toml` at start and on every reload. The
honeypot reads that file only when it starts, so after changing a
limit, restart it too:

```sh
systemctl reload aegisd
systemctl restart aegis-honeypot.service
```

Moving the ports takes three edits, and each one is checked:

1. `tcp_port` and `dns_port` in the config. aegisd redirects there.
2. The socket unit, with `systemctl edit aegis-honeypot.socket`. Start
   the drop-in with an empty `ListenStream=` and `ListenDatagram=` to
   clear the shipped ones, then list the new ports. The honeypot
   refuses to start on a socket whose port isn't in the config.
3. The SELinux port label:
   `semanage port -a -t aegis_honeypot_port_t -p tcp <port>` for both
   TCP ports, and `-p udp` for the DNS one. With SELinux enforcing,
   the socket unit can't bind a port without it.

A reload that changes the ports ends every running observation: those
trees are frozen, as at the end of their window.

## What happens to a quarantined tree

The order is the safety argument, so here it is in full. When a tree
reaches the quarantine tier in honeypot mode, aegisd:

1. Holds it, exactly as drop mode does. The tree can't fork,
   connect or send yet.
2. Moves it into `aegis-incident-<id>-q.scope`, with the
   `[throttle]` CPU and memory limits and `pids.max` set to
   `max_tasks` (256).
3. Gives it an address, the lowest free one in `127.77.0.0/16`
   (skipping .0 and .255). Every session on that address belongs to
   this incident.
4. Puts up the walls: an eBPF egress guard on the scope's cgroup,
   which drops anything that isn't IPv4 TCP or UDP to `127.77.0.0/16`
   on the honeypot's two ports; the drop rule drop mode uses; and the
   rules that redirect the scope's traffic to the honeypot.
5. Checks the honeypot is up, by reading `/proc/net/tcp` and
   `/proc/net/udp`. It never connects, since a connection would be a
   session.
6. Opens the hold. Only now can the tree use the network, and only
   through sockets it creates inside the scope.

The tree isn't frozen. The verdict is `quarantined` and the `STATE` in
`aegisctl incidents list` is `observing`. If any step fails, the tree is
frozen behind its drop rule instead, and the incident records a failed
`observe` saying why. The same goes for a tree with a process aegisd
couldn't hold when it arrived, such as a child forked before the
quarantine. aegisd only observes a tree it holds all of, and that
`observe` says `a process in the tree could not be held`.

A tree also gets drop quarantine when `max_incidents` (32) trees are
already observed, or when one more tree of `max_tasks` processes would
let observed trees take more than half of the kernel's 16,384 hold
entries.

### What the open hold allows

An observed tree runs, but most of the hold stays on:

- It may fork. Each child gets the parent's hold in the kernel before
  it first runs, so nothing it starts goes unheld. `clone3` into
  another cgroup is refused.
- It may connect and send, on an IPv4 or IPv6 socket it created inside
  the scope, in the host's network namespace. A socket it opened
  before the hold stays refused, and so does any unix socket.
- It may create only IPv4, IPv6 and unix sockets. Netlink, packet and
  every other family get `EPERM`.
- It may write to its own sockets and to an eventfd, which curl's
  resolver, Go and tokio use to wake a thread. Every other write is
  refused: files, pipes, ttys, `/dev/null`.
- It can't open tun/tap, macvtap, ipvtap, kvm or vhost devices, mount,
  load modules, use `bpf()`, ptrace, create user namespaces or signal
  aegisd.

## What the tree sees

aegisd redirects all of the tree's TCP, to any address and port, to the
honeypot's `tcp_port`, and its UDP to port 53 to `dns_port`. The
honeypot reads where each connection was really going and answers as
that service would.

| Original port      | Answered as                       |
| ------------------ | --------------------------------- |
| 22                 | SSH                               |
| 80, 8080           | HTTP                              |
| 443, 8443          | TLS, then HTTP                    |
| 25, 587            | SMTP, with STARTTLS               |
| 465                | SMTP inside TLS                   |
| 53 (TCP or UDP)    | DNS                               |
| anything else      | by its first bytes, or raw        |

On any other port, the honeypot waits up to 2 seconds for the client's
first bytes. A TLS hello gets HTTPS, `SSH-` gets SSH, and an HTTP method
gets HTTP. Anything else, or silence, is raw.

- **DNS.** Every A question gets an address of its own from
  `198.18.0.0/15`, the same one every time that incident asks for that
  name, with a 60-second TTL. A later connection to that address is
  labelled with the name. Every other question, AAAA included, gets an
  empty answer, so clients fall back to IPv4. Past 1,024 names an
  incident gets `198.19.255.255` for every new one, which still
  connects but is never labelled. Past 16,384 names across all
  incidents, the honeypot forgets the whole name table of the incident
  that has been quiet longest, so a name it asks for again can get a
  new address.
- **SSH.** The banner says `OpenSSH_9.9`. Any password or key is
  accepted after a random 0.3 to 1.2 seconds, with up to six tries per
  connection. The shell is a fake bash that answers `uname`, `id`,
  `whoami`, `cat`, `ls`, `pwd`, `ps`, `w`, `wget`, `curl`, `echo`, `cd`
  and `exit`, says `command not found` to anything else, and reports
  this host's real name, kernel and architecture. `wget` and `curl`
  say they saved the file. scp and sftp uploads are kept.
- **HTTP.** Every request gets a 200 from what looks like nginx: a
  short "It works" page, or a 1x1 GIF for an image path.
- **HTTPS.** The honeypot finishes the handshake with a certificate for
  whatever name the client asked for, signed by this host's honeypot
  CA (see [the CA](#the-ca)), then answers as HTTP. A client that
  verifies certificates fails the handshake, but its SNI and JA4 are
  recorded first.
- **SMTP.** It accepts any `AUTH PLAIN` or `AUTH LOGIN`, and every
  message, and relays nothing.
- **Raw.** It reads and records, and sends nothing back.

### Caps

| Limit                         | Value                                |
| ----------------------------- | ------------------------------------ |
| bytes kept from one session   | `max_session_bytes`, 4 MiB           |
| how long one session may run  | `session_seconds`, 300 s             |
| TCP sessions open at once     | 64 per incident, 512 in all          |
| SSH sessions open at once     | 8 per incident, 64 in all            |
| DNS-over-UDP sessions at once | 16 per incident, 256 in all          |
| one body, upload or message   | 256 KiB                              |
| free space the spool needs    | 1 GiB and 10,000 inodes, and more    |
| sessions filed per incident   | 4,096                                |

On top of that free-space floor, the spool has to keep room for
everything the sessions already open may still write. A connection
past an open-session cap, or while the spool is short of space, is
closed and not recorded. UDP queries from one client port within 5
seconds of each other count as one session.

## When it ends

Observation ends, and the tree is frozen behind its drop rule as in
drop mode, when:

- its window ends, `auto_expire_seconds` after the hold opened,
  3600 by default;
- you reload to `network = "drop"`, or move the ports;
- aegisd stops, crashes included. The hold dies with aegisd, so aegisd
  freezes each observed tree as it shuts down, and the unit's
  `ExecStopPost` runs `/usr/libexec/aegis-v2/freeze-quarantine`, which
  freezes every scope listed in `/var/lib/aegis-v2/observing`, in case
  aegisd couldn't. At its next start aegisd records the end ("aegisd
  restarted") and removes the rules. An RPM upgrade does this too;
- the honeypot goes down (below).

Then the holds close, the redirect rules go, and the address is freed.
The `STATE` becomes `quarantined` and the incident records a
`honeypot_close` that says why. A session still open at that moment is
filed for up to `session_seconds` plus 60 seconds more, and the address
isn't handed to another tree until then.

`aegisctl incidents release` and `kill` work at any point. Release
freezes the tree first, takes off every hold opened to its scope (the
children the kernel held included), thaws it and removes every rule, so
the tree has its real network back. Kill freezes it and takes the
holds off the same way, then sends SIGKILL and removes the rules.

### When the honeypot is down

Every 10 seconds aegisd reads the honeypot's sockets from `/proc/net`.
It counts the honeypot as down when either port has nothing listening,
or when connections wait in the TCP accept queue on two checks running.
Then every observed tree falls back to drop quarantine: a failed
`observe` naming the reason, frozen, redirect rules removed, a
`honeypot_down` event on its timeline, and one more on the
`honeypot down fallbacks` counter in `aegisctl status`. A tree
quarantined while the honeypot is down gets drop quarantine straight
away.

The service gives up after three failed starts in a minute, which fails
the socket and closes its ports. It stays down until you bring it back:

```sh
systemctl reset-failed aegis-honeypot.socket aegis-honeypot.service
systemctl start aegis-honeypot.socket
```

So a tree that can crash the honeypot three times in a minute, or stop
it accepting for two checks running, sends every observed tree to drop
quarantine. Every tree stays contained either way; you lose the
observation, not the quarantine.

## Where it's kept

The honeypot writes each session to
`/var/lib/aegis-honeypot/spool/<address>/` and moves it into `done/`
when it closes. On its 10-second check aegisd files each finished
session into the incident that held the address, and deletes it from
the spool:

```text
/var/lib/aegis-v2/incidents/AEG-20261019-093000-0123456789abcdef/
├── incident.json
├── timeline.jsonl
├── honeypot/
│   └── 1792402203512-0badf00d/
│       ├── session.json
│       └── stream.pcap
└── payloads/
    └── 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
```

`honeypot/`, `payloads/` and every session directory are 0700, and
every file in them 0400, all owned by root. A payload is named by its
SHA-256, and aegisd checks the contents match before it keeps one.
Nothing there is ever executable, and aegisd never parses a
payload: they're what an attacker sent, so handle them as you would
live malware.

Each filed session adds a `honeypot_session` line to the timeline and a
telemetry record; see [incidents](incidents.md#honeypot-events). A
session for an address no incident holds is deleted and counted.

### `session.json`

One object per session, at most 64 KiB. Every string came from the
observed tree, so treat it as hostile.

| Field         | Meaning                                                     |
| ------------- | ----------------------------------------------------------- |
| `id`          | `<unix-ms>-<8 hex digits>`, also the directory name         |
| `protocol`    | `ssh`, `http`, `https`, `smtp`, `smtps`, `dns` or `raw`     |
| `addr`        | the incident address, in `127.77.0.0/16`                    |
| `src`         | the client end, as the honeypot saw it                      |
| `dst`         | where the tree was really connecting to                     |
| `started_ms`  | when it opened, Unix milliseconds                           |
| `ended_ms`    | when it closed                                              |
| `bytes_in`    | bytes recorded from the client                              |
| `bytes_out`   | bytes recorded to it                                        |
| `truncated`   | the byte cap ended it, or a list below hit its bound        |
| `timed_out`   | the time cap ended it                                       |
| `payloads`    | SHA-256 of each payload kept, at most 256                   |
| `dns_name`    | the name the tree looked up to get `dst`, if any            |
| `queries`     | DNS questions: `name`, `qtype`, `answer`; at most 32        |
| `sni`         | the TLS server name asked for                               |
| `ja4`         | the client's JA4 fingerprint, from its hello                |
| `requests`    | HTTP: `method`, `path`, `headers`, `body` (a SHA-256)       |
| `credentials` | logins: `user`, and `password` or `key`; at most 32         |
| `commands`    | shell commands, split at `;`, `&&`, `\|\|`, `\|`; up to 256 |
| `uploads`     | scp and sftp: `name` and `payload` (a SHA-256)              |
| `helo`        | the name an SMTP client gave in HELO or EHLO                |
| `mails`       | SMTP: `from`, `to` and `message` (a SHA-256)                |

For DNS over UDP, `dst` is the incident address and `dns_port`, such as
`127.77.0.1:2553`: the kernel keeps a redirected datagram's original
destination nowhere an unprivileged process can read it, so the
resolver the tree asked isn't recorded. TCP sessions always have it.

`key` reads as `ssh-keygen -l` prints it, such as
`ssh-ed25519 SHA256:...`. Text that isn't valid UTF-8, and control
characters, become U+FFFD. The honeypot stops adding to the lists
before the record reaches 40 KiB, and sets `truncated`.

## The CA

On its first start the honeypot makes a CA in `/var/lib/aegis-honeypot`:

| File                   | What it is                                  |
| ---------------------- | ------------------------------------------- |
| `ca.key`               | the private key, mode 0400                  |
| `ca.pem`               | the certificate, valid for ten years        |
| `ca.name`              | the subject it was made with                |
| `ssh_host_ed25519_key` | the SSH host key, mode 0400                 |

The directory is 0750 and belongs to `aegis-honeypot`. Each TLS client
gets a leaf for the name it sent, valid for a year and signed on the
spot, or for `localhost` when it sent none.

Nothing on the host trusts this CA, and nothing should: a CA that can
sign for any name, trusted host-wide, would let the honeypot's key
vouch for every site your real services talk to. So an observed tree
that checks certificates fails its handshake. That costs you the
requests inside, not the SNI or the JA4. A box is different: it gets
its own copy of the bundle, and that one does trust the CA (see
[the CA inside a box](#the-ca-inside-a-box)).

To make a new CA, move `ca.key` aside and restart the service. The
honeypot makes a new key, `ca.pem` and `ca.name` to match.

## In a box

From v0.4.0, with `filesystem = "overlay"`, a quarantined tree is
copied into a box and its copy runs there (see
[incidents](incidents.md#the-box)). It isn't observed on the host. In
honeypot mode its network goes to the same honeypot, by a route of its
own that never touches the host's network.

### Turning it on

Two more units, both off until you enable them:

```sh
systemctl enable --now aegis-honeypot-netns.service aegis-honeypot-box.socket
systemctl restart aegis-honeypot.service
```

`aegis-honeypot-netns.service` makes a network namespace, `aegis-hp`,
with a loopback and nothing else. `aegis-honeypot-box.socket` listens
on the honeypot's two ports inside it and starts the same
`aegis-honeypot.service`, which serves those sockets exactly as it
serves the host's. The honeypot takes its sockets when it starts,
hence the restart. `aegis-honeypot.socket` and the service unit
itself are unchanged.

Without `aegis-hp`, a migration in honeypot mode fails when the helper
builds the box, with an error naming `aegis-honeypot-netns.service`,
and the tree stays frozen and cut off, as a drop-mode quarantine is.

If you've moved the ports, give `aegis-honeypot-box.socket` the same
drop-in you gave `aegis-honeypot.socket`. The honeypot refuses to
start on a box socket whose port isn't in `[honeypot]` either.

### How a box reaches it

For each box, the helper makes a veth pair. One end is `eth0` in the
box, with the address `10.77.x.y` and a default route through
`169.254.77.1`. The other end sits in `aegis-hp` as `aeb` and the last
12 characters of the incident id. A table of the box's own there,
`aegis_aeb…` (one `ip`, one `ip6`), sends every TCP connection from
that interface, to any address and port, to `tcp_port`, and UDP to
port 53 to `dns_port`, with the source rewritten to the incident's
address in `127.77.0.0/16`. Only the box's own `10.77.x.y` is
accepted as a source, so one box can't pass itself off as another.
Everything else that arrives on it is dropped: other UDP, ICMP (a ping
to the gateway included) and IPv6.

`aegis-honeypot-netns.service` turns forwarding off inside `aegis-hp`,
whatever the host's setting, and `aegis-hp` has no route out. So if
every rule there is flushed, a box reaches no other box and nothing
outside: nothing that answers it or files what it sends. What it can
still reach is the honeypot's box sockets, at its gateway or at any
incident's address, and a TCP connect there does complete its
handshake. But those sockets serve only what the rules rewrote, where
both ends are the incident's address. A connection from a box's own
`10.77.x.y` is closed at once with no data, and a datagram from it is
ignored; neither is recorded. `systemctl reload nftables` doesn't
touch another namespace's rules.

The honeypot answers as it does for an observed tree, and sessions
file by address in the same way. The box opens its address at
`box_open` with a `honeypot_open`, and gives it up at expiry, kill or
the other ends a box has, with a `honeypot_close`; the grace before an
address is reused is the same too. `[box] max_incidents` caps boxes,
not `[honeypot] max_incidents`, and a box and an observed tree never
share an address.

To see what each box sent, and what its rules dropped:

```sh
nsenter --net=/run/netns/aegis-hp nft list ruleset
```

A packet to an address outside never reaches a rule counter: with no
route out, it dies at routing in `aegis-hp`. Those show only in the
namespace's own counters, `IpInNoRoutes` and `IpInAddrErrors`:

```sh
nsenter --net=/run/netns/aegis-hp nstat -az IpInNoRoutes IpInAddrErrors
```

### The CA inside a box

Before the copy is restored, the helper appends the honeypot's
`ca.pem` to the box's
`/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`, and adds it to
`directory-hash/` beside it under OpenSSL's hash name. Both writes go
through the box's overlay, so your host's bundle never changes. The
paths go in `box/seeded.json`, so you can tell the CA apart from what
the tree wrote. A tree in the box that checks certificates against the
system bundle then completes its handshake, and you get the requests
inside.

The helper reads `ca.pem` as hostile, since the honeypot writes it. It
takes at most 16 KiB holding exactly one certificate and nothing else.
Anything else, or no file at all (the honeypot makes its CA on its
first start), and the box is built without the CA; so is one whose
bundle can't be written, such as an `/etc/pki` on a read-only mount.
The helper says why in its own log, `journalctl -u aegis-box@<id>`.
`seeded.json` still lists the paths it meant to write.

### What a box adds to the limits

- **Nothing watches the honeypot's sockets in `aegis-hp`.** If the
  honeypot is down, a box talks to nothing. It stays contained, but
  you don't see what it tried. An observed tree on the host falls back
  to drop quarantine instead.
- **Clients with their own CA list** (certifi, Java's cacerts, a
  pinned certificate) still fail HTTPS.
- **Loopback is the box's own.** A tree that talks to `127.0.0.1`
  reaches the box's loopback, not the honeypot. If your
  `/etc/resolv.conf` names a resolver on loopback, the box gets no DNS
  answers.

## Limits

These are the gaps honeypot mode leaves. The
[threat model](threat-model.md#honeypot-mode) has the full list,
kernel-level ones included.

- **Writes are refused.** A tool that writes a file before it calls out
  fails before you see the call.
- **HTTPS clients that verify certificates** see a handshake failure,
  outside a box.
- **IPv6 is dropped, not answered,** and so is UDP to any port but 53,
  and ICMP.
- **Sockets the tree opened before the hold** stay refused, not
  captured.
- **Local services are answered by the honeypot.** A tree that connects
  to its local database over TCP reaches a fake, not the database.
- **It still runs.** Until the window ends it can read whatever its
  user can read, and use CPU and memory up to the `[throttle]` caps.
- **Stealth is best effort.** The tree can see its cgroup's name in
  `/proc/self/cgroup`, gets `EPERM` from netlink, and an attacker who
  knows a real host can tell the fake shell and the timing apart from
  one.
