# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The first settings for the quarantine box: `[quarantine] filesystem`
  (`"refuse"`, the default and v0.3's behaviour, or `"overlay"`) and a
  `[box]` table with `max_incidents`, `max_memory_mb`, `max_tasks` and
  `keep_images`. With `"overlay"`, `overlay_max_size_mb` must be at
  least 300, and in enforce mode aegisd warns at start if criu or
  `aegis-box@.service` is missing. `aegisctl preflight` runs
  `criu check` and gains a `box` line, both a pass under `"refuse"`;
  `aegisctl status` shows the filesystem mode and the running boxes.
- With `filesystem = "overlay"` in enforce mode, a quarantined tree is
  copied into a box and its copy runs on there, its writes kept off your
  files. aegisd freezes and cuts off the tree first, as in drop mode, and
  any failure leaves it exactly that way; the original is killed only
  once the copy is checked and contained, and the copy runs only once
  the original has gone. Each step is an action on the incident, and
  `incidents list` shows the new `boxed` state. A tree that isn't tried
  (too many boxes, too big, a process aegisd couldn't hold) gets v0.3's
  behaviour and says why. While a migration runs, its helper's own
  criu isn't scored, the one dumping the tree and the one restoring it
  in the box; any other criu is. To kill an original that outlives its
  cutover, aegisd's unit keeps `CAP_KILL` and its SELinux policy allows
  `sigkill` on every domain, nothing more.
- A box now ends without killing anything: at the end of
  `auto_expire_seconds`, at its `memory.high` plus a quarter, or at the
  next tick after a reload to `filesystem = "refuse"` or audit mode,
  aegisd freezes it and records why. `incidents kill` kills a box and
  tears it down, leaving its image; `incidents release` refuses a boxed
  incident. aegisd freezes running boxes when it stops, and so does
  `freeze-quarantine` after a crash, which also freezes a tree criu is
  dumping and stops its helper; at start aegisd settles each box by
  what is still alive, and never lets one run again.
- In honeypot mode, a box now reaches the honeypot. Two new units, off
  until you enable them, give it the way: `aegis-honeypot-netns.service`
  makes the `aegis-hp` network namespace, and
  `aegis-honeypot-box.socket` listens there and starts the same
  honeypot, which now serves a second set of sockets. Each box gets a
  veth into `aegis-hp` and an nft table there that sends its TCP and
  DNS to the honeypot, accepts only the box's own source address, and
  drops the rest, with forwarding off in `aegis-hp`; its sessions file into the
  incident as an observed tree's do. The honeypot's CA is added to the
  box's own CA bundle, never the host's. Without `aegis-hp`, a
  migration in honeypot mode fails and the tree stays frozen.
- `aegisctl incidents diff <id>` lists what a boxed tree changed, one
  line per path: added, modified, deleted, replaced or metadata only,
  with device nodes, setuid and setgid files and file capabilities
  flagged, and `--json` for scripts. It's root only and reads the
  image itself, read-only, in a mount namespace of its own, so it works
  while the box runs, after a kill, after a reboot and with aegisd
  stopped. `incidents show` gains a box section (its state, how full
  its image is, how many paths changed, the merge log), and `aegisctl`
  gains `--config` to say where the incidents are.
- `aegisctl incidents merge <id>` puts the changes you approve from a
  dead box onto the host, one path at a time: `--dry-run` shows the
  exact operations, `--approve`, `--approve-all` or a prompt says yes,
  and nothing else is touched. Files land by rename with the box copy's
  owner, mode, times, ACLs and `user.*` attributes, and `restorecon`
  labels them. Device nodes never come across, setuid, setgid and file
  capabilities only with `--allow-privileged`, and a host path that
  changed since the quarantine, or sits behind a link, is skipped as a
  conflict unless you `--confirm` it. Every step goes into
  `box/merge.log`, which `incidents show` now adds up by path. Each
  plan line shows the owner, mode, ACL, size or link target you're
  approving; sparse files stay sparse; a target is looked at again just
  before its rename and never replaced if it appeared since; labels
  are reset with `restorecon -F`; and a merge with anything left undone,
  or with a path named by `--approve` that didn't land, exits 1.
  `--allow` pins the root executable in `allowlist.d/10-aegisctl.toml`,
  a file aegisctl owns, and lists it only
  for signals the root process fired itself, naming the rest.
  `aegisctl incidents discard <id>` deletes a dead box after saying
  how much of it was never merged.
- The package ships the box: the helper at
  `/usr/libexec/aegis-v2/aegis-box`, `aegis-box@.service`,
  `aegis-honeypot-netns.service` and `aegis-honeypot-box.socket`, none
  of them enabled, so the default config runs nothing new. The SELinux
  module adds `aegis_box_t`, an unconfined domain that only systemd
  enters, and lets `aegisd_t` start, stop and ask about the helper's
  unit and nothing more of it. `allowlist.d/01-aegis-box.toml` forgives
  the helper its memfds by the SHA-256 of the build in the same
  package, never by name. Removing the package warns when a box image
  is left behind, and never deletes it.
- With `filesystem = "overlay"`, aegisd refuses a config that moves
  `[incidents] dir` from its default, naming both settings, and
  `aegisctl preflight` fails its `box` line: the helper and the SELinux
  policy know only `/var/lib/aegis-v2/incidents`, so every box would
  have failed. A reload that turns on `"overlay"` while the
  incidents are still elsewhere leaves the box off and says it takes a
  restart.
- A box takes only trees running unconfined, in `unconfined_t` or
  `unconfined_service_t`. The helper refuses any other at its first
  check, before a dump, naming the domain and pid: criu restores a
  task's SELinux label before its credentials, so a confined tree can't
  be restored. The tree stays quarantined as in v0.3.
- `aegis_box_t`, the box helper's unconfined domain, is never an
  exclusion: like `unconfined_t`, it's ignored in
  `excluded_selinux_domains`, and listing it prints a warning. Any
  unconfined login can enter it.

### Security

- The webhook and OTLP sinks followed redirects. A receiver answering
  301, 302 or 303 turned the POST into a GET with no body, sent to
  wherever its `Location` header pointed, carrying every custom header
  except `Authorization`. If that GET came back 200, the incident
  counted as delivered though it reached nobody. Both sinks now refuse
  to follow a redirect, and any reply other than 2xx counts as a failed
  export and shows up as `http status 302` (or whichever code) in the
  log and the failure count.
- A procfs, sysfs or other kernel filesystem mounted anywhere but its
  usual place (a chroot's `/srv/jail/proc`, an rbind of `/proc`) came
  into the box as a fresh, writable instance with none of the read-only
  or masked paths a box's `/proc` and `/sys` get. A root tree in the box
  could write `core_pattern` there and run a command as root on the
  host. The box now leaves such a mount out, and a tree that has a file,
  a mapping or its working directory on one is refused before the dump,
  naming the mount. The same refusal ends a single procfs file bound
  elsewhere, which used to fail every build on that host.
- A boxed root tree could read `/etc/aegis-v2` (an OTLP token, a webhook
  URL) and `/var/lib/aegis-honeypot` (the CA key, other incidents'
  captured sessions). Both are now hidden in the box, as
  `/var/lib/aegis-v2` already was.

### Fixed

- While criu dumped a tree into its box, the memfd its parasite makes
  inside each process was scored as the tree's own, raising the
  incident's score by up to 20 for each member. aegisd now leaves a
  member's `memfd_create` unscored while that incident's dump is armed,
  and only then; everything else the tree does still scores.
- `aegisctl incidents timeline` printed "pid null" for the line where a
  box's first process joins the incident. It now names it, as
  `aegis-box (<pid>) joined`.
- A tree run from an interactive shell without `setsid` was dumped
  whole, then failed criu's restore with "No task found with sid": its
  controlling terminal belongs to the shell's session, and criu restores
  a terminal only through its session's leader. The helper's first
  check now refuses such a tree, naming the process, the terminal and
  the session, so it stays quarantined as in v0.3 and criu never
  touches it.
- A box whose processes all exited was never noticed. The incident
  stayed `boxed`, holding one of `[box] max_incidents` slots and its
  honeypot address until you killed it, and at the end of its window
  aegisd logged a failed freeze every 10 seconds. aegisd now sees the
  empty box at the next tick, records a `box_close` "gone", and tears
  the box down; its image stays.
- A box built while another box was running kept that box's image
  mounted, under an overlay of its own, until it ended. The first box
  couldn't be merged meanwhile ("not unmounted cleanly"), `diff` could
  miss its newest changes, and after `discard` its loop device and
  blocks stayed allocated. A box now leaves out every mount under a path
  it hides, Aegis's own state among them.
- `aegis-honeypot-netns.service` failed to start on a stock Rocky 10
  host, so a box couldn't reach the honeypot at all: `ip netns exec` and
  `ip -n` mount a fresh sysfs over `/sys`, which SELinux refuses there.
  It now brings up the namespace's loopback and sets its sysctls through
  `nsenter`, which mounts nothing.
- What a boxed tree did never reached its incident. aegisd linked a
  process to its incident through its parents, and a copy's parent is
  the criu that restored it, which exits; so a copy that scanned or
  dropped a payload in its box opened nothing and showed on no
  timeline. aegisd now knows each box by its `-b` scope's cgroup, and
  every decision for a process in it lands in the incident the box was
  made for. It's recorded and nothing more: the box already contains
  it, so it is never given a scope of its own. Processes outside a box
  are grouped exactly as before.
- A tree running from a memfd was dumped whole before criu's restore
  failed on it, with "No entry for reg-file-ID". The helper now refuses
  such a tree at its first check, naming the pid, and it stays
  quarantined as in v0.3.
- A box running when the host went down kept `box_open` as the last
  word on it. aegisd now records a `box_close` with `detail` "host
  rebooted" at its next start.
- With the disk full, a box's record could lose that criu had been let
  run on the tree, and stopping the helper then removed the marker that
  said so too, the one thing a restart reads. aegisd now keeps that
  marker until the record is written.
- aegisd scored the criu restoring a tree into its box as an attack.
  The restore makes memfds and attaches to the copies it builds, which
  came to 65, so in enforce mode aegisd opened an incident on criu
  alone and tried to quarantine it. Only criu having exited already
  kept it from being frozen mid-restore. Now, during a migration, the
  process that execs `/usr/sbin/criu` in that migration's own helper
  unit or box scope goes unscored, matched by the kernel's cgroup id,
  not by name, so a cgroup merely named like one doesn't count. It
  must be the packaged criu, verified by rpm or a pin, with nothing
  preloaded and nothing attached to it, and its parent must be the
  helper in the helper's own unit. Its forks, the copies among them,
  are scored as usual, and so is a copy let run early that runs criu
  itself. With `filesystem = "overlay"`, aegisd
  verifies criu for this though no allowlist names it. Root that puts
  itself in one of those two cgroups and runs criu still gets through;
  root can do worse already.
- The helper's own `criu check`, which runs before the dump, was still
  scored. It runs before aegisd has read the helper unit's cgroup id,
  so the rule above couldn't match it yet. On a host where criu probes
  the kernel afresh (its memfds and an attach to a child of its own),
  that came to 65 and aegisd tried to throttle criu mid-migration. aegisd
  now reads the helper unit's id the moment it needs it. The same
  conditions apply, and criu's forks are still scored.
- A tree started as a systemd service was never boxed: "the tree's
  resident size could not be read", and it stayed quarantined in the
  v0.3 way. A process aegisd had counted in the tree could be gone by
  the time the box was planned, and then its size couldn't be read, so
  the whole tree was refused. A process that
  has gone is now left out of the box and its job. One that is still
  there and can't be read still keeps the tree out, and the reason
  names its pid.
- After a `systemctl daemon-reload`, aegisd could no longer kill or
  release a tree it had quarantined: both failed with "Access denied"
  and the scope stayed frozen. The reload gives the scope a unit file
  under `/run/systemd/transient`, and systemd then checks kill and thaw
  against that file's SELinux label, which the policy didn't allow. A
  dnf transaction that reloads systemd was enough to trigger it. The
  policy now lets aegisd start, stop and read the status of units
  labelled `systemd_unit_file_t`, and nothing more (#105).
- `rpm -V aegis-v2` no longer reports the honeypot spool as changed
  after every install. The package sets an ACL on
  `/var/lib/aegis-honeypot/spool` so aegisd can clear it, and rpm
  counted that as a mode change. The mode is still 0770 and the ACL is
  unchanged; the spool is now left out of the mode check.
- `aegisd --check-config` accepted an OTLP endpoint or webhook URL with
  no host, such as `http:///v1/logs` or `https://:8443/hook`, and every
  export then failed at runtime. It now refuses them with "has no
  host". A URL with a space gets its own message too, instead of one
  that said it was empty or had control characters.
- A few more OTLP endpoints and webhook URLs passed `--check-config`
  and then misbehaved at runtime. A port that isn't a number from 1 to
  65535 (`http://h:abc`) quietly became 80 or 443, so the export went
  to the wrong place. An OTLP endpoint with a query or fragment had
  `/v1/metrics` appended after it and sent metrics to the logs path.
  An unclosed or invalid `[IPv6]` host, or a host or path the HTTP
  client can't parse, failed on every export. All of these are now
  refused up front. An `@` in a webhook's query string is no longer
  mistaken for credentials.

## [0.3.0] - 2026-12-02

A quarantine in v0.2 froze the tree and cut it off, so all you learned
was what it did before the hold. v0.3.0 adds a second kind: the tree
keeps running, held, with every connection it makes answered by a
honeypot on loopback, and the incident fills up with what it tried.
After an hour, by default, it's frozen like any other. It's opt-in:
`network = "drop"` is still the default and still does exactly what
v0.2 did, and nothing changes until you turn the honeypot on.

**Upgrading from 0.2.x.** Nothing to migrate. The package adds the
`aegis-honeypot` user and group and leaves `aegis-honeypot.socket` off.
Your `config.toml` is kept, so the new `network` setting and the
`[honeypot]` table take their defaults until you add them.

### Added

- **Honeypot mode.** `[quarantine] network = "honeypot"`, in enforce
  mode, makes a quarantine hold the tree and move it into its scope as
  before, with the `[throttle]` limits and `pids.max`, then give it an
  address in `127.77.0.0/16` and redirect its TCP and DNS there with
  nftables instead of freezing it. Only sockets it creates inside its
  scope may connect or send, and it may fork, each child held in the
  kernel before it runs. After `auto_expire_seconds` (3600, no longer
  reserved) it's frozen behind its drop rule. A reload to `"drop"`, a
  restart of aegisd or a honeypot that's down ends the observation the
  same way, and release and kill work at any point.
  `aegisctl incidents list` shows such a tree as `observing`.
  (#69, #70, #71)
- **The honeypot.** `aegis-honeypot` answers DNS (every A question gets
  its own address from `198.18.0.0/15`, so later connections are
  labelled with the name), SSH with a fake shell and scp and sftp
  uploads, HTTP, HTTPS with a certificate for whatever name the client
  asks for, SMTP, and a raw catch-all for every other port. It records
  logins, commands, requests, headers, SNI and JA4, mail and uploads,
  and writes a pcap per session. (#72, #73, #74, #75, #76)
- **Sessions filed into the incident.** aegisd copies each finished
  session into `honeypot/<session>/`, and each payload into
  `payloads/<sha256>`, root-only and never executable, and adds a
  `honeypot_session` line to the timeline and a telemetry record. The
  new `aegis.honeypot.sessions` metric counts them as filed, unmatched
  or rejected. (#77)
- **`aegisctl incidents pcap` and `stix`.** `incidents show` gains a
  honeypot section. `pcap` merges every session into one capture, and
  `stix` prints a STIX 2.1 bundle of domains, addresses, payload
  hashes, JA4 and indicators, the same bytes on every export. (#78)
- **`[honeypot]` settings:** the two ports (2580 and 2553), the byte and
  time caps per session, `max_tasks` and `max_incidents`.
  `aegisctl preflight` gains a `honeypot` line, and `aegisctl status`
  gains `quarantine network`, `observing incidents`,
  `honeypot down fallbacks` and `hold device list errors`. (#70, #95)
- **The package ships it confined.** `aegis-honeypot.socket` binds the
  ports on loopback as root and hands them over; the service runs as
  its own user with no capabilities, in a network namespace of its
  own, and in a new SELinux domain, `aegis_honeypot_t`, that can't open
  a network socket. It refuses to start as root, with a capability, or
  on a port the config doesn't name. (#94)
- **An egress guard.** An eBPF program on each observed scope drops
  anything that isn't bound for the honeypot, so an nftables reload
  that takes the redirect rules sends the tree's traffic nowhere until
  aegisd puts them back. (#69, #71)
- **A dead honeypot is noticed.** Every 10 seconds aegisd checks the
  honeypot listens and isn't leaving connections queued. If it's down,
  every observed tree falls back to drop quarantine, with the reason on
  its timeline. The service gives up after three failed starts in a
  minute, which closes its ports. (#95)
- **`aegis-sim beacon`** and nine honeypot scenarios in the end-to-end
  suite. The full suite passed on x86_64 and on aarch64, both with
  SELinux enforcing. (#95)
- **Ten new fuzz targets,** one for each parser the honeypot runs on
  what an observed tree sends, and for filing and reading back what it
  wrote. (#72, #73, #74, #75, #76, #77, #78)

### Changed

- **The hold refuses more, in both modes.** A held process can now
  create only IPv4, IPv6 and unix sockets, and can't open tun/tap,
  macvtap, ipvtap, kvm or vhost devices, told apart by device number.
  Each could put packets on the wire past the hold's socket checks.
  Nothing a quarantined process should keep. (#95)
- **Stopping aegisd freezes what it was observing.** The unit gains an
  `ExecStopPost` that freezes any tree aegisd was observing, crashes
  included, since its hold ends with aegisd. At start aegisd records
  those observations as ended. Drop-mode trees are frozen already and
  untouched. (#71)
- **SELinux policy 0.3.0.** `aegisd_t` may read `/proc/net` and write
  the honeypot's settings, and read and delete in its spool, but not
  write there. A second module labels the honeypot's ports. (#94)
- **The status reply** has `network`, `incidents_observing`,
  `honeypot_down` and `hold_device_errors`. An older aegisctl ignores
  them, and asking an older aegisd for a pcap or STIX bundle says it
  needs v0.3.0. (#70, #78, #95)

### Known limits

- An observed tree still can't write files, so a tool that writes
  before it calls out fails before you see the call.
- HTTPS clients that check certificates fail the handshake. The SNI and
  JA4 are kept; the request isn't.
- IPv6 is dropped, not answered, and so is UDP to any port but 53.
- Sockets the tree opened before the hold stay refused, not captured,
  and local services it reaches over TCP are answered by the honeypot.
- A tree that crashes the honeypot three times in a minute, or keeps it
  from accepting, sends every observed tree to drop quarantine.
- A device driver loaded after a tree is held isn't refused to it until
  the next quarantine, and VFIO, uio and RDMA devices aren't covered.

## [0.2.3] - 2026-10-28

I started fuzzing the parsers that read what Aegis doesn't control, and
within seconds the fuzzer found the first fix below. The other two
close the last gaps the v0.2.1 review left around nftables reloads.

### Fixed

- On a host up for more than about 5.8 years, aegisd worked out every
  new process's start time wrong, so it took live processes for exited
  ones: it dropped them from its process table, treated their
  environments as unreadable, and left them out of a quarantine or
  throttle. The overflow behind it is gone.
- A `systemctl reload nftables` that landed between two nft calls
  could make a working enforcement look broken. If it hit while the
  10-second check was putting a drop rule back, the incident recorded a
  failed `nft_drop` and your webhook got "enforcement failed", although
  the next check fixed it. If it hit during a release or kill, you got
  an error even though the rule was gone and the network was back. Now
  aegisd looks at the table again when an nft call fails: a missing
  table is recreated and the rule added once more, and a rule that's
  already gone is recorded as "the rule was already gone".
- A tree that aegisd moved into its quarantine scope but couldn't
  freeze (verdict `would_quarantine`) had a drop rule, and lost it for
  good to the first nftables reload. Its kernel holds still blocked the
  processes aegisd had held, but not a child it moved without holding
  yet, and they all go when aegisd restarts. The 10-second check now
  puts the rule back too, while any of the tree is still in the scope.
  In enforce mode it also adds one if the first attempt failed, recorded
  as "added late: the first attempt failed". In audit mode, as before,
  only a rule that enforce mode added comes back.

## [0.2.2] - 2026-10-28

A security fix, nothing else. If you send telemetry over HTTPS (OTLP or
webhooks), upgrade.

### Security

- OTLP and webhook TLS used webpki-root-certs 1.0.9, which still trusted
  intermediates from the distrusted emSign roots
  ([RUSTSEC-2026-0383](https://rustsec.org/advisories/RUSTSEC-2026-0383)).
  It's now 1.0.11.

## [0.2.1] - 2026-10-28

v0.2.0 made Aegis act. This release closes the hole a routine
`systemctl reload nftables` opened in that, and tidies what the v0.2.0
review left behind: a STATE column that says what's in place now, a
freeze that retries, and a shutdown that finishes its work.

**Upgrading from 0.2.0.** There's nothing to migrate. Incidents 0.2.0
recorded get their `STATE` the first time you list them. An incident
that was quarantined and lost its rule to an earlier reload gets the
rule back within about 10 seconds of the restart. One catch: the
"Stopping aegisd lets the enforcer finish first" fix below can't cover
the upgrade itself, because it's the 0.2.0 binary that shuts down. A
quarantine caught mid-flight by that restart may still go unrecorded.

### Fixed

- **An nftables reload no longer gives quarantined trees their network
  back.** In v0.2.0, `systemctl reload nftables` (or any ruleset flush)
  deleted the `inet aegis` table and every drop rule in it, and nothing
  put them back. Now aegisd checks every 10 seconds and re-adds the
  table and each missing rule, recording an `nft_drop` that says why.
  In audit mode it only restores rules enforce mode added. Release and
  kill also stop trusting the handle they recorded, which a reload
  could hand to another incident's rule: they look the rule up by the
  tree's cgroup and delete only that. Kill looks it up before the
  SIGKILL, while nftables can still name the cgroup. If the scope is
  already gone, release falls back to the recorded handle, but only
  when nftables shows that rule with a bare cgroup id. If the rule's
  already gone, release still succeeds and says so. (#53)
- **A quarantine on a busy host gets frozen, not just held.** busctl
  hands back as soon as systemd queues the scope's start job, so the
  freeze straight after it could find the scope not yet running. The
  tree then stayed held but unfrozen, at `would_quarantine`. Now a
  freeze that fails, on a scope the kernel says isn't frozen, gets one
  more try 200 ms later.
- **Stopping aegisd lets the enforcer finish first.** A `SIGTERM` that
  landed mid-quarantine (a `dnf upgrade` restart, say) could leave a
  tree moved or frozen with nothing written down, and the next release
  then said "never enforced". Shutdown now waits up to 5 seconds for the
  job in hand and anything still queued.
- **A drop rule whose first try failed gets added later.** In enforce
  mode, if the `nft` call that should have blocked a quarantined tree
  failed, nothing came back for it. Now the 10-second check adds it,
  and the record says `added late: the first attempt failed`.
- **nft runs from `/usr/bin/nft` when that's the only copy.** The
  config check already looked there; the enforcer didn't. Stock Rocky 10
  has both, so you'll only notice on a trimmed image.
- **The "queue full" alert names the incident's score and root
  process.** It used to arrive with a score of 0 and no process name.
- **An `attach` on the record means something moved.** When every
  newcomer was already in the quarantine scope, or had already exited,
  aegisd still wrote an `attach` with `ok: true` and their pids. Now it
  writes nothing.

### Changed

- **Actions in `incident.json` can carry a `detail` field,** and
  `incidents show` prints it. It says why an action happened, such as a
  rule re-added after a reload. If you parse the records: a removal
  that finds the rule already gone is now an ok `nft_remove` with no
  `nft_handle`, where it used to be an error.
- **`incidents list` has a `STATE` column.** The verdict is history, so
  a tree you'd released still showed `quarantined` and nothing said
  otherwise. `STATE` says what's in place now: `throttled`,
  `quarantined`, `held` (kernel holds only), `released`, `killed`,
  `expired`, or `-` when nothing was enforced. `--json` carries it as
  `state`. Scripts that read the table by column position will
  find `SCORE` and everything after it one column to the right.
- **A release or kill that outlasts the enforcer wait says it's still
  queued.** It used to say "timed out waiting for the enforcer", which
  sounded like a failure. The job always ran anyway, and running it a
  second time got you an "is already released" error. Worse, aegisctl's
  own 30-second deadline usually ran out first, so you saw "no reply
  from aegisd" instead. aegisd now waits 25 seconds, then tells you to
  check `aegisctl incidents show <id>` shortly.

## [0.2.0] - 2026-10-28

v0.1 watched and wrote things down. v0.2.0 is the first release that
acts. Audit mode is still the default and still changes nothing, so an
upgrade alone won't touch a single process. Set `mode = "enforce"` and
the tiers you've been reading about become real: a throttle-tier
incident is slowed down, and a quarantine-tier one is held in the
kernel, frozen and cut off from the network, where it waits until you
release it or kill it.

### Added

- **Enforce mode.** `mode = "enforce"` is no longer refused outright.
  aegisd now refuses it only when the BPF LSM is missing from
  `/sys/kernel/security/lsm` or `nft` isn't installed, and points at the
  `mode` line when it does. (#29, #30)
- **Throttle.** At the throttle tier the process tree moves into
  `aegis-incident-<id>.scope` under `aegis-throttle.slice`, limited by
  the new `[throttle]` settings: `cpu_quota_percent` (25% of one CPU)
  and `memory_high_mb` (256 MiB). It keeps running, and keeps being
  scored. (#29)
- **Quarantine.** At the quarantine tier the tree's members are held in
  the kernel, then moved into `aegis-incident-<id>-q.scope` under
  `aegis-quarantine.slice` with any children aegisd finds under them in
  `/proc`, frozen, and cut off by an nftables rule. A second walk after
  the freeze attaches anything new. For 30 seconds after the decision,
  each child the tree forks gets its own job: held and frozen under a
  quarantine, moved into the scope under a throttle. Pid 1, kthreadd,
  aegisd and the tree's ancestors are never touched. (#29)
- **Delegated incident scopes.** Both incident scopes are started with
  `Delegate=yes`, because systemd only lets a process join a running
  scope that way. Their cgroups stay root-owned, so a tree that isn't
  root gains nothing, and limits, freezing and kill still cover
  everything below the scope. The end-to-end suite now fails any
  enforce-mode scenario whose incident records a failed action.
- **The hold.** Thirteen BPF LSM programs refuse a held process fork and
  clone, connect, send, mount, `bpf()`, module loading, ptrace, writes
  through any file descriptor, new user namespaces, and any signal to
  aegisd. A process that isn't held costs one map lookup per hook.
  Separately, in audit mode too, no other process can ptrace aegisd,
  root included: `strace -p`, `gdb -p` and `/proc/<pid>/mem` get
  `EPERM`. Root can still stop it. (#26)
- **`aegisctl incidents release` and `kill`.** Release lifts a
  quarantined tree's holds while it's still frozen, thaws it and
  restores its network, or lifts a throttle's limits. Kill sends
  SIGKILL to a quarantined tree, frozen or not. Both work from the
  recorded actions, so they still work after a daemon restart and in
  audit mode. After a reboot there's nothing left to release: either
  one, on an incident from an earlier boot, touches nothing on the host
  and records it as ended. (#30)
- **Actions on the record.** Each incident now carries an `actions`
  list: what was done, to which pids, with the unit name or nft handle
  needed to undo it, and any error. Verdicts gain `throttled` and
  `quarantined`, which an incident only reaches once the action worked.
  Reaching one sends a record to telemetry with a reason starting
  `enforcement done:`. Incidents written by v0.1 still load. (#28)
- **Webhooks.** `[[telemetry.webhook]]` posts JSON or a Slack message
  each time an incident's verdict rises (`would_throttle`, `throttled`,
  `would_quarantine`, `quarantined`), and on every enforcement failure,
  including a job dropped because the enforcer's queue was full. They
  fire in audit mode too. (#33)
- **OTLP metrics.** Every 60 seconds aegisd sends its event, drop,
  enforcement and telemetry counters, and its open incidents by
  verdict, to `<endpoint>/v1/metrics`. (#34)
- **Signed releases.** Releases are published with a cosign signature
  over `SHA256SUMS`, build provenance attestations, and SPDX and
  CycloneDX SBOMs. [Installation](https://github.com/jamesconwaydev/aegis-v2/blob/v0.2.0/docs/installation.md#install-the-rpms)
  shows how to verify them. (#38)

### Changed

- **SELinux policy 0.2.0.** `aegisd_t` may now run `busctl`,
  `systemctl` and `nft`, talk to systemd over D-Bus, and hand `nft` to
  its own domain. Each rule fixes a denial seen on Rocky 10 while a
  throttle, a quarantine, a release and a kill ran. The unit gains
  `CAP_NET_ADMIN` and `AF_NETLINK` for `nft`, which makes six
  capabilities. (#31)
- **Dependencies.** `which` 8, `toml` 1.1 and `sha2` 0.11. (#24)

### Fixed

- **A preloaded library could scrub `LD_PRELOAD` before the check.**
  v0.1 read `/proc/<pid>/environ` a few milliseconds after each exec,
  and that's the process's own memory. The environment is now read in
  the kernel at exec, before any of the new image's code runs.
  Processes that were already running when aegisd started still get
  the `/proc` read. (#25)
- **Uninstalling left systemd holding on.** After `dnf remove`,
  `aegis.slice` stayed active and the removed unit stayed loaded. On
  erase the package now reloads systemd, and stops the aegis slices and
  deletes the `inet aegis` table when no incident scope is left. If any
  tree aegisd moved is still there, released ones included, it keeps
  all of that, warns you, and the
  [uninstall steps](https://github.com/jamesconwaydev/aegis-v2/blob/v0.2.0/docs/installation.md#uninstall)
  say how to end it.
- **The end-to-end SELinux check never looked.** Over ssh, `ausearch`
  read its stdin instead of the audit log and answered `<no matches>`
  every time, so the suite's "no denials" result for v0.1 proved
  nothing. It now reads the log and fails if it finds no events at all.
  The suite also gains eight enforce-mode scenarios, all run on Rocky
  10 with SELinux enforcing. (#49)

### Security

- **OTLP failures could log a credential.** The first failed export
  logged the HTTP client's error text, which can quote the request URL,
  and a URL can carry a token. aegisd now logs the status code or the
  kind of error instead, for OTLP and webhooks alike. (#33)

### Known limits

- The hold starts when aegisd writes the process into the kernel's
  map, not when the score crosses the line, so a few milliseconds of
  activity can land first.
- Writes made before the hold, including through a shared memory
  mapping, reach the disk. The overlay that would catch them arrives in
  v0.4.0.
- Holds don't survive an aegisd restart. The freeze and the network
  rule do.
- A child aegisd finds in `/proc` but never saw fork is frozen and cut
  off, not held, so it can act until the freeze. If the enforcer falls
  more than 30 seconds behind, children a throttled tree starts in that
  time can stay outside its limits.
- If the move into the quarantine scope fails, aegisd doesn't retry it.
  The tree stays held but not frozen, at `would_quarantine`. A restart
  doesn't retry the move either, and it lifts the holds, so after one
  the tree runs free until you kill or release it.
- `systemctl reload nftables`, or any full ruleset flush, deletes the
  `inet aegis` table and with it every quarantined tree's drop rule.
  They stay frozen. After that, rule handles can be reused
  within the boot, so release affected incidents one at a time. A fix
  that puts the table back is planned for v0.2.1.
- A frozen process looks frozen to anything that inspects it, and a
  released one stays under `aegis-quarantine.slice`.
- An environment longer than 32 KiB counts as unreadable, so the
  process gets no allowlist credit.
- The quarantined tree's traffic is dropped, not answered. The honeypot,
  and the nftables redirection that feeds it, are planned for v0.3.0.

The full list is in the
[threat model](https://github.com/jamesconwaydev/aegis-v2/blob/v0.2.0/docs/threat-model.md).

## [0.1.1] - 2026-10-21

Two fixes the new lab demo caught in the evidence v0.1.0 writes.

### Fixed

- A process that joined an incident at an exec was listed under the
  binary it was before the exec. The lab's copy of strace showed up as
  `/usr/bin/timeout`. Members are now recorded as the image they run;
  the evidence already named the right file.
- Evidence recorded each signal as a Rust debug string, such as
  `PtraceSystemDaemon { target: ProcKey { tgid: 1641528, start_time_ns: … } }`.
  The `signal` field now holds the signal's weight key (`tmp_exec`,
  `memfd_create`, `memfd_exec`, `ptrace_system_daemon`, `egress_scan`),
  and the attached pid or the scan's target count moves into the
  reason. Anything that parses `incident.json` or `timeline.jsonl`
  should expect the new names; incidents already on disk keep the old
  ones.

### Security

- OTLP export over https now uses rustls-webpki 0.103.16 and
  webpki-roots 1.0.10, for RUSTSEC-2026-0382 (certificate verification
  could accept distrusted intermediates) and RUSTSEC-2026-0381 (bundled
  roots trusted distrusted emSign intermediates).

## [0.1.0] - 2026-10-19

The first release, and it watches without touching. Install it, run it in
audit mode for a few days, and read what it would have done. Nothing on
the host is stopped, moved or rewritten yet; that starts in v0.2.0.

### Added

- eBPF probes for every committed exec, fork and exit, successful ptrace
  attaches, memfd_create and outbound TCP connects. The exec probe reports
  the file the kernel actually ran, so a script in `/tmp` shows up as the
  script, not as `/bin/sh`, and a memfd or tmpfs binary is flagged however
  it was reached.
- A risk score for every process that halves after 30 seconds of quiet.
  Running from a temp directory adds 25, creating a memfd 20, running one
  65, attaching to a system daemon 45, and a burst of outbound connects 40.
  Repeats of the same kind don't stack. Cross 50 and you get a
  `would_throttle` incident; cross 80 and it's `would_quarantine`.
- Incidents that follow the attack, not the PID. Once one process crosses
  the line, its children join the same incident, and the incident is
  judged on everything they did between them.
- Allowlists that can't be satisfied by a name. dnf, gdb, nmap, runc and
  friends are forgiven only when the binary is owned by an installed
  package, matches the package's SHA-256, and is the same inode the kernel
  executed. A process loaded with `LD_PRELOAD`, `LD_AUDIT` or
  `LD_LIBRARY_PATH`, or one that has been ptrace-attached, gets no
  forgiveness at all.
- Incidents on disk under `/var/lib/aegis-v2/incidents`, written
  atomically, with a timeline of each decision and every process involved.
- Telemetry to journald, a JSON-lines file and OTLP logs over http or
  https with auth headers. A slow collector costs you records, never
  detection.
- `aegisctl status`, `preflight` and `incidents list | show | timeline`,
  all with `--json`. Text pulled from an incident is escaped before it
  reaches your terminal.
- RPMs for x86_64 and aarch64: a hardened systemd unit with five
  capabilities, and an SELinux module that confines aegisd to its own
  `aegisd_t` domain. It runs in enforcing mode with no denials across the
  end-to-end suite. OTLP needs `setsebool -P aegisd_can_network_connect 1`.
- `cargo xtask e2e`, which installs the RPMs on a disposable test host and
  runs twelve attack and everyday-admin scenarios, including a container
  start and an ssh login that must stay quiet.
- CI on every pull request, a licence and advisory audit, and a tag-driven
  release that builds both architectures and publishes checksums.
- A README and a full set of docs, including a threat model that says
  plainly what v0.1.0 can and can't see.

### Known limits

- Audit mode only. `mode = "enforce"` is refused at startup.
- The injection checks are best effort: a library can scrub its own
  environment, and a tracer that attaches before exec isn't seen. Capture
  in the kernel is planned for v0.2.0.
- UDP, and scans spread one connection per process, aren't detected.
- Binaries on btrfs subvolumes, overlay roots and inside containers stay
  unverified, so their allowlist entries don't apply.

The [threat model](docs/threat-model.md) has the full list.

[Unreleased]: https://github.com/jamesconwaydev/aegis-v2/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/jamesconwaydev/aegis-v2/compare/v0.2.3...v0.3.0
[0.2.3]: https://github.com/jamesconwaydev/aegis-v2/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/jamesconwaydev/aegis-v2/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/jamesconwaydev/aegis-v2/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/jamesconwaydev/aegis-v2/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/jamesconwaydev/aegis-v2/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/jamesconwaydev/aegis-v2/releases/tag/v0.1.0
