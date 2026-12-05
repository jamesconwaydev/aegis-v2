# Configuration

aegisd reads one main file and a directory of allowlist drop-ins:

- `/etc/aegis-v2/config.toml`: everything
- `/etc/aegis-v2/allowlist.d/*.toml`: allowlist rules only

Every setting has a built-in default, and the shipped `config.toml`
spells each one out, so an empty file behaves exactly like the shipped
one. Change what you need and leave the rest.

## Applying changes

Check a file before you load it:

```sh
aegisd --check-config
```

That loads the config and drop-ins, prints any warnings, and exits 0 if
they're valid or 78 with the error if not. It never starts the daemon.

Then reload:

```sh
systemctl reload aegisd
```

A reload that fails is logged, and the running config stays. What a
reload applies:

| Setting                                            | On reload    |
| -------------------------------------------------- | ------------ |
| `[general]`, `mode` and thresholds                 | applied      |
| `[scoring]`, `[scoring.weights]`, `[scoring.scan]` | applied      |
| `[allowlist]` and every drop-in, pins included     | applied      |
| `[quarantine]`, `[box]` and `[honeypot]`           | applied      |
| `[throttle]`, `[telemetry]`, `[incidents]`         | next restart |

Scores already built up carry over a reload, and decay at the new
half-life from then on. A reload empties the verification cache, so
every allowlisted and pinned path is checked again, and every process
running a pinned binary is verified again.

The honeypot itself reads `[honeypot]` only when it starts, so after
changing that table, restart `aegis-honeypot.service` too; see
[honeypot mode](honeypot.md#changing-the-settings).

## Errors

The file is strict. An unknown key, a wrong type or an out-of-range value
is an error, reported with the file, line and column (wrapped here to
fit the page):

```text
/etc/aegis-v2/config.toml:2:8: enforce mode needs nftables (dnf
install nftables)
```

An invalid file at startup stops aegisd with exit status 78, and the
unit doesn't retry. Fix the file and start it again.

## `[general]`

| Key                          | Type    | Default   |
| ---------------------------- | ------- | --------- |
| `mode`                       | string  | `"audit"` |
| `score_threshold_throttle`   | integer | `50`      |
| `score_threshold_quarantine` | integer | `80`      |

- `mode`: `"audit"` scores and records what Aegis would do, and
  changes nothing. `"enforce"` also does it: a throttle-tier incident's
  tree is limited, and a quarantine-tier one is held, frozen and cut off
  (see the [overview](overview.md#throttle-and-quarantine)), or watched
  in the honeypot first if [`network`](#quarantine) says so. aegisd
  refuses `"enforce"` unless the BPF LSM is on (`bpf` in
  `/sys/kernel/security/lsm`; see [preflight](preflight.md#bpf-lsm))
  and a file exists at `/usr/sbin/nft` or `/usr/bin/nft`. The check
  accepts either, but enforce mode runs `/usr/sbin/nft`, which is where
  Rocky's `nftables` package installs it. The error points at the
  `mode` line, as above. A reload that fails this check
  keeps the old configuration.

  A reload to `"audit"` stops new actions at once, including any still
  queued, but undoes nothing already done. Release or kill those with
  [aegisctl](aegisctl.md#incidents-release-id), which works in either
  mode.

- `score_threshold_throttle`: A score at or above this records
  `would_throttle`, or throttles in enforce mode. Must be lower than
  `score_threshold_quarantine`.

- `score_threshold_quarantine`: A score at or above this records
  `would_quarantine`, or quarantines in enforce mode.

## `[scoring]`

| Key              | Type  | Default | Rule |
| ---------------- | ----- | ------- | ---- |
| `half_life_secs` | float | `30.0`  | > 0  |

- `half_life_secs`: How long a signal's contribution takes to halve when
  nothing new happens.

## `[scoring.weights]`

Every weight is a float, 0 or more. Setting one to 0 turns that signal
off.

| Key                    | Default | Signal                     |
| ---------------------- | ------- | -------------------------- |
| `tmp_exec`             | `25.0`  | exec from a temp directory |
| `memfd_create`         | `20.0`  | a call to `memfd_create`   |
| `memfd_exec`           | `65.0`  | exec of a memfd            |
| `ptrace_system_daemon` | `45.0`  | ptrace attach to a daemon  |
| `egress_scan`          | `40.0`  | an outbound connect burst  |

[Scoring](scoring.md) defines each signal.

## `[scoring.scan]`

What counts as an egress scan: either count reached inside the window.

| Key                | Type    | Default | Rule |
| ------------------ | ------- | ------- | ---- |
| `window_secs`      | float   | `2.0`   | > 0  |
| `distinct_targets` | integer | `20`    | ≥ 1  |
| `failed_connects`  | integer | `10`    | ≥ 1  |

- `window_secs`: The sliding window, per process.

- `distinct_targets`: Distinct (address, port) pairs connected to inside
  the window.

- `failed_connects`: Outbound connects that failed inside the window:
  refused, timed out, reset, or any other socket error.

## `[allowlist]`

Every list defaults to empty in the code. The package fills them in
`allowlist.d/00-default.toml`; see [the default allowlist](#the-default-allowlist).

Paths must be absolute. A bare name such as `"dnf"` is an error, since a
process can call itself anything. An entry only counts for a binary that
verifies: RPM-owned and unchanged, or matching a pin. Name the real
file: a symlink, FIFO or device at a listed path never verifies.

The paths on these lists and in `pinned` are also the only executables
aegisd verifies at all. Every other binary shows as `unverified` in
incidents, which changes nothing about its score.

Even a verified binary gets no credit when the process was started with
`LD_PRELOAD`, `LD_AUDIT` or `LD_LIBRARY_PATH`, when its environment
can't be read, or after a debugger attached to it. See
[scoring](scoring.md#when-an-allowlist-is-withheld).

| Key                                 | Forgives                     |
| ----------------------------------- | ---------------------------- |
| `excluded_parent_processes` (paths) | `tmp_exec`                   |
| `memfd_callers` (paths)             | `memfd_create`, `memfd_exec` |
| `ptrace_tracers` (paths)            | `ptrace_system_daemon`       |
| `scan_binaries` (paths)             | `egress_scan`                |
| `excluded_selinux_domains` (types)  | `tmp_exec`, `memfd_create`   |
| `pinned` (path = SHA-256)           | nothing on its own           |

- `excluded_parent_processes`: A temp-directory exec is forgiven when the
  parent of the process doing the exec is on this list. Only the immediate
  parent counts.

- `memfd_callers`: Forgives `memfd_create` from a listed binary, and an
  exec of a memfd by a listed binary. `runc` and `crun` need both: they
  copy themselves into a memfd and run that on every container start.

- `ptrace_tracers`: Forgives a listed debugger attaching to a system daemon.

- `scan_binaries`: Forgives an egress scan from a listed binary, but only
  when it runs as root (uid 0) and has a controlling terminal: someone is
  at the keyboard.

- `excluded_selinux_domains`: SELinux types, such as `"rpm_t"`. A process
  running in one is forgiven `tmp_exec` and `memfd_create`. `unconfined_t`
  is ignored even if listed, and listing it prints a warning: every root
  shell runs in it. So is `aegis_box_t`, the box helper's unconfined
  domain, which an unconfined user can enter.

- `pinned`: Trust a binary that isn't in the RPM database. The key is its
  absolute path, the value its SHA-256 as exactly 64 hex characters. A
  pinned binary whose hash doesn't match verifies as `modified`. A pin is
  checked before the RPM database, so pinning an RPM-owned path replaces
  the RPM check for it. Pinning makes a binary verify; it still needs to
  be on one of the lists above to be forgiven anything.

```toml
[allowlist]
scan_binaries = ["/opt/tools/scanner"]

[allowlist.pinned]
"/opt/tools/scanner" = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
```

## Drop-ins

Files in `/etc/aegis-v2/allowlist.d/` ending in `.toml` are read after
the main file, in lexical order. Files starting with a dot are skipped.
A drop-in may contain only an `[allowlist]` table.

Lists in drop-ins add to the main file's lists. A pin for a path that's
already pinned replaces the earlier pin, so a later file can re-pin a
binary.

Put your own rules in a file that sorts after the shipped ones, such as
`50-site.toml`, so a package upgrade never touches them.

## The default allowlist

`allowlist.d/00-default.toml`, as shipped:

- `excluded_parent_processes`: `/usr/bin/ansible-playbook`,
  `/usr/bin/dnf`, `/usr/bin/rpm`, `/usr/bin/podman`, `/usr/bin/cargo`,
  `/usr/bin/pip3`
- `memfd_callers`: `/usr/bin/podman`, `/usr/bin/pipewire`,
  `/usr/bin/gnome-shell`, `/usr/bin/runc`, `/usr/bin/crun`,
  `/usr/lib/systemd/systemd`, `/usr/libexec/cockpit-tls`
- `ptrace_tracers`: `/usr/bin/gdb`, `/usr/bin/strace`, `/usr/bin/perf`
- `scan_binaries`: `/usr/bin/nmap`
- `excluded_selinux_domains`: empty, on purpose

systemd and cockpit-tls are there because systemd 255 and later hands
each unit's settings to `systemd-executor` in a memfd, and cockpit-tls
creates memfds as it serves. Without them, pid 1 alone would score on
every unit start.

`allowlist.d/01-aegis-box.toml` comes with the package too, from
v0.4.0. It puts the box helper, `/usr/libexec/aegis-v2/aegis-box`, on
`memfd_callers` and pins it by the SHA-256 of the build in the same
package: the helper starts each box from a sealed memfd copy of itself,
and a name alone never forgives that. It isn't a config file, so every
upgrade replaces it with the new build's hash. Don't edit it; to change
it, re-pin the path in a later drop-in.

## `[quarantine]`

| Key                   | Type    | Default    | Rule                         |
| --------------------- | ------- | ---------- | ---------------------------- |
| `network`             | string  | `"drop"`   | `"drop"` or `"honeypot"`     |
| `filesystem`          | string  | `"refuse"` | `"refuse"` or `"overlay"`    |
| `auto_expire_seconds` | integer | `3600`     | ≥ 1                          |
| `overlay_max_size_mb` | integer | `512`      | ≥ 1; ≥ 300 with `"overlay"`  |

- `network`: What a quarantined tree can reach, in enforce mode.
  `"drop"` holds it, freezes it and cuts it off, as v0.2 did.
  `"honeypot"` (from v0.3.0) keeps it running with its network sent to
  the honeypot on loopback, then freezes it once
  `auto_expire_seconds` have passed. It needs `aegis-honeypot.socket`
  running; while nothing listens there, quarantines fall back to drop.
  Audit mode ignores it. See [honeypot mode](honeypot.md).

- `filesystem`: Where a quarantined tree's writes go, in enforce mode.
  With `"overlay"` (from v0.4.0) and `network = "drop"`, the tree still
  runs: I move it into a box with no network, and it carries on there.
  `"refuse"` freezes it instead, exactly as v0.3 did. In a box, its
  writes go to a scratch layer and never reach your files. Only trees
  in the host's mount namespace are boxed; a sandboxed service, such as
  most packaged daemons, is frozen as with `"refuse"`. So is a tree
  with any process in a confined SELinux domain: only trees running in
  `unconfined_t` or `unconfined_service_t` are boxed, because criu
  restores a task's label before its credentials (see
  [SELinux](selinux.md#the-box-helper-aegis_box_t)). The two keys are
  independent, so `"overlay"` with `"honeypot"` boxes the tree and
  points its network at the honeypot. It needs criu and
  `aegis-box@.service`; if either is missing, aegisd warns at start and
  quarantines get v0.3 behaviour. It also needs `[incidents] dir` left
  at its default: the helper and the SELinux policy know no other
  directory, so aegisd refuses the config otherwise. Audit mode accepts
  it and does nothing with it.

- `auto_expire_seconds`: With `network = "honeypot"`, how long a
  quarantined tree is observed before it's frozen, counted from the
  moment its network opens. With `filesystem = "overlay"`, how long a
  box runs. `"drop"` with `"refuse"` doesn't use it.

- `overlay_max_size_mb`: MiB a box may write. With `"overlay"` it must
  be at least 300; `"refuse"` doesn't use it.

A reload that sets `network` back to `"drop"` freezes every tree being
observed, as if its window had ended.

## `[box]`

Enforce mode with `filesystem = "overlay"` only: the limits of a box.

| Key             | Type    | Default | Rule  |
| --------------- | ------- | ------- | ----- |
| `max_incidents` | integer | `4`     | ≥ 1   |
| `max_memory_mb` | integer | `1024`  | ≥ 256 |
| `max_tasks`     | integer | `256`   | ≥ 1   |
| `keep_images`   | bool    | `false` |       |

- `max_incidents`: Boxes running at once. Past it, a new quarantine
  gets v0.3 behaviour.

- `max_memory_mb`: MiB, the most `memory.high` a box gets. A tree whose
  resident size plus 128 MiB is over it isn't boxed, so below 256
  hardly any tree would be. It's a soft limit: a box that hits it is
  slowed and then frozen, never killed by
  Aegis.

- `max_tasks`: `pids.max` in a box.

- `keep_images`: Keep criu's memory images after the tree has moved.
  They hold everything the tree had in memory, secrets included, so
  leave it off unless you need them.

```toml
[general]
mode = "enforce"

[quarantine]
filesystem = "overlay"

[box]
max_incidents = 2
```

## `[honeypot]`

Enforce mode with `network = "honeypot"` only. aegisd hands this table,
and nothing else from the config, to the honeypot.

| Key                 | Type    | Default   | Rule           |
| ------------------- | ------- | --------- | -------------- |
| `tcp_port`          | integer | `2580`    | 1024 to 65535  |
| `dns_port`          | integer | `2553`    | 1024 to 65535  |
| `max_session_bytes` | integer | `4194304` | ≥ 1            |
| `session_seconds`   | integer | `300`     | ≥ 1            |
| `max_tasks`         | integer | `256`     | ≥ 1            |
| `max_incidents`     | integer | `32`      | ≥ 1            |

- `tcp_port`: Where every redirected TCP connection lands, whatever port
  the tree was after. Must differ from `dns_port`.

- `dns_port`: Where redirected DNS queries land, over UDP and TCP.

  `aegis-honeypot.socket` has to listen on the same two ports, and the
  SELinux policy only labels the defaults.
  [Honeypot mode](honeypot.md#changing-the-settings) has the three
  edits that move them.

- `max_session_bytes`: Most bytes kept from one session. Past it the
  session is closed and marked truncated.

- `session_seconds`: Longest one session may run.

- `max_tasks`: `pids.max` on an observed tree's scope, so a fork bomb
  stops there.

- `max_incidents`: Trees observed at once. Past it, a new quarantine
  gets drop mode.

```toml
[general]
mode = "enforce"

[quarantine]
network = "honeypot"
auto_expire_seconds = 1800
```

## `[throttle]`

Enforce mode only: the limits a throttled tree runs under.

| Key                 | Type    | Default | Rule     |
| ------------------- | ------- | ------- | -------- |
| `cpu_quota_percent` | integer | `25`    | 1 to 100 |
| `memory_high_mb`    | integer | `256`   | ≥ 16     |

- `cpu_quota_percent`: Percent of one CPU the whole tree may use.

- `memory_high_mb`: MiB. Above this the kernel reclaims the tree's
  memory hard and slows it down. It's a soft limit, not a kill.

## `[incidents]`

| Key   | Type | Default                         |
| ----- | ---- | ------------------------------- |
| `dir` | path | `"/var/lib/aegis-v2/incidents"` |

- `dir`: Where incidents are written. The systemd unit only lets aegisd write
  under `/var/lib/aegis-v2`, and so does the SELinux policy, so keep it
  there. With `filesystem = "overlay"` it must be the default exactly,
  since the box helper looks for its job there and nowhere else; aegisd
  refuses any other value, naming both settings, and `aegisctl
  preflight` fails its `box` line.

## `[telemetry]`

journald is always on and has no setting. The other sinks are off
until you add them.

| Key       | Type           | Default |
| --------- | -------------- | ------- |
| `jsonl`   | path           | unset   |
| `otlp`    | table          | unset   |
| `webhook` | array of table | unset   |

- `jsonl`: Append one JSON line per record to this file, created with mode 0600.
  It has to live under `/var/log/aegis-v2`: the unit makes the rest of
  the filesystem read-only, and the SELinux policy agrees.

### `[telemetry.otlp]`

| Key            | Type    | Default    |
| -------------- | ------- | ---------- |
| `endpoint`     | string  | (required) |
| `headers`      | table   | empty      |
| `timeout_secs` | integer | `5`        |

- `endpoint`: Base URL of an OTLP/HTTP collector, `http://` or `https://`.
  Records go to `<endpoint>/v1/logs` and metrics to
  `<endpoint>/v1/metrics`; an endpoint that already ends in `/v1/logs`
  has that trimmed first. A URL with credentials (`user:pass@host`) is
  rejected; use `headers`.

- `headers`: Extra HTTP headers on every request, typically for a token.
  Names must be valid HTTP tokens and values can't hold control
  characters. Values are never logged.

- `timeout_secs`: Per-request timeout, at least 1.

```toml
[telemetry]
jsonl = "/var/log/aegis-v2/events.jsonl"

[telemetry.otlp]
endpoint = "https://otel.example.com:4318"
timeout_secs = 5

[telemetry.otlp.headers]
Authorization = "Bearer <token>"
```

OTLP needs one more step on an SELinux host; see
[telemetry](telemetry.md#otlp).

### `[[telemetry.webhook]]`

One table per target: `url` (required, `http://` or `https://`),
`format` (`"json"`, the default, or `"slack"`), `headers` and
`timeout_secs` (default 5). The URL rules match OTLP's.
[Telemetry](telemetry.md#webhooks) covers when a webhook fires and what
it sends.

The config file is mode 0600 in a 0750 directory, root only, because it
may hold that token, or a webhook URL that works as one.

## Command-line flags

The unit runs `aegisd` with no flags. These exist for testing and
`--check-config`:

- `--config <path>`: the main file. Default `/etc/aegis-v2/config.toml`.
- `--allowlist-dir <dir>`: the drop-in directory. Default: `allowlist.d`
  beside `--config`.
- `--socket <path>`: the control socket. Default
  `/run/aegis-v2/aegisd.sock`.
- `--check-config`: load and check the configuration, print any
  warnings, and exit.
- `--debug`: log every scoring decision to stderr, which the unit sends
  to journald.
- `--version`, `--help`.
