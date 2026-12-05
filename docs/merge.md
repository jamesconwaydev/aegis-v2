# Merging and discarding a box

From v0.4.0.

A boxed tree ran on a copy of your filesystem, and everything it wrote
stayed in its box. Once it's dead, you decide what happens to that.
Usually the answer is nothing: you read the changes, you discard the
box. But a box can hold a false positive, a deploy script or a
backup job aegisd didn't know, and then you want some of what it
wrote. `aegisctl incidents merge` puts the changes you approve onto the
host, one path at a time, and `aegisctl incidents discard` deletes the
box.

Both run as root, read the box's files themselves, and work with
aegisd stopped. Neither asks aegisd anything.

## Before you merge

Kill the box first. Merge won't read a box that's still running,
because a source that's moving can't be copied faithfully:

```sh
sudo aegisctl incidents kill AEG-20261019-093000-0123456789abcdef
```

Then look at what it changed:

```sh
sudo aegisctl incidents diff AEG-20261019-093000-0123456789abcdef
```

[`incidents diff`](aegisctl.md#incidents-diff-id) lists every change,
with device nodes and setuid, setgid and file-capability files flagged.
That list is what merge works from.

## Seeing what merge would do

`--dry-run` prints each operation and does nothing:

```sh
sudo aegisctl incidents merge AEG-20261019-093000-0123456789abcdef \
    --dry-run --approve /etc/crontab /usr/local/bin/report /usr/local/bin/.u
```

<!-- markdownlint-disable MD013 -->
```text
write /etc/crontab (0:0 0644 +acl, 451 bytes)
skip /etc/passwd not approved
conflict /usr/local/bin/report changed on the host since the quarantine; --confirm /usr/local/bin/report merges it anyway
skip /usr/local/bin/.u setuid, setgid or file capabilities; needs --allow-privileged
1 to do, 3 skipped
```
<!-- markdownlint-enable MD013 -->

Each operation says what you'd be agreeing to. A file shows the owner
and group (as numbers: the box's, which are the host's too), its mode
in octal, `+acl` if a POSIX ACL comes with it, and its size. A link
shows where it points. A directory that's already on the host shows as
`chown/chmod`, since only its owner, mode and times change. With
`--allow-privileged`, a privileged file adds
`privileged: setuid/setgid/caps kept`.

Run it again without `--dry-run`, with the same flags, and merge does
exactly that list. The two come from one plan, built once per run, so
the dry run can't promise something the real one does differently. Give
`--dry-run` no approvals at all and it shows the whole box as
`--approve-all` would merge it, with a line saying so.

## Approving changes

Nothing you haven't approved is touched. There are three ways to say
yes:

- `--approve <path>...`: these host paths, as `diff` prints them.
- `--approve-all`: every change. The refusals below still apply.
- Neither, at a terminal: merge plans the whole box and asks about
  each path in turn, showing every operation on it (a delete and the
  write that replaces it come as one question). `y` merges it, `n`
  skips it, `q` skips it and everything after it, and so does the end
  of input. Anything else counts as `n`. After a `q`, merge says how
  many it's about to merge and gets on with it. With no terminal and no
  approvals, nothing is merged, and the log says so for every path.

## What merge does

<!-- markdownlint-disable MD013 -->
| The box                           | On the host                                                   |
| --------------------------------- | ------------------------------------------------------------- |
| added, modified or changed a file | written beside the target, synced, renamed over it            |
| made or changed a directory       | made, or the one there given the box's owner, mode and times  |
| made or changed a link            | made beside the target and renamed over it; never followed    |
| deleted something                 | deleted; a directory only if it's empty                       |
| replaced a whole directory        | one delete for each host entry the box doesn't have           |
<!-- markdownlint-enable MD013 -->

A file arrives whole or not at all. Merge writes it under a temporary
name in the same directory, gives it the box copy's owner, mode,
timestamps, POSIX ACLs and `user.*` extended attributes, syncs it,
looks at the target one last time, and renames it over. If the target
changed in the meantime, or something appeared where the plan saw
nothing, that path is a conflict and nothing replaces it. If any of
that fails, the temporary file is removed and your file is as it was.
The one exception is merge itself being killed mid-write, which can
leave a `.aegis-merge.<pid>.<n>` file beside the target; delete it.

Holes in a sparse file stay holes. A box that made a 200 GB file with
`truncate` and wrote a few bytes takes a few bytes on the host, not
200 GB, and the size in the plan line tells you what you're getting.

Two attributes never come across. `trusted.overlay.*` is the overlay's
own bookkeeping. `security.selinux` is the box's say on the label, and
the box doesn't get a say: merge runs `restorecon -F` on every path it
writes, so your policy decides the whole label, SELinux user included,
exactly as `matchpathcon` gives it. If `restorecon` fails on a path,
merge prints it with the failures, counts it as not relabelled, and
exits 1.

A directory the box replaced whole (it deleted everything in it, then
wrote some of it again) shows up as the deletions that implies, one per
host entry the box no longer has. Each needs its own approval, so
`--approve /etc/app` alone never empties `/etc/app`. Merge doesn't
delete a directory that still has something in it; that one fails, says
so, and stays.

## What merge refuses

Some changes never leave the box, whatever you approve:

- Device nodes, FIFOs and sockets. Merge has no way to make one, and
  wouldn't if it did.
- A file the box made setuid, setgid or with file capabilities, unless
  you add `--allow-privileged`. With it, those bits come across too.
- Anything on a filesystem only the box had (`(box only)` in `diff`).
  There's no host path to merge it to.

And some boxes it won't merge from at all:

- A box that's still running, or whose image is still mounted at
  `box/upper`.
- An image that wasn't unmounted cleanly. Its log was never replayed,
  so its newest changes may be missing, and a merge from it could put
  half a file's history on your host.
- A box `diff` couldn't walk all of, because it hit a cap or couldn't
  read an entry. Merging from part of the picture could delete host
  files the box still has, in the part nobody saw.

## Conflicts

Your host kept running while the box did. Merge won't overwrite your
changes with the box's without asking, so these are conflicts:

- The host path changed after the tree was frozen: its ctime is later
  than the incident's baseline.
- The box made something where the host now has one. That includes a
  file the host made after the quarantine at a path the box also wrote:
  where the filesystem records when a file was born (XFS does), merge
  tells the two apart, whatever `diff` calls the change.
- The directory it goes in has gone from the host.
- A link sits somewhere on the host path. Merge reaches every target
  from `/`, a component at a time, and never follows a link to get
  there.
- Two of the box's mounts wrote the same host path.

A conflict is skipped and logged. For the first two, if you've checked
and want the box's copy anyway, approve it and add
`--confirm <path>...`. The other three can't be confirmed: there's
nowhere safe to write, or no one copy to write there.

Merge checks again just before it touches each path, and once more
just before a rename. If the target changed between the plan and the
write, even by a `chmod`, that path becomes a conflict and the rest go
ahead.

That last look and the rename are still two system calls, and Linux has
no rename that first checks what it replaces. So a host process that
writes the target in that sliver of time loses its write. Only your
host's own processes can do that; the box is dead. Where nothing was
there at the plan, the rename refuses to replace whatever appeared,
and that path is a conflict. A filesystem that can't rename that way
(NFS, some FUSE ones) fails the step rather than fall back to a plain
rename. A directory merge makes is checked before anything is set on
it: the one it opens must be the one it looked up and owned by root,
so one swapped in by another user is left alone.

A few things that look odd and are on purpose:

- If a directory on the host path was swapped for a link, the link
  itself shows up as a conflict you can confirm. Confirming deletes the
  link and makes a real directory there; nothing is ever written
  through it. Its contents then wait for a second run, since this one
  planned them while the link was still there.
- Run merge again after a merge and the files it wrote show up as
  conflicts: writing them changed their ctime, after the baseline.
  That's merge refusing to overwrite what it can't tell from your own
  later change. Skip them.
- Merge follows the host's own mounts. If another filesystem is
  mounted on the host below a mount the tree used, a change below that
  point is written to that filesystem, as anything at that path would
  be.

Why ctime? You can set a file's mtime back, but not its ctime, and
ctime moves on any change to the bytes, owner, mode or extended
attributes. It does depend on the clock, though. If the host's clock
was stepped backwards after the quarantine, a change made then can
carry a ctime from before the baseline and slip past. Merge would
then overwrite it. If your clock jumped, read `diff` closely and
approve paths one by one.

## The merge log

Every operation and every skip goes into `box/merge.log` in the
incident directory, one line each, with the time in Unix seconds and
names escaped as `diff` escapes them:

<!-- markdownlint-disable MD013 -->
```text
1765011200 write /etc/crontab
1765011200 skip /etc/passwd not approved
1765011200 conflict /usr/local/bin/report changed on the host since the quarantine; --confirm /usr/local/bin/report merges it anyway
```
<!-- markdownlint-enable MD013 -->

A `restorecon` that failed is noted at the end of its path's line.
[`incidents show`](aegisctl.md#incidents-show-id) adds the log up in its
box section, such as `2 merged, 1 skipped, 1 conflict`. It counts each
path once, by its latest line, so after several runs the counts say
where the box stands now, not how many times you asked. It reads the
first 16 MiB of the log, and says so if there's more.

Merge exits 0 when it did everything it planned. If any step failed,
became a conflict under it, or wasn't relabelled, it exits 1 and lists
those after its summary. A path you named with `--approve` that didn't
land for any reason (a conflict, a device, setuid without
`--allow-privileged`, box only, seeded) also makes it exit 1, with a
line saying so, so a script can tell. `--approve-all` names no single
path, so there only the failures above count.

## Allowlisting the executable

If the incident was a false positive, `--allow` also stops aegisd
flagging that program again. It writes to
`/etc/aegis-v2/allowlist.d/10-aegisctl.toml`, a file that belongs to
aegisctl: it rewrites it whole each time and never touches a drop-in
you wrote. Drop-ins load in name order and a later one wins, so any
rule of yours in a file that sorts after it, `custom.toml` included,
overrides what `--allow` wrote. It adds a SHA-256 pin for the incident's root executable,
always. It adds the root executable to a list only for a signal the
root process fired itself:

| Signal                          | List             |
| ------------------------------- | ---------------- |
| `memfd_create`, `memfd_exec`    | `memfd_callers`  |
| `ptrace_system_daemon`          | `ptrace_tracers` |
| `egress_scan`                   | `scan_binaries`  |
| anything else                   | the pin alone    |

The incident's evidence doesn't say which process fired what, but its
timeline does: each line names the process that made that decision.
So if another process in the tree fired a signal (a tracer it started,
say), the root executable doesn't go on that list. Instead, merge
prints a line for that signal naming the executable and pid that fired
it, so you can write a rule for it by hand if you trust it. If the
timeline doesn't say, the line says that, and you get the pin alone.

If the root executable is a shell or a language runtime (`sh`, `bash`,
`python3`, `node` and the like), merge warns you: a list entry for it
forgives every script it runs.

The pin is the hash the box took of the executable before it moved the
tree. `--allow` refuses if the file on the host no longer hashes to
that, checked both before the merge and after it, or if the box never
recorded a hash. Then nothing is added.

It doesn't reload aegisd for you; it prints the line that does:

```sh
sudo systemctl reload aegisd
```

## Discarding a box

```sh
sudo aegisctl incidents discard AEG-20261019-093000-0123456789abcdef
```

Discard deletes the incident's `box/` directory: the image and
everything the tree wrote. The incident itself, its timeline and its
evidence stay. Before it deletes anything, it tells you how many
changes were never merged and asks; `--yes` skips the question, and
without a terminal you need it. Like merge, it refuses a box that's
still running, and one whose image is still mounted.
