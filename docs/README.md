# Aegis v2 documentation

These pages describe v0.4 (currently v0.4.0). Where a page mentions
something later releases will add, it says so and links to the
[roadmap](roadmap.md).

## Getting started

- [Overview](overview.md): what Aegis is, and the words the rest of the
  docs use.
- [Installation](installation.md): install the RPMs, start the daemon,
  remove it again.
- [Preflight](preflight.md): every host check `aegisctl preflight` runs,
  and how to fix each one.

## Running it

- [Configuration](configuration.md): every setting in
  `/etc/aegis-v2/config.toml` and the allowlist drop-ins.
- [Scoring](scoring.md): the weights, decay, thresholds, and how to
  baseline a host in audit mode.
- [Honeypot mode](honeypot.md): watching a quarantined tree talk to a
  fake internet, and what it leaves in the incident.
- [Incidents](incidents.md): what an incident is, where it lives, and
  how to read one.
- [Telemetry](telemetry.md): the journald, JSON-lines and OTLP outputs,
  field by field.
- [aegisctl](aegisctl.md): every command, flag and exit code.
- [The box](box.md): letting a caught tree run on as a copy, its
  writes kept off your disk, and what it costs.
- [Merging and discarding a box](merge.md): putting what a boxed tree
  wrote back on the host, path by path, or deleting it.
- [SELinux](selinux.md): the `aegisd_t`, `aegis_honeypot_t` and
  `aegis_box_t` domains and the one boolean.

## Knowing its limits

- [Threat model](threat-model.md): what Aegis sees, what it can't, and
  the known gaps.
- [Troubleshooting](troubleshooting.md): symptoms and fixes.
- [FAQ](faq.md): short answers to common questions.

## Working on Aegis

- [Architecture](architecture.md): the crates, probes and pipeline.
- [Development](development.md): building, testing, the e2e harness.
- [Releasing](releasing.md): versioning and cutting a release.
- [Roadmap](roadmap.md): what's shipped, and what's planned after it.
