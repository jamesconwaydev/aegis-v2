// SPDX-License-Identifier: MIT OR Apache-2.0
//! Loads the probes and streams their events.
//!
//! The eBPF object reads kernel structs at offsets we look up here, in
//! the running kernel's BTF, and patch into its `OFFSETS` global. Rust
//! has no CO-RE, and bindings generated from one kernel's BTF would go
//! stale with the next kernel update, so nothing is baked in at build
//! time.

mod btf;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use aegis_common::{Event, Hold, KernelOffsets, HOLD_DUMPING};
use aegis_proto::ProbeStatus;
use anyhow::{anyhow, Context as _, Result};
use aya::{
    maps::{Array, HashMap, MapData, MapError, PerCpuArray, RingBuf},
    programs::{
        cgroup_skb::CgroupSkbLinkId, BtfTracePoint, CgroupAttachMode, CgroupSkb,
        CgroupSkbAttachType, Lsm, TracePoint,
    },
    Ebpf, EbpfLoader,
};
use tokio::{
    io::{unix::AsyncFd, Interest},
    sync::mpsc,
};

use crate::proctable::ProcKey;

const BTF_PATH: &str = "/sys/kernel/btf/vmlinux";

pub struct Config {
    /// Events buffered between the ring buffer reader and the consumer.
    /// When it fills, the reader stops draining and the kernel side
    /// counts what it can't write in `DROPPED`.
    pub channel_capacity: usize,
}

pub struct EbpfHandle {
    // Owns the loaded programs; dropping it, and the guard's share,
    // detaches them.
    _ebpf: Arc<Mutex<Ebpf>>,
    dropped: PerCpuArray<MapData, u64>,
    probes: Vec<ProbeStatus>,
    /// Times the devices a hold refuses couldn't be read or written:
    /// shared with `holds`, for `aegisctl status`.
    hold_dev_errors: Arc<AtomicU64>,
    /// Taken by the enforcer at startup.
    pub holds: Holds,
    /// Taken by the enforcer at startup.
    pub guard: Option<EgressGuard>,
}

/// `aegis_guard` on each observed tree's scope: it drops whatever a
/// socket made there sends unless it is for the honeypot, so a flushed
/// nft table never sends the tree to the real network. Attached per
/// scope, not to the slice, so a released tree, which stays in its
/// scope, gets its network back once the link is gone.
pub struct EgressGuard {
    ebpf: Arc<Mutex<Ebpf>>,
    ports: Array<MapData, u16>,
    links: std::collections::HashMap<String, CgroupSkbLinkId>,
}

impl crate::enforce::enforcer::Guard for EgressGuard {
    fn attach(&mut self, cgroup: &str, tcp: u16, dns: u16) -> Result<()> {
        self.ports
            .set(0, &tcp, 0)
            .context("setting the guard's ports")?;
        self.ports
            .set(1, &dns, 0)
            .context("setting the guard's ports")?;
        let dir = std::fs::File::open(cgroup).with_context(|| format!("opening {cgroup}"))?;
        let mut e = self.ebpf.lock().unwrap_or_else(|e| e.into_inner());
        let p: &mut CgroupSkb = prog(&mut e, "aegis_guard")?;
        let id = p
            .attach(dir, CgroupSkbAttachType::Egress, CgroupAttachMode::Single)
            .with_context(|| format!("attaching the egress guard to {cgroup}"))?;
        if let Some(old) = self.links.insert(cgroup.into(), id) {
            let _ = p.detach(old);
        }
        Ok(())
    }

    fn detach(&mut self, cgroup: &str) -> Result<()> {
        let Some(id) = self.links.remove(cgroup) else {
            return Ok(());
        };
        let mut e = self.ebpf.lock().unwrap_or_else(|e| e.into_inner());
        let p: &mut CgroupSkb = prog(&mut e, "aegis_guard")?;
        p.detach(id)
            .with_context(|| format!("detaching the egress guard from {cgroup}"))
    }
}

/// `BPF_EXIST`: update an entry only if it is still there, so a process
/// that exits mid-update isn't put back.
const BPF_EXIST: u64 = 2;

/// Processes the kernel's hold hooks refuse to let act. The kernel drops
/// an entry itself when the process exits, and copies an open hold to
/// each new process.
#[derive(Default)]
pub struct Holds {
    map: Option<HashMap<MapData, u32, Hold>>,
    /// Stands in for the map when there is none (tests).
    mem: BTreeMap<u32, Hold>,
    /// `HOLD_DEVS`: the devices with load-time numbers a hold refuses to
    /// open. None in tests.
    devs: Option<Array<MapData, u32>>,
    dev_errors: Arc<AtomicU64>,
    /// Times `refresh_devs` ran, for tests.
    #[cfg(test)]
    pub refreshes: usize,
}

/// Character drivers, by their /proc/devices name, and misc devices, by
/// their /proc/misc name, whose numbers are handed out at load and whose
/// device sends packets past the socket hooks, nft and the guard:
/// macvtap and ipvtap (tap_sendmsg to dev_queue_xmit) and vhost-vdpa;
/// vhost-scsi has no egress but goes with its kind. Those with fixed
/// numbers are in `aegis_common::hold_may_open`.
const HOLD_CHAR: [&str; 3] = ["macvtap", "ipvtap", "vhost-vdpa"];
const HOLD_MISC: [&str; 1] = ["vhost-scsi"];

/// `HOLD_DEVS` entries from /proc/devices and /proc/misc: each listed
/// character driver's whole major, each listed misc device's minor.
/// Only lines that are exactly a number and a listed name count; block
/// devices never do.
pub fn hold_devs(devices: &str, misc: &str) -> Vec<u32> {
    use aegis_common::{hold_dev, ANY_MINOR};
    // "<n> <name>", n below `max`.
    let entry = |l: &str, names: &[&str], max: u32| {
        let mut f = l.split_whitespace();
        let (n, name) = (f.next()?.parse::<u32>().ok()?, f.next()?);
        (f.next().is_none() && n < max && names.contains(&name)).then_some(n)
    };
    let mut out = Vec::new();
    let mut chr = false;
    for l in devices.lines() {
        if l.trim_end().ends_with(':') {
            chr = l.trim() == "Character devices:";
        } else if chr {
            out.extend(entry(l, &HOLD_CHAR, 1 << 12).map(|ma| hold_dev(ma, ANY_MINOR)));
        }
    }
    out.extend(
        misc.lines()
            .filter_map(|l| entry(l, &HOLD_MISC, ANY_MINOR))
            .map(|mi| hold_dev(10, mi)),
    );
    out
}

/// The writes, in order, that take `HOLD_DEVS` from `old` to hold the
/// set `new` (at most `HOLD_DEVS` entries) without ever dropping an
/// entry that is in both: those slots are left alone, new values go
/// into empty slots first, then into slots of removed values, and the
/// removed left over are cleared last.
fn slot_writes(old: &[u32; aegis_common::HOLD_DEVS], new: &[u32]) -> Vec<(usize, u32)> {
    let mut adds: Vec<u32> = new
        .iter()
        .copied()
        .filter(|d| *d != 0 && !old.contains(d))
        .collect();
    adds.dedup();
    let removed: Vec<usize> = (0..old.len())
        .filter(|&i| old[i] != 0 && !new.contains(&old[i]))
        .collect();
    let free = (0..old.len()).filter(|&i| old[i] == 0);
    let mut slots = free.chain(removed.iter().copied());
    let mut out: Vec<(usize, u32)> = adds
        .into_iter()
        .zip(&mut slots)
        .map(|(d, i)| (i, d))
        .collect();
    // What's still due for a removed value's slot: cleared.
    out.extend(slots.filter(|i| removed.contains(i)).map(|i| (i, 0)));
    out
}

impl Holds {
    /// Rewrites `HOLD_DEVS` from /proc, keeping every entry still there
    /// in place (`slot_writes`). A failure is logged and counted, and
    /// the devices with fixed numbers stay refused whatever is in the
    /// map. Run at start and once per quarantine before its first hold,
    /// so a driver loaded since is in the map before the next tree is
    /// held.
    pub fn refresh_devs(&mut self) {
        #[cfg(test)]
        {
            self.refreshes += 1;
        }
        let Some(m) = &mut self.devs else {
            return;
        };
        let r = (|| -> Result<()> {
            let read = |p: &str| std::fs::read_to_string(p).with_context(|| format!("reading {p}"));
            let devs = hold_devs(&read("/proc/devices")?, &read("/proc/misc")?);
            anyhow::ensure!(
                devs.len() <= aegis_common::HOLD_DEVS,
                "{} devices, room for {}",
                devs.len(),
                aegis_common::HOLD_DEVS
            );
            let mut old = [0u32; aegis_common::HOLD_DEVS];
            for (i, o) in old.iter_mut().enumerate() {
                *o = m.get(&(i as u32), 0).context("reading HOLD_DEVS")?;
            }
            for (i, d) in slot_writes(&old, &devs) {
                m.set(i as u32, &d, 0).context("writing HOLD_DEVS")?;
            }
            Ok(())
        })();
        if let Err(e) = r {
            self.dev_errors.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "aegisd: the devices a hold refuses: {e:#}; tun, kvm, vhost-net and vhost-vsock stay refused"
            );
        }
    }

    fn get(&self, tgid: u32) -> Result<Option<Hold>> {
        match &self.map {
            Some(m) => match m.get(&tgid, 0) {
                Ok(h) => Ok(Some(h)),
                Err(MapError::KeyNotFound) => Ok(None),
                Err(e) => Err(e).with_context(|| format!("reading hold on {tgid}")),
            },
            None => Ok(self.mem.get(&tgid).copied()),
        }
    }

    fn set(&mut self, tgid: u32, h: Hold, flags: u64) -> Result<()> {
        match &mut self.map {
            Some(m) => m
                .insert(&tgid, &h, flags)
                .with_context(|| format!("holding {tgid}"))?,
            None => {
                // The map refuses BPF_EXIST on a missing key; so does this.
                anyhow::ensure!(
                    flags != BPF_EXIST || self.mem.contains_key(&tgid),
                    "holding {tgid}: no entry"
                );
                self.mem.insert(tgid, h);
            }
        }
        Ok(())
    }

    /// Every entry, read before anything changes. A key deleted mid-walk
    /// (its process exited) is skipped; any other failure is an error,
    /// so a scope is never taken as closed with entries unread.
    fn entries(&self) -> Result<Vec<(u32, Hold)>> {
        match &self.map {
            Some(m) => m
                .iter()
                .collect::<Result<_, _>>()
                .context("reading held processes"),
            None => Ok(self.mem.iter().map(|(&t, &h)| (t, h)).collect()),
        }
    }

    /// Refuses pid 0-2 and aegisd itself, which must never be held, and
    /// a zero start time, which the kernel would never match. Holding a
    /// process that is already held leaves its entry alone, open or not:
    /// a Fork event can arrive for a child the kernel already holds.
    pub fn hold(&mut self, k: ProcKey) -> Result<()> {
        anyhow::ensure!(
            k.tgid > 2 && k.tgid != std::process::id(),
            "refusing to hold {}: pid 0, 1, 2 or aegisd",
            k.tgid
        );
        anyhow::ensure!(
            k.start_time_ns != 0,
            "refusing to hold {}: no start time",
            k.tgid
        );
        if self
            .get(k.tgid)?
            .is_some_and(|h| h.start_time_ns == k.start_time_ns)
        {
            return Ok(());
        }
        let h = Hold {
            start_time_ns: k.start_time_ns,
            net_cgroup: 0,
            flags: 0,
            tracer_tgid: 0,
        };
        self.set(k.tgid, h, 0)
    }

    /// Puts `k`'s plain hold in the dump state for the criu whose tgid is
    /// `tracer` (`Some`), or takes it out (`None`), changing nothing else.
    /// The hooks apply it only while `k` is ptraced by that tgid. Errors
    /// unless that exact process is held and the hold is not open, so
    /// clearing a process that has exited errors too.
    ///
    /// The caller must have frozen the tree's scope before setting it:
    /// the hooks prove the task is traced by the dumper, not that it is
    /// stopped, and they allow any unix seqpacket peer.
    ///
    /// Read, then written with `BPF_EXIST`: like `open` and `close`, a
    /// tgid that exits and is reused and held between the two would get
    /// the old start time back.
    #[cfg_attr(not(test), allow(dead_code))] // tests; the migration later
    pub fn dumping(&mut self, k: ProcKey, tracer: Option<u32>) -> Result<()> {
        anyhow::ensure!(tracer != Some(0), "dumping {}: no dumper", k.tgid);
        let h = self
            .get(k.tgid)?
            .filter(|h| h.start_time_ns == k.start_time_ns && h.net_cgroup == 0)
            .ok_or_else(|| anyhow!("dumping {}: not held plain", k.tgid))?;
        let h = match tracer {
            Some(t) => Hold {
                flags: h.flags | HOLD_DUMPING,
                tracer_tgid: u64::from(t),
                ..h
            },
            None => Hold {
                flags: h.flags & !HOLD_DUMPING,
                tracer_tgid: 0,
                ..h
            },
        };
        self.set(k.tgid, h, BPF_EXIST)
    }

    /// Opens `k`'s hold to sockets created in cgroup `cgroup_id`, and has
    /// the kernel hold its new processes the same way. `k` must already
    /// be held.
    pub fn open(&mut self, k: ProcKey, cgroup_id: u64) -> Result<()> {
        anyhow::ensure!(cgroup_id != 0, "opening {}: no cgroup id", k.tgid);
        anyhow::ensure!(
            self.get(k.tgid)?
                .is_some_and(|h| h.start_time_ns == k.start_time_ns),
            "opening {}: not held",
            k.tgid
        );
        let h = Hold {
            start_time_ns: k.start_time_ns,
            net_cgroup: cgroup_id,
            flags: 0,
            tracer_tgid: 0,
        };
        self.set(k.tgid, h, BPF_EXIST)
    }

    /// Takes the network back from every hold opened to `cgroup_id`,
    /// children the kernel added included. Returns their tgids.
    ///
    /// The walk is not atomic: an open-held process that forks while it
    /// runs can add an entry the walk misses. Freeze the scope first, so
    /// the set is stable, or freeze and then call this a second time.
    pub fn close_scope(&mut self, cgroup_id: u64) -> Result<Vec<u32>> {
        let entries = self.entries()?;
        self.close(entries, cgroup_id)
    }

    fn close(&mut self, entries: Vec<(u32, Hold)>, cgroup_id: u64) -> Result<Vec<u32>> {
        let mut tgids = Vec::new();
        for (tgid, h) in entries {
            if cgroup_id != 0 && h.net_cgroup == cgroup_id {
                let closed = Hold { net_cgroup: 0, ..h };
                match self.set(tgid, closed, BPF_EXIST) {
                    Ok(()) => tgids.push(tgid),
                    // Exited since the read; nothing left to close.
                    Err(_) if self.get(tgid)?.is_none() => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(tgids)
    }

    /// Takes the network back from `k`'s hold unless it is open to
    /// `keep`. `hold` leaves an open entry alone, so a process another
    /// incident caught while it was observed needs this. True if it
    /// closed one.
    pub fn close_one(&mut self, k: ProcKey, keep: u64) -> Result<bool> {
        match self.get(k.tgid)? {
            Some(h)
                if h.start_time_ns == k.start_time_ns
                    && h.net_cgroup != 0
                    && h.net_cgroup != keep =>
            {
                let closed = Hold { net_cgroup: 0, ..h };
                self.set(k.tgid, closed, BPF_EXIST)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// The start time `tgid`'s hold carries, if it has one.
    pub fn start_time(&self, tgid: u32) -> Result<Option<u64>> {
        Ok(self.get(tgid)?.map(|h| h.start_time_ns))
    }

    /// Releases every hold opened to `cgroup_id`. Returns their tgids.
    /// Like `close_scope`, it can miss entries added during the walk, so
    /// call it on a frozen scope.
    pub fn release_scope(&mut self, cgroup_id: u64) -> Result<Vec<u32>> {
        let mut tgids = Vec::new();
        for (tgid, h) in self.entries()? {
            if cgroup_id != 0 && h.net_cgroup == cgroup_id {
                self.release(ProcKey {
                    tgid,
                    start_time_ns: h.start_time_ns,
                })?;
                tgids.push(tgid);
            }
        }
        Ok(tgids)
    }

    /// Releases `k` only if the entry is still for that process: a tgid
    /// reused since may be held for another incident. Releasing a
    /// process that has already exited is not an error.
    pub fn release(&mut self, k: ProcKey) -> Result<()> {
        let tgid = k.tgid;
        match &mut self.map {
            Some(m) => match m.get(&tgid, 0) {
                Ok(h) if h.start_time_ns == k.start_time_ns => match m.remove(&tgid) {
                    Err(MapError::SyscallError(e))
                        if e.io_error.kind() == std::io::ErrorKind::NotFound => {}
                    r => r.with_context(|| format!("releasing {tgid}"))?,
                },
                Ok(_) | Err(MapError::KeyNotFound) => {}
                Err(e) => Err(e).with_context(|| format!("releasing {tgid}"))?,
            },
            None => {
                if self.mem.get(&tgid).map(|h| h.start_time_ns) == Some(k.start_time_ns) {
                    self.mem.remove(&tgid);
                }
            }
        }
        Ok(())
    }

    #[cfg_attr(not(test), allow(dead_code))] // tests; metrics later
    pub fn held(&self) -> usize {
        match &self.map {
            Some(m) => m.keys().filter(Result::is_ok).count(),
            None => self.mem.len(),
        }
    }
}

impl EbpfHandle {
    /// Events the probes couldn't fit in the ring buffer, since load.
    pub fn dropped_events(&self) -> u64 {
        self.dropped
            .get(&0, 0)
            .map(|per_cpu| per_cpu.iter().sum())
            .unwrap_or(0)
    }

    /// Times the devices a hold refuses couldn't be read from /proc or
    /// written to the map.
    pub fn hold_dev_errors(&self) -> u64 {
        self.hold_dev_errors.load(Ordering::Relaxed)
    }

    /// Every probe; `start` fails unless all of them attach.
    pub fn probes(&self) -> &[ProbeStatus] {
        &self.probes
    }
}

fn kernel_offsets(btf: &btf::Btf) -> Result<KernelOffsets> {
    Ok(KernelOffsets {
        task_tgid: btf.offset("task_struct", "tgid")?,
        task_real_parent: btf.offset("task_struct", "real_parent")?,
        task_group_leader: btf.offset("task_struct", "group_leader")?,
        task_start_time: btf.offset("task_struct", "start_time")?,
        task_signal: btf.offset("task_struct", "signal")?,
        signal_tty: btf.offset("signal_struct", "tty")?,
        signal_live: btf.offset("signal_struct", "live")?,
        bprm_file: btf.offset("linux_binprm", "file")?,
        bprm_filename: btf.offset("linux_binprm", "filename")?,
        bprm_interp: btf.offset("linux_binprm", "interp")?,
        file_f_path: btf.offset("file", "f_path")?,
        file_f_inode: btf.offset("file", "f_inode")?,
        inode_i_sb: btf.offset("inode", "i_sb")?,
        super_block_s_magic: btf.offset("super_block", "s_magic")?,
        sock_sk_err: btf.offset("sock", "sk_err")?,
        inode_i_ino: btf.offset("inode", "i_ino")?,
        super_block_s_dev: btf.offset("super_block", "s_dev")?,
        task_mm: btf.offset("task_struct", "mm")?,
        mm_env_start: btf.offset("mm_struct", "env_start")?,
        mm_env_end: btf.offset("mm_struct", "env_end")?,
        sock_sk: btf.offset("socket", "sk")?,
        sk_family: btf.offset("sock", "__sk_common")? + btf.offset("sock_common", "skc_family")?,
        // possible_net_t is a struct of one pointer.
        sk_net: btf.offset("sock", "__sk_common")? + btf.offset("sock_common", "skc_net")?,
        sk_cgrp_data: btf.offset("sock", "sk_cgrp_data")?
            + btf.offset("sock_cgroup_data", "cgroup")?,
        cgroup_kn: btf.offset("cgroup", "kn")?,
        kn_id: btf.offset("kernfs_node", "id")?,
        net_inum: btf.offset("net", "ns")? + btf.offset("ns_common", "inum")?,
        inode_i_mode: btf.offset("inode", "i_mode")?,
        init_net_inum: init_net_inum()?,
        path_dentry: btf.offset("path", "dentry")?,
        dentry_name: btf.offset("dentry", "d_name")? + btf.offset("qstr", "name")?,
        inode_i_rdev: btf.offset("inode", "i_rdev")?,
        task_ptrace: btf.offset("task_struct", "ptrace")?,
        task_parent: btf.offset("task_struct", "parent")?,
        sk_type: btf.offset("sock", "sk_type")?,
    })
}

/// The initial network namespace's inode number, from pid 1's. An open
/// hold compares a socket's namespace against it, which needs no kernel
/// address: aegisd can't read those from /proc/kallsyms without
/// CAP_SYSLOG, and BTF doesn't carry them.
fn init_net_inum() -> Result<u32> {
    const NS: &str = "/proc/1/ns/net";
    let link = std::fs::read_link(NS).with_context(|| format!("reading {NS}"))?;
    parse_ns_link(&link.to_string_lossy()).with_context(|| format!("{NS} is {link:?}"))
}

fn parse_ns_link(link: &str) -> Option<u32> {
    let inum = link
        .strip_prefix("net:[")?
        .strip_suffix(']')?
        .parse()
        .ok()?;
    (inum != 0).then_some(inum)
}

/// Loads and attaches every probe. Must be called inside a tokio
/// runtime: the ring buffer reader runs as a task on it.
pub fn start(cfg: &Config) -> Result<(EbpfHandle, mpsc::Receiver<Event>)> {
    let raw = std::fs::read(BTF_PATH).with_context(|| format!("reading {BTF_PATH}"))?;
    let offsets = kernel_offsets(&btf::Btf::parse(&raw)?)?;
    let kernel_btf = aya::Btf::from_sys_fs().context("parsing kernel BTF")?;

    let mut ebpf = EbpfLoader::new()
        .override_global("OFFSETS", &offsets, true)
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/aegis"
        )))
        .context("loading eBPF object")?;

    // Before anything attaches, so self-protection has no gap.
    let mut aegisd: Array<_, u32> =
        Array::try_from(ebpf.map_mut("AEGISD").context("no AEGISD map")?)?;
    aegisd.set(0, &std::process::id(), 0)?;

    let mut probes = Vec::new();
    let mut attached = |name: &str, hook: String| {
        probes.push(ProbeStatus {
            name: name.into(),
            hook,
        })
    };

    // Records the original file at the first check; emits at commit.
    let check: &mut Lsm = prog(&mut ebpf, "aegis_exec_check")?;
    check.load("bprm_check_security", &kernel_btf)?;
    check.attach()?;
    attached("aegis_exec_check", "lsm/bprm_check_security".into());

    let lsm: &mut Lsm = prog(&mut ebpf, "aegis_exec")?;
    lsm.load("bprm_committed_creds", &kernel_btf)?;
    lsm.attach()?;
    attached("aegis_exec", "lsm/bprm_committed_creds".into());

    // The hold. Each refuses a held task; ptrace also guards aegisd.
    for (name, hook) in [
        ("aegis_hold_fork", "task_alloc"),
        ("aegis_hold_connect", "socket_connect"),
        ("aegis_hold_sendmsg", "socket_sendmsg"),
        ("aegis_hold_mount", "sb_mount"),
        ("aegis_hold_move_mount", "move_mount"),
        ("aegis_hold_bpf", "bpf"),
        ("aegis_hold_modreq", "kernel_module_request"),
        ("aegis_hold_modread", "kernel_read_file"),
        ("aegis_hold_modload", "kernel_load_data"),
        ("aegis_hold_ptrace", "ptrace_access_check"),
        ("aegis_hold_write", "file_permission"),
        ("aegis_hold_userns", "userns_create"),
        ("aegis_hold_kill", "task_kill"),
        ("aegis_hold_socket", "socket_create"),
        ("aegis_hold_open", "file_open"),
    ] {
        let p: &mut Lsm = prog(&mut ebpf, name)?;
        p.load(hook, &kernel_btf)
            .with_context(|| format!("loading lsm/{hook}"))?;
        p.attach()
            .with_context(|| format!("attaching lsm/{hook}"))?;
        attached(name, format!("lsm/{hook}"));
    }

    // Verified now, attached to each observed tree's scope by the enforcer.
    let guard: &mut CgroupSkb = prog(&mut ebpf, "aegis_guard")?;
    guard.load().context("loading cgroup_skb/egress")?;

    let fork: &mut BtfTracePoint = prog(&mut ebpf, "aegis_fork")?;
    fork.load("sched_process_fork", &kernel_btf)?;
    fork.attach()?;
    attached("aegis_fork", "tp_btf/sched_process_fork".into());

    // Reads the new image's environment once the exec has set it up.
    let env: &mut BtfTracePoint = prog(&mut ebpf, "aegis_exec_env")?;
    env.load("sched_process_exec", &kernel_btf)?;
    env.attach()?;
    attached("aegis_exec_env", "tp_btf/sched_process_exec".into());

    for (name, category, tracepoint) in [
        ("aegis_exit", "sched", "sched_process_exit"),
        ("aegis_ptrace", "syscalls", "sys_enter_ptrace"),
        ("aegis_ptrace_exit", "syscalls", "sys_exit_ptrace"),
        ("aegis_memfd", "syscalls", "sys_enter_memfd_create"),
        ("aegis_connect", "sock", "inet_sock_set_state"),
    ] {
        let tp: &mut TracePoint = prog(&mut ebpf, name)?;
        tp.load()?;
        tp.attach(category, tracepoint)
            .with_context(|| format!("attaching {category}/{tracepoint}"))?;
        attached(name, format!("tracepoint/{category}/{tracepoint}"));
    }

    let hold_dev_errors = Arc::<AtomicU64>::default();
    let mut holds = Holds {
        map: Some(HashMap::try_from(
            ebpf.take_map("HELD").context("no HELD map")?,
        )?),
        mem: BTreeMap::new(),
        devs: Some(Array::try_from(
            ebpf.take_map("HOLD_DEVS").context("no HOLD_DEVS map")?,
        )?),
        dev_errors: hold_dev_errors.clone(),
        #[cfg(test)]
        refreshes: 0,
    };
    holds.refresh_devs();
    let ports = Array::try_from(ebpf.take_map("GUARD_PORTS").context("no GUARD_PORTS map")?)?;
    let dropped = PerCpuArray::try_from(ebpf.take_map("DROPPED").context("no DROPPED map")?)?;
    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("no EVENTS map")?)?;
    // SAFETY: the ring buffer owns its map fd, and it moves into the
    // AsyncFd for the reader task's whole life.
    let mut ring = unsafe { AsyncFd::register_with_interest(ring, Interest::READABLE) }
        .map_err(|e| anyhow!("registering ring buffer: {e}"))?;

    let (tx, rx) = mpsc::channel(cfg.channel_capacity);
    tokio::spawn(async move {
        let mut short: u64 = 0;
        loop {
            let Ok(mut guard) = ring.readable_mut().await else {
                return;
            };
            loop {
                // Copy the event out and drop the borrow before awaiting,
                // so the item doesn't cross the send.
                let ev = {
                    let Some(item) = guard.get_inner_mut().next() else {
                        break;
                    };
                    if item.len() < size_of::<Event>() {
                        short += 1;
                        eprintln!(
                            "aegisd: skipping short ring buffer record ({} bytes, {short} so far)",
                            item.len()
                        );
                        continue;
                    }
                    // SAFETY: the kernel side writes whole `Event`s, and every
                    // bit pattern is a valid `Event`.
                    unsafe { item.as_ptr().cast::<Event>().read_unaligned() }
                };
                if tx.send(ev).await.is_err() {
                    return;
                }
            }
            guard.clear_ready();
        }
    });

    let ebpf = Arc::new(Mutex::new(ebpf));
    let guard = EgressGuard {
        ebpf: ebpf.clone(),
        ports,
        links: Default::default(),
    };
    Ok((
        EbpfHandle {
            _ebpf: ebpf,
            dropped,
            probes,
            hold_dev_errors,
            holds,
            guard: Some(guard),
        },
        rx,
    ))
}

fn prog<'a, T>(ebpf: &'a mut Ebpf, name: &str) -> Result<&'a mut T>
where
    &'a mut T: TryFrom<&'a mut aya::programs::Program, Error = aya::programs::ProgramError>,
{
    let p = ebpf
        .program_mut(name)
        .with_context(|| format!("no program {name}"))?;
    Ok(p.try_into()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refresh_never_drops_an_entry_that_stays() {
        const N: usize = aegis_common::HOLD_DEVS;
        let arr = |v: &[u32]| {
            let mut a = [0u32; N];
            a[..v.len()].copy_from_slice(v);
            a
        };
        let full: Vec<u32> = (100..100 + N as u32).collect();
        for (old, new) in [
            // A lower major loads: 240 must not push 241 out of slot 0.
            (arr(&[241]), vec![240, 241]),
            (arr(&[241, 242, 509]), vec![10 << 20 | 60, 240, 242, 509]),
            (arr(&[241, 242]), vec![242]),
            (arr(&[241, 0, 242]), vec![243, 242, 244]),
            (arr(&[]), vec![241]),
            (arr(&[241]), vec![]),
            // Full, one swapped: the new value takes the removed slot.
            (arr(&full), [&full[1..], &[999]].concat()),
        ] {
            let mut map = old;
            let keep: Vec<u32> = old
                .iter()
                .copied()
                .filter(|d| *d != 0 && new.contains(d))
                .collect();
            for (i, d) in slot_writes(&old, &new) {
                map[i] = d;
                for k in &keep {
                    assert!(
                        map.contains(k),
                        "{old:?} -> {new:?}: {k} gone after slot {i}"
                    );
                }
            }
            let mut got: Vec<u32> = map.iter().copied().filter(|d| *d != 0).collect();
            let mut want = new.clone();
            got.sort_unstable();
            want.sort_unstable();
            assert_eq!(got, want, "{old:?} -> {new:?}");
            // Kept entries never move.
            for (i, d) in old.iter().enumerate() {
                if keep.contains(d) {
                    assert_eq!(map[i], *d);
                }
            }
        }
    }

    #[test]
    fn hold_devs_are_the_listed_drivers_numbers_only() {
        use aegis_common::{hold_dev, ANY_MINOR};
        let devices = "Character devices:\n  1 mem\n  5 /dev/tty\n 10 misc\n\
                       241 macvtap\n242 ipvtap\n509 vhost-vdpa\n\
                       243 macvtapx\n244 xmacvtap\n245 macvtap extra\n\
                       4096 vhost-vdpa\nx macvtap\n-1 ipvtap\n\n\
                       Block devices:\n250 macvtap\n  8 sd\n";
        let misc = " 60 vhost-scsi\n238 vhost-net\n 61 vhost-scsix\n\
                    1048575 vhost-scsi\nfoo vhost-scsi\n";
        assert_eq!(
            hold_devs(devices, misc),
            [
                hold_dev(241, ANY_MINOR),
                hold_dev(242, ANY_MINOR),
                hold_dev(509, ANY_MINOR),
                hold_dev(10, 60),
            ]
        );
        // None of it loaded: nothing beyond the fixed list.
        assert!(hold_devs("Character devices:\n  1 mem\n", "200 tun\n").is_empty());
        assert!(hold_devs("", "").is_empty());
    }

    #[test]
    fn holds_round_trip_in_map_wrapper() {
        let mut h = Holds::default();
        let k = ProcKey {
            tgid: 4242,
            start_time_ns: 7,
        };
        h.hold(k).unwrap();
        assert_eq!(h.held(), 1);
        h.release(k).unwrap();
        assert_eq!(h.held(), 0);
        // Releasing a task the kernel already dropped on exit is fine.
        h.release(k).unwrap();
    }

    #[test]
    fn release_leaves_a_reused_tgid_held() {
        let mut h = Holds::default();
        let now = ProcKey {
            tgid: 4242,
            start_time_ns: 9,
        };
        h.hold(now).unwrap();
        // The process held earlier under this tgid started at 7.
        h.release(ProcKey {
            tgid: 4242,
            start_time_ns: 7,
        })
        .unwrap();
        assert_eq!(h.held(), 1);
        h.release(now).unwrap();
        assert_eq!(h.held(), 0);
    }

    fn key(tgid: u32, start_time_ns: u64) -> ProcKey {
        ProcKey {
            tgid,
            start_time_ns,
        }
    }

    fn net(h: &Holds, tgid: u32) -> Option<u64> {
        h.get(tgid).unwrap().map(|h| h.net_cgroup)
    }

    #[test]
    fn hold_leaves_an_existing_hold_alone() {
        let mut h = Holds::default();
        h.hold(key(4242, 7)).unwrap();
        h.open(key(4242, 7), 99).unwrap();
        // A late Fork event for a child the kernel already holds.
        h.hold(key(4242, 7)).unwrap();
        assert_eq!(net(&h, 4242), Some(99));
        // A reused tgid is a new process and gets a plain hold.
        h.hold(key(4242, 8)).unwrap();
        assert_eq!(net(&h, 4242), Some(0));
    }

    #[test]
    fn open_needs_that_exact_process_held() {
        let mut h = Holds::default();
        assert!(h.open(key(4242, 7), 99).is_err());
        h.hold(key(4242, 7)).unwrap();
        assert!(h.open(key(4242, 8), 99).is_err());
        assert!(h.open(key(4242, 7), 0).is_err());
        assert_eq!(net(&h, 4242), Some(0));
        h.open(key(4242, 7), 99).unwrap();
        assert_eq!(net(&h, 4242), Some(99));
    }

    #[test]
    fn close_and_release_scope_touch_only_that_scope() {
        let mut h = Holds::default();
        for (tgid, cg) in [(10, 99), (11, 99), (12, 50), (13, 0)] {
            h.hold(key(tgid, 7)).unwrap();
            if cg != 0 {
                h.open(key(tgid, 7), cg).unwrap();
            }
        }
        // A child the kernel copied in on fork.
        h.mem.insert(
            14,
            Hold {
                start_time_ns: 9,
                net_cgroup: 99,
                flags: 0,
                tracer_tgid: 0,
            },
        );

        assert!(h.close_scope(0).unwrap().is_empty());
        assert_eq!(h.close_scope(99).unwrap(), vec![10, 11, 14]);
        assert_eq!(net(&h, 14), Some(0));
        assert_eq!(net(&h, 12), Some(50));
        assert_eq!(h.held(), 5);
        // Closed holds no longer carry the id.
        assert!(h.release_scope(99).unwrap().is_empty());

        assert_eq!(h.release_scope(50).unwrap(), vec![12]);
        assert_eq!(h.held(), 4);
        assert_eq!(net(&h, 12), None);
    }

    #[test]
    fn close_scope_skips_a_process_that_exited_mid_walk() {
        let mut h = Holds::default();
        for tgid in [10, 11] {
            h.hold(key(tgid, 7)).unwrap();
            h.open(key(tgid, 7), 99).unwrap();
        }
        let read = h.entries().unwrap();
        // 10 exits after the read; the kernel drops its entry.
        h.mem.remove(&10);
        assert_eq!(h.close(read, 99).unwrap(), vec![11]);
        assert_eq!(net(&h, 10), None);
        assert_eq!(net(&h, 11), Some(0));
    }

    #[test]
    fn dumping_needs_that_exact_process_held_plain() {
        let mut h = Holds::default();
        assert!(h.dumping(key(4242, 7), Some(500)).is_err());
        h.hold(key(4242, 7)).unwrap();
        assert!(h.dumping(key(4242, 8), Some(500)).is_err());
        // No dumper named.
        assert!(h.dumping(key(4242, 7), Some(0)).is_err());
        h.open(key(4242, 7), 99).unwrap();
        assert!(h.dumping(key(4242, 7), Some(500)).is_err());
        assert!(h.dumping(key(4242, 7), None).is_err());
        let e = h.get(4242).unwrap().unwrap();
        assert_eq!((e.flags, e.tracer_tgid), (0, 0));
    }

    #[test]
    fn dumping_sets_and_clears_only_the_flag_and_tracer() {
        let mut h = Holds::default();
        h.hold(key(4242, 7)).unwrap();
        let plain = h.get(4242).unwrap().unwrap();
        h.dumping(key(4242, 7), Some(500)).unwrap();
        assert_eq!(
            h.get(4242).unwrap(),
            Some(Hold {
                flags: HOLD_DUMPING,
                tracer_tgid: 500,
                ..plain
            })
        );
        h.dumping(key(4242, 7), None).unwrap();
        assert_eq!(h.get(4242).unwrap(), Some(plain));
    }

    #[test]
    fn hold_leaves_a_dumping_hold_alone() {
        let mut h = Holds::default();
        h.hold(key(4242, 7)).unwrap();
        h.dumping(key(4242, 7), Some(500)).unwrap();
        h.hold(key(4242, 7)).unwrap();
        let e = h.get(4242).unwrap().unwrap();
        assert_eq!((e.flags, e.tracer_tgid), (HOLD_DUMPING, 500));
    }

    #[test]
    fn open_clears_the_dump_state() {
        let mut h = Holds::default();
        h.hold(key(4242, 7)).unwrap();
        h.dumping(key(4242, 7), Some(500)).unwrap();
        h.open(key(4242, 7), 99).unwrap();
        let e = h.get(4242).unwrap().unwrap();
        assert_eq!((e.net_cgroup, e.flags, e.tracer_tgid), (99, 0, 0));
    }

    #[test]
    fn close_and_release_scope_ignore_the_flag() {
        let mut h = Holds::default();
        for (tgid, cg) in [(10, 99), (11, 0)] {
            h.hold(key(tgid, 7)).unwrap();
            if cg != 0 {
                h.open(key(tgid, 7), cg).unwrap();
            }
        }
        h.dumping(key(11, 7), Some(500)).unwrap();
        assert_eq!(h.close_scope(99).unwrap(), vec![10]);
        assert!(h.release_scope(99).unwrap().is_empty());
        assert!(!h.close_one(key(11, 7), 0).unwrap());
        assert_eq!(h.get(11).unwrap().unwrap().flags, HOLD_DUMPING);
        assert_eq!(h.get(10).unwrap().unwrap().flags, 0);
        h.release(key(11, 7)).unwrap();
        assert_eq!(h.held(), 1);
    }

    #[test]
    fn parses_the_netns_link() {
        assert_eq!(parse_ns_link("net:[4026531840]"), Some(4026531840));
        assert_eq!(parse_ns_link("net:[0]"), None);
        assert_eq!(parse_ns_link("mnt:[4026531840]"), None);
        assert_eq!(parse_ns_link("net:[x]"), None);
    }

    #[test]
    fn hold_refuses_pid1_pid2_self_and_zero_start() {
        let mut h = Holds::default();
        for (tgid, start_time_ns) in [(0, 7), (1, 7), (2, 7), (std::process::id(), 7), (4242, 0)] {
            assert!(
                h.hold(ProcKey {
                    tgid,
                    start_time_ns
                })
                .is_err(),
                "{tgid}"
            );
        }
        assert_eq!(h.held(), 0);
    }
}
