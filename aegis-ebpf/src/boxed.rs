// SPDX-License-Identifier: GPL-2.0-only
//! The box: what a tree restored into an incident's `-b` scope may not
//! do, whatever its credentials (v0.4 design 4.7). Root in the box keeps
//! its capabilities; these hooks are what hold it.
//!
//! `BOXED` holds the cgroup id of each armed `-b` scope. A task is boxed
//! if its cgroup's ancestor at `BOX_LEVEL` is in it, so whatever is born
//! in the box is boxed, a sub-cgroup changes nothing, and there are no
//! per-process entries to race a fork. `BOXES[0]` counts the armed
//! scopes and every hook reads it first: with no box, each costs one
//! array lookup.
//!
//! Refused to a boxed task: mounts of every kind, `bpf()`, modules and
//! kexec images, keys, io_uring personalities and SQPOLL (each runs
//! work under credentials that aren't the task's own, which the
//! capability rule lets through), user namespaces, sockets but unix,
//! IPv4 and IPv6, unix
//! connect and send to a socket made outside its box, block devices and
//! character devices outside the box's set, device nodes but the
//! whiteout, ptrace and signals to anything outside its box,
//! `CLONE_INTO_CGROUP`, and the capabilities in
//! `aegis_common::BOX_DENIED_CAPS`. A program that can't read what it
//! needs refuses.

use aegis_common::BOX_LEVEL;
use aya_ebpf::{
    helpers::{
        bpf_get_current_ancestor_cgroup_id, bpf_get_current_task, bpf_get_current_task_btf,
        bpf_task_pt_regs,
    },
    macros::{lsm, map},
    maps::{Array, HashMap},
    programs::LsmContext,
};

use crate::{off, try_read};

const EPERM: i32 = 1;
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

/// An armed `-b` scope's cgroup id to its flags (none yet).
#[map]
static BOXED: HashMap<u64, u32> = HashMap::with_max_entries(64, 0);

/// One entry: how many scopes are armed. 0 lets every hook out early.
#[map]
static BOXES: Array<u32> = Array::with_max_entries(1, 0);

/// The current task's box, 0 if it isn't in one.
#[inline(always)]
fn my_box() -> u64 {
    if BOXES.get(0).copied().unwrap_or(0) == 0 {
        return 0;
    }
    let id = unsafe { bpf_get_current_ancestor_cgroup_id(BOX_LEVEL) };
    if id != 0 && unsafe { BOXED.get(&id) }.is_some() {
        id
    } else {
        0
    }
}

#[inline(always)]
fn deny() -> i32 {
    if my_box() == 0 {
        0
    } else {
        -EPERM
    }
}

/// The id of a `struct cgroup *`'s ancestor at `BOX_LEVEL`, 0 if it sits
/// higher; None on a fault.
#[inline(always)]
fn cgroup_box(cgrp: u64) -> Option<u64> {
    let cgrp = cgrp as *const u8;
    let level: i32 = try_read(cgrp, off!(cgroup_level))?;
    if level < BOX_LEVEL {
        return Some(0);
    }
    let anc: u64 = try_read(cgrp, off!(cgroup_ancestors) + BOX_LEVEL as usize * 8)?;
    let kn: u64 = try_read(anc as *const u8, off!(cgroup_kn))?;
    try_read(kn as *const u8, off!(kn_id))
}

/// Whether a boxed task in `me` may reach a socket, a `struct sock *`:
/// only if it was made in the same box.
#[inline(always)]
fn sock_ok(me: u64, sk: u64) -> bool {
    let cgrp = try_read::<u64>(sk as *const u8, off!(sk_cgrp_data));
    cgrp.and_then(cgroup_box) == Some(me)
}

/// Whether a boxed task in `me` may ptrace or signal `task`: only if it
/// is in the same box.
#[inline(always)]
fn task_ok(me: u64, task: *const u8) -> bool {
    let cset = try_read::<u64>(task, off!(task_cgroups));
    let cgrp = cset.and_then(|c| try_read::<u64>(c as *const u8, off!(css_set_dfl_cgrp)));
    cgrp.and_then(cgroup_box) == Some(me)
}

/// Refused only when the task acts with its own credentials: overlayfs
/// overrides `cred` with the mounter's for whiteouts, opaque xattrs and
/// copy-up, in the boxed task's context. DAC_READ_SEARCH is refused only
/// in the two handle syscalls, read from the task's saved registers
/// (`aegis_common::box_denies_cap_in`).
#[lsm(hook = "capable")]
pub fn aegis_box_capable(ctx: LsmContext) -> i32 {
    let cap = ctx.arg::<i32>(2) as u32;
    if !(aegis_common::box_denies_cap(cap) || cap == aegis_common::CAP_DAC_READ_SEARCH)
        || my_box() == 0
    {
        return 0;
    }
    let task = unsafe { bpf_get_current_task() } as *const u8;
    let cred = try_read::<u64>(task, off!(task_cred));
    let real = try_read::<u64>(task, off!(task_real_cred));
    if let (Some(c), Some(r)) = (cred, real) {
        if c != r {
            return 0;
        }
    }
    let syscall = if cap == aegis_common::CAP_DAC_READ_SEARCH {
        let regs = unsafe { bpf_task_pt_regs(bpf_get_current_task_btf()) } as *const u8;
        try_read::<u32>(regs, off!(pt_regs_syscall))
    } else {
        None
    };
    let handles = unsafe { core::ptr::read_volatile(&crate::OFFSETS.handle_syscalls) };
    if aegis_common::box_denies_cap_in(cap, syscall, &handles) {
        -EPERM
    } else {
        0
    }
}

#[lsm(hook = "sb_mount")]
pub fn aegis_box_mount(_ctx: LsmContext) -> i32 {
    deny()
}

#[lsm(hook = "move_mount")]
pub fn aegis_box_move_mount(_ctx: LsmContext) -> i32 {
    deny()
}

#[lsm(hook = "sb_umount")]
pub fn aegis_box_umount(_ctx: LsmContext) -> i32 {
    deny()
}

#[lsm(hook = "sb_remount")]
pub fn aegis_box_remount(_ctx: LsmContext) -> i32 {
    deny()
}

#[lsm(hook = "sb_pivotroot")]
pub fn aegis_box_pivot(_ctx: LsmContext) -> i32 {
    deny()
}

#[lsm(hook = "bpf")]
pub fn aegis_box_bpf(_ctx: LsmContext) -> i32 {
    deny()
}

#[lsm(hook = "kernel_module_request")]
pub fn aegis_box_modreq(_ctx: LsmContext) -> i32 {
    deny()
}

/// finit_module and kexec_file_load. The ids are resolved from BTF at
/// load (`KernelOffsets::box_read_ids`).
#[lsm(hook = "kernel_read_file")]
pub fn aegis_box_modread(ctx: LsmContext) -> i32 {
    let id: u32 = ctx.arg(1);
    let ids = unsafe { core::ptr::read_volatile(&crate::OFFSETS.box_read_ids) };
    if !aegis_common::box_refuses_load(id, &ids) {
        return 0;
    }
    deny()
}

/// init_module and kexec_load (`KernelOffsets::box_load_ids`).
#[lsm(hook = "kernel_load_data")]
pub fn aegis_box_modload(ctx: LsmContext) -> i32 {
    let id: u32 = ctx.arg(0);
    let ids = unsafe { core::ptr::read_volatile(&crate::OFFSETS.box_load_ids) };
    if !aegis_common::box_refuses_load(id, &ids) {
        return 0;
    }
    deny()
}

/// Keyrings are shared by uid with the host, and `request_key(2)` has
/// the kernel run `/sbin/request-key` on the host.
#[lsm(hook = "key_alloc")]
pub fn aegis_box_key_alloc(_ctx: LsmContext) -> i32 {
    deny()
}

#[lsm(hook = "key_permission")]
pub fn aegis_box_key_perm(_ctx: LsmContext) -> i32 {
    deny()
}

/// An SQE run under a registered personality.
#[lsm(hook = "uring_override_creds")]
pub fn aegis_box_uring_creds(_ctx: LsmContext) -> i32 {
    deny()
}

#[lsm(hook = "uring_sqpoll")]
pub fn aegis_box_uring_sqpoll(_ctx: LsmContext) -> i32 {
    deny()
}

#[lsm(hook = "userns_create")]
pub fn aegis_box_userns(_ctx: LsmContext) -> i32 {
    deny()
}

/// The hold's families; netlink refused as unsupported so PAM carries on
/// (`aegis_common::box_socket_errno`).
#[lsm(hook = "socket_create")]
pub fn aegis_box_socket(ctx: LsmContext) -> i32 {
    let family: i32 = ctx.arg(0);
    let kern: i32 = ctx.arg(3);
    let errno = aegis_common::box_socket_errno(family, kern != 0);
    if errno == 0 || my_box() == 0 {
        return 0;
    }
    -errno
}

/// `other` is the listener's `struct sock *`.
#[lsm(hook = "unix_stream_connect")]
pub fn aegis_box_unix_connect(ctx: LsmContext) -> i32 {
    let me = my_box();
    if me == 0 || sock_ok(me, ctx.arg(1)) {
        return 0;
    }
    -EPERM
}

/// `other` is the receiver's `struct socket *`.
#[lsm(hook = "unix_may_send")]
pub fn aegis_box_unix_send(ctx: LsmContext) -> i32 {
    let me = my_box();
    if me == 0 {
        return 0;
    }
    let other: *const u8 = ctx.arg(1);
    match try_read::<u64>(other, off!(sock_sk)) {
        Some(sk) if sock_ok(me, sk) => 0,
        _ => -EPERM,
    }
}

#[lsm(hook = "file_open")]
pub fn aegis_box_open(ctx: LsmContext) -> i32 {
    if my_box() == 0 {
        return 0;
    }
    let file: *const u8 = ctx.arg(0);
    let inode = try_read::<u64>(file, off!(file_f_inode)).map(|i| i as *const u8);
    let mode = inode.and_then(|i| try_read::<u16>(i, off!(inode_i_mode)));
    let rdev = inode.and_then(|i| try_read::<u32>(i, off!(inode_i_rdev)));
    if aegis_common::box_may_open(mode, rdev) {
        0
    } else {
        -EPERM
    }
}

#[lsm(hook = "inode_mknod")]
pub fn aegis_box_mknod(ctx: LsmContext) -> i32 {
    let mode: u16 = ctx.arg(2);
    let dev: u32 = ctx.arg(3);
    if aegis_common::box_may_mknod(mode, dev) {
        return 0;
    }
    deny()
}

#[lsm(hook = "ptrace_access_check")]
pub fn aegis_box_ptrace(ctx: LsmContext) -> i32 {
    let me = my_box();
    if me == 0 || task_ok(me, ctx.arg(0)) {
        return 0;
    }
    -EPERM
}

#[lsm(hook = "task_kill")]
pub fn aegis_box_kill(ctx: LsmContext) -> i32 {
    let me = my_box();
    if me == 0 || task_ok(me, ctx.arg(0)) {
        return 0;
    }
    -EPERM
}

/// Forks are allowed (`pids.max` bounds them), but not into another
/// cgroup, which would carry the child out of the box.
#[lsm(hook = "task_alloc")]
pub fn aegis_box_fork(ctx: LsmContext) -> i32 {
    let flags: u64 = ctx.arg(1);
    if flags & CLONE_INTO_CGROUP == 0 {
        return 0;
    }
    deny()
}
