//! Syscall deny-list enforcement via seccomp-BPF (Linux x86_64 only,
//! `syscalls` feature).
//!
//! Design (see issue #15): seccomp filters are irremovable, so this is
//! NOT per-gate installation. One filter is installed per thread, once,
//! built from a process-level deny manifest ([`set_deny_list`]); denied
//! syscalls return `SECCOMP_RET_TRAP`, which raises `SIGSYS` with the
//! syscall number and caller address. The signal handler records the hit
//! into a preallocated thread-local slot (async-signal-safe: no locks, no
//! allocation), and gates attribute hits via thread-local counter deltas.
//!
//! The blocking is per-thread and permanent once installed: only deny
//! syscalls the gated thread never legitimately needs. Spinlocks are
//! invisible to this (no syscall); blocking locks are already caught by
//! the Faults gate (voluntary context switches) — this adds naming,
//! non-blocking syscall coverage, and true enforcement.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::sync::Mutex;

/// Kernel syscall numbers (x86_64). Limited to the hot-path-relevant set;
/// extend as needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Nr {
    Read,
    Write,
    Getpid,
    SchedYield,
    OpenAt,
    Futex,
    EpollWait,
    EpollPwait,
}

impl Nr {
    pub fn nr(&self) -> i32 {
        match self {
            Nr::Read => 0,
            Nr::Write => 1,
            Nr::Getpid => 39,
            Nr::SchedYield => 24,
            Nr::OpenAt => 257,
            Nr::Futex => 202,
            Nr::EpollWait => 232,
            Nr::EpollPwait => 281,
        }
    }
}

// ---- raw kernel interface (no libc dep) ----

const PR_SET_NO_NEW_PRIVS: i32 = 38;
const SECCOMP_SET_MODE_FILTER: i64 = 1;
const SYS_SECCOMP: i64 = 317;
const SIGSYS: i32 = 31;
const SA_SIGINFO: i32 = 4;

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;

// BPF (struct sock_filter) constants for seccomp programs.
const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const BPF_JMP_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K

const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
const SECCOMP_RET_TRAP: u32 = 0x0003_0000;

// struct seccomp_data field offsets.
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

extern "C" {
    fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32;
    fn syscall(nr: i64, a1: usize, a2: usize, a3: usize) -> i64;
    fn sigaction(signum: i32, act: *const SigAction, oldact: *mut SigAction) -> i32;
    fn __errno_location() -> *mut i32;
}

fn errno() -> i32 {
    unsafe { std::ptr::read_volatile(__errno_location()) }
}

// glibc x86_64 struct sigaction: handler(8) | sa_mask(128) | sa_flags(4+pad)
// | sa_restorer(8). glibc fills in the restorer when installing.
#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    _pad: i32,
    restorer: usize,
}

thread_local! {
    static HITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static LAST_NR: std::cell::Cell<i32> = const { std::cell::Cell::new(-1) };
}

/// Blocked-syscall hits recorded by the SIGSYS handler on this thread.
pub fn hit_count() -> u64 {
    HITS.with(|h| h.get())
}

/// Syscall number of the most recent blocked hit on this thread, if any.
pub fn last_blocked_nr() -> Option<i32> {
    LAST_NR.with(|n| match n.get() {
        -1 => None,
        n => Some(n),
    })
}

extern "C" fn on_sigsys(_sig: i32, info: *mut std::ffi::c_void, _ctx: *mut std::ffi::c_void) {
    // Async-signal-safe: si_syscall lives at offset 24 of siginfo_t for
    // SIGSYS (si_signo, si_errno, si_code, pad, si_call_addr, si_syscall).
    // No locks, no allocation, thread-local Cell writes only.
    let info = info.cast::<u8>();
    if info.is_null() {
        return;
    }
    let nr = unsafe { std::ptr::read_volatile(info.add(24) as *const i32) };
    HITS.with(|h| h.set(h.get().wrapping_add(1)));
    LAST_NR.with(|n| n.set(nr));
}

static DENY: Mutex<Vec<u32>> = Mutex::new(Vec::new());

// seccomp filters are PER-THREAD: the install state is too. A process-wide
// flag would skip installation on threads that never got their filter.
thread_local! {
    static INSTALLED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Configure the process deny manifest. Must run before the first
/// `Deny::Syscalls` gate arms (install happens lazily at first arm).
/// The list applies to the gated thread permanently once installed —
/// deny only what that thread never legitimately needs.
pub fn set_deny_list(nrs: &[Nr]) {
    *DENY.lock().unwrap_or_else(|e| e.into_inner()) = nrs.iter().map(|n| n.nr() as u32).collect();
}

fn build_filter(deny: &[u32]) -> Vec<SockFilter> {
    // Load arch; if it is not x86_64, trap (never run unknown-arch code).
    let mut f = vec![SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: OFFSET_ARCH,
    }];
    // Arch check: on match continue to the nr load (jt=1 skips the TRAP);
    // on mismatch fall into the TRAP (jf=0) — never run unknown-arch code.
    f.push(SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH_X86_64,
    });
    f.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_TRAP,
    });
    f.push(SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: OFFSET_NR,
    });
    for &n in deny {
        f.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0, // patched below
            jf: 0,
            k: n,
        });
    }
    // Fall-through: allowed. Each JEQ that matches jumps forward to the
    // final TRAP, which sits after the ALLOW so the no-match path falls
    // through cleanly.
    f.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    f.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_TRAP,
    });
    let trap_index = (f.len() - 1) as usize;
    let deny_start = 4usize;
    for (i, insn) in f
        .iter_mut()
        .enumerate()
        .take(deny_start + deny.len())
        .skip(deny_start)
    {
        // BPF jump targets are relative to the NEXT instruction:
        // target = i + 1 + jt = trap_index.
        insn.jt = (trap_index - i - 1) as u8;
    }
    f
}

/// Anti-vacuity: arming a Syscalls gate with no deny-list configured
/// hands out a gate that can never fire. Refuse, with the fix. An empty
/// manifest is vacuous regardless of installation state.
pub fn ensure_installed_or_panic() {
    let deny: Vec<u32> = DENY.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if deny.is_empty() {
        panic!(
            "hotpath: Syscalls gate armed with an empty deny-list; every gate \
             would be vacuous. Configure one at process init:\n    \
             hotpath::syscall::set_deny_list(&[hotpath::syscall::Nr::Futex, ...]);"
        );
    }
    if INSTALLED.with(|i| i.get()) {
        return;
    }
    install(&deny).expect("hotpath: seccomp filter installation failed");
}

fn install(deny: &[u32]) -> Result<(), String> {
    unsafe {
        let rc = prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        if rc != 0 {
            return Err("prctl(PR_SET_NO_NEW_PRIVS) failed".into());
        }
        let prog = build_filter(deny);
        let fprog = SockFprog {
            len: prog.len() as u16,
            filter: prog.as_ptr(),
        };
        // SAFETY: fprog points to a fully-built filter; SECCOMP copies it.
        let rc = syscall(
            SYS_SECCOMP,
            SECCOMP_SET_MODE_FILTER as usize,
            0,
            std::ptr::addr_of!(fprog) as usize,
        );
        if rc != 0 {
            return Err(format!(
                "seccomp(SECCOMP_SET_MODE_FILTER) failed: {rc}, errno {}",
                errno()
            ));
        }
        let act = SigAction {
            handler: on_sigsys as extern "C" fn(i32, *mut std::ffi::c_void, *mut std::ffi::c_void)
                as usize,
            mask: [0; 16],
            flags: SA_SIGINFO,
            _pad: 0,
            restorer: 0,
        };
        let rc = sigaction(SIGSYS, &act, std::ptr::null_mut());
        if rc != 0 {
            return Err("sigaction(SIGSYS) failed".into());
        }
    }
    INSTALLED.with(|i| i.set(true));
    Ok(())
}

/// True once the filter has been installed on this thread.
pub fn installed() -> bool {
    INSTALLED.with(|i| i.get())
}
