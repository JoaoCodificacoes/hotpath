//! Syscall-gate enforcement tests (Linux x86_64, `syscalls` feature).
//! The whole file is gated: on other platforms the check is a documented
//! no-op, not a weakened test (AGENTS.md rule 6).
#![cfg(all(target_os = "linux", target_arch = "x86_64", feature = "syscalls"))]

use hotpath_rt::{Deny, Gate};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, MutexGuard};

// The deny manifest is process-global; serialize tests that touch it.
static TEST_LOCK: Mutex<()> = Mutex::new(());
fn lock() -> MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

extern "C" {
    fn syscall(nr: i64, a1: usize, a2: usize, a3: usize) -> i64;
}

const SYS_GETPID: i64 = 39;
const SYS_SCHED_YIELD: i64 = 24;

fn main_thread<R>(f: impl FnOnce() -> R + Send) -> R
where
    R: Send,
{
    // seccomp filters are per-thread and irremovable: run each case on a
    // dedicated thread so a filter installed by one test cannot leak into
    // the rest of the process.
    std::thread::scope(|s| {
        s.spawn(f)
            .join()
            .expect("case thread must not panic transitively")
    })
}

#[test]
fn denied_syscall_inside_gate_is_recorded_and_blocked() {
    let _g = lock();
    main_thread(|| {
        hotpath_rt::syscall::set_deny_list(&[hotpath_rt::syscall::Nr::Getpid]);
        let gate = Gate::arm_at("test::syscalls", &[Deny::Syscalls]);
        assert!(
            hotpath_rt::syscall::installed(),
            "first Syscalls gate arm must install the filter"
        );
        // SAFETY: getpid takes no arguments.
        let rc = unsafe { syscall(SYS_GETPID, 0, 0, 0) };
        assert_ne!(rc, 0, "blocked syscall must not execute normally");
        assert_eq!(hotpath_rt::syscall::hit_count(), 1);
        let result = catch_unwind(AssertUnwindSafe(|| gate.check()));
        assert!(
            result.is_err(),
            "a blocked syscall inside the gate must fail the gate"
        );
    });
}

#[test]
fn allowed_syscall_inside_gate_stays_clean() {
    let _g = lock();
    main_thread(|| {
        // Deny only Getpid; sched_yield is not in the manifest and must
        // pass through the filter untouched.
        hotpath_rt::syscall::set_deny_list(&[hotpath_rt::syscall::Nr::Getpid]);
        let gate = Gate::arm_at("test::syscalls_clean", &[Deny::Syscalls]);
        // SAFETY: sched_yield takes no arguments.
        let _ = unsafe { syscall(SYS_SCHED_YIELD, 0, 0, 0) };
        assert_eq!(hotpath_rt::syscall::hit_count(), 0);
        gate.check();
        let report = hotpath_rt::report::last().expect("report recorded");
        assert_eq!(report.syscalls_blocked, 0);
        assert!(!report.is_violation());
    });
}

#[test]
fn arming_syscalls_gate_without_deny_list_panics_with_fix() {
    let _g = lock();
    main_thread(|| {
        hotpath_rt::syscall::set_deny_list(&[]);
        let result = catch_unwind(|| {
            let _gate = Gate::arm_at("test::vacuous_syscalls", &[Deny::Syscalls]);
        });
        let err = result.expect_err("empty deny-list must refuse to arm");
        let msg = err
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| err.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        assert!(
            msg.contains("empty deny-list") && msg.contains("set_deny_list"),
            "panic must show the fix, got: {msg}"
        );
    });
}

#[test]
fn blocked_syscall_is_named_in_the_report() {
    let _g = lock();
    main_thread(|| {
        hotpath_rt::syscall::set_deny_list(&[hotpath_rt::syscall::Nr::Getpid]);
        let gate = Gate::arm_at("test::syscalls_named", &[Deny::Syscalls]);
        // SAFETY: getpid takes no arguments.
        let _ = unsafe { syscall(SYS_GETPID, 0, 0, 0) };
        let result = catch_unwind(std::panic::AssertUnwindSafe(|| gate.check()));
        assert!(result.is_err());
        let report = hotpath_rt::report::last().expect("report recorded");
        assert!(report.syscalls_blocked >= 1);
        assert_eq!(
            report.last_blocked_syscall,
            Some(hotpath_rt::syscall::Nr::Getpid.nr()),
            "the report must name the blocked syscall"
        );
    });
}
