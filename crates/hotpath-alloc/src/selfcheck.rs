//! Anti-vacuity self-check: prove the trap can actually fire before any
//! gate relies on it.
//!
//! A gate whose trap cannot fire is worse than no gate: it provides false
//! confidence (the vacuous-gate failure mode). `verify_installed` plants
//! a canary allocation under an armed trap exactly once per process; if
//! the violation count does not move, the trap allocator is not wired in
//! as the `#[global_allocator]` and the gate is vacuous.

use crate::{arm, disarm, is_armed};
use std::alloc::{alloc, dealloc, Layout};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfCheckError {
    /// TrapAlloc is not the global allocator: gates cannot fire.
    NotInstalled,
    /// The canary recorded an unexpected number of violations.
    UnexpectedCount(usize),
}

static CHECKED: AtomicBool = AtomicBool::new(false);
static CHECK_LOCK: Mutex<()> = Mutex::new(());

/// Run the canary self-check once per process. Idempotent and cheap after
/// the first call (one relaxed atomic load).
///
/// Panics with a clear message via `verify_installed_or_panic`.
pub fn verify_installed() -> Result<(), SelfCheckError> {
    if CHECKED.load(Ordering::Relaxed) {
        return Ok(());
    }
    let _g = CHECK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if CHECKED.load(Ordering::Relaxed) {
        return Ok(());
    }
    let before = crate::violation::count();
    arm();
    let layout = Layout::new::<[u8; 16]>();
    // SAFETY: layout has non-zero size, pointer comes from alloc.
    // The pointer is black_boxed: without an observable use, LLVM can
    // inline TrapAlloc down to a malloc/free pair and DCE the entire
    // canary in optimized builds, making a healthy allocator look missing.
    let canary = unsafe { alloc(layout) };
    // Volatile read: observable use that neither LLVM can elide nor is
    // newer than the 1.65 MSRV (std::hint::black_box is 1.66).
    let observed = if canary.is_null() {
        0
    } else {
        unsafe { std::ptr::read_volatile(canary) }
    };
    let moved = crate::violation::count() - before;
    let _ = observed;
    if !canary.is_null() {
        unsafe { dealloc(canary, layout) };
    }
    disarm();
    match moved {
        0 => Err(SelfCheckError::NotInstalled),
        1 => {
            crate::violation::rollback_last();
            CHECKED.store(true, Ordering::Relaxed);
            Ok(())
        }
        n => Err(SelfCheckError::UnexpectedCount(n)),
    }
}

/// Like [`verify_installed`] but panics with an actionable message.
pub fn verify_installed_or_panic() {
    if let Err(e) = verify_installed() {
        match e {
            SelfCheckError::NotInstalled => panic!(
                "hotpath: TrapAlloc is not installed as #[global_allocator]; \
                 every gate would be vacuous. Add:\n\
                 \x20   #[global_allocator]\n\
                 \x20   static GLOBAL: hotpath_alloc::TrapAlloc = hotpath_alloc::TrapAlloc;"
            ),
            SelfCheckError::UnexpectedCount(n) => panic!(
                "hotpath: self-check canary recorded {n} violations (expected 1); \
                 the recording path is miscounting"
            ),
        }
    }
}

/// True if the process self-check has already passed.
pub fn checked() -> bool {
    CHECKED.load(Ordering::Relaxed)
}

/// Used by tests to observe the armed flag without racing the canary.
pub fn _armed_for_tests() -> bool {
    is_armed()
}
