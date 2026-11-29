//! Anti-vacuity self-test: if arming the trap does not catch a deliberate
//! allocation, the gate is vacuous and this suite fails.

use std::sync::{Mutex, MutexGuard};

#[global_allocator]
static TRAP: hotpath_alloc::TrapAlloc = hotpath_alloc::TrapAlloc;

// The violation ring is process-global and the armed flag is thread-local;
// tests that reset/assert global counts must not interleave.
static TEST_LOCK: Mutex<()> = Mutex::new(());
fn lock() -> MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap()
}

#[test]
fn gate_catches_planted_allocation() {
    let _g = lock();
    hotpath_alloc::violation::reset();
    hotpath_alloc::arm();
    let _planted: Box<[u8]> = vec![0u8; 4096].into_boxed_slice();
    hotpath_alloc::disarm();
    assert!(
        hotpath_alloc::violation::count() >= 1,
        "anti-vacuity failure: allocation inside an armed gate was not caught"
    );
    hotpath_alloc::violation::reset();
}

#[test]
fn soak_millions_of_cycles_stay_consistent() {
    let _g = lock();
    // Soak: repeat arm/planted-alloc/disarm cycles and assert the recorded
    // count grows by exactly the number of planted allocations each batch.
    // If the guard, ring, or recursion path ever drops or double-counts a
    // violation, this fails.
    hotpath_alloc::violation::reset();
    const BATCHES: usize = 100;
    const PLANTED_PER_BATCH: usize = 1_000;
    for batch in 1..=BATCHES {
        hotpath_alloc::arm();
        for _ in 0..PLANTED_PER_BATCH {
            let _p: Box<[u8]> = vec![0u8; 64].into_boxed_slice();
        }
        hotpath_alloc::disarm();
        assert_eq!(
            hotpath_alloc::violation::count(),
            batch * PLANTED_PER_BATCH,
            "violation count diverged after batch {batch}"
        );
    }
    let recs = hotpath_alloc::violation::records();
    assert_eq!(recs.len(), hotpath_alloc::violation::MAX_RECORDS);
    assert_eq!(recs[0].seq, BATCHES * PLANTED_PER_BATCH - recs.len() + 1);
    hotpath_alloc::violation::reset();
}

#[test]
fn planted_alloc_carries_backtrace_of_the_gate_site() {
    let _g = lock();
    hotpath_alloc::violation::reset();
    hotpath_alloc::violation::set_capture_backtraces(true);
    hotpath_alloc::arm();
    let _planted: Box<[u8]> = vec![0u8; 4096].into_boxed_slice();
    hotpath_alloc::disarm();
    let (seq, bt) = hotpath_alloc::violation::last_backtrace()
        .expect("violation inside an armed gate must capture a backtrace");
    assert_eq!(seq, 1);
    assert!(
        !bt.trim().is_empty(),
        "captured backtrace must render non-empty"
    );
    hotpath_alloc::violation::reset();
}

#[test]
fn trap_fires_across_common_allocation_shapes() {
    let _g = lock();
    hotpath_alloc::violation::reset();
    // Box
    hotpath_alloc::arm();
    let _boxed: Box<u64> = Box::new(42);
    hotpath_alloc::disarm();
    assert_eq!(hotpath_alloc::violation::count(), 1, "Box::new must trap");
    // String
    hotpath_alloc::arm();
    let _s: String = String::from("hotpath");
    hotpath_alloc::disarm();
    assert_eq!(
        hotpath_alloc::violation::count(),
        2,
        "String::from must trap"
    );
    // Vec growth
    hotpath_alloc::arm();
    let mut v: Vec<u8> = Vec::new();
    v.push(1);
    v.reserve(4096);
    drop(v);
    hotpath_alloc::disarm();
    assert!(
        hotpath_alloc::violation::count() >= 3,
        "Vec growth must trap"
    );
    // Allocation inside a closure body. (Note: a `move` closure capturing
    // an already-boxed value only moves the pointer — no allocation. What
    // allocates is work performed inside the closure.)
    hotpath_alloc::violation::reset();
    hotpath_alloc::arm();
    let in_closure = || {
        let grown: Vec<u8> = vec![0u8; 512];
        grown.len()
    };
    let n = in_closure();
    hotpath_alloc::disarm();
    assert_eq!(n, 512);
    assert!(
        hotpath_alloc::violation::count() >= 1,
        "allocation inside a closure body must trap"
    );
    hotpath_alloc::violation::reset();
}

#[test]
fn selfcheck_canary_passes_and_leaves_no_residue() {
    let _g = lock();
    hotpath_alloc::violation::reset();
    // The integration test binary HAS TrapAlloc installed: the canary must
    // pass, record its own violation, and roll it back cleanly.
    let before = hotpath_alloc::violation::count();
    hotpath_alloc::selfcheck::verify_installed().expect("TrapAlloc is installed here");
    assert!(hotpath_alloc::selfcheck::checked(), "checked flag set");
    assert_eq!(
        hotpath_alloc::violation::count(),
        before,
        "canary violation must be rolled back"
    );
    assert!(!hotpath_alloc::is_armed(), "canary must disarm");
    assert!(hotpath_alloc::violation::records().is_empty());
    // Idempotent second call: no new violations.
    hotpath_alloc::selfcheck::verify_installed().unwrap();
    assert_eq!(hotpath_alloc::violation::count(), before);
    hotpath_alloc::violation::reset();
}
