use std::alloc::Layout;
use std::sync::atomic::{AtomicUsize, Ordering};

static VIOLATION_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Number of allocations recorded while armed (process-wide, for tests).
pub fn count() -> usize {
    VIOLATION_COUNT.load(Ordering::Relaxed)
}

/// Reset the recorded violation count (test helper).
pub fn reset() {
    VIOLATION_COUNT.store(0, Ordering::Relaxed)
}

/// Record a violation. Must not allocate: constant work only.
pub fn record(_layout: Layout) {
    VIOLATION_COUNT.fetch_add(1, Ordering::Relaxed);
}
