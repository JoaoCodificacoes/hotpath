//! Violation recording for the trap allocator.
//!
//! The record path runs inside `GlobalAlloc::alloc`, so it must never
//! allocate itself. Violations are copied into a preallocated static ring
//! buffer under a std `Mutex` (const-constructed, locking does not
//! allocate). Backtrace capture and reporting happen later, off this path.

use std::alloc::Layout;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// Maximum number of violations retained before the ring wraps.
/// Oldest records are overwritten; the total count keeps climbing.
pub const MAX_RECORDS: usize = 64;

/// One recorded allocation violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Violation {
    /// Size in bytes of the offending allocation.
    pub size: usize,
    /// Alignment in bytes of the offending allocation.
    pub align: usize,
    /// Monotonic sequence number of the violation (starts at 1).
    pub seq: usize,
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    used: bool,
    size: usize,
    align: usize,
}

impl Slot {
    const EMPTY: Slot = Slot {
        used: false,
        size: 0,
        align: 0,
    };
}

#[derive(Debug)]
struct Ring {
    next_seq: usize,
    next_idx: usize,
    slots: [Slot; MAX_RECORDS],
}

impl Ring {
    const fn new() -> Ring {
        Ring {
            next_seq: 0,
            next_idx: 0,
            slots: [Slot::EMPTY; MAX_RECORDS],
        }
    }

    fn push(&mut self, size: usize, align: usize) {
        self.next_seq += 1;
        self.slots[self.next_idx] = Slot {
            used: true,
            size,
            align,
        };
        self.next_idx = (self.next_idx + 1) % MAX_RECORDS;
    }
}

static RING: Mutex<Ring> = Mutex::new(Ring::new());
static TOTAL: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static RECORDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Total number of violations recorded (process-wide, never reset by wraps).
pub fn count() -> usize {
    TOTAL.load(Ordering::Relaxed)
}

/// Reset the ring and counters (test helper; requires no gate armed).
pub fn reset() {
    let mut ring = RING.lock().unwrap();
    ring.next_seq = 0;
    ring.next_idx = 0;
    ring.slots = [Slot::EMPTY; MAX_RECORDS];
    TOTAL.store(0, Ordering::Relaxed);
}

/// Record a violation. Must not allocate: constant work, static storage.
///
/// A recursion guard prevents re-entry: if recording itself trips the trap
/// allocator (e.g. a poisoned-`Mutex` edge or future change allocates),
/// the nested allocation proceeds silently instead of recursing.
pub fn record(layout: Layout) {
    RECORDING.with(|rec| {
        if rec.get() {
            return;
        }
        rec.set(true);
        if let Ok(mut ring) = RING.lock() {
            ring.push(layout.size(), layout.align());
            TOTAL.fetch_add(1, Ordering::Relaxed);
        }
        rec.set(false);
    });
}

/// Copy of all retained violations, oldest first (allocates; call while
/// disarmed). Sequences are contiguous unless the ring wrapped.
pub fn records() -> Vec<Violation> {
    let ring = RING.lock().unwrap();
    let retained = ring.next_seq.min(MAX_RECORDS);
    let start = (ring.next_seq + MAX_RECORDS - retained) % MAX_RECORDS;
    let mut out = Vec::with_capacity(retained);
    for i in 0..retained {
        let slot = ring.slots[(start + i) % MAX_RECORDS];
        if slot.used {
            out.push(Violation {
                size: slot.size,
                align: slot.align,
                seq: ring.next_seq - retained + i + 1,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard, OnceLock};

    fn layout(size: usize, align: usize) -> Layout {
        unsafe { Layout::from_size_align_unchecked(size, align) }
    }

    // The ring is process-global; serialize tests that touch it.
    static TEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    fn lock() -> MutexGuard<'static, ()> {
        TEST_LOCK.get_or_init(|| Mutex::new(())).lock().unwrap()
    }

    #[test]
    fn records_hold_size_align_and_sequence() {
        let _g = lock();
        reset();
        record(layout(32, 8));
        record(layout(1024, 4));
        assert_eq!(count(), 2);
        let recs = records();
        assert_eq!(
            recs,
            vec![
                Violation {
                    size: 32,
                    align: 8,
                    seq: 1
                },
                Violation {
                    size: 1024,
                    align: 4,
                    seq: 2
                },
            ]
        );
        reset();
    }

    #[test]
    fn ring_wraps_keeping_newest() {
        let _g = lock();
        reset();
        for i in 0..(MAX_RECORDS + 6) {
            record(layout(i + 1, 1));
        }
        assert_eq!(count(), MAX_RECORDS + 6);
        let recs = records();
        assert_eq!(recs.len(), MAX_RECORDS);
        assert_eq!(recs[0].seq, 7, "oldest retained should be seq 7");
        assert_eq!(recs[0].size, 7);
        assert_eq!(
            recs.last().unwrap(),
            &Violation {
                size: MAX_RECORDS + 6,
                align: 1,
                seq: MAX_RECORDS + 6
            }
        );
        reset();
    }

    #[test]
    fn records_is_empty_after_reset() {
        let _g = lock();
        record(layout(1, 1));
        reset();
        assert_eq!(count(), 0);
        assert!(records().is_empty());
    }
}
