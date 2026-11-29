//! Violation recording for the trap allocator.
//!
//! The record path runs inside `GlobalAlloc::alloc`, so it must never
//! allocate itself. Violations are copied into a preallocated static ring
//! buffer under a std `Mutex` (const-constructed, locking does not
//! allocate).
//!
//! Backtrace capture is the one exception: capturing a backtrace
//! inherently allocates. It runs under the recursion guard, so the nested
//! allocation is served by the system allocator and not re-counted. It is
//! captured for at most the first violation per arm cycle to bound the
//! cost of a violation storm.

use std::alloc::Layout;
use std::backtrace::Backtrace;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
    seq: usize,
}

impl Slot {
    const EMPTY: Slot = Slot {
        used: false,
        size: 0,
        align: 0,
        seq: 0,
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

    fn push(&mut self, size: usize, align: usize) -> usize {
        self.next_seq += 1;
        let seq = self.next_seq;
        self.slots[self.next_idx] = Slot {
            used: true,
            size,
            align,
            seq,
        };
        self.next_idx = (self.next_idx + 1) % MAX_RECORDS;
        seq
    }
}

static RING: Mutex<Ring> = Mutex::new(Ring::new());
static TOTAL: AtomicUsize = AtomicUsize::new(0);
static CAPTURE_BACKTRACES: AtomicBool = AtomicBool::new(true);
static BACKTRACE: Mutex<Option<(usize, String)>> = Mutex::new(None);

thread_local! {
    static RECORDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static THREAD_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Total number of violations recorded (process-wide, never reset by wraps).
pub fn count() -> usize {
    TOTAL.load(Ordering::Relaxed)
}

/// Violations recorded by the CURRENT thread. Gates arm per thread, so
/// enforcement deltas must count per thread too: a process-wide delta
/// would attribute other threads' violations to this gate.
pub fn count_thread() -> usize {
    THREAD_COUNT.with(|c| c.get())
}

/// Enable or disable backtrace capture on recorded violations.
/// Capture runs on the violation path (see module docs) and is bounded to
/// the first violation per arm cycle; disabling it keeps the violation
/// path allocation-free for pure overhead-sensitive runs.
pub fn set_capture_backtraces(enabled: bool) {
    CAPTURE_BACKTRACES.store(enabled, Ordering::Relaxed);
}

/// Whether backtrace capture is currently enabled.
pub fn capture_backtraces_enabled() -> bool {
    CAPTURE_BACKTRACES.load(Ordering::Relaxed)
}

/// Backtrace (already rendered) attached to the first violation captured
/// in the most recent arm cycle, with its sequence number, if any.
pub fn last_backtrace() -> Option<(usize, String)> {
    BACKTRACE.lock().unwrap().clone()
}

/// Reset the ring and counters (test helper; requires no gate armed).
pub fn reset() {
    let mut ring = RING.lock().unwrap();
    ring.next_seq = 0;
    ring.next_idx = 0;
    ring.slots = [Slot::EMPTY; MAX_RECORDS];
    TOTAL.store(0, Ordering::Relaxed);
    THREAD_COUNT.with(|c| c.set(0));
    *BACKTRACE.lock().unwrap() = None;
}

/// Record a violation. Must not allocate: constant work, static storage.
///
/// A recursion guard prevents re-entry: if recording itself trips the trap
/// allocator (e.g. backtrace capture), the nested allocation proceeds
/// silently instead of recursing or double-counting.
pub fn record(layout: Layout) {
    RECORDING.with(|rec| {
        if rec.get() {
            return;
        }
        rec.set(true);
        let seq = match RING.lock() {
            Ok(mut ring) => {
                let seq = ring.push(layout.size(), layout.align());
                TOTAL.fetch_add(1, Ordering::Relaxed);
                THREAD_COUNT.with(|c| c.set(c.get() + 1));
                seq
            }
            Err(_) => return,
        };
        // Capturing a backtrace while a panic is in flight can deadlock
        // inside std's panic/backtrace machinery, and the violation has
        // already been recorded; capture is skipped on the panic path.
        if capture_backtraces_enabled() && !std::thread::panicking() {
            let bt = Backtrace::force_capture().to_string();
            // try_lock: a caller may legitimately hold this mutex while
            // re-entering the allocator (e.g. cloning the stored report
            // string). Capture stays best-effort and never deadlocks.
            if let Ok(mut slot) = BACKTRACE.try_lock() {
                if slot.is_none() {
                    *slot = Some((seq, bt));
                }
            }
        }
        rec.set(false);
    });
}

/// Roll back the most recent violation (canary self-check bookkeeping).
/// Best-effort against concurrent recorders; intended for the one-time
/// installation canary, whose record is the latest.
pub fn rollback_last() {
    if let Ok(mut ring) = RING.lock() {
        if ring.next_seq > 0 {
            ring.next_seq -= 1;
            ring.next_idx = (ring.next_idx + MAX_RECORDS - 1) % MAX_RECORDS;
            let idx = ring.next_idx;
            ring.slots[idx] = Slot::EMPTY;
            TOTAL.fetch_sub(1, Ordering::Relaxed);
        }
    }
    if let Ok(mut slot) = BACKTRACE.try_lock() {
        *slot = None;
    }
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
                seq: slot.seq,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard};

    fn layout(size: usize, align: usize) -> Layout {
        unsafe { Layout::from_size_align_unchecked(size, align) }
    }

    // The ring is process-global; serialize tests that touch it.
    static TEST_LOCK: Mutex<()> = Mutex::new(());
    fn lock() -> MutexGuard<'static, ()> {
        TEST_LOCK.lock().unwrap()
    }

    #[test]
    fn records_hold_size_align_and_sequence() {
        let _g = lock();
        reset();
        record(layout(32, 8));
        record(layout(1024, 4));
        assert_eq!(count(), 2);
        assert_eq!(
            records(),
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
        assert!(last_backtrace().is_none());
    }

    #[test]
    fn first_violation_gets_a_rendered_backtrace() {
        let _g = lock();
        reset();
        set_capture_backtraces(true);
        record(layout(64, 8));
        record(layout(128, 8));
        let (seq, bt) = last_backtrace().expect("backtrace should be captured");
        assert_eq!(seq, 1, "backtrace belongs to the first violation");
        assert!(
            !bt.trim().is_empty(),
            "captured backtrace should render to a non-empty string"
        );
        assert_eq!(count(), 2, "backtrace capture must not double-count");
        reset();
    }

    #[test]
    fn capture_can_be_disabled_and_stays_clean() {
        let _g = lock();
        reset();
        set_capture_backtraces(false);
        record(layout(64, 8));
        assert_eq!(count(), 1);
        assert!(last_backtrace().is_none(), "capture must be off");
        set_capture_backtraces(true);
        reset();
    }
}
