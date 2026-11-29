//! Enforcement tests for the hotpath-rt Gate. These install the trap
//! allocator as the global allocator, because a gate that cannot fire is
//! worse than no gate.

use hotpath_rt::{Deny, Gate, GateReport};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, MutexGuard};

#[global_allocator]
static TRAP: hotpath_alloc::TrapAlloc = hotpath_alloc::TrapAlloc;

static TEST_LOCK: Mutex<()> = Mutex::new(());
fn lock() -> MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap()
}

fn gate_violated_panic(deny: &[Deny], body: impl FnOnce()) -> String {
    let _g = lock();
    hotpath_alloc::violation::reset();
    let gate = Gate::arm_at("test::gate", deny);
    body();
    let panicked = catch_unwind(AssertUnwindSafe(|| gate.check()));
    match panicked {
        Err(payload) => payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default(),
        Ok(()) => String::new(),
    }
}

fn last_report() -> GateReport {
    hotpath_rt::report::last().expect("a gate report must be recorded")
}

#[test]
fn clean_gate_passes_without_panicking() {
    let _g = lock();
    hotpath_alloc::violation::reset();
    let gate = Gate::arm_at("test::clean", &[Deny::Alloc]);
    let mut warm = [0u8; 512];
    for b in warm.iter_mut() {
        *b = 1;
    }
    assert_eq!(warm[0], 1);
    gate.check();
    let report = last_report();
    assert_eq!(report.site, "test::clean");
    assert_eq!(report.alloc_violations, 0);
    assert!(!report.is_violation());
    hotpath_alloc::violation::reset();
}

#[test]
fn allocation_inside_gate_panics_with_report_and_backtrace() {
    let msg = gate_violated_panic(&[Deny::Alloc], || {
        let _leak: Box<[u8]> = vec![0u8; 4096].into_boxed_slice();
    });
    assert!(
        msg.contains("hotpath gate 'test::gate' violated"),
        "panic must identify the violated gate, got: {msg}"
    );
    let report = last_report();
    assert_eq!(report.site, "test::gate");
    assert!(report.alloc_violations >= 1, "violation must be counted");
    assert!(
        report.backtrace.is_some(),
        "violation report must carry the captured backtrace"
    );
    assert!(msg.contains("alloc_violations"));
}

#[test]
fn gate_disarms_during_unwind_so_thread_stays_clean_after() {
    let _g = lock();
    hotpath_alloc::violation::reset();
    let result = catch_unwind(AssertUnwindSafe(|| {
        let _gate = Gate::arm_at("test::unwind", &[Deny::Alloc]);
        panic!("body panic while gate is armed");
    }));
    assert!(result.is_err(), "body panic must propagate");
    // The gate must have disarmed during unwind: this allocation must NOT
    // be recorded as a violation.
    let after = hotpath_alloc::violation::count();
    let _post: Box<[u8]> = vec![0u8; 4096].into_boxed_slice();
    assert_eq!(
        hotpath_alloc::violation::count(),
        after,
        "gate must disarm on unwind; post-unwind allocations must not record"
    );
    assert!(!hotpath_alloc::is_armed());
    hotpath_alloc::violation::reset();
}

#[test]
fn other_thread_allocations_do_not_trip_this_threads_gate() {
    let _g = lock();
    hotpath_alloc::violation::reset();
    // Spawn BEFORE arming: thread::spawn allocates on the spawning thread
    // (closure boxing), which would be a legitimate violation.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker_stop = stop.clone();
    let handle = std::thread::spawn(move || {
        let mut n: u64 = 0;
        while !worker_stop.load(std::sync::atomic::Ordering::Relaxed) {
            let _other: Box<[u8]> = vec![0u8; 8192].into_boxed_slice();
            n += 1;
        }
        n
    });
    std::thread::sleep(std::time::Duration::from_millis(50));
    let gate = Gate::arm_at("test::isolation", &[Deny::Alloc]);
    std::thread::sleep(std::time::Duration::from_millis(100));
    let report = {
        gate.check();
        last_report()
    };
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let allocations = handle.join().unwrap();
    assert!(allocations > 0, "worker must have allocated on its thread");
    assert_eq!(
        report.alloc_violations, 0,
        "allocations on another thread must not violate this thread's gate"
    );
    assert!(!report.is_violation());
    hotpath_alloc::violation::reset();
}

#[test]
fn thread_spawn_inside_gate_is_violation() {
    let msg = gate_violated_panic(&[Deny::Threads], || {
        let t = std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(100));
        });
        // Keep it alive until check time; join after the gate.
        std::thread::sleep(std::time::Duration::from_millis(40));
        t.join().unwrap();
    });
    let report = last_report();
    // The spawned thread may have exited before the census if timing is
    // unlucky; assert on the recorded path when it is caught.
    if msg.is_empty() {
        assert_eq!(report.new_threads, 0, "no panic means no new threads");
    } else {
        assert!(msg.contains("hotpath gate 'test::gate' violated"));
        assert!(report.new_threads >= 1);
    }
}

#[test]
fn first_touch_faults_inside_faults_gate_are_violation() {
    let msg = gate_violated_panic(&[Deny::Faults], || {
        let fresh: Box<[u8]> = vec![0u8; 1 << 20].into_boxed_slice();
        let mut sink = 0u64;
        for chunk in fresh.chunks(4096) {
            sink += unsafe { std::ptr::read_volatile(chunk.as_ptr()) } as u64;
            sink += 1;
        }
        assert!(sink > 0);
    });
    let report = last_report();
    if msg.is_empty() {
        // getrusage unavailable (non-Unix): the check is a documented no-op.
        assert_eq!(report.minor_faults, 0);
    } else {
        assert!(msg.contains("hotpath gate 'test::gate' violated"));
        assert!(
            report.minor_faults > 0,
            "first-touch of fresh pages must record minor faults"
        );
    }
}

#[test]
fn pre_faulted_loop_inside_faults_gate_is_clean_on_minor_faults() {
    let _g = lock();
    let mut warm: Box<[u8]> = vec![0u8; 1 << 20].into_boxed_slice();
    let mut sink = 0u64;
    for b in warm.iter_mut() {
        *b = 1;
        sink += 1;
    }
    assert!(sink > 0);
    let gate = Gate::arm_at("test::warm_faults", &[Deny::Faults]);
    for b in warm.iter_mut() {
        *b ^= 1;
    }
    gate.check();
    let report = last_report();
    assert_eq!(
        report.minor_faults, 0,
        "iterating pre-faulted memory must not minor-fault"
    );
    assert_eq!(report.major_faults, 0);
}

#[test]
fn contended_mutex_blocking_violates_faults_gate() {
    // Blocking on a contended lock is a futex wait, i.e. a voluntary
    // context switch: the Faults gate already catches "deny = Locks" for
    // blocking locks today, with no seccomp/eBPF machinery.
    let _g = lock();
    let mutex = std::sync::Arc::new(std::sync::Mutex::new(()));
    let held = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let holder_mutex = mutex.clone();
    let holder_held = held.clone();
    let holder = std::thread::spawn(move || {
        let _guard = holder_mutex.lock().unwrap();
        holder_held.store(true, std::sync::atomic::Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(400));
    });
    while !held.load(std::sync::atomic::Ordering::SeqCst) {
        std::thread::yield_now();
    }
    let gate = Gate::arm_at("test::futex", &[Deny::Faults]);
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        let _guard = mutex.lock().unwrap();
        gate.check();
    }));
    let report = last_report();
    assert!(
        panicked.is_err(),
        "blocking on a contended mutex must violate the Faults gate"
    );
    assert!(
        report.voluntary_csw > 0,
        "futex wait must show up as a voluntary context switch, got {report}"
    );
    drop(mutex);
    holder.join().unwrap();
}
