//! Anti-vacuity self-test: if arming the trap does not catch a deliberate
//! allocation, the gate is vacuous and this suite fails.

#[global_allocator]
static TRAP: hotpath_alloc::TrapAlloc = hotpath_alloc::TrapAlloc;

#[test]
fn gate_catches_planted_allocation() {
    hotpath_alloc::violation::reset();
    hotpath_alloc::arm();
    let _planted = vec![0u8; 32];
    hotpath_alloc::disarm();
    assert!(
        hotpath_alloc::violation::count() >= 1,
        "anti-vacuity failure: allocation inside an armed gate was not caught"
    );
}
