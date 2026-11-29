//! Integration tests for #[hotpath::gate]: the macro must arm the real
//! gate, preserve return/? semantics, and work on methods.

use std::panic::{catch_unwind, AssertUnwindSafe};

#[global_allocator]
static TRAP: hotpath::TrapAlloc = hotpath::TrapAlloc;

#[hotpath::gate(deny = Alloc)]
fn clean_tick(price: u64, qty: u64) -> u64 {
    price * qty
}

#[hotpath::gate(deny = Alloc)]
fn dirty_tick(levels: usize) -> Vec<u8> {
    vec![0u8; levels * 16]
}

#[hotpath::gate(deny = Alloc)]
fn early_return_alloc(early: bool) -> String {
    if early {
        return String::from("early");
    }
    String::from("late")
}

#[hotpath::gate(deny = Alloc)]
fn propagating(flag: bool) -> Result<(), String> {
    if flag {
        Err("boom".to_string())?;
    }
    Ok(())
}

struct Engine {
    level: u64,
}

impl Engine {
    #[hotpath::gate(deny = Alloc)]
    fn level_of(&self, scale: u64) -> u64 {
        self.level * scale
    }

    #[hotpath::gate(deny = Alloc)]
    fn dirty_level(&self) -> String {
        format!("level {}", self.level)
    }
}

#[test]
fn clean_gated_function_returns_value() {
    assert_eq!(clean_tick(21, 2), 42);
}

#[test]
fn dirty_gated_function_panics_with_site_name() {
    let result = catch_unwind(AssertUnwindSafe(|| dirty_tick(16)));
    let err = result.expect_err("gate must catch the planted allocation");
    let msg = err
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| err.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default();
    assert!(
        msg.contains("hotpath gate 'dirty_tick' violated"),
        "panic must name the gate site, got: {msg}"
    );
}

#[test]
fn gate_enforces_on_early_return_paths() {
    let result = catch_unwind(AssertUnwindSafe(|| early_return_alloc(true)));
    assert!(
        result.is_err(),
        "allocation on the early-return path must still be enforced"
    );
    // The non-allocating late path stays clean.
    let clean = catch_unwind(AssertUnwindSafe(|| early_return_alloc(false)));
    assert!(clean.is_err(), "late path allocates too, still enforced");
}

#[test]
fn gate_enforces_across_question_mark_operator() {
    let result = catch_unwind(AssertUnwindSafe(|| propagating(true)));
    assert!(
        result.is_err(),
        "allocation before `?` propagation must be enforced"
    );
}

#[test]
fn method_gates_work_on_self() {
    let engine = Engine { level: 10 };
    assert_eq!(engine.level_of(4), 40);
    let result = catch_unwind(AssertUnwindSafe(|| engine.dirty_level()));
    assert!(
        result.is_err(),
        "allocating method under a gate must be enforced"
    );
}

#[hotpath::gate(deny = Alloc | Threads | Faults)]
fn multi_invariant_clean(x: u64) -> u64 {
    let mut acc = 0u64;
    for i in 0..x {
        acc += i;
    }
    acc
}

#[test]
fn multi_invariant_gate_compiles_and_passes_clean() {
    assert_eq!(multi_invariant_clean(10), 45);
}
