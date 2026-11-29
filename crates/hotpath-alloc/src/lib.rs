//! Trap allocator: a `#[global_allocator]` wrapper that records violations
//! while a gate is armed on the current thread, and forwards to `System`
//! otherwise.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
}

/// Arm the trap on the current thread. Must be paired with [`disarm`].
pub fn arm() {
    ARMED.with(|a| a.set(true));
}

/// Disarm the trap on the current thread.
pub fn disarm() {
    ARMED.with(|a| a.set(false));
}

/// Returns `true` while a gate is armed on the current thread.
pub fn is_armed() -> bool {
    ARMED.with(|a| a.get())
}

pub struct TrapAlloc;

unsafe impl GlobalAlloc for TrapAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if is_armed() {
            crate::violation::record(layout);
        }
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if is_armed() {
            crate::violation::record(layout);
        }
        System.realloc(ptr, layout, new_size)
    }
}

pub mod selfcheck;
pub mod violation;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disarmed_alloc_succeeds() {
        assert!(!is_armed());
        let v: Box<[u8]> = vec![0u8; 4096].into_boxed_slice();
        assert_eq!(v.len(), 4096);
    }
}
