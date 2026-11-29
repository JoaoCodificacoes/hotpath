//! hotpath: enforceable hot-path invariants for Rust.
//!
//! Turn "this code must not allocate on the hot path" from a code-review
//! promise into a machine-checked gate. Wrap a function with
//! [`#[hotpath::gate]`](macro@gate) and violations fail your tests
//! deterministically, with the offending stack captured in the failure
//! message.
//!
//! ```rust
//! use std::alloc::System;
//!
//! #[global_allocator]
//! static GLOBAL: hotpath::TrapAlloc = hotpath::TrapAlloc;
//!
//! #[hotpath::gate(deny = Alloc)]
//! fn match_tick(price: u64) -> u64 {
//!     // no allocation allowed in here
//!     price * 2
//! }
//!
//! assert_eq!(match_tick(21), 42);
//! ```
//!
//! Enforcement panics at the end of the gated call when a denied
//! invariant was violated. `HOTPATH_ENFORCE=0` disables enforcement
//! (reports are still recorded); `HOTPATH_REPORT=<file>` collects JSONL
//! gate reports for aggregation by `hotpath-check`.

pub use hotpath_alloc::TrapAlloc;
pub use hotpath_attr::gate;
#[cfg(feature = "syscalls")]
pub use hotpath_rt::syscall;
pub use hotpath_rt::{report::GateReport, Deny, Gate};
