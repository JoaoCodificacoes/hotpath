//! Facade crate for the hotpath workspace.

pub use hotpath_alloc::TrapAlloc;
pub use hotpath_attr::gate;
pub use hotpath_rt::Gate;

/// Invariants that can be denied inside a gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deny {
    /// No heap allocation.
    Alloc,
    /// No lock acquisition (stretch: requires eBPF or runtime hooks).
    Locks,
    /// No thread spawn while the gate is active.
    Threads,
}
