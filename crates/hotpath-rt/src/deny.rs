use std::fmt;

/// Invariants that can be denied inside a gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Deny {
    /// No heap allocation.
    Alloc,
    /// No thread spawn while the gate is active.
    Threads,
    /// No page faults or voluntary context switches inside the gate.
    Faults,
    /// No lock acquisition.
    /// Blocking locks are caught today by `Faults` (a futex wait is a
    /// voluntary context switch); spinlocks are invisible to all current
    /// gates. Arming a gate with `Locks` denied is an acknowledged no-op
    /// (see #9).
    Locks,
    /// No denied syscall from the process manifest
    /// (`hotpath::syscall::set_deny_list`) inside the gate. Kernel-enforced
    /// via seccomp TRAP; attribution is per-thread SIGSYS hit deltas.
    /// Linux x86_64, `syscalls` feature; documented no-op elsewhere.
    Syscalls,
}

impl Deny {
    /// Parse a deny-set token as written in `#[hotpath::gate(deny = ...)]`.
    pub fn parse(token: &str) -> Option<Deny> {
        match token.trim() {
            "Alloc" => Some(Deny::Alloc),
            "Threads" => Some(Deny::Threads),
            "Faults" => Some(Deny::Faults),
            "Locks" => Some(Deny::Locks),
            "Syscalls" => Some(Deny::Syscalls),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Deny::Alloc => "Alloc",
            Deny::Threads => "Threads",
            Deny::Faults => "Faults",
            Deny::Locks => "Locks",
            Deny::Syscalls => "Syscalls",
        }
    }
}

impl fmt::Display for Deny {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}
