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
    /// NOT YET ENFORCED (stretch): requires seccomp enforcement (#15) or
    /// eBPF attribution (#9). Arming a gate with `Locks` denied is an
    /// acknowledged no-op today.
    Locks,
}

impl Deny {
    /// Parse a deny-set token as written in `#[hotpath::gate(deny = ...)]`.
    pub fn parse(token: &str) -> Option<Deny> {
        match token.trim() {
            "Alloc" => Some(Deny::Alloc),
            "Threads" => Some(Deny::Threads),
            "Faults" => Some(Deny::Faults),
            "Locks" => Some(Deny::Locks),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Deny::Alloc => "Alloc",
            Deny::Threads => "Threads",
            Deny::Faults => "Faults",
            Deny::Locks => "Locks",
        }
    }
}

impl fmt::Display for Deny {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}
