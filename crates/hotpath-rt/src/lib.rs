//! Runtime for hotpath gates: the `Gate` guard that arms the trap
//! allocator and any additional invariant detectors for its duration and
//! enforces them at check time.

pub mod census;
pub mod deny;
pub mod report;
pub mod rusage;

pub use deny::Deny;
pub use report::GateReport;

struct Armed {
    deny_alloc: bool,
    deny_threads: bool,
    deny_faults: bool,
    threads_at_arm: Option<usize>,
    rusage_at_arm: rusage::Rusage,
    violations_at_arm: usize,
}

/// Guard that enforces hot-path invariants for its lifetime on the current
/// thread. Create with [`Gate::arm`] (or [`Gate::arm_at`] with a site
/// label); enforcement runs in [`Gate::check`] or on drop.
///
/// Enforcement panics with a rendered report when a denied invariant was
/// violated, unless `HOTPATH_ENFORCE=0` in the environment (then reports
/// are only recorded). When `HOTPATH_REPORT` names a file, every completed
/// gate appends a JSONL report line to it, violation or not, for
/// aggregation by `hotpath-check`.
pub struct Gate {
    site: &'static str,
    armed: Option<Armed>,
}

impl Gate {
    /// Arm the given invariants on the current thread.
    pub fn arm(deny: &[Deny]) -> Gate {
        Gate::arm_at("hotpath::gate", deny)
    }

    /// Arm with a human-readable site label used in reports.
    pub fn arm_at(site: &'static str, deny: &[Deny]) -> Gate {
        let deny_alloc = deny.contains(&Deny::Alloc);
        if deny_alloc {
            hotpath_alloc::arm();
        }
        Gate {
            site,
            armed: Some(Armed {
                deny_alloc,
                deny_threads: deny.contains(&Deny::Threads),
                deny_faults: deny.contains(&Deny::Faults),
                threads_at_arm: if deny.contains(&Deny::Threads) {
                    census::thread_count()
                } else {
                    None
                },
                rusage_at_arm: if deny.contains(&Deny::Faults) {
                    rusage::Rusage::snapshot()
                } else {
                    rusage::Rusage::default()
                },
                violations_at_arm: hotpath_alloc::violation::count(),
            }),
        }
    }

    /// Evaluate and enforce the gate now, consuming it.
    ///
    /// Panics with the rendered report if a denied invariant was violated
    /// and enforcement is enabled (default; `HOTPATH_ENFORCE=0` disables).
    /// Use this instead of relying on drop when you want the enforcement
    /// point to be explicit.
    pub fn check(mut self) {
        self.finish();
    }

    fn finish(&mut self) {
        let Some(armed) = self.armed.take() else {
            return;
        };
        // Disarm before anything else: building, serializing, or rendering
        // the report all allocate, and none of it may be recorded as a
        // violation or re-enter the capture path while armed.
        if armed.deny_alloc {
            hotpath_alloc::disarm();
        }
        let report = GateReport::from_armed(self.site, &armed);
        report::record(&report);
        if report.is_violation() && enforcement_enabled() && !std::thread::panicking() {
            panic!(
                "hotpath gate '{site}' violated:\n{report}",
                site = self.site
            );
        }
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        // Panicking while already unwinding aborts the process: during an
        // unrelated panic we record the report but do not enforce.
        self.finish();
    }
}

fn enforcement_enabled() -> bool {
    !matches!(std::env::var("HOTPATH_ENFORCE").as_deref(), Ok("0"))
}
