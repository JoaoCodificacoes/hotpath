//! Runtime for hotpath gates: the `Gate` guard that arms the trap
//! allocator and any additional invariant detectors for its duration and
//! enforces them at check time.

pub mod census;
pub mod deny;
pub mod report;
pub mod rusage;

#[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "syscalls"))]
pub mod syscall;

pub use deny::Deny;
pub use report::GateReport;

struct Armed {
    deny_alloc: bool,
    deny_threads: bool,
    deny_faults: bool,
    deny_syscalls: bool,
    syscalls_at_arm: u64,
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
    ///
    /// If `Alloc` is denied, runs the one-time anti-vacuity self-check
    /// first: a gate whose trap cannot fire must never be handed out.
    pub fn arm_at(site: &'static str, deny: &[Deny]) -> Gate {
        let deny_alloc = deny.contains(&Deny::Alloc);
        if deny_alloc {
            hotpath_alloc::selfcheck::verify_installed_or_panic();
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
                violations_at_arm: hotpath_alloc::violation::count_thread(),
                deny_syscalls: deny.contains(&Deny::Syscalls),
                #[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "syscalls"))]
                syscalls_at_arm: if deny.contains(&Deny::Syscalls) {
                    syscall::ensure_installed_or_panic();
                    syscall::hit_count()
                } else {
                    0
                },
                #[cfg(not(all(
                    target_os = "linux",
                    target_arch = "x86_64",
                    feature = "syscalls"
                )))]
                syscalls_at_arm: 0,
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

#[cfg(test)]
mod tests {
    // These unit tests run in the rt lib test binary, which deliberately
    // does NOT install TrapAlloc: arming an Alloc gate here must fail the
    // anti-vacuity self-check with the actionable message.
    use super::*;

    #[test]
    fn arming_alloc_gate_without_trapalloc_panics_with_install_hint() {
        let result = std::panic::catch_unwind(|| {
            let _gate = Gate::arm_at("test::vacuous", &[Deny::Alloc]);
        });
        let err = result.expect_err("arm must fail: TrapAlloc is not installed");
        let msg = err
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| err.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        assert!(
            msg.contains("TrapAlloc is not installed"),
            "panic must explain the missing global allocator, got: {msg}"
        );
        assert!(
            msg.contains("#[global_allocator]"),
            "panic must show the fix, got: {msg}"
        );
    }

    #[test]
    fn faults_gate_without_alloc_denial_works_without_trapalloc() {
        // Gates that do not deny Alloc must not require the trap allocator.
        // The first Faults gate in a process pays one-off lazy-init page
        // faults (thread-local, PLT first-touch) and enforcement panics on
        // them; the warmup catches that so the measured pass can be clean.
        let warmup = Gate::arm_at("test::warmup", &[Deny::Faults]);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| warmup.check()));
        let gate = Gate::arm_at("test::no_alloc", &[Deny::Faults]);
        gate.check();
        let report = crate::report::last().expect("report recorded");
        assert!(
            !report.is_violation(),
            "warm clean pass must not violate: {report}"
        );
    }
}
