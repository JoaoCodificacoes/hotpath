//! Gate reports: what a violated gate knows, how it renders for humans,
//! and how it is serialized (JSONL) for `hotpath-check` aggregation.

use crate::rusage::Rusage;
use crate::{Armed, Gate};
use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;

/// One completed gate's outcome.
#[derive(Debug, Clone, Default)]
pub struct GateReport {
    pub site: &'static str,
    /// Number of allocation violations inside the gate (Alloc denied).
    pub alloc_violations: u64,
    /// New threads observed during the gate (Threads denied).
    pub new_threads: u64,
    /// True when a thread census was requested but unavailable
    /// (non-Linux or missing /proc) — the Threads check did not run.
    pub threads_census_unavailable: bool,
    pub minor_faults: u64,
    pub major_faults: u64,
    pub voluntary_csw: u64,
    pub involuntary_csw: u64,
    /// Blocked-syscall hits inside the gate (Syscalls denied): SIGSYS
    /// deliveries attributed via the thread-local hit counter.
    pub syscalls_blocked: u64,
    /// Syscall number of the last blocked hit in the gate, if any.
    pub last_blocked_syscall: Option<i32>,
    /// Rendered backtrace of the first allocation violation, if captured.
    pub backtrace: Option<String>,
}

impl GateReport {
    pub(crate) fn from_armed(site: &'static str, armed: &Armed) -> GateReport {
        let alloc_violations = if armed.deny_alloc {
            (hotpath_alloc::violation::count_thread().saturating_sub(armed.violations_at_arm))
                as u64
        } else {
            0
        };
        let (new_threads, census_unavailable) = match armed.threads_at_arm {
            Some(at_arm) => match crate::census::thread_count() {
                Some(now) => ((now.saturating_sub(at_arm)) as u64, false),
                None => (0, true),
            },
            None if armed.deny_threads => (0, true),
            None => (0, false),
        };
        let (minor, major, vcsw, ivcsw) = if armed.deny_faults {
            let d = Rusage::snapshot().delta_since(&armed.rusage_at_arm);
            (
                d.minor_faults,
                d.major_faults,
                d.voluntary_csw,
                d.involuntary_csw,
            )
        } else {
            (0, 0, 0, 0)
        };
        #[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "syscalls"))]
        let (syscalls_blocked, last_blocked_syscall) = if armed.deny_syscalls {
            let delta = crate::syscall::hit_count().saturating_sub(armed.syscalls_at_arm);
            (delta, crate::syscall::last_blocked_nr())
        } else {
            (0, None)
        };
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64", feature = "syscalls")))]
        let (syscalls_blocked, last_blocked_syscall) = (0, None);
        let backtrace = if alloc_violations > 0 {
            hotpath_alloc::violation::last_backtrace()
                .map(|(_, bt)| bt)
                .filter(|bt| !bt.trim().is_empty())
        } else {
            None
        };
        GateReport {
            site,
            alloc_violations,
            new_threads,
            threads_census_unavailable: census_unavailable,
            minor_faults: minor,
            major_faults: major,
            voluntary_csw: vcsw,
            involuntary_csw: ivcsw,
            syscalls_blocked,
            last_blocked_syscall,
            backtrace,
        }
    }

    /// Whether any denied invariant was violated. Involuntary context
    /// switches are informational only and never count as violations.
    pub fn is_violation(&self) -> bool {
        self.alloc_violations > 0
            || self.new_threads > 0
            || self.minor_faults > 0
            || self.major_faults > 0
            || self.voluntary_csw > 0
            || self.syscalls_blocked > 0
    }

    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(256);
        s.push_str("{\"site\":");
        json_str(&mut s, self.site);
        s.push_str(&format!(
            ",\"alloc_violations\":{},\"new_threads\":{}\
             ,\"threads_census_unavailable\":{},\"minor_faults\":{}\
             ,\"major_faults\":{},\"voluntary_csw\":{},\"involuntary_csw\":{}",
            self.alloc_violations,
            self.new_threads,
            self.threads_census_unavailable,
            self.minor_faults,
            self.major_faults,
            self.voluntary_csw,
            self.involuntary_csw
        ));
        s.push_str(",\"backtrace\":");
        match &self.backtrace {
            Some(bt) => json_str(&mut s, bt),
            None => s.push_str("null"),
        }
        s.push('}');
        s
    }
}

impl fmt::Display for GateReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "  site: {}", self.site)?;
        writeln!(f, "  alloc_violations: {}", self.alloc_violations)?;
        if self.new_threads > 0 {
            writeln!(f, "  new_threads: {}", self.new_threads)?;
        }
        if self.threads_census_unavailable {
            writeln!(f, "  threads_census: unavailable on this platform")?;
        }
        if self.minor_faults > 0 || self.major_faults > 0 {
            writeln!(
                f,
                "  page_faults: {} minor, {} major",
                self.minor_faults, self.major_faults
            )?;
        }
        if self.voluntary_csw > 0 || self.involuntary_csw > 0 {
            writeln!(
                f,
                "  context_switches: {} voluntary, {} involuntary (informational)",
                self.voluntary_csw, self.involuntary_csw
            )?;
        }
        if self.syscalls_blocked > 0 {
            writeln!(f, "  syscalls_blocked: {}", self.syscalls_blocked)?;
            if let Some(nr) = self.last_blocked_syscall {
                writeln!(f, "  last_blocked_syscall: {nr}")?;
            }
        }
        if let Some(bt) = &self.backtrace {
            writeln!(f, "  backtrace (first violation):")?;
            for line in bt.lines().take(24) {
                writeln!(f, "    {line}")?;
            }
        }
        Ok(())
    }
}

fn json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Record a completed gate's report: keep the last in memory and append a
/// JSONL line to $HOTPATH_REPORT when set (for hotpath-check).
pub(crate) fn record(report: &GateReport) {
    LAST_REPORT.with(|slot| *slot.borrow_mut() = Some(report.clone()));
    if let Ok(path) = std::env::var("HOTPATH_REPORT") {
        if !path.is_empty() {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(f, "{}", report.to_json());
            }
        }
    }
}

thread_local! {
    static LAST_REPORT: std::cell::RefCell<Option<GateReport>> =
        const { std::cell::RefCell::new(None) };
}

/// The most recent gate report recorded on this thread, if any.
pub fn last() -> Option<GateReport> {
    LAST_REPORT.with(|slot| slot.borrow().clone())
}

/// Ensure a Gate value is considered used by the type system without
/// enforcing it (kept private; enforcement is the only public path).
#[allow(dead_code)]
fn _gate_type_used(_: &Gate) {}
