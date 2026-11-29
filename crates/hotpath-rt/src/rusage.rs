//! Resource-usage snapshots: page faults and context-switch counters via
//! `getrusage(2)` (Unix, std-only via a raw extern declaration; no libc
//! dependency). Counters are thread-scoped on Linux (`RUSAGE_THREAD`),
//! matching the thread-local armed flag; other Unix falls back to the
//! process-wide `RUSAGE_SELF` with the caveat that concurrent threads can
//! pollute the delta there.
//!
//! Involuntary context switches are recorded but never gated on: on shared
//! CI machines even an empty loop gets preempted, so gating on them would
//! make the gate flaky rather than enforceable. Voluntary switches (a
//! blocking syscall or yield) are gated.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rusage {
    pub minor_faults: u64,
    pub major_faults: u64,
    pub voluntary_csw: u64,
    pub involuntary_csw: u64,
}

impl Rusage {
    /// Capture current process-wide counters. Zeroes on non-Unix.
    pub fn snapshot() -> Rusage {
        imp::snapshot()
    }

    /// Delta from `start` (self is the later snapshot); saturates at zero.
    pub fn delta_since(&self, start: &Rusage) -> Rusage {
        Rusage {
            minor_faults: self.minor_faults.saturating_sub(start.minor_faults),
            major_faults: self.major_faults.saturating_sub(start.major_faults),
            voluntary_csw: self.voluntary_csw.saturating_sub(start.voluntary_csw),
            involuntary_csw: self.involuntary_csw.saturating_sub(start.involuntary_csw),
        }
    }

    /// Fault + voluntary-switch deltas the `Faults` invariant gates on.
    pub fn gated_violations(&self) -> u64 {
        self.minor_faults + self.major_faults + self.voluntary_csw
    }
}

#[cfg(unix)]
mod imp {
    use super::Rusage;
    use std::os::raw::c_int;

    #[repr(C)]
    struct LibcRusage {
        ru_utime: [i64; 2],
        ru_stime: [i64; 2],
        ru_maxrss: i64,
        ru_ixrss: i64,
        ru_idrss: i64,
        ru_isrss: i64,
        ru_minflt: i64,
        ru_majflt: i64,
        ru_nswap: i64,
        ru_inblock: i64,
        ru_oublock: i64,
        ru_msgsnd: i64,
        ru_msgrcv: i64,
        ru_nsignals: i64,
        ru_nvcsw: i64,
        ru_nivcsw: i64,
    }

    extern "C" {
        fn getrusage(who: c_int, usage: *mut LibcRusage) -> c_int;
    }

    #[cfg(not(target_os = "linux"))]
    const RUSAGE_SELF: c_int = 0;
    // Thread-scoped counters (Linux): the gate's armed flag is thread-local,
    // so the rusage deltas it gates on must be thread-local too; process-wide
    // RUSAGE_SELF would attribute other threads' first-touch faults to this
    // gate and make clean passes flaky on busy machines.
    const RUSAGE_THREAD: c_int = 1;

    pub fn snapshot() -> Rusage {
        let mut ru = LibcRusage {
            ru_utime: [0; 2],
            ru_stime: [0; 2],
            ru_maxrss: 0,
            ru_ixrss: 0,
            ru_idrss: 0,
            ru_isrss: 0,
            ru_minflt: 0,
            ru_majflt: 0,
            ru_nswap: 0,
            ru_inblock: 0,
            ru_oublock: 0,
            ru_msgsnd: 0,
            ru_msgrcv: 0,
            ru_nsignals: 0,
            ru_nvcsw: 0,
            ru_nivcsw: 0,
        };
        #[cfg(target_os = "linux")]
        let who = RUSAGE_THREAD;
        #[cfg(not(target_os = "linux"))]
        let who = RUSAGE_SELF;
        // SAFETY: fully-initialized out-param, who is valid.
        let rc = unsafe { getrusage(who, &mut ru) };
        assert_eq!(rc, 0, "getrusage failed");
        Rusage {
            minor_faults: ru.ru_minflt.max(0) as u64,
            major_faults: ru.ru_majflt.max(0) as u64,
            voluntary_csw: ru.ru_nvcsw.max(0) as u64,
            involuntary_csw: ru.ru_nivcsw.max(0) as u64,
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use super::Rusage;
    pub fn snapshot() -> Rusage {
        Rusage::default()
    }
}
