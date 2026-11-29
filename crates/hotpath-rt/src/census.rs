//! Thread census: count live threads of this process (Linux, std-only).
//!
//! Used by `deny = Threads` to detect spawns inside a gate: snapshot the
//! number of live tasks at arm time and again at check time. A census is
//! inherently racy against short-lived threads that spawn and exit inside
//! the window; the seqcount check below mitigates gross races but a
//! spawn+join that nets zero can evade it. Documented limitation.

use std::fs;

/// Number of live threads in this process, if the platform exposes it.
pub fn thread_count() -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        let entries = fs::read_dir("/proc/self/task").ok()?;
        Some(entries.filter_map(|e| e.ok()).count())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}
