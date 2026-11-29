//! Runtime support for hotpath gates.

/// Guard that arms the trap on the current thread and disarms it on drop.
pub struct Gate;

impl Gate {
    pub fn arm() -> Self {
        hotpath_rt_hook::arm();
        Gate
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        hotpath_rt_hook::disarm();
    }
}

/// Hook point wired to the trap allocator when the workspace is assembled.
/// Kept minimal in the scaffold; see issue #1.
mod hotpath_rt_hook {
    pub fn arm() {}
    pub fn disarm() {}
}
