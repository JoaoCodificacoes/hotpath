//! Trap allocator AND the seccomp syscall filter installed: measures the
//! allowed-path cost of the filter (getpid_syscall) against the same bench
//! in the system binary (no filter). Requires the `syscalls` feature.
mod common;

#[global_allocator]
static TRAP: hotpath::TrapAlloc = hotpath::TrapAlloc;

fn main() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    hotpath::syscall::set_deny_list(&[hotpath::syscall::Nr::EpollPwait]);
    let mut c = criterion::Criterion::default().configure_from_args();
    common::bench_body(&mut c);
    // The filter is installed lazily at first Syscalls gate arm.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let gate = hotpath::Gate::arm_at("bench::filter_install", &[hotpath::Deny::Syscalls]);
        gate.check();
    }
}
