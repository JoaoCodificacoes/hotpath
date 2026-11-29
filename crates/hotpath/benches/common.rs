//! Shared bench body, included by both the trap-allocator bench binary
//! and the system-allocator bench binary so the numbers are comparable.
//! Lives in the facade crate: benches inside hotpath-alloc would need a
//! dev-dependency on hotpath-rt, and that cycle makes cargo build two
//! copies of hotpath-alloc (the armed flag and the installed global
//! allocator end up in different crate instances, and the anti-vacuity
//! self-check correctly refuses to run).

/// MSRV-1.65-safe equivalent of std::hint::black_box (which is 1.66):
/// an observable volatile read the optimizer cannot elide. Reads a single
/// byte of the representation — read_volatile(&T) would construct a `T`
/// by value, and for Drop types (e.g. Vec) dropping that bitwise copy is
/// a double free.
#[inline(never)]
pub fn sink<T: Sized>(x: &T) {
    if std::mem::size_of::<T>() == 0 {
        return;
    }
    let byte = x as *const T as *const u8;
    let b = unsafe { std::ptr::read_volatile(byte) };
    let b = b.wrapping_add(0);
    let _ = b;
}

/// By-value sink for Copy values.
#[inline(never)]
pub fn sink_val<T: Copy>(x: T) -> T {
    sink(&x);
    x
}

#[allow(dead_code)]
pub fn bench_body(c: &mut criterion::Criterion) {
    use std::alloc::{alloc, dealloc, Layout};

    let layout64 = Layout::new::<[u8; 64]>();

    c.bench_function("alloc_64B", |b| {
        b.iter(|| {
            // SAFETY: non-zero-size layout; pointer from alloc is valid.
            let p = unsafe { alloc(sink_val(layout64)) };
            sink(&p);
            unsafe { dealloc(p, layout64) };
        })
    });

    c.bench_function("alloc_vec_4k", |b| {
        b.iter(|| {
            let v: Vec<u8> = vec![0u8; 4096];
            sink(&v);
            v.len()
        })
    });

    #[cfg(target_os = "linux")]
    {
        extern "C" {
            fn syscall(nr: i64, a1: usize, a2: usize, a3: usize) -> i64;
        }
        c.bench_function("getpid_syscall", |b| {
            b.iter(|| {
                // SAFETY: getpid takes no arguments.
                let pid = unsafe { syscall(39, 0, 0, 0) };
                sink_val(pid)
            })
        });
    }

    c.bench_function("alloc_free_loop_100", |b| {
        b.iter(|| {
            let mut keep: u64 = 0;
            for _ in 0..100 {
                let p = unsafe { alloc(sink_val(layout64)) };
                keep = keep.wrapping_add(p as u64);
                unsafe { dealloc(p, layout64) };
            }
            sink_val(keep)
        })
    });
}
