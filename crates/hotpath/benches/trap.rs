//! Trap allocator installed; measures disarmed overhead, armed-but-clean
//! overhead, and the violation recording path.
mod common;
use common::{sink, sink_val};

#[global_allocator]
static TRAP: hotpath::TrapAlloc = hotpath::TrapAlloc;

fn gate_overheads(c: &mut criterion::Criterion) {
    use hotpath::Deny;
    use hotpath::Gate;

    common::bench_body(c);

    c.bench_function("armed_clean_gate_loop", |b| {
        b.iter(|| {
            let gate = Gate::arm_at("bench::clean", &[Deny::Alloc]);
            let mut acc = 0u64;
            for i in 0u64..1000 {
                acc = acc.wrapping_add(i);
            }
            gate.check();
            sink_val(acc)
        })
    });

    c.bench_function("arm_disarm_loop", |b| {
        b.iter(|| {
            hotpath_alloc::arm();
            sink_val(());
            hotpath_alloc::disarm();
        })
    });

    hotpath_alloc::violation::set_capture_backtraces(false);
    c.bench_function("armed_violation_loop_capture_off", |b| {
        b.iter(|| {
            hotpath_alloc::arm();
            let v: Vec<u8> = vec![0u8; 64];
            sink(&v);
            hotpath_alloc::disarm();
            v.len()
        })
    });
    hotpath_alloc::violation::set_capture_backtraces(true);
}

criterion::criterion_group!(benches, gate_overheads);
criterion::criterion_main!(benches);
