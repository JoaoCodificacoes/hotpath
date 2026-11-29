//! Baseline: the default System allocator, no trap installed.
mod common;
criterion::criterion_group!(benches, common::bench_body);
criterion::criterion_main!(benches);
