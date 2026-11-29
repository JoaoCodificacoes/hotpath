# hotpath

Enforceable hot-path invariants for Rust: allocation traps, thread pinning
checks, benchmark regression gates.

`hotpath` turns "this code must not allocate / spawn / lock on the hot path"
from a code-review promise into a machine-checked gate. Wrap a function or
region with a gate, and violations fail your test suite deterministically —
no kernels, no root, no flaky infrastructure.

```rust
#[hotpath::gate(deny = Alloc)]
fn match_engine_tick(&mut book: &mut OrderBook, e: Event) {
    // any allocation that trips the trap allocator fails the test,
    // with the offending stack captured in the failure message
}
```

## Design

- **Trap allocator (`hotpath-alloc`)** — a global allocator wrapper that
  records violations (with stack backtrace) when allocation happens while a
  gate is armed on the current thread. Disarmed, it forwards to `System`
  with near-zero overhead.
- **Anti-vacuity self-test** — the harness arms the gate and deliberately
  allocates; if the trap cannot fire, the harness itself fails. A gate that
  can't fire is worse than no gate (see: the vacuous-gate bug that motivated
  this project).
- **Attribute macro (`hotpath-attr`)** — `#[hotpath::gate(deny = Alloc | Locks | Threads)]`
  syntax for declaring invariants per function.
- **Runtime (`hotpath-rt`)** — thread-local guard, violation records,
  preallocated reporting path (no allocation inside the allocator itself).
- **CLI + CI (`hotpath-check`)** — exit-nonzero gate runner for GitHub
  Actions; every README claim is a green CI check in this repo.

## Roadmap

See the issue tracker — milestones M1–M3 (trap allocator, gate macro,
pinning/CLI) are the shippable core; eBPF-based lock/syscall detection is a
stretch goal behind a feature flag.

## License

MIT OR Apache-2.0.
