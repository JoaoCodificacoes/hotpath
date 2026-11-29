# hotpath

Enforceable hot-path invariants for Rust: allocation traps, thread-spawn
census, page-fault/context-switch gates, and benchmark regression
detection — all deterministic, all runnable in plain `cargo test`.

`hotpath` turns "this code must not allocate on the hot path" from a
code-review promise into a machine-checked gate. Wrap a function with a
gate; violations fail your tests with the offending stack captured in the
failure message.

```rust
#[global_allocator]
static GLOBAL: hotpath::TrapAlloc = hotpath::TrapAlloc;

#[hotpath::gate(deny = Alloc)]
fn match_tick(price: u64, qty: u64) -> u64 {
    price * qty // allocation in here fails the test, with the stack trace
}
```

## Invariants

| `deny =`   | catches                                        | how |
|------------|------------------------------------------------|-----|
| `Alloc`    | heap allocation on the gated thread            | trap allocator with a thread-local armed flag |
| `Threads`  | thread spawn during the gate                   | `/proc/self/task` census (std-only, Linux) |
| `Faults`   | page faults + voluntary context switches        | `getrusage` thread-scoped deltas (no libc dep) |
| `Syscalls` | syscalls from a process-level deny manifest    | seccomp-BPF `TRAP` + `SIGSYS` attribution (Linux x86_64, `syscalls` feature) |
| `Locks`    | blocking locks are already caught by `Faults` (futex wait = voluntary csw); spinlocks need perf counters — see #9 | |

## Design guarantees

- **Anti-vacuity by construction.** Every process pays a one-time canary
  check before the first gate: if `TrapAlloc` is not installed as the
  `#[global_allocator]`, arming a gate panics with the fix instead of
  handing out a gate that can never fire.
- **Zero disarmed overhead.** Disarmed `TrapAlloc` is indistinguishable
  from `System` in the benches; arm+disarm is ~0.5 ns.
- **Allocation-free violation recording.** Records go into a preallocated
  static ring; backtrace capture runs under a recursion guard and is
  bounded to the first violation per arm cycle (and can be disabled for a
  fully allocation-free violation path).
- **Per-thread semantics.** Armed flags, violation counts, and fault
  deltas are all thread-scoped: other threads cannot violate your gate,
  and your gate cannot be polluted by theirs.
- **Runtime crates are std-only.** The only dependencies outside `std`
  are `criterion` (dev) and each other.

## Syscall gates (`syscalls` feature)

seccomp filters are irremovable, so enforcement is install-once per
thread from a process manifest; per-gate semantics come from attribution
in the `SIGSYS` handler:

```
hotpath::syscall::set_deny_list(&[hotpath::syscall::Nr::Futex]); // at init
#[hotpath::gate(deny = Syscalls)]
fn hot_loop() { ... } // a listed syscall here fails the gate, named in the report
```

Measured allowed-path cost of the installed filter: indistinguishable
from no filter at the ~58 ns getpid level (see benches `getpid_syscall`
in `system` vs `trap_syscall`). Blocking locks are caught by `Faults`
with no filter at all.

## CI usage

```
cargo run -p hotpath-check -- check        # gate-enforced cargo test (violations fail via enforcement)
cargo run -p hotpath-check -- check --strict  # also fail on violated reports (HOTPATH_ENFORCE=0 collect mode)
cargo run -p hotpath-check -- bench --save # record the perf baseline
cargo run -p hotpath-check -- bench        # fail on regressions beyond criterion's noise model
```

`hotpath-check check` runs the suite with `HOTPATH_REPORT` pointed at a
JSONL sink and prints one line per completed gate. Enforcement panics at
the end of a violated gated call (disable with `HOTPATH_ENFORCE=0` to
collect-only); the report file is always written for aggregation.

This repository dogfoods the whole pipeline in
[`.github/workflows/ci.yml`](.github/workflows/ci.yml): `scripts/verify.sh`
(fmt, clippy `-D warnings`, 3x repeated tests, doc tests) plus a full
`hotpath-check` run.

## Measured on this repo's benches

Run them yourself: `cargo bench -p hotpath` (or via hotpath-check).

- disarmed `TrapAlloc` vs `System`: no measurable difference
- `arm` + `disarm`: ~0.5 ns
- full armed-clean gate cycle (arm, census-free body, check): ~50 ns
- violation recording (capture off): ~23 ns

## Verification discipline

See [AGENTS.md](AGENTS.md): every part ships with tests that fail if the
behavior is missing, the full `scripts/verify.sh` suite must pass, and
heavy soak (`SOAK_N=<n> scripts/verify.sh`) is run before milestone
completion. The development log in the commit history documents the
defects this discipline caught — including a process-wide-vs-thread
counting flaw, an LLVM-elided canary, and a genuine double-free.

## Status

Done: trap allocator (#1), anti-vacuity harness (#2), benches (#3), the
`#[hotpath::gate]` macro (#4), thread census (#5), rusage fault gates
(#14), `hotpath-check` CLI (#6), regression baselines (#7).
Open: seccomp syscall enforcement (#15), eBPF attribution (#9),
dogfooding in Copytrader (#8).

## License

MIT OR Apache-2.0.
