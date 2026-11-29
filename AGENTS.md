# AGENTS.md — hotpath

Rules for anyone (human or AI) contributing to this repo. The project's
entire pitch is *enforceable invariants*; contributor work is held to the
same standard.

## Core rule: no unverified work

Every part of the work — every commit, every milestone sub-issue, every
README claim — must be **validated and verified** before it is considered
done. "It compiles" and "the AI wrote it" are not verification.

## Definition of done (per part)

A part is done only when **all** of the following hold:

1. **Correctness proven by tests.** The behavior has at least one test that
   fails if the behavior is absent or broken (not just a test that passes).
   For gates this means the anti-vacuity property: a test that plants the
   exact violation the gate denies and asserts the gate catches it.
2. **Anti-slop check.** No dead code, no stub pretending to be real, no
   placeholder that silently succeeds, no test that asserts nothing
   (e.g. summing zeros into a sink that can never fail). If a test could
   pass with the feature deleted, it is not a test.
3. **Full local verification suite green:** `scripts/verify.sh` (fmt,
   clippy with warnings-as-errors, tests repeated to catch order/race
   flakes, all-targets build, doc tests). Zero warnings tolerated.
4. **Claims are reproducible.** Any performance or behavior claim in the
   README or issue text must come with the exact command that demonstrates
   it, runnable by anyone in a fresh clone.
5. **Honest scope.** Parts deliberately not done (stubs, feature-gated
   platforms, stretch goals) are marked as such in code and issue
   comments. Unmarked stubs are a bug.
6. **Env-dependence is flagged.** Anything that needs a specific OS,
   kernel, or permission is feature-gated and its tests are skipped, not
   weakened into vacuousness on other platforms.

## Process per part

- Work by parts: one issue (or sub-part of an issue) at a time, one commit
  per part, verified before moving on.
- Each part's commit message lists what was verified and how.
- For bug fixes: reproduce the failure as a failing test first, then fix.
- For anything touching `GlobalAlloc` or the recording path: prove the path
  does not allocate (self-hosting test) and cannot recurse (guard test).
- For anything touching the armed/disarmed state: prove the guard disarms
  on panic and early return (RAII test), and that other threads are
  unaffected (cross-thread test).

## Verification commands

- `scripts/verify.sh` — the one-command full suite. Run it before every
  commit and before declaring any part done.
- `cargo test --workspace` — minimum bar, never sufficient alone.

## Repo-specific invariants (dogfood rules)

- The runtime crate stays dependency-light: adding a runtime dependency
  requires justification in the PR/commit message.
- Proc-macro deps (syn/quote) live only in `hotpath-attr`.
- Every new gate type must ship with its anti-vacuity test in the same
  commit as the gate itself.
