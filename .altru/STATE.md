# STATE - RadialD
Updated: 2026-12-08 by Claude (chat) on prometheus

## Now
v0.4.2 on main: 57 tests pass on Python 3.10-3.14; mypy clean; bandit 0; package builds.

## Last session
- Full audit; fixed 7 findings (911e0a1): cross-evidence binding (incomplete envelopes), empty evidence -> human_required, per-caller deep copies of shared values, Physical Gate findings budget/format, DSR integer exit code, owner interrupts -> RuntimeError for joiners, CanonicalizationError/ValueError on bad input.
- Closed stale draft PR #1 (v0.3, superseded by main).

## Next
1. Issue #3: everything in its acceptance target now holds; review and close it.
2. Not done: an independent review of 911e0a1 (assurance logic), as altru-flow asks for anything touching assurance.

## Gotchas
- GitHub Actions is disabled for this public repo: run the matrix locally (VPS: uv run --python 3.10..3.14).
- Shared values must be deep-copyable (they already had to be canonical built-ins).
- Envelopes now need every required binding field to count; partial ones show in BindingReport.incomplete.
