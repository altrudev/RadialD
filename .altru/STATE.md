# STATE - RadialD
Updated: 2026-12-08 by Claude (chat) on prometheus

## Now
v0.4.3 on main: 62 tests pass on Python 3.10-3.14; mypy clean; bandit 0; package builds. Issue #3 closed.

## Last session
- Full audit; fixed 7 findings (911e0a1, v0.4.2).
- Independent review (separate agent, spec + diff only): the 7 fixes held; follow-ups fixed in caf32ff (v0.4.3): empty required_binding_fields rejected, snapshot-before-digest in core, ValueError for wrong-type envelope fields.
- Closed stale draft PR #1 and issue #3.

## Next
1. Nothing open on GitHub. Possible: lazy deep copy (only when someone joins) if the per-call copy cost matters.

## Gotchas
- GitHub Actions is disabled for this public repo: run the matrix locally (VPS: uv run --python 3.10..3.14).
- Every owner call deep-copies its result once (joined or not); shared values must be deep-copyable.
- Envelopes need every required binding field to count (BindingReport.incomplete); policies must require at least one field.
