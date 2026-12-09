# Experiments / R&D log

Maintained by Valentyn Rukhaylo (ALTRU.dev).

A short, dated record of the real technical unknowns hit in this project: what was uncertain, why the usual approaches didn't settle it, what was tried, what happened, and what Val decided next. Routine work (styling, copy, known fixes) doesn't go here.

## How to log

**Option 1: this file.** Append an entry whenever you hit something you couldn't solve with known methods:

```
## YYYY-MM-DD: short title
- Unknown: what we didn't know how to do, or whether it would work
- Why it wasn't obvious: what standard approaches or docs said, and why that didn't settle it
- Tried: the approach and why we expected it to work
- Result: what happened, with numbers if there are any
- Decided (Val): keep, change or drop, and why
```

Entries written after the fact keep the date the work happened and say so: `(written YYYY-MM-DD from <source>)`.

**Option 2: commit prefix.** For smaller steps, start the commit message with `exp:` and keep it to one line:

```
exp: tried X because Y; result Z
```

Find them later with `git log --oneline --grep '^exp:'`.

## Log

<!-- Newest entries at the bottom. -->

## 2026-12-08: proving evidence belongs to one action
- Unknown: whether checking that trusted evidence never *disagrees* on binding fields (action, resource, policy...) is enough to stop evidence from different actions composing.
- Why it wasn't obvious: v0.4 resolved each field across the whole bundle and only flagged conflicts, which looked sufficient; the gap only shows when an envelope leaves a field out instead of contradicting it.
- Tried: an audit proof-of-concept with two required sources where one envelope omits `action_digest`.
- Result: v0.4.1 reported assurance 1.0 and `autonomous_with_receipts`. Requiring every trusted envelope to carry every required field (v0.4.2) makes the same bundle UNRESOLVED; the 39 existing tests still pass, plus 18 new regression tests.
- Decided (Val): fix it together with the other six audit findings (2026-12-08).
- Follow-up (same day): an independent review found the rule could still be bypassed with an empty `required_binding_fields` (nothing to bind, so any evidence "agrees"; already true in v0.4.1). v0.4.3 rejects an empty field list.
