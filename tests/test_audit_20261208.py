"""Regression tests for the 2026-12-08 audit findings (see EXPERIMENTS.md)."""

import threading
import time
import unittest

from radiald.adapters import (
    analyze_evidence_bundle,
    dsr_result_signals,
    physical_gate_signals,
)
from radiald.canonical import CanonicalizationError, stable_digest
from radiald.core import RadialExecutor
from radiald.fabric import (
    EvidenceEnvelope,
    EvidencePolicy,
    analyze_assurance_fabric,
    bind_evidence,
)
from radiald.graph import RadialGraphExecutor, Stage
from radiald.receipt import make_assurance_receipt, verify_assurance_receipt
from radiald.weaklink import SafeAutonomy, WeakLinkAnalyzer, WeakLinkStatus


def d(ch):
    return "sha256:" + ch * 64


def env(source, **bindings):
    return EvidenceEnvelope.create(
        source=source,
        source_schema=source + "/1",
        artifact_digest=d("a"),
        verifier_id="verifier:" + source,
        trust_anchor_fingerprint=d("b"),
        verified_at="2026-12-08T00:00:00Z",
        freshness_scope="preflight",
        disposition="VERIFIED",
        bindings=bindings,
    )


ALLOW_ALL = lambda envelope: True  # noqa: E731

POLICY = EvidencePolicy(
    policy_id="p",
    action_class="deploy",
    required_sources=("gate", "build"),
    required_binding_fields=("action_digest", "resource_id"),
)


def shared_pair(compute):
    """Run two callers on the same key so the second joins the first."""
    ex = RadialExecutor()
    gate = threading.Event()
    out = {}

    def guarded():
        gate.wait()
        return compute()

    def call(name):
        try:
            out[name] = ex.run(authority="a", work_key="k", compute=guarded)
        except BaseException as exc:  # noqa: BLE001 - recording for the test
            out[name] = exc

    owner = threading.Thread(target=call, args=("owner",))
    owner.start()
    time.sleep(0.05)
    joiner = threading.Thread(target=call, args=("joiner",))
    joiner.start()
    time.sleep(0.05)
    gate.set()
    owner.join()
    joiner.join()
    return out, ex


class CrossEvidenceBindingTests(unittest.TestCase):
    """Finding 1: evidence that omits a required binding must not compose."""

    def test_envelope_missing_required_field_does_not_close_its_source(self):
        result = analyze_assurance_fabric(
            envelopes=[
                env("gate", action_digest=d("1"), resource_id="r1"),
                env("build", resource_id="r1"),
            ],
            producer_signals=(),
            policy=POLICY,
            now="2026-12-08T00:00:10Z",
            verifier=ALLOW_ALL,
        )
        links = {s.name: s for s in result.report.links}
        self.assertEqual(links["required_evidence:build"].status, WeakLinkStatus.UNRESOLVED)
        self.assertEqual(links["cross_evidence_binding"].status, WeakLinkStatus.UNRESOLVED)
        self.assertFalse(result.binding.consistent)
        self.assertNotEqual(
            result.report.maximum_safe_autonomy, SafeAutonomy.AUTONOMOUS_WITH_RECEIPTS
        )

    def test_bind_evidence_reports_incomplete_envelopes(self):
        report = bind_evidence(
            [env("gate", action_digest=d("1"), resource_id="r1"), env("build", resource_id="r1")],
            verifier=ALLOW_ALL,
            required_fields=("action_digest", "resource_id"),
        )
        self.assertFalse(report.consistent)
        self.assertEqual(len(report.incomplete), 1)

    def test_complete_matching_evidence_still_closes(self):
        result = analyze_assurance_fabric(
            envelopes=[
                env("gate", action_digest=d("1"), resource_id="r1"),
                env("build", action_digest=d("1"), resource_id="r1"),
            ],
            producer_signals=(),
            policy=POLICY,
            now="2026-12-08T00:00:10Z",
            verifier=ALLOW_ALL,
        )
        self.assertTrue(result.binding.consistent)
        self.assertEqual(
            result.report.maximum_safe_autonomy, SafeAutonomy.AUTONOMOUS_WITH_RECEIPTS
        )

    def test_receipt_records_incomplete_envelopes(self):
        result = analyze_assurance_fabric(
            envelopes=[env("gate", action_digest=d("1"), resource_id="r1"), env("build", resource_id="r1")],
            producer_signals=(),
            policy=POLICY,
            now="2026-12-08T00:00:10Z",
            verifier=ALLOW_ALL,
        )
        receipt = make_assurance_receipt(
            result, receipt_id="r", issued_at="2026-12-08T00:00:11Z"
        )
        self.assertEqual(len(receipt["binding"]["incomplete"]), 1)
        self.assertTrue(verify_assurance_receipt(receipt))


class EmptyEvidenceTests(unittest.TestCase):
    """Finding 2: no evidence must never mean full autonomy."""

    def test_analyzer_with_no_signals_requires_a_human(self):
        report = WeakLinkAnalyzer().analyze([])
        self.assertEqual(report.maximum_safe_autonomy, SafeAutonomy.HUMAN_REQUIRED)
        self.assertEqual(report.system_assurance, 0.0)
        self.assertEqual(report.bounding_link.name, "evidence_absent")

    def test_empty_bundle_requires_a_human(self):
        report = analyze_evidence_bundle()
        self.assertEqual(report.maximum_safe_autonomy, SafeAutonomy.HUMAN_REQUIRED)


class SharedValueIsolationTests(unittest.TestCase):
    """Finding 3: callers sharing work must not share one mutable object."""

    def test_owner_mutation_does_not_reach_joiner(self):
        out, ex = shared_pair(lambda: [1, 2, 3])
        self.assertEqual(ex.stats().shared_requests, 1)
        out["owner"].value.append("tampered")
        joiner = out["joiner"]
        self.assertEqual(joiner.value, [1, 2, 3])
        self.assertEqual(stable_digest(joiner.value), joiner.digest)

    def test_graph_suffix_mutation_does_not_reach_other_pipeline(self):
        graph = RadialGraphExecutor()
        gate = threading.Event()
        res = {}

        def prefix(_):
            gate.wait()
            return {"rows": [1, 2]}

        def mutate(value):
            value["rows"].append(99)
            return len(value["rows"])

        def slow_read(value):
            time.sleep(0.2)
            return sorted(value["rows"])

        def pipe(name, suffix):
            res[name] = graph.run(
                authority="a",
                initial="in",
                stages=[Stage("p:v1", prefix), Stage(name, suffix)],
            )

        a = threading.Thread(target=pipe, args=("A", mutate))
        b = threading.Thread(target=pipe, args=("B", slow_read))
        a.start()
        time.sleep(0.05)
        b.start()
        time.sleep(0.05)
        gate.set()
        a.join()
        b.join()
        self.assertTrue(res["A"].trace[0].shared or res["B"].trace[0].shared)
        self.assertEqual(res["B"].value, [1, 2])


class PhysicalFindingsBudgetTests(unittest.TestCase):
    """Finding 4: findings beyond the budget must not disappear."""

    def test_findings_over_budget_leave_an_unresolved_signal(self):
        findings = [{"code": f"c{i}", "disposition": "BLOCK"} for i in range(64)]
        findings.append({"code": "late-unsafe", "disposition": "ALLOW"})
        signals = physical_gate_signals(
            {"disposition": "BLOCK", "findings": findings},
            verified=True,
            state_lineage_ok=True,
        )
        budget = [s for s in signals if s.name == "physical_findings_budget"]
        self.assertEqual(len(budget), 1)
        self.assertEqual(budget[0].status, WeakLinkStatus.UNRESOLVED)

    def test_malformed_findings_are_unresolved(self):
        for findings in ({"code": "x"}, ["not-a-mapping"]):
            signals = physical_gate_signals(
                {"disposition": "ALLOW", "findings": findings},
                verified=True,
                state_lineage_ok=True,
            )
            self.assertTrue(
                any(
                    s.name == "physical_findings_format" and s.status is WeakLinkStatus.UNRESOLVED
                    for s in signals
                ),
                findings,
            )


class DsrExitCodeTests(unittest.TestCase):
    """Finding 5: only the integer 0 is a successful exit code."""

    def test_non_integer_zero_exit_codes_do_not_pass(self):
        for code in (False, 0.0, "0", None):
            signals = dsr_result_signals({"state": "VERIFIED", "status": "PASS", "exit_code": code})
            self.assertEqual(signals[1].status, WeakLinkStatus.UNRESOLVED, repr(code))

    def test_integer_zero_passes(self):
        signals = dsr_result_signals({"state": "VERIFIED", "status": "PASS", "exit_code": 0})
        self.assertEqual(signals[1].status, WeakLinkStatus.CLOSED)


class InterruptIsolationTests(unittest.TestCase):
    """Finding 6: an owner's SystemExit/KeyboardInterrupt stays in the owner."""

    def test_joiner_gets_runtime_error_not_system_exit(self):
        def boom():
            raise SystemExit(3)

        out, _ = shared_pair(boom)
        self.assertIsInstance(out["owner"], SystemExit)
        self.assertIsInstance(out["joiner"], RuntimeError)
        self.assertNotIsInstance(out["joiner"], SystemExit)

    def test_ordinary_exceptions_still_reach_joiners(self):
        def fail():
            raise KeyError("x")

        out, _ = shared_pair(fail)
        self.assertIsInstance(out["owner"], KeyError)
        self.assertIsInstance(out["joiner"], KeyError)


class InputErrorTypeTests(unittest.TestCase):
    """Finding 7: bad input fails with the documented error types."""

    def test_lone_surrogate_is_a_canonicalization_error(self):
        for value in ("\ud800", {"\udfff": 1}, ["ok", "\ud800"]):
            with self.assertRaises(CanonicalizationError):
                stable_digest(value)

    def test_deep_nesting_is_a_canonicalization_error(self):
        value = []
        for _ in range(5000):
            value = [value]
        with self.assertRaises(CanonicalizationError):
            stable_digest(value)

    def test_reasonable_nesting_still_works(self):
        value = []
        for _ in range(100):
            value = [value]
        stable_digest(value)

    def test_non_string_envelope_fields_are_value_errors(self):
        base = dict(
            source="s",
            source_schema="s/1",
            artifact_digest=d("a"),
            verifier_id="v",
            trust_anchor_fingerprint=d("b"),
            verified_at="2026-12-08T00:00:00Z",
            freshness_scope="preflight",
            disposition="VERIFIED",
            bindings={},
        )
        for field in ("source", "source_schema", "verifier_id", "artifact_digest", "verified_at"):
            with self.assertRaises(ValueError, msg=field):
                EvidenceEnvelope.create(**{**base, field: 5})


if __name__ == "__main__":
    unittest.main()


class IndependentReviewTests(unittest.TestCase):
    """Follow-ups from the independent review of v0.4.2."""

    def test_policy_must_require_binding_fields(self):
        with self.assertRaises(ValueError):
            EvidencePolicy(policy_id="p", action_class="a", required_binding_fields=())

    def test_bind_evidence_must_require_fields(self):
        with self.assertRaises(ValueError):
            bind_evidence([], verifier=ALLOW_ALL, required_fields=())

    def test_joiner_snapshot_matches_digest_under_concurrent_mutation(self):
        for _ in range(20):
            # Big enough that digesting takes a while, so the mutator runs
            # between the digest and any copy taken after it.
            shared = {"n": 0, "pad": list(range(20000))}
            stop = threading.Event()

            def churn():
                while not stop.is_set():
                    shared["n"] += 1

            mutator = threading.Thread(target=churn)
            mutator.start()
            try:
                out, _ = shared_pair(lambda: shared)
            finally:
                stop.set()
                mutator.join()
            joiner = out["joiner"]
            self.assertEqual(stable_digest(joiner.value), joiner.digest)

    def test_more_non_string_envelope_fields_are_value_errors(self):
        base = dict(
            source="s",
            source_schema="s/1",
            artifact_digest=d("a"),
            verifier_id="v",
            trust_anchor_fingerprint=d("b"),
            verified_at="2026-12-08T00:00:00Z",
            freshness_scope="preflight",
            disposition="VERIFIED",
            bindings={},
        )
        for field, bad in (
            ("freshness_scope", []),
            ("disposition", {}),
            ("source", object()),
            ("bindings", {"action_digest": 5}),
        ):
            with self.assertRaises(ValueError, msg=field):
                EvidenceEnvelope.create(**{**base, field: bad})

    def test_create_digest_is_unchanged_for_valid_envelopes(self):
        e = env("gate", action_digest=d("1"), resource_id="r1")
        self.assertTrue(e.attestation_integrity_ok())
        self.assertEqual(
            e.attestation_digest,
            "sha256:" + stable_digest({**e.attestation_payload()}),
        )
