#!/usr/bin/env python3
"""Security-property tests for the resale CFA reference model."""

from __future__ import annotations

import hashlib
import hmac
import unittest
from dataclasses import replace

from model import (
    REPORT_DOMAIN,
    BindingError,
    Challenge,
    Claim,
    Edge,
    EdgeKind,
    Enrollment,
    MeasurementPhase,
    Policy,
    SecurityMonitor,
    TransactionError,
    Verdict,
    _canonical_json,
    execute_diagnostic as _execute_diagnostic,
)


DEVICE_A_KEY = b"device-A hardware root model key"
DEVICE_B_KEY = b"device-B hardware root model key"
DIAGNOSTIC_MEASUREMENT = hashlib.sha256(
    b"vendor diagnostic enclave v1"
).hexdigest()
WORKLOAD_ID = "vendor-resale-self-test-v1"
INPUT_HASH = hashlib.sha256(b"fixed diagnostic input v1").hexdigest()
EXPECTED_OUTPUT_HASH = hashlib.sha256(
    b"healthy diagnostic output v1"
).hexdigest()

ENTRY = 0x1000
CHECK = 0x1010
SUCCESS = 0x1020
EXIT = 0x1030

GOOD_TRACE = (
    Edge(ENTRY, CHECK, EdgeKind.CALL),
    Edge(CHECK, SUCCESS, EdgeKind.DIRECT),
    Edge(SUCCESS, EXIT, EdgeKind.RETURN),
)


class CounterBytes:
    """Deterministic, unique test source with production-sized output."""

    def __init__(self, seed: int = 0) -> None:
        self.value = seed

    def __call__(self, size: int) -> bytes:
        self.value += 1
        return self.value.to_bytes(size, "big")


def make_policy(
    *,
    policy_id: str = "vendor/resale-diagnostic",
    version: int = 1,
    measurement: str = DIAGNOSTIC_MEASUREMENT,
    depth: int = 3,
    allowed_traces: tuple[tuple[Edge, ...], ...] = (GOOD_TRACE,),
) -> Policy:
    return Policy(
        policy_id=policy_id,
        version=version,
        diagnostic_measurement=measurement,
        workload_id=WORKLOAD_ID,
        input_hash=INPUT_HASH,
        expected_output_hash=EXPECTED_OUTPUT_HASH,
        ctr_depth=depth,
        entry_points=(ENTRY,),
        exit_points=(EXIT,),
        allowed_traces=allowed_traces,
    )


def execute_diagnostic(
    monitor,
    challenge,
    enclave_measurement,
    segments,
    *,
    completed=True,
    workload_id=WORKLOAD_ID,
    input_hash=INPUT_HASH,
    output_hash=EXPECTED_OUTPUT_HASH,
):
    """Test harness that makes every normally passing I/O binding explicit."""

    return _execute_diagnostic(
        monitor,
        challenge,
        enclave_measurement,
        segments,
        workload_id=workload_id,
        input_hash=input_hash,
        output_hash=output_hash,
        completed=completed,
    )


def resign(report, key: bytes):
    """Model-only helper for structural tests below the MAC layer."""

    authenticator = hmac.new(
        key,
        REPORT_DOMAIN + _canonical_json(report.unsigned_wire()),
        hashlib.sha256,
    ).hexdigest()
    return replace(report, authenticator=authenticator)


class ResaleCFAModelTests(unittest.TestCase):
    def setUp(self) -> None:
        # Import locally so each test gets a fresh pending/consumed nonce set.
        from model import Verifier

        self.policy = make_policy()
        self.verifier = Verifier(
            {"device-A": DEVICE_A_KEY, "device-B": DEVICE_B_KEY},
            nonce_source=CounterBytes(100),
        )
        self.monitor_a = SecurityMonitor(
            "device-A",
            DEVICE_A_KEY,
            ctr_depth=self.policy.ctr_depth,
            token_source=CounterBytes(200),
        )
        self.monitor_b = SecurityMonitor(
            "device-B",
            DEVICE_B_KEY,
            ctr_depth=self.policy.ctr_depth,
            token_source=CounterBytes(300),
        )

    def run_good_purchase(self):
        challenge = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )
        report = execute_diagnostic(
            self.monitor_a,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (GOOD_TRACE[:2], GOOD_TRACE[2:]),
        )
        decision, enrollment = self.verifier.enroll_purchase(
            challenge, report, self.policy
        )
        self.assertEqual(Verdict.PASS, decision.verdict)
        self.assertIsNotNone(enrollment)
        return report, enrollment

    def test_purchase_and_same_policy_remeasurement_pass(self) -> None:
        _, enrollment = self.run_good_purchase()
        challenge = self.verifier.issue_remeasurement_challenge(enrollment)
        report = execute_diagnostic(
            self.monitor_a,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (GOOD_TRACE[:1], GOOD_TRACE[1:]),
        )

        decision = self.verifier.verify_remeasurement(
            enrollment, challenge, report, self.policy
        )

        self.assertEqual(Verdict.PASS, decision.verdict)
        self.assertEqual("policy-match", decision.code)

    def test_replay_of_consumed_report_fails(self) -> None:
        _, enrollment = self.run_good_purchase()
        challenge = self.verifier.issue_remeasurement_challenge(enrollment)
        report = execute_diagnostic(
            self.monitor_a,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (GOOD_TRACE[:2], GOOD_TRACE[2:]),
        )
        first = self.verifier.verify_remeasurement(
            enrollment, challenge, report, self.policy
        )
        replay = self.verifier.verify_remeasurement(
            enrollment, challenge, report, self.policy
        )

        self.assertEqual(Verdict.PASS, first.verdict)
        self.assertEqual(Verdict.FAIL, replay.verdict)
        self.assertEqual("replay", replay.code)

    def test_report_from_another_device_cannot_replace_enrolled_device(self):
        _, enrollment_a = self.run_good_purchase()

        # First enroll B legitimately, then obtain a valid remeasurement from
        # B.  Even this fully valid pair cannot replace enrollment A.
        purchase_challenge_b = self.verifier.issue_purchase_challenge(
            "device-B", self.policy
        )
        purchase_report_b = execute_diagnostic(
            self.monitor_b,
            purchase_challenge_b,
            DIAGNOSTIC_MEASUREMENT,
            (GOOD_TRACE[:2], GOOD_TRACE[2:]),
        )
        purchase_decision_b, enrollment_b = self.verifier.enroll_purchase(
            purchase_challenge_b, purchase_report_b, self.policy
        )
        self.assertEqual(Verdict.PASS, purchase_decision_b.verdict)
        self.assertIsNotNone(enrollment_b)

        challenge_b = self.verifier.issue_remeasurement_challenge(enrollment_b)
        report_b = execute_diagnostic(
            self.monitor_b,
            challenge_b,
            DIAGNOSTIC_MEASUREMENT,
            (GOOD_TRACE[:1], GOOD_TRACE[1:]),
        )
        decision = self.verifier.verify_remeasurement(
            enrollment_a, challenge_b, report_b, self.policy
        )

        self.assertEqual(Verdict.FAIL, decision.verdict)
        self.assertEqual("enrollment-binding", decision.code)

    def test_fresh_challenges_use_distinct_nonces(self) -> None:
        first = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )
        second = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )

        self.assertNotEqual(first.nonce, second.nonce)
        self.assertEqual(len(bytes.fromhex(first.nonce)), 32)

    def test_nonce_source_must_return_exactly_32_bytes(self) -> None:
        from model import Verifier

        verifier = Verifier(
            {"device-A": DEVICE_A_KEY},
            nonce_source=lambda _size: b"x" * 16,
        )
        with self.assertRaises(ValueError):
            verifier.issue_purchase_challenge("device-A", self.policy)

    def test_transaction_token_cannot_be_reused(self) -> None:
        constant_token = lambda size: b"t" * size
        monitor = SecurityMonitor(
            "device-A",
            DEVICE_A_KEY,
            ctr_depth=self.policy.ctr_depth,
            token_source=constant_token,
        )
        first = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )
        token = monitor.begin(
            first,
            DIAGNOSTIC_MEASUREMENT,
            workload_id=WORKLOAD_ID,
            input_hash=INPUT_HASH,
        )
        monitor.abort(token)
        second = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )

        with self.assertRaises(TransactionError):
            monitor.begin(
                second,
                DIAGNOSTIC_MEASUREMENT,
                workload_id=WORKLOAD_ID,
                input_hash=INPUT_HASH,
            )

    def test_monitor_rejects_cross_device_challenge_at_begin(self) -> None:
        challenge_a = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )
        with self.assertRaises(BindingError):
            self.monitor_b.begin(
                challenge_a,
                DIAGNOSTIC_MEASUREMENT,
                workload_id=WORKLOAD_ID,
                input_hash=INPUT_HASH,
            )

    def test_policy_swap_after_purchase_fails(self) -> None:
        _, enrollment = self.run_good_purchase()
        swapped_policy = make_policy(version=2)
        challenge = self.verifier.issue_remeasurement_challenge(enrollment)
        report = execute_diagnostic(
            self.monitor_a,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (GOOD_TRACE[:2], GOOD_TRACE[2:]),
        )

        decision = self.verifier.verify_remeasurement(
            enrollment, challenge, report, swapped_policy
        )

        self.assertEqual(Verdict.FAIL, decision.verdict)
        self.assertIn(decision.code, {"policy-binding", "policy-swap"})

    def test_fabricated_enrollment_cannot_request_remeasurement(self) -> None:
        fabricated = Enrollment(
            device_id="device-A",
            policy_digest=self.policy.digest,
            diagnostic_measurement=DIAGNOSTIC_MEASUREMENT,
            workload_id=WORKLOAD_ID,
            input_hash=INPUT_HASH,
            expected_output_hash=EXPECTED_OUTPUT_HASH,
            ctr_depth=self.policy.ctr_depth,
            purchase_evidence_digest="00" * 32,
        )

        with self.assertRaises(ValueError):
            self.verifier.issue_remeasurement_challenge(fabricated)

    def test_modified_diagnostic_measurement_fails(self) -> None:
        challenge = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )
        report = execute_diagnostic(
            self.monitor_a,
            challenge,
            hashlib.sha256(b"modified diagnostic").hexdigest(),
            (GOOD_TRACE[:2], GOOD_TRACE[2:]),
        )
        decision, enrollment = self.verifier.enroll_purchase(
            challenge, report, self.policy
        )

        self.assertEqual(Verdict.FAIL, decision.verdict)
        self.assertEqual("diagnostic-measurement", decision.code)
        self.assertIsNone(enrollment)

    def test_illegal_edge_fails(self) -> None:
        challenge = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )
        attacked_trace = (
            GOOD_TRACE[0],
            Edge(CHECK, 0xDEAD, EdgeKind.INDIRECT),
            Edge(0xDEAD, EXIT, EdgeKind.RETURN),
        )
        report = execute_diagnostic(
            self.monitor_a,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (attacked_trace[:2], attacked_trace[2:]),
        )
        decision, enrollment = self.verifier.enroll_purchase(
            challenge, report, self.policy
        )

        self.assertEqual(Verdict.FAIL, decision.verdict)
        self.assertEqual("illegal-edge", decision.code)
        self.assertIsNone(enrollment)

    def test_exact_ctr_depth_is_inconclusive(self) -> None:
        challenge = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )
        # depth=3 has a safe maximum of two records because a modulo WRPTR
        # cannot distinguish exactly-full from already-wrapped.
        report = execute_diagnostic(
            self.monitor_a,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (GOOD_TRACE,),
        )
        decision, enrollment = self.verifier.enroll_purchase(
            challenge, report, self.policy
        )

        self.assertTrue(report.overflow)
        self.assertFalse(report.complete)
        self.assertEqual(Verdict.INCONCLUSIVE, decision.verdict)
        self.assertEqual("ctr-saturation", decision.code)
        self.assertIsNone(enrollment)

    def test_ctr_wrap_by_multiple_records_is_inconclusive(self) -> None:
        challenge = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )
        more_than_one_wrap_candidate = tuple(
            Edge(0x2000 + index, 0x2001 + index)
            for index in range(self.policy.ctr_depth + 4)
        )
        report = execute_diagnostic(
            self.monitor_a,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (more_than_one_wrap_candidate,),
        )

        decision, enrollment = self.verifier.enroll_purchase(
            challenge, report, self.policy
        )

        self.assertTrue(report.overflow)
        self.assertEqual(self.policy.ctr_depth, len(report.segments[0].records))
        self.assertEqual(Verdict.INCONCLUSIVE, decision.verdict)
        self.assertEqual("ctr-saturation", decision.code)
        self.assertIsNone(enrollment)

    def test_multiple_segments_are_reconstructed_chronologically(self) -> None:
        trace = (
            Edge(ENTRY, 0x2000),
            Edge(0x2000, 0x2010),
            Edge(0x2010, 0x2020),
            Edge(0x2020, 0x2030),
            Edge(0x2030, EXIT),
        )
        policy = make_policy(depth=4, allowed_traces=(trace,))
        monitor = SecurityMonitor(
            "device-A",
            DEVICE_A_KEY,
            ctr_depth=policy.ctr_depth,
            token_source=CounterBytes(500),
        )
        challenge = self.verifier.issue_purchase_challenge(
            "device-A", policy
        )
        report = execute_diagnostic(
            monitor,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (trace[:3], trace[3:]),
        )
        flattened = tuple(
            record.edge
            for segment in report.segments
            for record in segment.records
        )
        decision, enrollment = self.verifier.enroll_purchase(
            challenge, report, policy
        )

        self.assertEqual(trace, flattened)
        self.assertEqual((0, 1), tuple(s.index for s in report.segments))
        self.assertEqual(Verdict.PASS, decision.verdict)
        self.assertIsNotNone(enrollment)

    def test_missing_output_is_inconclusive(self) -> None:
        challenge = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )
        report = _execute_diagnostic(
            self.monitor_a,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (GOOD_TRACE[:2], GOOD_TRACE[2:]),
            workload_id=WORKLOAD_ID,
            input_hash=INPUT_HASH,
            output_hash=None,
        )
        decision, enrollment = self.verifier.enroll_purchase(
            challenge, report, self.policy
        )

        self.assertEqual(Verdict.INCONCLUSIVE, decision.verdict)
        self.assertEqual("missing-output", decision.code)
        self.assertIsNone(enrollment)

    def test_unexpected_output_fails(self) -> None:
        challenge = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )
        report = _execute_diagnostic(
            self.monitor_a,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (GOOD_TRACE[:2], GOOD_TRACE[2:]),
            workload_id=WORKLOAD_ID,
            input_hash=INPUT_HASH,
            output_hash=hashlib.sha256(b"compromised output").hexdigest(),
        )
        decision, enrollment = self.verifier.enroll_purchase(
            challenge, report, self.policy
        )

        self.assertEqual(Verdict.FAIL, decision.verdict)
        self.assertEqual("unexpected-output", decision.code)
        self.assertIsNone(enrollment)

    def test_cfg_legal_spliced_trace_is_not_an_approved_complete_trace(self):
        a = 0x1100
        b = 0x1200
        merge = 0x1300
        c = 0x1400
        d = 0x1500
        approved_a = (
            Edge(ENTRY, a),
            Edge(a, merge),
            Edge(merge, c),
            Edge(c, EXIT),
        )
        approved_b = (
            Edge(ENTRY, b),
            Edge(b, merge),
            Edge(merge, d),
            Edge(d, EXIT),
        )
        spliced = (
            approved_a[0],
            approved_a[1],
            approved_b[2],
            approved_b[3],
        )
        policy = make_policy(
            depth=3, allowed_traces=(approved_a, approved_b)
        )
        monitor = SecurityMonitor(
            "device-A",
            DEVICE_A_KEY,
            ctr_depth=policy.ctr_depth,
            token_source=CounterBytes(400),
        )
        challenge = self.verifier.issue_purchase_challenge(
            "device-A", policy
        )
        report = execute_diagnostic(
            monitor,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (spliced[:2], spliced[2:]),
        )

        decision, enrollment = self.verifier.enroll_purchase(
            challenge, report, policy
        )

        self.assertEqual(Verdict.FAIL, decision.verdict)
        self.assertEqual("unapproved-trace", decision.code)
        self.assertIsNone(enrollment)

    def test_authenticated_incomplete_transaction_is_inconclusive(self) -> None:
        challenge = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )
        token = self.monitor_a.begin(
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            workload_id=WORKLOAD_ID,
            input_hash=INPUT_HASH,
        )
        self.monitor_a.observe(token, GOOD_TRACE[0])
        report = self.monitor_a.abort(token)
        decision, enrollment = self.verifier.enroll_purchase(
            challenge, report, self.policy
        )

        self.assertFalse(report.complete)
        self.assertFalse(report.overflow)
        self.assertEqual(Verdict.INCONCLUSIVE, decision.verdict)
        self.assertEqual("incomplete-transaction", decision.code)
        self.assertIsNone(enrollment)

    def test_reordered_segments_are_inconclusive_even_with_valid_model_mac(self):
        challenge = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )
        report = execute_diagnostic(
            self.monitor_a,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (GOOD_TRACE[:1], GOOD_TRACE[1:]),
        )
        self.assertEqual(2, len(report.segments))
        reordered = replace(
            report, segments=tuple(reversed(report.segments))
        )
        reordered = resign(reordered, DEVICE_A_KEY)

        decision, enrollment = self.verifier.enroll_purchase(
            challenge, reordered, self.policy
        )

        self.assertEqual(Verdict.INCONCLUSIVE, decision.verdict)
        self.assertEqual("segment-gap", decision.code)
        self.assertIsNone(enrollment)

    def test_missing_segment_is_inconclusive(self) -> None:
        challenge = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )
        report = execute_diagnostic(
            self.monitor_a,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (GOOD_TRACE[:1], GOOD_TRACE[1:]),
        )
        missing = replace(report, segments=report.segments[1:])
        missing = resign(missing, DEVICE_A_KEY)

        decision, _ = self.verifier.enroll_purchase(
            challenge, missing, self.policy
        )

        self.assertEqual(Verdict.INCONCLUSIVE, decision.verdict)
        self.assertEqual("segment-gap", decision.code)

    def test_temporary_tampering_is_outside_point_in_time_claim(self) -> None:
        """A restored attack leaves no evidence in either sampled execution."""

        _, enrollment = self.run_good_purchase()
        challenge = self.verifier.issue_remeasurement_challenge(enrollment)

        # The hypothetical modification existed between the two runs but was
        # disabled/restored before CTR begin.  The only observable trace is
        # therefore GOOD_TRACE.  Ask the stronger historical question.
        report = execute_diagnostic(
            self.monitor_a,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (GOOD_TRACE[:2], GOOD_TRACE[2:]),
        )
        decision = self.verifier.verify_remeasurement(
            enrollment,
            challenge,
            report,
            self.policy,
            claim=Claim.NEVER_TAMPERED_SINCE_PURCHASE,
        )

        self.assertEqual(Verdict.INCONCLUSIVE, decision.verdict)
        self.assertEqual("temporal-gap", decision.code)

    def test_wire_string_cannot_bypass_strong_claim(self) -> None:
        _, enrollment = self.run_good_purchase()
        challenge = self.verifier.issue_remeasurement_challenge(enrollment)
        report = execute_diagnostic(
            self.monitor_a,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (GOOD_TRACE[:2], GOOD_TRACE[2:]),
        )

        decision = self.verifier.verify_remeasurement(
            enrollment,
            challenge,
            report,
            self.policy,
            claim="never-tampered-since-purchase",
        )

        self.assertEqual(Verdict.INCONCLUSIVE, decision.verdict)
        self.assertEqual("unsupported-claim", decision.code)

    def test_non_boolean_status_fields_never_pass(self) -> None:
        for field_name, malformed_value in (
            ("complete", "false"),
            ("complete", 1),
            ("overflow", "false"),
            ("overflow", 1),
        ):
            with self.subTest(
                field_name=field_name, malformed_value=malformed_value
            ):
                challenge = self.verifier.issue_purchase_challenge(
                    "device-A", self.policy
                )
                report = execute_diagnostic(
                    self.monitor_a,
                    challenge,
                    DIAGNOSTIC_MEASUREMENT,
                    (GOOD_TRACE[:2], GOOD_TRACE[2:]),
                )
                malformed = replace(
                    report, **{field_name: malformed_value}
                )
                malformed = resign(malformed, DEVICE_A_KEY)

                decision, enrollment = self.verifier.enroll_purchase(
                    challenge, malformed, self.policy
                )

                self.assertEqual(Verdict.INCONCLUSIVE, decision.verdict)
                self.assertEqual("malformed-report", decision.code)
                self.assertIsNone(enrollment)

    def test_sm_rejects_truthy_string_completed_status(self) -> None:
        challenge = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )

        with self.assertRaises(TypeError):
            execute_diagnostic(
                self.monitor_a,
                challenge,
                DIAGNOSTIC_MEASUREMENT,
                (GOOD_TRACE[:2], GOOD_TRACE[2:]),
                completed="false",
            )

    def test_numeric_type_coercion_cannot_substitute_challenge(self) -> None:
        challenge = self.verifier.issue_purchase_challenge(
            "device-A", self.policy
        )
        report = execute_diagnostic(
            self.monitor_a,
            challenge,
            DIAGNOSTIC_MEASUREMENT,
            (GOOD_TRACE[:2], GOOD_TRACE[2:]),
        )
        quoted = replace(challenge, ctr_depth=float(challenge.ctr_depth))
        self.assertNotEqual(challenge.digest, quoted.digest)
        malformed = resign(replace(report, challenge=quoted), DEVICE_A_KEY)

        decision, enrollment = self.verifier.enroll_purchase(
            challenge, malformed, self.policy
        )

        self.assertNotEqual(Verdict.PASS, decision.verdict)
        self.assertEqual("malformed-report", decision.code)
        self.assertIsNone(enrollment)

    def test_unsolicited_nonce_fails(self) -> None:
        forged_challenge = Challenge(
            nonce="ab" * 32,
            device_id="device-A",
            policy_digest=self.policy.digest,
            diagnostic_measurement=DIAGNOSTIC_MEASUREMENT,
            workload_id=WORKLOAD_ID,
            input_hash=INPUT_HASH,
            expected_output_hash=EXPECTED_OUTPUT_HASH,
            ctr_depth=self.policy.ctr_depth,
            phase=MeasurementPhase.PURCHASE,
        )
        report = execute_diagnostic(
            self.monitor_a,
            forged_challenge,
            DIAGNOSTIC_MEASUREMENT,
            (GOOD_TRACE[:2], GOOD_TRACE[2:]),
        )
        decision, _ = self.verifier.enroll_purchase(
            forged_challenge, report, self.policy
        )

        self.assertEqual(Verdict.FAIL, decision.verdict)
        self.assertEqual("unsolicited-nonce", decision.code)


if __name__ == "__main__":
    unittest.main(verbosity=2)
