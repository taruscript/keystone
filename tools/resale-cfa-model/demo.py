#!/usr/bin/env python3
"""Run one purchase measurement and one same-policy remeasurement."""

import hashlib

from model import (
    Edge,
    EdgeKind,
    Policy,
    SecurityMonitor,
    Verifier,
    execute_diagnostic,
)


def main() -> None:
    key = b"demo hardware-rooted attestation key"
    measurement = "sha256:vendor-diagnostic-v1"
    workload_id = "vendor-resale-self-test-v1"
    input_hash = hashlib.sha256(b"fixed diagnostic input v1").hexdigest()
    output_hash = hashlib.sha256(b"healthy diagnostic output v1").hexdigest()
    trace = (
        Edge(0x1000, 0x1010, EdgeKind.CALL),
        Edge(0x1010, 0x1020, EdgeKind.DIRECT),
        Edge(0x1020, 0x1030, EdgeKind.RETURN),
    )
    policy = Policy(
        policy_id="vendor/resale-diagnostic",
        version=1,
        diagnostic_measurement=measurement,
        workload_id=workload_id,
        input_hash=input_hash,
        expected_output_hash=output_hash,
        ctr_depth=3,
        entry_points=(0x1000,),
        exit_points=(0x1030,),
        allowed_traces=(trace,),
    )
    monitor = SecurityMonitor("device-001", key, ctr_depth=3)
    verifier = Verifier({"device-001": key})

    purchase_challenge = verifier.issue_purchase_challenge(
        "device-001", policy
    )
    purchase_report = execute_diagnostic(
        monitor,
        purchase_challenge,
        measurement,
        (trace[:2], trace[2:]),
        workload_id=workload_id,
        input_hash=input_hash,
        output_hash=output_hash,
    )
    purchase, enrollment = verifier.enroll_purchase(
        purchase_challenge, purchase_report, policy
    )
    print(f"purchase: {purchase.verdict.value} ({purchase.code})")
    if enrollment is None:
        return

    later_challenge = verifier.issue_remeasurement_challenge(enrollment)
    later_report = execute_diagnostic(
        monitor,
        later_challenge,
        measurement,
        (trace[:1], trace[1:]),
        workload_id=workload_id,
        input_hash=input_hash,
        output_hash=output_hash,
    )
    later = verifier.verify_remeasurement(
        enrollment, later_challenge, later_report, policy
    )
    print(f"remeasurement: {later.verdict.value} ({later.code})")


if __name__ == "__main__":
    main()
