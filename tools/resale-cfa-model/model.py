#!/usr/bin/env python3
"""Protocol/state-machine model for resale CFA with a diagnostic enclave.

This module deliberately does not model Linux tasks, ``satp`` attribution, or
CTR hardware registers.  It models the security properties expected from a
future implementation:

* a verifier supplies a fresh, device- and policy-bound challenge;
* the security monitor (SM) owns a begin/drain/end CTR transaction;
* the SM numbers records and hash-chains ordered drain segments;
* an attested, measured diagnostic enclave is checked against one policy; and
* purchase and later measurements use the exact same policy binding.

HMAC-SHA-256 is only a convenient stand-in for a hardware-rooted Keystone
attestation signature.  This is executable design documentation, not a
hardware implementation or a claim about current Keystone hardware.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Callable, Iterable, Mapping, Optional, Sequence


PROTOCOL_VERSION = "resale-cfa-model-v1"
GENESIS_DOMAIN = b"resale-cfa/segment-genesis/v1\x00"
SEGMENT_DOMAIN = b"resale-cfa/segment/v1\x00"
REPORT_DOMAIN = b"resale-cfa/report/v1\x00"
EVIDENCE_DOMAIN = b"resale-cfa/evidence/v1\x00"


def _canonical_json(value: object) -> bytes:
    """Return the one canonical byte representation used by this model."""

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def _sha256_hex(domain: bytes, value: object) -> str:
    return hashlib.sha256(domain + _canonical_json(value)).hexdigest()


class Verdict(str, Enum):
    """The verifier never collapses missing evidence into success or failure."""

    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"


class MeasurementPhase(str, Enum):
    PURCHASE = "purchase"
    REMEASUREMENT = "remeasurement"


class Claim(str, Enum):
    """Claim whose truth the caller asks the verifier to assess."""

    OBSERVED_EXECUTION = "observed-execution"
    NEVER_TAMPERED_SINCE_PURCHASE = "never-tampered-since-purchase"


class EdgeKind(str, Enum):
    DIRECT = "direct"
    INDIRECT = "indirect"
    CALL = "call"
    RETURN = "return"


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    code: str
    detail: str


@dataclass(frozen=True, order=True)
class Edge:
    """One hardware-observed transfer between abstract CFG locations."""

    source: int
    target: int
    kind: EdgeKind = EdgeKind.DIRECT

    def __post_init__(self) -> None:
        if type(self.source) is not int or type(self.target) is not int:
            raise TypeError("control-location identifiers must be integers")
        if not isinstance(self.kind, EdgeKind):
            raise TypeError("edge kind must be an EdgeKind")
        if self.source < 0 or self.target < 0:
            raise ValueError("control-location identifiers must be non-negative")

    def wire(self) -> dict[str, object]:
        return {
            "kind": self.kind.value,
            "source": self.source,
            "target": self.target,
        }


def _edge_shape_error(edge: object) -> Optional[str]:
    if type(edge) is not Edge:
        return "edge must have the exact Edge type"
    if type(edge.source) is not int or type(edge.target) is not int:
        return "edge control locations must be exact integers"
    if edge.source < 0 or edge.target < 0:
        return "edge control locations must be non-negative"
    if type(edge.kind) is not EdgeKind:
        return "edge kind must have the exact EdgeKind type"
    return None


@dataclass(frozen=True)
class Policy:
    """Vendor policy for one measured diagnostic and its capture settings."""

    policy_id: str
    version: int
    diagnostic_measurement: str
    workload_id: str
    input_hash: str
    expected_output_hash: str
    ctr_depth: int
    entry_points: tuple[int, ...]
    exit_points: tuple[int, ...]
    allowed_traces: tuple[tuple[Edge, ...], ...]

    def __post_init__(self) -> None:
        if type(self.policy_id) is not str or not self.policy_id:
            raise ValueError("policy_id must not be empty")
        if type(self.version) is not int:
            raise TypeError("policy version must be an integer")
        if self.version < 1:
            raise ValueError("policy version must be positive")
        if (
            type(self.diagnostic_measurement) is not str
            or not self.diagnostic_measurement
        ):
            raise ValueError("diagnostic measurement must not be empty")
        for field_name, value in (
            ("workload_id", self.workload_id),
            ("input_hash", self.input_hash),
            ("expected_output_hash", self.expected_output_hash),
        ):
            if type(value) is not str or not value:
                raise ValueError(f"{field_name} must be a non-empty string")
        if type(self.ctr_depth) is not int:
            raise TypeError("ctr_depth must be an integer")
        if self.ctr_depth < 2:
            raise ValueError("ctr_depth must leave one slot as a safety margin")
        if type(self.entry_points) is not tuple:
            raise TypeError("entry_points must be a tuple")
        if type(self.exit_points) is not tuple:
            raise TypeError("exit_points must be a tuple")
        if type(self.allowed_traces) is not tuple:
            raise TypeError("allowed_traces must be a tuple")
        if not self.entry_points or not self.exit_points:
            raise ValueError("entry_points and exit_points must not be empty")
        if any(type(point) is not int for point in self.entry_points):
            raise TypeError("entry_points must contain integers")
        if any(type(point) is not int for point in self.exit_points):
            raise TypeError("exit_points must contain integers")
        if not self.allowed_traces:
            raise ValueError("allowed_traces must not be empty")
        for trace in self.allowed_traces:
            if type(trace) is not tuple:
                raise TypeError("each allowed trace must be a tuple")
            if not trace:
                raise ValueError("an allowed complete trace must not be empty")
            if any(type(edge) is not Edge for edge in trace):
                raise TypeError("allowed traces must contain Edge values")
            if trace[0].source not in self.entry_points:
                raise ValueError("an allowed trace starts outside entry_points")
            if trace[-1].target not in self.exit_points:
                raise ValueError("an allowed trace ends outside exit_points")
            for previous, current in zip(trace, trace[1:]):
                if previous.target != current.source:
                    raise ValueError(
                        "allowed trace control locations must be continuous"
                    )

    def wire(self) -> dict[str, object]:
        return {
            "allowed_traces": [
                [edge.wire() for edge in trace]
                for trace in sorted(
                    set(self.allowed_traces),
                    key=lambda candidate: _canonical_json(
                        [edge.wire() for edge in candidate]
                    ),
                )
            ],
            "ctr_depth": self.ctr_depth,
            "diagnostic_measurement": self.diagnostic_measurement,
            "entry_points": sorted(set(self.entry_points)),
            "expected_output_hash": self.expected_output_hash,
            "exit_points": sorted(set(self.exit_points)),
            "input_hash": self.input_hash,
            "policy_id": self.policy_id,
            "protocol": PROTOCOL_VERSION,
            "version": self.version,
            "workload_id": self.workload_id,
        }

    @property
    def digest(self) -> str:
        return _sha256_hex(b"resale-cfa/policy/v1\x00", self.wire())

    def assess(self, records: Sequence["TraceRecord"]) -> Decision:
        """Check a complete, ordered trace against this policy."""

        if not records:
            return Decision(
                Verdict.INCONCLUSIVE,
                "empty-trace",
                "the completed transaction contains no control-transfer records",
            )

        observed_trace = tuple(record.edge for record in records)
        allowed_edges = {
            edge for trace in self.allowed_traces for edge in trace
        }
        if records[0].edge.source not in self.entry_points:
            return Decision(
                Verdict.FAIL,
                "bad-entry",
                "the first observed edge does not start at a policy entry point",
            )

        previous_target: Optional[int] = None
        for expected_sequence, record in enumerate(records):
            if record.sequence != expected_sequence:
                return Decision(
                    Verdict.FAIL,
                    "record-order",
                    "CTR record sequence is not contiguous",
                )
            if record.edge not in allowed_edges:
                return Decision(
                    Verdict.FAIL,
                    "illegal-edge",
                    "the trace contains a control-flow edge absent from the policy",
                )
            if (
                previous_target is not None
                and record.edge.source != previous_target
            ):
                return Decision(
                    Verdict.FAIL,
                    "discontinuous-trace",
                    "ordered CTR records do not form one continuous path",
                )
            previous_target = record.edge.target

        if previous_target not in self.exit_points:
            return Decision(
                Verdict.FAIL,
                "bad-exit",
                "the completed diagnostic did not terminate at a policy exit",
            )

        if observed_trace not in set(self.allowed_traces):
            return Decision(
                Verdict.FAIL,
                "unapproved-trace",
                "each edge is CFG-legal, but the complete ordered trace is not "
                "one of the vendor-approved executions",
            )

        return Decision(
            Verdict.PASS,
            "policy-match",
            "the complete ordered diagnostic trace is vendor-approved",
        )


@dataclass(frozen=True)
class Challenge:
    nonce: str
    device_id: str
    policy_digest: str
    diagnostic_measurement: str
    workload_id: str
    input_hash: str
    expected_output_hash: str
    ctr_depth: int
    phase: MeasurementPhase
    purchase_evidence_digest: Optional[str] = None

    def wire(self) -> dict[str, object]:
        return {
            "ctr_depth": self.ctr_depth,
            "device_id": self.device_id,
            "diagnostic_measurement": self.diagnostic_measurement,
            "expected_output_hash": self.expected_output_hash,
            "input_hash": self.input_hash,
            "nonce": self.nonce,
            "phase": self.phase.value,
            "policy_digest": self.policy_digest,
            "purchase_evidence_digest": self.purchase_evidence_digest,
            "protocol": PROTOCOL_VERSION,
            "workload_id": self.workload_id,
        }

    @property
    def digest(self) -> str:
        return _sha256_hex(b"resale-cfa/challenge/v1\x00", self.wire())


def _challenge_shape_error(challenge: object) -> Optional[str]:
    if type(challenge) is not Challenge:
        return "challenge must have the exact Challenge type"
    for field_name in (
        "nonce",
        "device_id",
        "policy_digest",
        "diagnostic_measurement",
        "workload_id",
        "input_hash",
        "expected_output_hash",
    ):
        value = getattr(challenge, field_name)
        if type(value) is not str or not value:
            return f"{field_name} must be a non-empty string"
    if type(challenge.ctr_depth) is not int or challenge.ctr_depth < 2:
        return "ctr_depth must be an integer of at least two"
    if type(challenge.phase) is not MeasurementPhase:
        return "phase must be a MeasurementPhase"
    if (
        challenge.purchase_evidence_digest is not None
        and (
            type(challenge.purchase_evidence_digest) is not str
            or not challenge.purchase_evidence_digest
        )
    ):
        return "purchase_evidence_digest must be None or a non-empty string"
    return None


def _canonical_challenge(challenge: Challenge) -> bytes:
    return _canonical_json(challenge.wire())


@dataclass(frozen=True)
class TraceRecord:
    sequence: int
    edge: Edge

    def wire(self) -> dict[str, object]:
        return {"edge": self.edge.wire(), "sequence": self.sequence}


@dataclass(frozen=True)
class Segment:
    """One SM drain result, chained to every preceding drain."""

    index: int
    first_sequence: int
    previous_digest: str
    records: tuple[TraceRecord, ...]
    digest: str

    def body_wire(self) -> dict[str, object]:
        return {
            "first_sequence": self.first_sequence,
            "index": self.index,
            "previous_digest": self.previous_digest,
            "records": [record.wire() for record in self.records],
        }

    def wire(self) -> dict[str, object]:
        return {**self.body_wire(), "digest": self.digest}


@dataclass(frozen=True)
class Report:
    """Attested output of exactly one SM-owned CTR transaction."""

    device_id: str
    challenge: Challenge
    enclave_measurement: str
    workload_id: str
    input_hash: str
    output_hash: Optional[str]
    ctr_depth: int
    segments: tuple[Segment, ...]
    final_chain_digest: str
    complete: bool
    overflow: bool
    authenticator: str = ""

    def unsigned_wire(self) -> dict[str, object]:
        return {
            "challenge": self.challenge.wire(),
            "complete": self.complete,
            "ctr_depth": self.ctr_depth,
            "device_id": self.device_id,
            "enclave_measurement": self.enclave_measurement,
            "final_chain_digest": self.final_chain_digest,
            "input_hash": self.input_hash,
            "output_hash": self.output_hash,
            "overflow": self.overflow,
            "protocol": PROTOCOL_VERSION,
            "segments": [segment.wire() for segment in self.segments],
            "workload_id": self.workload_id,
        }

    def wire(self) -> dict[str, object]:
        return {**self.unsigned_wire(), "authenticator": self.authenticator}

    @property
    def evidence_digest(self) -> str:
        return _sha256_hex(EVIDENCE_DOMAIN, self.wire())


def _report_shape_error(report: object) -> Optional[str]:
    if type(report) is not Report:
        return "report must have the exact Report type"
    challenge_error = _challenge_shape_error(report.challenge)
    if challenge_error is not None:
        return f"quoted challenge is malformed: {challenge_error}"
    for field_name in (
        "device_id",
        "enclave_measurement",
        "workload_id",
        "input_hash",
        "final_chain_digest",
        "authenticator",
    ):
        value = getattr(report, field_name)
        if type(value) is not str or not value:
            return f"{field_name} must be a non-empty string"
    if (
        report.output_hash is not None
        and (type(report.output_hash) is not str or not report.output_hash)
    ):
        return "output_hash must be None or a non-empty string"
    if type(report.ctr_depth) is not int or report.ctr_depth < 2:
        return "report ctr_depth must be an integer of at least two"
    if type(report.complete) is not bool:
        return "complete must be a boolean"
    if type(report.overflow) is not bool:
        return "overflow must be a boolean"
    if type(report.segments) is not tuple:
        return "segments must be a tuple"

    for segment in report.segments:
        if type(segment) is not Segment:
            return "segments must contain exact Segment values"
        if type(segment.index) is not int or segment.index < 0:
            return "segment index must be a non-negative integer"
        if type(segment.first_sequence) is not int or segment.first_sequence < 0:
            return "first_sequence must be a non-negative integer"
        if type(segment.previous_digest) is not str:
            return "previous_digest must be a string"
        if type(segment.digest) is not str or not segment.digest:
            return "segment digest must be a non-empty string"
        if type(segment.records) is not tuple:
            return "segment records must be a tuple"
        for record in segment.records:
            if type(record) is not TraceRecord:
                return "segments must contain exact TraceRecord values"
            if type(record.sequence) is not int or record.sequence < 0:
                return "record sequence must be a non-negative integer"
            edge_error = _edge_shape_error(record.edge)
            if edge_error is not None:
                return f"malformed record edge: {edge_error}"
    return None


@dataclass(frozen=True)
class Enrollment:
    """Purchase-time anchor used for every later measurement."""

    device_id: str
    policy_digest: str
    diagnostic_measurement: str
    workload_id: str
    input_hash: str
    expected_output_hash: str
    ctr_depth: int
    purchase_evidence_digest: str

    def wire(self) -> dict[str, object]:
        return {
            "ctr_depth": self.ctr_depth,
            "device_id": self.device_id,
            "diagnostic_measurement": self.diagnostic_measurement,
            "expected_output_hash": self.expected_output_hash,
            "input_hash": self.input_hash,
            "policy_digest": self.policy_digest,
            "purchase_evidence_digest": self.purchase_evidence_digest,
            "workload_id": self.workload_id,
        }


def _enrollment_shape_error(enrollment: object) -> Optional[str]:
    if type(enrollment) is not Enrollment:
        return "enrollment must have the exact Enrollment type"
    for field_name in (
        "device_id",
        "policy_digest",
        "diagnostic_measurement",
        "workload_id",
        "input_hash",
        "expected_output_hash",
        "purchase_evidence_digest",
    ):
        value = getattr(enrollment, field_name)
        if type(value) is not str or not value:
            return f"{field_name} must be a non-empty string"
    if type(enrollment.ctr_depth) is not int or enrollment.ctr_depth < 2:
        return "ctr_depth must be an integer of at least two"
    return None


class TransactionError(RuntimeError):
    pass


class BindingError(TransactionError):
    pass


@dataclass
class _Transaction:
    token: str
    challenge: Challenge
    enclave_measurement: str
    workload_id: str
    input_hash: str
    ring: list[Optional[Edge]]
    write_pointer: int = 0
    segments: list[Segment] = field(default_factory=list)
    next_sequence: int = 0
    overflow: bool = False


class SecurityMonitor:
    """Minimal SM transaction state machine.

    ``observe`` represents a hardware CTR write.  In a real design neither the
    diagnostic enclave nor Linux would be allowed to supply or edit records.
    """

    def __init__(
        self,
        device_id: str,
        attestation_key: bytes,
        ctr_depth: int,
        token_source: Callable[[int], bytes] = secrets.token_bytes,
    ) -> None:
        if type(device_id) is not str or not device_id:
            raise ValueError("device_id must not be empty")
        if type(attestation_key) is not bytes:
            raise TypeError("model attestation key must be bytes")
        if len(attestation_key) < 16:
            raise ValueError("model attestation key must be at least 16 bytes")
        if type(ctr_depth) is not int:
            raise TypeError("ctr_depth must be an integer")
        if ctr_depth < 2:
            raise ValueError("ctr_depth must leave one slot as a safety margin")
        self.device_id = device_id
        self._attestation_key = bytes(attestation_key)
        self.ctr_depth = ctr_depth
        self._token_source = token_source
        self._active: Optional[_Transaction] = None
        self._used_tokens: set[str] = set()

    def begin(
        self,
        challenge: Challenge,
        enclave_measurement: str,
        *,
        workload_id: str,
        input_hash: str,
    ) -> str:
        """Atomically clear CTR state and bind a new transaction."""

        if self._active is not None:
            raise TransactionError("a CTR transaction is already active")
        shape_error = _challenge_shape_error(challenge)
        if shape_error is not None:
            raise BindingError(f"malformed challenge: {shape_error}")
        if challenge.device_id != self.device_id:
            raise BindingError("challenge is bound to another device")
        if challenge.ctr_depth != self.ctr_depth:
            raise BindingError("challenge expects another CTR depth")
        if type(enclave_measurement) is not str or not enclave_measurement:
            raise ValueError("enclave measurement must not be empty")

        for _ in range(16):
            raw_token = self._token_source(32)
            if type(raw_token) is not bytes or len(raw_token) != 32:
                raise TransactionError(
                    "transaction token source must return exactly 32 bytes"
                )
            token = raw_token.hex()
            if token not in self._used_tokens:
                break
        else:
            raise TransactionError(
                "transaction token source repeatedly returned a used token"
            )
        self._used_tokens.add(token)
        if type(workload_id) is not str or not workload_id:
            raise ValueError("workload_id must be a non-empty string")
        if type(input_hash) is not str or not input_hash:
            raise ValueError("input_hash must be a non-empty string")
        self._active = _Transaction(
            token=token,
            challenge=challenge,
            enclave_measurement=enclave_measurement,
            workload_id=workload_id,
            input_hash=input_hash,
            ring=[None] * self.ctr_depth,
        )
        return token

    def observe(self, token: str, edge: Edge) -> None:
        """Model one hardware insertion into the protected CTR buffer."""

        transaction = self._require_active(token)
        edge_error = _edge_shape_error(edge)
        if edge_error is not None:
            raise TypeError(f"malformed hardware CTR record: {edge_error}")

        # Hardware writes through a modulo WRPTR.  It does not trap at the
        # safety margin: after depth writes, later writes overwrite the oldest
        # slot.  Only drain can observe that every slot is valid, at which
        # point exact fill and one-or-more wraps are indistinguishable.
        transaction.ring[transaction.write_pointer] = edge
        transaction.write_pointer = (
            transaction.write_pointer + 1
        ) % self.ctr_depth

    def drain(self, token: str) -> Optional[Segment]:
        """Copy the current CTR window into the next ordered SM segment."""

        transaction = self._require_active(token)
        logical_youngest_first = self._architectural_logical_view(transaction)
        if not logical_youngest_first:
            return None

        if len(logical_youngest_first) == self.ctr_depth:
            transaction.overflow = True

        # Architectural logical entry 0 is youngest.  A verifier consumes
        # chronological records, so the SM reverses that view before assigning
        # transaction-global sequence numbers.
        chronological_edges = tuple(reversed(logical_youngest_first))
        records = tuple(
            TraceRecord(transaction.next_sequence + offset, edge)
            for offset, edge in enumerate(chronological_edges)
        )
        transaction.next_sequence += len(records)
        index = len(transaction.segments)
        previous_digest = (
            transaction.segments[-1].digest
            if transaction.segments
            else self._genesis_digest(transaction.challenge)
        )
        body = {
            "challenge_digest": transaction.challenge.digest,
            "first_sequence": records[0].sequence,
            "index": index,
            "previous_digest": previous_digest,
            "records": [record.wire() for record in records],
        }
        segment = Segment(
            index=index,
            first_sequence=records[0].sequence,
            previous_digest=previous_digest,
            records=records,
            digest=_sha256_hex(SEGMENT_DOMAIN, body),
        )
        transaction.segments.append(segment)
        transaction.ring = [None] * self.ctr_depth
        transaction.write_pointer = 0
        return segment

    def end(
        self,
        token: str,
        *,
        completed: bool = True,
        output_hash: Optional[str],
    ) -> Report:
        """Seal all remaining records and return an attested final report.

        ``completed=False`` models an SM-observed abnormal enclave exit.  Such
        evidence is authenticated but cannot establish policy compliance.
        """

        if type(completed) is not bool:
            raise TypeError("completed must be a boolean")
        transaction = self._require_active(token)
        self.drain(token)
        if output_hash is not None and (
            type(output_hash) is not str or not output_hash
        ):
            raise ValueError("output_hash must be None or a non-empty string")
        complete = completed and not transaction.overflow
        final_chain_digest = (
            transaction.segments[-1].digest
            if transaction.segments
            else self._genesis_digest(transaction.challenge)
        )
        unsigned = Report(
            device_id=self.device_id,
            challenge=transaction.challenge,
            enclave_measurement=transaction.enclave_measurement,
            workload_id=transaction.workload_id,
            input_hash=transaction.input_hash,
            output_hash=output_hash,
            ctr_depth=self.ctr_depth,
            segments=tuple(transaction.segments),
            final_chain_digest=final_chain_digest,
            complete=complete,
            overflow=transaction.overflow,
        )
        authenticator = hmac.new(
            self._attestation_key,
            REPORT_DOMAIN + _canonical_json(unsigned.unsigned_wire()),
            hashlib.sha256,
        ).hexdigest()
        report = replace(unsigned, authenticator=authenticator)
        self._active = None
        return report

    def abort(self, token: str) -> Report:
        return self.end(token, completed=False, output_hash=None)

    def _require_active(self, token: str) -> _Transaction:
        if self._active is None:
            raise TransactionError("no CTR transaction is active")
        if type(token) is not str:
            raise TransactionError("transaction token must be a string")
        if not hmac.compare_digest(self._active.token, token):
            raise TransactionError("transaction token does not own the active run")
        return self._active

    @staticmethod
    def _genesis_digest(challenge: Challenge) -> str:
        return _sha256_hex(
            GENESIS_DOMAIN, {"challenge_digest": challenge.digest}
        )

    @staticmethod
    def _architectural_logical_view(
        transaction: _Transaction,
    ) -> tuple[Edge, ...]:
        """Return valid ring entries with architectural index 0 youngest."""

        result: list[Edge] = []
        for age in range(len(transaction.ring)):
            physical_index = (
                transaction.write_pointer - 1 - age
            ) % len(transaction.ring)
            edge = transaction.ring[physical_index]
            if edge is None:
                break
            result.append(edge)
        return tuple(result)


class Verifier:
    """Freshness authority, trust store, policy checker, and enrollment store."""

    def __init__(
        self,
        trusted_devices: Mapping[str, bytes],
        nonce_source: Callable[[int], bytes] = secrets.token_bytes,
    ) -> None:
        self._trusted_devices = {
            device_id: bytes(key) for device_id, key in trusted_devices.items()
        }
        self._nonce_source = nonce_source
        self._pending: dict[str, Challenge] = {}
        self._consumed: set[str] = set()
        self._enrollments: dict[str, Enrollment] = {}

    def issue_purchase_challenge(
        self, device_id: str, policy: Policy
    ) -> Challenge:
        return self._issue(
            device_id=device_id,
            policy=policy,
            phase=MeasurementPhase.PURCHASE,
            purchase_evidence_digest=None,
        )

    def issue_remeasurement_challenge(
        self, enrollment: Enrollment
    ) -> Challenge:
        """Issue a challenge pinned to the purchase-time policy."""

        if not self._is_known_enrollment(enrollment):
            raise ValueError(
                "remeasurement requires an enrollment accepted by this verifier"
            )
        nonce = self._fresh_nonce()
        challenge = Challenge(
            nonce=nonce,
            device_id=enrollment.device_id,
            policy_digest=enrollment.policy_digest,
            diagnostic_measurement=enrollment.diagnostic_measurement,
            workload_id=enrollment.workload_id,
            input_hash=enrollment.input_hash,
            expected_output_hash=enrollment.expected_output_hash,
            ctr_depth=enrollment.ctr_depth,
            phase=MeasurementPhase.REMEASUREMENT,
            purchase_evidence_digest=enrollment.purchase_evidence_digest,
        )
        self._pending[nonce] = challenge
        return challenge

    def enroll_purchase(
        self, challenge: Challenge, report: Report, policy: Policy
    ) -> tuple[Decision, Optional[Enrollment]]:
        decision = self._verify_observation(
            challenge=challenge,
            report=report,
            policy=policy,
            required_phase=MeasurementPhase.PURCHASE,
            enrollment=None,
        )
        if decision.verdict is not Verdict.PASS:
            return decision, None

        enrollment = Enrollment(
            device_id=challenge.device_id,
            policy_digest=policy.digest,
            diagnostic_measurement=policy.diagnostic_measurement,
            workload_id=policy.workload_id,
            input_hash=policy.input_hash,
            expected_output_hash=policy.expected_output_hash,
            ctr_depth=policy.ctr_depth,
            purchase_evidence_digest=report.evidence_digest,
        )
        self._enrollments[enrollment.purchase_evidence_digest] = enrollment
        return decision, enrollment

    def verify_remeasurement(
        self,
        enrollment: Enrollment,
        challenge: Challenge,
        report: Report,
        policy: Policy,
        *,
        claim: Claim = Claim.OBSERVED_EXECUTION,
    ) -> Decision:
        if type(claim) is not Claim:
            return Decision(
                Verdict.INCONCLUSIVE,
                "unsupported-claim",
                "claim must be an exact Claim enum value",
            )
        decision = self._verify_observation(
            challenge=challenge,
            report=report,
            policy=policy,
            required_phase=MeasurementPhase.REMEASUREMENT,
            enrollment=enrollment,
        )
        if (
            decision.verdict is Verdict.PASS
            and claim == Claim.NEVER_TAMPERED_SINCE_PURCHASE
        ):
            return Decision(
                Verdict.INCONCLUSIVE,
                "temporal-gap",
                "point-in-time purchase and remeasurement traces cannot exclude "
                "tampering that was removed or disabled between observations",
            )
        return decision

    def _issue(
        self,
        *,
        device_id: str,
        policy: Policy,
        phase: MeasurementPhase,
        purchase_evidence_digest: Optional[str],
    ) -> Challenge:
        if device_id not in self._trusted_devices:
            raise ValueError("cannot challenge an untrusted device")
        nonce = self._fresh_nonce()
        challenge = Challenge(
            nonce=nonce,
            device_id=device_id,
            policy_digest=policy.digest,
            diagnostic_measurement=policy.diagnostic_measurement,
            workload_id=policy.workload_id,
            input_hash=policy.input_hash,
            expected_output_hash=policy.expected_output_hash,
            ctr_depth=policy.ctr_depth,
            phase=phase,
            purchase_evidence_digest=purchase_evidence_digest,
        )
        self._pending[nonce] = challenge
        return challenge

    def _fresh_nonce(self) -> str:
        for _ in range(16):
            raw = self._nonce_source(32)
            if len(raw) != 32:
                raise ValueError("nonce source must return exactly 32 bytes")
            nonce = raw.hex()
            if nonce not in self._pending and nonce not in self._consumed:
                return nonce
        raise RuntimeError("nonce source repeatedly returned a used nonce")

    def _verify_observation(
        self,
        *,
        challenge: Challenge,
        report: Report,
        policy: Policy,
        required_phase: MeasurementPhase,
        enrollment: Optional[Enrollment],
    ) -> Decision:
        freshness = self._consume_challenge(challenge)
        if freshness is not None:
            return freshness

        report_shape_error = _report_shape_error(report)
        if report_shape_error is not None:
            return Decision(
                Verdict.INCONCLUSIVE,
                "malformed-report",
                report_shape_error,
            )

        if challenge.phase != required_phase:
            return Decision(
                Verdict.FAIL,
                "wrong-phase",
                "challenge phase does not match this verification operation",
            )
        if not hmac.compare_digest(
            _canonical_challenge(report.challenge),
            _canonical_challenge(challenge),
        ):
            return Decision(
                Verdict.FAIL,
                "challenge-binding",
                "report does not quote the verifier's exact challenge",
            )
        if challenge.device_id != report.device_id:
            return Decision(
                Verdict.FAIL,
                "device-binding",
                "report device differs from the challenged device",
            )
        if policy.digest != challenge.policy_digest:
            return Decision(
                Verdict.FAIL,
                "policy-binding",
                "supplied policy differs from the challenged policy",
            )
        if (
            policy.diagnostic_measurement
            != challenge.diagnostic_measurement
        ):
            return Decision(
                Verdict.FAIL,
                "diagnostic-binding",
                "policy diagnostic measurement differs from the challenge",
            )
        if (
            policy.workload_id != challenge.workload_id
            or policy.input_hash != challenge.input_hash
            or policy.expected_output_hash
            != challenge.expected_output_hash
        ):
            return Decision(
                Verdict.FAIL,
                "workload-policy-binding",
                "workload, input, or expected output differs from the policy",
            )
        if policy.ctr_depth != challenge.ctr_depth:
            return Decision(
                Verdict.FAIL,
                "capture-binding",
                "policy CTR depth differs from the challenge",
            )

        if enrollment is not None:
            if not self._is_known_enrollment(enrollment):
                return Decision(
                    Verdict.FAIL,
                    "unknown-enrollment",
                    "purchase enrollment was not accepted by this verifier",
                )
            enrollment_decision = self._check_enrollment(
                enrollment, challenge, policy
            )
            if enrollment_decision is not None:
                return enrollment_decision

        key = self._trusted_devices.get(report.device_id)
        if key is None:
            return Decision(
                Verdict.FAIL,
                "untrusted-device",
                "report signer is absent from the verifier trust store",
            )
        expected_authenticator = hmac.new(
            key,
            REPORT_DOMAIN + _canonical_json(report.unsigned_wire()),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(
            expected_authenticator, report.authenticator
        ):
            return Decision(
                Verdict.FAIL,
                "bad-authenticator",
                "report authentication failed",
            )

        if report.enclave_measurement != policy.diagnostic_measurement:
            return Decision(
                Verdict.FAIL,
                "diagnostic-measurement",
                "the executing diagnostic enclave is not the policy measurement",
            )
        if report.workload_id != policy.workload_id:
            return Decision(
                Verdict.FAIL,
                "workload-binding",
                "attested workload differs from the challenged workload",
            )
        if report.input_hash != policy.input_hash:
            return Decision(
                Verdict.FAIL,
                "input-binding",
                "attested diagnostic input differs from the challenged input",
            )
        if report.ctr_depth != policy.ctr_depth:
            return Decision(
                Verdict.FAIL,
                "ctr-depth-binding",
                "attested CTR depth is not the policy capture depth",
            )

        segment_decision, records = self._verify_segments(report)
        if segment_decision is not None:
            return segment_decision

        if (
            any(
                len(segment.records) == report.ctr_depth
                for segment in report.segments
            )
            and not report.overflow
        ):
            return Decision(
                Verdict.INCONCLUSIVE,
                "unreported-saturation",
                "a full CTR segment lacks the required sticky saturation flag",
            )

        # At a full modulo ring the SM cannot distinguish exact fill from a
        # wrap.  Reject success, but do not claim positive evidence of attack.
        if report.overflow:
            return Decision(
                Verdict.INCONCLUSIVE,
                "ctr-saturation",
                "all CTR slots were valid at drain; exact fill and wrapped loss "
                "are architecturally indistinguishable",
            )
        if not report.complete:
            return Decision(
                Verdict.INCONCLUSIVE,
                "incomplete-transaction",
                "the SM attests that the diagnostic transaction did not complete",
            )
        if report.output_hash is None:
            return Decision(
                Verdict.INCONCLUSIVE,
                "missing-output",
                "the completed diagnostic did not bind an output hash",
            )
        if report.output_hash != policy.expected_output_hash:
            return Decision(
                Verdict.FAIL,
                "unexpected-output",
                "attested diagnostic output differs from the policy expectation",
            )

        return policy.assess(records)

    def _consume_challenge(self, challenge: Challenge) -> Optional[Decision]:
        if type(challenge) is not Challenge or type(challenge.nonce) is not str:
            return Decision(
                Verdict.INCONCLUSIVE,
                "malformed-challenge",
                "challenge must have an exact Challenge type and string nonce",
            )
        if challenge.nonce in self._consumed:
            return Decision(
                Verdict.FAIL,
                "replay",
                "challenge nonce was already consumed",
            )
        pending = self._pending.pop(challenge.nonce, None)
        if pending is None:
            return Decision(
                Verdict.FAIL,
                "unsolicited-nonce",
                "challenge nonce was not issued by this verifier",
            )

        # Consume even malformed attempts so a nonce is never retryable.
        self._consumed.add(challenge.nonce)
        shape_error = _challenge_shape_error(challenge)
        if shape_error is not None:
            return Decision(
                Verdict.INCONCLUSIVE,
                "malformed-challenge",
                shape_error,
            )
        if not hmac.compare_digest(
            _canonical_challenge(pending),
            _canonical_challenge(challenge),
        ):
            return Decision(
                Verdict.FAIL,
                "challenge-substitution",
                "challenge fields differ from the issued nonce binding",
            )
        return None

    @staticmethod
    def _check_enrollment(
        enrollment: Enrollment, challenge: Challenge, policy: Policy
    ) -> Optional[Decision]:
        expected = {
            "ctr_depth": enrollment.ctr_depth,
            "device_id": enrollment.device_id,
            "diagnostic_measurement": enrollment.diagnostic_measurement,
            "expected_output_hash": enrollment.expected_output_hash,
            "input_hash": enrollment.input_hash,
            "policy_digest": enrollment.policy_digest,
            "purchase_evidence_digest": enrollment.purchase_evidence_digest,
            "workload_id": enrollment.workload_id,
        }
        actual = {
            "ctr_depth": challenge.ctr_depth,
            "device_id": challenge.device_id,
            "diagnostic_measurement": challenge.diagnostic_measurement,
            "expected_output_hash": challenge.expected_output_hash,
            "input_hash": challenge.input_hash,
            "policy_digest": challenge.policy_digest,
            "purchase_evidence_digest": challenge.purchase_evidence_digest,
            "workload_id": challenge.workload_id,
        }
        if not hmac.compare_digest(
            _canonical_json(actual), _canonical_json(expected)
        ):
            return Decision(
                Verdict.FAIL,
                "enrollment-binding",
                "remeasurement is not bound to the purchase-time device, "
                "policy, diagnostic, capture depth, and evidence",
            )
        if policy.digest != enrollment.policy_digest:
            return Decision(
                Verdict.FAIL,
                "policy-swap",
                "remeasurement supplied a policy different from purchase time",
            )
        return None

    def _is_known_enrollment(self, enrollment: object) -> bool:
        if _enrollment_shape_error(enrollment) is not None:
            return False
        assert isinstance(enrollment, Enrollment)
        stored = self._enrollments.get(enrollment.purchase_evidence_digest)
        if stored is None:
            return False
        return hmac.compare_digest(
            _canonical_json(stored.wire()),
            _canonical_json(enrollment.wire()),
        )

    @staticmethod
    def _verify_segments(
        report: Report,
    ) -> tuple[Optional[Decision], tuple[TraceRecord, ...]]:
        expected_previous = SecurityMonitor._genesis_digest(report.challenge)
        expected_sequence = 0
        records: list[TraceRecord] = []

        for expected_index, segment in enumerate(report.segments):
            if segment.index != expected_index:
                return (
                    Decision(
                        Verdict.INCONCLUSIVE,
                        "segment-gap",
                        "segment indices are missing, duplicated, or reordered",
                    ),
                    (),
                )
            if segment.previous_digest != expected_previous:
                return (
                    Decision(
                        Verdict.INCONCLUSIVE,
                        "segment-chain",
                        "segment predecessor does not establish a complete chain",
                    ),
                    (),
                )
            if not segment.records:
                return (
                    Decision(
                        Verdict.INCONCLUSIVE,
                        "empty-segment",
                        "an SM drain segment must contain at least one record",
                    ),
                    (),
                )
            if len(segment.records) > report.ctr_depth:
                return (
                    Decision(
                        Verdict.INCONCLUSIVE,
                        "oversized-segment",
                        "segment exceeds the physical CTR depth",
                    ),
                    (),
                )
            if segment.first_sequence != expected_sequence:
                return (
                    Decision(
                        Verdict.INCONCLUSIVE,
                        "segment-sequence",
                        "segment does not begin at the next record sequence",
                    ),
                    (),
                )
            for record in segment.records:
                if record.sequence != expected_sequence:
                    return (
                        Decision(
                            Verdict.INCONCLUSIVE,
                            "record-order",
                            "records are missing, duplicated, or reordered",
                        ),
                        (),
                    )
                expected_sequence += 1

            body = {
                "challenge_digest": report.challenge.digest,
                "first_sequence": segment.first_sequence,
                "index": segment.index,
                "previous_digest": segment.previous_digest,
                "records": [record.wire() for record in segment.records],
            }
            expected_digest = _sha256_hex(SEGMENT_DOMAIN, body)
            if not hmac.compare_digest(expected_digest, segment.digest):
                return (
                    Decision(
                        Verdict.INCONCLUSIVE,
                        "segment-digest",
                        "segment digest does not match its contents",
                    ),
                    (),
                )

            records.extend(segment.records)
            expected_previous = segment.digest

        if not hmac.compare_digest(
            expected_previous, report.final_chain_digest
        ):
            return (
                Decision(
                    Verdict.INCONCLUSIVE,
                    "final-chain",
                    "the ordered segment chain is incomplete or inconsistent",
                ),
                (),
            )
        return None, tuple(records)


def execute_diagnostic(
    monitor: SecurityMonitor,
    challenge: Challenge,
    enclave_measurement: str,
    segments: Iterable[Iterable[Edge]],
    *,
    workload_id: str,
    input_hash: str,
    output_hash: Optional[str],
    completed: bool = True,
) -> Report:
    """Convenience harness; each inner iterable is followed by an SM drain."""

    token = monitor.begin(
        challenge,
        enclave_measurement,
        workload_id=workload_id,
        input_hash=input_hash,
    )
    for edges in segments:
        for edge in edges:
            monitor.observe(token, edge)
        monitor.drain(token)
    return monitor.end(
        token, completed=completed, output_hash=output_hash
    )


__all__ = [
    "BindingError",
    "Challenge",
    "Claim",
    "Decision",
    "Edge",
    "EdgeKind",
    "Enrollment",
    "MeasurementPhase",
    "Policy",
    "Report",
    "SecurityMonitor",
    "Segment",
    "TraceRecord",
    "TransactionError",
    "Verifier",
    "Verdict",
    "execute_diagnostic",
]
