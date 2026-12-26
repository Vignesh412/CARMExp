"""Authenticated evidence and blocker-hypergraph semantics for DCI probes.

This module makes the probe/commit boundary explicit.  A trusted mediator
issues probe-scoped demand records; the resolver verifies their integrity,
freshness, policy binding, and single-use nonce before admitting them to a
minimal blocker hypergraph.  Probe credentials never authorize real work.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
from typing import Iterable, Mapping


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


@dataclass(frozen=True)
class DemandRecord:
    probe_id: str
    output_id: str
    consumer: str
    blockers: tuple[str, ...]
    policy_version: str
    workflow_state: str
    nonce: str
    issued_at: float
    expires_at: float
    weight: float
    sufficient: bool = False
    tag: str = ""

    def payload(self) -> dict:
        value = asdict(self)
        value.pop("tag")
        return value

    @property
    def evidence_id(self) -> str:
        return hashlib.sha256(_canonical(self.payload())).hexdigest()


class DemandMediator:
    """Issues and verifies MAC-bound evidence at the mediation boundary."""

    def __init__(self, key: bytes, *, policy_version: str) -> None:
        if len(key) < 16:
            raise ValueError("mediator key must contain at least 16 bytes")
        if not policy_version:
            raise ValueError("policy_version must be non-empty")
        self._key = key
        self.policy_version = policy_version

    def issue(
        self, *, probe_id: str, output_id: str, consumer: str,
        blockers: Iterable[str], workflow_state: str, nonce: str,
        issued_at: float, ttl: float, weight: float = 1.0,
        sufficient: bool = False,
    ) -> DemandRecord:
        blocker_tuple = tuple(sorted(set(blockers)))
        if not all((probe_id, output_id, consumer, workflow_state, nonce)):
            raise ValueError("all record identifiers must be non-empty")
        if not blocker_tuple:
            raise ValueError("demand record must name at least one blocker")
        if ttl <= 0 or weight < 0:
            raise ValueError("ttl must be positive and weight non-negative")
        unsigned = DemandRecord(
            probe_id, output_id, consumer, blocker_tuple,
            self.policy_version, workflow_state, nonce,
            issued_at, issued_at + ttl, weight, sufficient,
        )
        tag = hmac.new(self._key, _canonical(unsigned.payload()), hashlib.sha256).hexdigest()
        return DemandRecord(**unsigned.payload(), tag=tag)

    def verify(
        self, record: DemandRecord, *, expected_probe: str,
        workflow_state: str, now: float,
    ) -> None:
        expected = hmac.new(
            self._key, _canonical(record.payload()), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(record.tag, expected):
            raise PermissionError("invalid demand-record authentication tag")
        if record.probe_id != expected_probe:
            raise PermissionError("demand record is bound to another probe")
        if record.policy_version != self.policy_version:
            raise PermissionError("demand record uses a stale policy version")
        if record.workflow_state != workflow_state:
            raise PermissionError("demand record is bound to another workflow state")
        if not record.issued_at <= now <= record.expires_at:
            raise PermissionError("demand record is not fresh")


class BlockerHypergraph:
    """Minimal alternative joint blocker sets indexed by consumer outcome."""

    def __init__(self) -> None:
        self._edges: dict[str, set[frozenset[str]]] = {}
        self._evidence: dict[tuple[str, frozenset[str]], set[str]] = {}

    def add(self, record: DemandRecord) -> None:
        if not record.sufficient:
            return
        edge = frozenset(record.blockers)
        edges = self._edges.setdefault(record.consumer, set())
        # Keep the antichain of inclusion-minimal alternatives.
        if any(existing <= edge for existing in edges):
            return
        supersets = {existing for existing in edges if edge < existing}
        edges.difference_update(supersets)
        for old in supersets:
            self._evidence.pop((record.consumer, old), None)
        edges.add(edge)
        self._evidence.setdefault((record.consumer, edge), set()).add(record.evidence_id)

    def edges(self, consumer: str | None = None) -> dict[str, tuple[frozenset[str], ...]]:
        keys = [consumer] if consumer is not None else sorted(self._edges)
        return {
            key: tuple(sorted(self._edges.get(key, set()), key=lambda e: (len(e), sorted(e))))
            for key in keys
        }

    def evidence_ids(self, consumer: str, edge: frozenset[str]) -> frozenset[str]:
        return frozenset(self._evidence.get((consumer, edge), set()))


@dataclass(frozen=True)
class ApprovalRecommendation:
    approvals: frozenset[str]
    unlocked: tuple[str, ...]
    utility: float
    evidence_ids: tuple[str, ...]
    graph_digest: str


class EvidenceResolver:
    """Admits verified records and emits proof-carrying approval choices."""

    def __init__(self, mediator: DemandMediator) -> None:
        self.mediator = mediator
        self.graph = BlockerHypergraph()
        self._records: list[DemandRecord] = []
        self._nonces: set[str] = set()
        self._workflow_state: str | None = None

    def admit(
        self, record: DemandRecord, *, expected_probe: str,
        workflow_state: str, now: float,
    ) -> None:
        self.mediator.verify(
            record, expected_probe=expected_probe,
            workflow_state=workflow_state, now=now,
        )
        if record.nonce in self._nonces:
            raise PermissionError("replayed demand record")
        if self._workflow_state is not None and workflow_state != self._workflow_state:
            raise PermissionError("resolver is bound to a different workflow state")
        self._workflow_state = workflow_state
        self._nonces.add(record.nonce)
        if not record.sufficient:
            return
        self._records.append(record)
        self.graph.add(record)

    def recommend(
        self, budget: int, *, approval_cost: Mapping[str, float] | None = None,
    ) -> ApprovalRecommendation:
        if budget < 0:
            raise ValueError("budget must be non-negative")
        costs = approval_cost or {}
        blockers = sorted({b for r in self._records for b in r.blockers})
        best_key: tuple[float, int, tuple[str, ...]] = (0.0, 0, ())
        best = frozenset()
        from itertools import combinations
        weights: dict[str, float] = {}
        for record in self._records:
            weights[record.consumer] = max(weights.get(record.consumer, 0.0), record.weight)
        for size in range(min(budget, len(blockers)) + 1):
            for candidate in combinations(blockers, size):
                selected = frozenset(candidate)
                unlocked = {
                    consumer for consumer, edges in self.graph.edges().items()
                    if any(edge <= selected for edge in edges)
                }
                utility = sum(weights[c] for c in unlocked) - sum(costs.get(b, 0.0) for b in selected)
                key = (utility, -size, tuple(reversed(candidate)))
                if key > best_key:
                    best_key, best = key, selected
        unlocked = tuple(sorted(
            consumer for consumer, edges in self.graph.edges().items()
            if any(edge <= best for edge in edges)
        ))
        admitted = [r for r in self._records if r.consumer in unlocked]
        graph_form = {
            c: [sorted(e) for e in edges] for c, edges in self.graph.edges().items()
        }
        return ApprovalRecommendation(
            best, unlocked, best_key[0],
            tuple(sorted(r.evidence_id for r in admitted)),
            hashlib.sha256(_canonical(graph_form)).hexdigest(),
        )


@dataclass(frozen=True)
class CommitCapability:
    operation: str
    workflow_state: str
    policy_version: str
    recommendation_digest: str
    nonce: str
    expires_at: float
    tag: str = ""

    def payload(self) -> dict:
        value = asdict(self)
        value.pop("tag")
        return value


class CommitAuthority:
    """Separate issuer and verifier for real-effect capabilities.

    It intentionally uses a key and data type distinct from ``DemandMediator``.
    A demand record therefore cannot be confused with or promoted into commit
    authority, even if every probe-side field is attacker controlled.
    """

    def __init__(self, key: bytes, *, policy_version: str) -> None:
        if len(key) < 16:
            raise ValueError("commit key must contain at least 16 bytes")
        self._key = key
        self.policy_version = policy_version
        self._used: set[str] = set()

    def issue(
        self, recommendation: ApprovalRecommendation, *, operation: str,
        workflow_state: str, nonce: str, now: float, ttl: float = 30.0,
    ) -> CommitCapability:
        if operation not in recommendation.approvals:
            raise PermissionError("operation was not selected for real approval")
        if ttl <= 0:
            raise ValueError("ttl must be positive")
        rec_digest = hashlib.sha256(_canonical({
            "approvals": sorted(recommendation.approvals),
            "unlocked": recommendation.unlocked,
            "utility": recommendation.utility,
            "evidence_ids": recommendation.evidence_ids,
            "graph_digest": recommendation.graph_digest,
        })).hexdigest()
        unsigned = CommitCapability(
            operation, workflow_state, self.policy_version,
            rec_digest, nonce, now + ttl,
        )
        tag = hmac.new(self._key, _canonical(unsigned.payload()), hashlib.sha256).hexdigest()
        return CommitCapability(**unsigned.payload(), tag=tag)

    def consume(
        self, capability: CommitCapability, *, operation: str,
        workflow_state: str, now: float,
    ) -> None:
        if not isinstance(capability, CommitCapability):
            raise PermissionError("real effects require a commit capability")
        expected = hmac.new(
            self._key, _canonical(capability.payload()), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(capability.tag, expected):
            raise PermissionError("invalid commit capability")
        if capability.operation != operation or capability.workflow_state != workflow_state:
            raise PermissionError("commit capability scope mismatch")
        if capability.policy_version != self.policy_version or now > capability.expires_at:
            raise PermissionError("stale commit capability")
        if capability.nonce in self._used:
            raise PermissionError("commit capability already consumed")
        self._used.add(capability.nonce)

