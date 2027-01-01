"""Canonical evidence contract — pydantic v2.

`EvidenceBundle` is the single interoperability contract between this
collector and any downstream assurance platform ingestion endpoint. The
schema is versioned (`schema_version`) so consumers can reject or migrate
unknown shapes, and every bundle is self-describing (`is_mock`) so test
telemetry can never masquerade as real evidence downstream.
"""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import Enum

from pydantic import BaseModel, Field


class CheckStatus(str, Enum):
    ACHIEVED = "ACHIEVED"
    PARTIAL = "PARTIAL"
    NOT_ACHIEVED = "NOT_ACHIEVED"
    UNVERIFIED_VIA_API = "UNVERIFIED_VIA_API"
    ERROR = "ERROR"


class CoreProfileTarget(str, Enum):
    ACHIEVED = "ACHIEVED"
    PARTIALLY_ACHIEVED = "PARTIALLY_ACHIEVED"


class CheckResult(BaseModel):
    check_id: str
    provider: str
    status: CheckStatus
    caf_outcomes: list[str] = Field(default_factory=list)
    iso27001: list[str] = Field(default_factory=list)
    nhs_dspt: list[str] = Field(default_factory=list)
    collected_at: str  # canonical UTC ISO: YYYY-MM-DDTHH:MM:SS.ffffffZ
    raw_telemetry: dict = Field(default_factory=dict)


class CloudAlert(BaseModel):
    source_provider: str  # AZURE_DEFENDER | AWS_GUARDDUTY | GCP_SCC
    external_alert_id: str | None = None
    title: str
    severity: str  # HIGH | CRITICAL
    detected_at: str  # canonical UTC ISO
    personal_data_exposed: bool = False
    raw: dict = Field(default_factory=dict)


class EvidenceBundle(BaseModel):
    schema_version: str = "1.0"
    collector_version: str
    is_mock: bool
    collected_at_canonical: str  # canonical UTC ISO of the bundle build
    providers_run: list[str] = Field(default_factory=list)
    checks: list[CheckResult] = Field(default_factory=list)
    alerts: list[CloudAlert] = Field(default_factory=list)
    bundle_sha256: str = ""


def canonical_utc(dt: datetime | None = None) -> str:
    """Canonical UTC ISO-8601: YYYY-MM-DDTHH:MM:SS.ffffffZ — one unambiguous
    representation so hashes are byte-stable across producers."""
    dt = dt or datetime.now(UTC)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def compute_canonical_hash(
    tenant_id: str,
    check_id: str,
    raw_telemetry: dict,
    prev_hash: str,
    collected_at_canonical: str,
) -> str:
    """SHA-256 of the canonical concatenation — the tamper-evidence primitive.

    Canonical form: pipe-joined fields where raw_telemetry is serialised with
    json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False) —
    key-order invariant, whitespace-free, unicode-preserving. Any mutation of
    covered material after the fact breaks every downstream link.
    """
    canonical_telemetry = json.dumps(
        raw_telemetry, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    material = f"{tenant_id}|{check_id}|{canonical_telemetry}|{prev_hash}|{collected_at_canonical}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def seal_bundle(bundle: EvidenceBundle) -> EvidenceBundle:
    """Compute and attach the bundle digest — covers schema version, mock flag,
    canonical timestamp and the full check/alert payload, so any post-hoc edit
    invalidates the digest."""
    payload = json.dumps(
        {
            "schema_version": bundle.schema_version,
            "collector_version": bundle.collector_version,
            "is_mock": bundle.is_mock,
            "collected_at_canonical": bundle.collected_at_canonical,
            "providers_run": bundle.providers_run,
            "checks": [c.model_dump(mode="json") for c in bundle.checks],
            "alerts": [a.model_dump(mode="json") for a in bundle.alerts],
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    bundle.bundle_sha256 = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return bundle
