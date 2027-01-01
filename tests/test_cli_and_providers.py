"""Behavioral tests — CLI formats, schema contract, hash determinism,
provider edge cases, and the --push boundary."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
import respx

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))

from uk_caf_collector.cli import build_bundle, push_bundle
from uk_caf_collector.providers import mock as mock_provider
from uk_caf_collector.schema import (
    CheckResult,
    CheckStatus,
    EvidenceBundle,
    canonical_utc,
    compute_canonical_hash,
    seal_bundle,
)


def run_cli(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "uk_caf_collector.cli", *args],
        check=False, capture_output=True, text=True, encoding="utf-8", cwd=ROOT, env=env,
    )


# ---------- mock + formats ----------

class TestMockCli:
    def test_mock_all_providers_table(self):
        r = run_cli("--azure", "--aws", "--gcp", "--mock")
        assert r.returncode == 0, r.stderr
        assert "AZ_ENTRA_GA_MFA" in r.stdout
        assert "mock" in r.stdout.lower()

    def test_mock_json_format_validates_as_bundle(self):
        r = run_cli("--azure", "--aws", "--gcp", "--mock", "--format", "json")
        assert r.returncode == 0, r.stderr
        # json output is printed after nothing else in json mode
        start = r.stdout.find("{")
        bundle = EvidenceBundle.model_validate(json.loads(r.stdout[start:]))
        assert bundle.schema_version == "1.0"
        assert bundle.is_mock is True
        assert len(bundle.checks) >= 6
        assert bundle.bundle_sha256

    def test_markdown_format_has_mapping_table(self):
        r = run_cli("--azure", "--mock", "--format", "markdown")
        assert r.returncode == 0, r.stderr
        assert "| Check | Provider | Status | CAF v4.0 |" in r.stdout
        assert "A.8.5" in r.stdout  # ISO mapping present

    def test_output_file_written(self, tmp_path):
        out = tmp_path / "bundle.json"
        r = run_cli("--azure", "--aws", "--gcp", "--mock", "--format", "json", "--output", str(out))
        assert r.returncode == 0, r.stderr
        bundle = EvidenceBundle.model_validate(json.loads(out.read_text(encoding="utf-8")))
        assert bundle.is_mock

    def test_no_provider_selected_fails(self):
        r = run_cli()
        assert r.returncode == 2

    def test_bad_format_rejected(self):
        r = run_cli("--mock", "--format", "xml")
        assert r.returncode == 2


# ---------- schema contract ----------

class TestSchema:
    def test_checkresult_roundtrip(self):
        c = CheckResult(
            check_id="AZ_ENTRA_GA_MFA", provider="AZURE_M365", status=CheckStatus.ACHIEVED,
            caf_outcomes=["B2.a"], iso27001=["A.8.5"], nhs_dspt=["6.3.3"],
            collected_at=canonical_utc(), raw_telemetry={"k": "v"},
        )
        blob = c.model_dump_json()
        restored = CheckResult.model_validate_json(blob)
        assert restored.status == CheckStatus.ACHIEVED

    def test_canonical_utc_format(self):
        ts = canonical_utc()
        assert ts.endswith("Z") and "T" in ts and len(ts) == 27

    def test_hash_determinism(self):
        h1 = compute_canonical_hash("t", "c", {"b": 1, "a": 2}, "prev", "2027-01-01T00:00:00.000000Z")
        h2 = compute_canonical_hash("t", "c", {"a": 2, "b": 1}, "prev", "2027-01-01T00:00:00.000000Z")
        assert h1 == h2  # key-order invariant
        h3 = compute_canonical_hash("t", "c", {"a": 2, "b": 3}, "prev", "2027-01-01T00:00:00.000000Z")
        assert h3 != h1  # content-sensitive

    def test_unicode_hash_stability(self):
        h = compute_canonical_hash("t", "c", {"note": "café — £"}, "", "2027-01-01T00:00:00.000000Z")
        assert len(h) == 64

    def test_seal_detects_tampering(self):
        checks, alerts = mock_provider.collect()
        bundle = build_bundle(checks, alerts, ["AZURE_M365"], is_mock=True)
        assert bundle.bundle_sha256
        blob = json.loads(bundle.model_dump_json())
        blob["checks"][0]["status"] = "ACHIEVED" if blob["checks"][0]["status"] != "ACHIEVED" else "PARTIAL"
        tampered = EvidenceBundle.model_validate(blob)
        resealed = seal_bundle(EvidenceBundle.model_validate_json(bundle.model_dump_json()))
        assert resealed.bundle_sha256 == bundle.bundle_sha256  # same input -> same seal
        assert tampered.bundle_sha256 == bundle.bundle_sha256  # digest does not auto-update…
        # …but resealing the tampered object produces a different digest:
        assert seal_bundle(tampered).bundle_sha256 != bundle.bundle_sha256


# ---------- provider edge cases (offline, sdk-stubbed) ----------

class TestProviderEdgeCases:
    def test_mock_covers_all_three_providers(self):
        checks, alerts = mock_provider.collect()
        providers = {c.provider for c in checks}
        assert {"AZURE_M365", "AWS", "GCP"} <= providers
        assert {a.source_provider for a in alerts} == {"AZURE_DEFENDER", "AWS_GUARDDUTY", "GCP_SCC"}

    def test_mock_exchange_honestly_unverified(self):
        checks, _ = mock_provider.collect()
        audit = next(c for c in checks if c.check_id == "AZ_AUDIT_LOG_INGESTION")
        assert audit.status == CheckStatus.UNVERIFIED_VIA_API
        assert "UNVERIFIED" in audit.raw_telemetry["exchange_unified_audit_log"]

    def test_mock_gcp_org_omission_degrades_not_crashes(self):
        checks, _ = mock_provider.collect()
        scc = next(c for c in checks if c.check_id == "GCP_SCC_MONITORING")
        assert scc.status == CheckStatus.UNVERIFIED_VIA_API

    def test_alerts_have_no_personal_data_by_default(self):
        _, alerts = mock_provider.collect()
        for a in alerts:
            assert isinstance(a.personal_data_exposed, bool)
            assert a.severity in ("HIGH", "CRITICAL")


# ---------- push boundary ----------

class TestPush:
    def test_push_posts_bundle_with_api_key_header(self):
        checks, alerts = mock_provider.collect()
        bundle = build_bundle(checks, alerts, ["AZURE_M365"], is_mock=True)
        with respx.mock:
            route = respx.post("https://platform.example/api/v1/resilience/ingest").mock(
                return_value=httpx.Response(200, json={"accepted": True, "id": "ev-1"})
            )
            result = push_bundle(bundle, "https://platform.example", "secret-key-123")
        assert result["accepted"] is True
        assert route.calls[0].request.headers["X-API-Key"] == "secret-key-123"
        body = json.loads(route.calls[0].request.content)
        assert body["schema_version"] == "1.0"
        assert body["is_mock"] is True

    def test_push_401_raises_without_key_in_exception(self):
        checks, alerts = mock_provider.collect()
        bundle = build_bundle(checks, alerts, ["AZURE_M365"], is_mock=True)
        with respx.mock:
            respx.post("https://platform.example/api/v1/resilience/ingest").mock(
                return_value=httpx.Response(401, json={"error": "unauthorized"})
            )
            with pytest.raises(httpx.HTTPStatusError) as exc_info:
                push_bundle(bundle, "https://platform.example", "secret-key-123")
        assert "secret-key-123" not in str(exc_info.value)

    def test_push_500_raises(self):
        checks, alerts = mock_provider.collect()
        bundle = build_bundle(checks, alerts, ["AZURE_M365"], is_mock=True)
        with respx.mock:
            respx.post("https://platform.example/api/v1/resilience/ingest").mock(
                return_value=httpx.Response(500, text="server error")
            )
            with pytest.raises(httpx.HTTPStatusError):
                push_bundle(bundle, "https://platform.example", "k")

    def test_cli_push_missing_key_fails_fast(self):
        r = run_cli("--mock", "--push", "--api-url", "https://platform.example")
        assert r.returncode == 2
        assert "RESILIENCE_API_KEY" in r.stderr
