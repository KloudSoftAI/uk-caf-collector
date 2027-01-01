"""Unit tests for the REAL provider modules — azure.py, aws.py, gcp.py —
with their cloud SDKs replaced by in-memory fakes injected into sys.modules.

No network, no credentials: these tests exercise the actual provider code
paths (status logic, degradation behaviour, alert conversion), unlike the
mock.py telemetry tests which only cover demonstration data.
"""
from __future__ import annotations

import asyncio
import enum
import sys
import types
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))

from uk_caf_collector.schema import CheckStatus


def run(coro):
    return asyncio.run(coro)


class AsyncGet:
    """Mimics a Graph request builder: `.get()` is awaitable."""

    def __init__(self, result=None, exc=None):
        self._result = result
        self._exc = exc

    async def get(self):
        if self._exc:
            raise self._exc
        return self._result


# ----------------------------------------------------------------------
# azure.py — fake azure.identity.aio + msgraph modules
# ----------------------------------------------------------------------

def install_fake_azure(monkeypatch, *, ca_policies, directory_audits, service_principals,
                       security_alerts):
    class FakeCredential:
        def __init__(self, *a, **kw):
            pass

        async def close(self):
            pass

    class FakeGraphServiceClient:
        def __init__(self, *a, **kw):
            pass

    def graph_factory(*a, **kw):
        return SimpleNamespace(
            policies=SimpleNamespace(conditional_access_policies=ca_policies),
            audit_logs=SimpleNamespace(directory_audits=directory_audits),
            service_principals=service_principals,
            security=SimpleNamespace(alerts_v2=security_alerts),
        )

    aio_mod = types.ModuleType("azure.identity.aio")
    aio_mod.DefaultAzureCredential = FakeCredential
    identity_mod = types.ModuleType("azure.identity")
    identity_mod.aio = aio_mod
    azure_mod = types.ModuleType("azure")
    azure_mod.identity = identity_mod
    msgraph_mod = types.ModuleType("msgraph")
    msgraph_mod.GraphServiceClient = graph_factory

    for name, mod in {
        "azure": azure_mod,
        "azure.identity": identity_mod,
        "azure.identity.aio": aio_mod,
        "msgraph": msgraph_mod,
    }.items():
        monkeypatch.setitem(sys.modules, name, mod)


class TestAzureProvider:
    def _collect(self, monkeypatch, **graph_kwargs):
        install_fake_azure(monkeypatch, **graph_kwargs)
        from uk_caf_collector.providers import azure
        return run(azure.collect())

    def test_ca_mfa_enabled_achieved(self, monkeypatch):
        policy = SimpleNamespace(state="enabled",
                                 grant_controls=SimpleNamespace(built_in_controls=["mfa"]))
        checks, _ = self._collect(
            monkeypatch,
            ca_policies=AsyncGet(SimpleNamespace(value=[policy])),
            directory_audits=AsyncGet(SimpleNamespace(value=[])),
            service_principals=AsyncGet(SimpleNamespace(value=[])),
            security_alerts=AsyncGet(SimpleNamespace(value=[])),
        )
        mfa = next(c for c in checks if c.check_id == "AZ_ENTRA_GA_MFA")
        assert mfa.status == CheckStatus.ACHIEVED
        assert mfa.raw_telemetry["ca_mfa_enabled"] is True

    def test_no_ca_policy_not_achieved(self, monkeypatch):
        checks, _ = self._collect(
            monkeypatch,
            ca_policies=AsyncGet(SimpleNamespace(value=[])),
            directory_audits=AsyncGet(SimpleNamespace(value=[])),
            service_principals=AsyncGet(SimpleNamespace(value=[])),
            security_alerts=AsyncGet(SimpleNamespace(value=[])),
        )
        mfa = next(c for c in checks if c.check_id == "AZ_ENTRA_GA_MFA")
        assert mfa.status == CheckStatus.NOT_ACHIEVED

    def test_exchange_audit_honestly_unverified(self, monkeypatch):
        """The spec edge case: Exchange UnifiedAuditLogIngestionEnabled is not
        readable via Graph — must be transparently UNVERIFIED, never faked."""
        checks, _ = self._collect(
            monkeypatch,
            ca_policies=AsyncGet(SimpleNamespace(value=[])),
            directory_audits=AsyncGet(SimpleNamespace(value=[{"x": 1}])),
            service_principals=AsyncGet(SimpleNamespace(value=[])),
            security_alerts=AsyncGet(SimpleNamespace(value=[])),
        )
        audit = next(c for c in checks if c.check_id == "AZ_AUDIT_LOG_INGESTION")
        assert "UNVERIFIED" in audit.raw_telemetry["exchange_unified_audit_log"]

    def test_high_privilege_third_party_oauth_detected(self, monkeypatch):
        dangerous_role = SimpleNamespace(value="Mail.ReadWrite.All")
        sp = SimpleNamespace(publisher_name="Evil Corp", app_id="app-1",
                             display_name="EvilApp", app_roles=[dangerous_role])
        msft = SimpleNamespace(publisher_name="Microsoft Services", app_id="msft-1",
                               display_name="MsftApp", app_roles=[dangerous_role])
        checks, _ = self._collect(
            monkeypatch,
            ca_policies=AsyncGet(SimpleNamespace(value=[])),
            directory_audits=AsyncGet(SimpleNamespace(value=[])),
            service_principals=AsyncGet(SimpleNamespace(value=[sp, msft])),
            security_alerts=AsyncGet(SimpleNamespace(value=[])),
        )
        oauth = next(c for c in checks if c.check_id == "AZ_OAUTH_THIRD_PARTY_APPS")
        assert oauth.status == CheckStatus.NOT_ACHIEVED
        apps = oauth.raw_telemetry["high_privilege_apps"]
        assert len(apps) == 1 and apps[0]["display_name"] == "EvilApp"  # Microsoft excluded

    def test_defender_high_alert_becomes_cloud_alert(self, monkeypatch):
        alert = SimpleNamespace(id="da-1", title="Ransomware activity", severity="high",
                                created_date_time=None, status="active",
                                service_source="microsoftDefenderForEndpoint")
        low = SimpleNamespace(id="da-2", title="Noise", severity="low",
                              created_date_time=None, status="active", service_source="x")
        _checks, alerts = self._collect(
            monkeypatch,
            ca_policies=AsyncGet(SimpleNamespace(value=[])),
            directory_audits=AsyncGet(SimpleNamespace(value=[])),
            service_principals=AsyncGet(SimpleNamespace(value=[])),
            security_alerts=AsyncGet(SimpleNamespace(value=[alert, low])),
        )
        assert len(alerts) == 1
        assert alerts[0].source_provider == "AZURE_DEFENDER"
        assert alerts[0].severity == "HIGH"
        assert alerts[0].title == "Ransomware activity"

    def test_graph_failure_degrades_to_error_not_crash(self, monkeypatch):
        checks, _ = self._collect(
            monkeypatch,
            ca_policies=AsyncGet(exc=RuntimeError("token expired")),
            directory_audits=AsyncGet(exc=RuntimeError("token expired")),
            service_principals=AsyncGet(exc=RuntimeError("token expired")),
            security_alerts=AsyncGet(exc=RuntimeError("token expired")),
        )
        assert len(checks) == 3  # all three checks still reported
        statuses = {c.check_id: c.status for c in checks}
        assert statuses["AZ_ENTRA_GA_MFA"] == CheckStatus.ERROR
        assert statuses["AZ_AUDIT_LOG_INGESTION"] == CheckStatus.UNVERIFIED_VIA_API


# ----------------------------------------------------------------------
# aws.py — fake boto3 module
# ----------------------------------------------------------------------

def install_fake_boto3(monkeypatch, clients: dict):
    boto3_mod = types.ModuleType("boto3")

    def client(service, region_name=None):
        return clients[service]

    boto3_mod.client = client
    monkeypatch.setitem(sys.modules, "boto3", boto3_mod)


class TestAwsProvider:
    def test_all_green_posture(self, monkeypatch):
        install_fake_boto3(monkeypatch, {
            "iam": SimpleNamespace(
                get_account_summary=lambda: {"SummaryMap": {"AccountMFAEnabled": 1,
                                                            "AccountAccessKeysPresent": 0}}),
            "sts": SimpleNamespace(get_caller_identity=lambda: {"Account": "123456789012"}),
            "s3control": SimpleNamespace(get_public_access_block=lambda AccountId: {
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True, "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True, "RestrictPublicBuckets": True}}),
            "cloudtrail": SimpleNamespace(
                describe_trails=lambda includeShadowTrails: {"trailList": [
                    {"Name": "org-trail", "TrailARN": "arn:aws:cloudtrail:org",
                     "IsMultiRegionTrail": True}]},
                get_trail_status=lambda Name: {"IsLogging": True}),
            "guardduty": SimpleNamespace(
                list_detectors=lambda: {"DetectorIds": []}),
        })
        from uk_caf_collector.providers import aws
        checks, alerts = run(aws.collect(regions=["eu-west-2"]))
        statuses = {c.check_id: c.status for c in checks}
        assert statuses["AWS_IAM_ROOT_MFA"] == CheckStatus.ACHIEVED
        assert statuses["AWS_S3_ACCOUNT_PUBLIC_BLOCK"] == CheckStatus.ACHIEVED
        assert statuses["AWS_CLOUDTRAIL_MULTI_REGION"] == CheckStatus.ACHIEVED
        assert alerts == []

    def test_root_without_mfa_not_achieved(self, monkeypatch):
        install_fake_boto3(monkeypatch, {
            "iam": SimpleNamespace(
                get_account_summary=lambda: {"SummaryMap": {"AccountMFAEnabled": 0,
                                                            "AccountAccessKeysPresent": 1}}),
            "sts": SimpleNamespace(get_caller_identity=lambda: {"Account": "1"}),
            "s3control": SimpleNamespace(get_public_access_block=lambda AccountId: {
                "PublicAccessBlockConfiguration": {"BlockPublicAcls": True}}),
            "cloudtrail": SimpleNamespace(
                describe_trails=lambda includeShadowTrails: {"trailList": []},
                get_trail_status=lambda Name: {}),
            "guardduty": SimpleNamespace(list_detectors=lambda: {"DetectorIds": []}),
        })
        from uk_caf_collector.providers import aws
        checks, _ = run(aws.collect(regions=["eu-west-2"]))
        statuses = {c.check_id: c.status for c in checks}
        assert statuses["AWS_IAM_ROOT_MFA"] == CheckStatus.NOT_ACHIEVED
        assert statuses["AWS_S3_ACCOUNT_PUBLIC_BLOCK"] == CheckStatus.NOT_ACHIEVED
        assert statuses["AWS_CLOUDTRAIL_MULTI_REGION"] == CheckStatus.NOT_ACHIEVED

    def test_guardduty_high_severity_finding(self, monkeypatch):
        install_fake_boto3(monkeypatch, {
            "iam": SimpleNamespace(get_account_summary=lambda: {"SummaryMap": {}}),
            "sts": SimpleNamespace(get_caller_identity=lambda: {"Account": "1"}),
            "s3control": SimpleNamespace(get_public_access_block=lambda AccountId: {
                "PublicAccessBlockConfiguration": {}}),
            "cloudtrail": SimpleNamespace(
                describe_trails=lambda includeShadowTrails: {"trailList": []},
                get_trail_status=lambda Name: {}),
            "guardduty": SimpleNamespace(
                list_detectors=lambda: {"DetectorIds": ["det-1"]},
                list_findings=lambda DetectorId, FindingCriteria: {"FindingIds": ["f-1"]},
                get_findings=lambda DetectorId, FindingIds: {"Findings": [
                    {"Id": "f-1", "Title": "CryptoCurrency:EC2/BitcoinTool.B!DNS",
                     "Severity": 8.5, "CreatedAt": "2027-01-01T10:00:00Z",
                     "Type": "CryptoCurrency:EC2/BitcoinTool.B!DNS"}]}),
        })
        from uk_caf_collector.providers import aws
        _, alerts = run(aws.collect(regions=["eu-west-2"]))
        assert len(alerts) == 1
        assert alerts[0].severity == "CRITICAL"  # >= 8.0 escalates
        assert alerts[0].source_provider == "AWS_GUARDDUTY"
        assert alerts[0].detected_at.startswith("2027-01-01T10:00:00")

    def test_iam_failure_is_error_not_crash(self, monkeypatch):
        def boom():
            raise RuntimeError("AccessDenied")

        install_fake_boto3(monkeypatch, {
            "iam": SimpleNamespace(get_account_summary=boom),
            "sts": SimpleNamespace(get_caller_identity=lambda: {"Account": "1"}),
            "s3control": SimpleNamespace(get_public_access_block=lambda AccountId: {
                "PublicAccessBlockConfiguration": {}}),
            "cloudtrail": SimpleNamespace(
                describe_trails=lambda includeShadowTrails: {"trailList": []},
                get_trail_status=lambda Name: {}),
            "guardduty": SimpleNamespace(list_detectors=lambda: {"DetectorIds": []}),
        })
        from uk_caf_collector.providers import aws
        checks, _ = run(aws.collect(regions=["eu-west-2"]))
        root = next(c for c in checks if c.check_id == "AWS_IAM_ROOT_MFA")
        assert root.status == CheckStatus.ERROR


# ----------------------------------------------------------------------
# gcp.py — fake google.cloud modules
# ----------------------------------------------------------------------

def install_fake_gcp(monkeypatch, *, buckets, iam_policy=None, iam_exc=None,
                     scc_findings=None, scc_exc=None):
    storage_mod = types.ModuleType("google.cloud.storage")

    class FakeStorageClient:
        def __init__(self, project=None):
            pass

        def list_buckets(self):
            return buckets

    storage_mod.Client = FakeStorageClient

    rm_mod = types.ModuleType("google.cloud.resourcemanager_v3")

    class FakeProjectsClient:
        def get_iam_policy(self, request):
            if iam_exc:
                raise iam_exc
            return iam_policy

    rm_mod.ProjectsClient = FakeProjectsClient

    # SCC v2 with enum-shaped API surface
    scc_mod = types.ModuleType("google.cloud.securitycenter_v2")

    class Finding:
        class State(enum.IntEnum):
            STATE_UNSPECIFIED = 0
            ACTIVE = 1
            MUTED = 2

        class Severity(enum.IntEnum):
            SEVERITY_UNSPECIFIED = 0
            CRITICAL = 1
            HIGH = 2
            MEDIUM = 3
            LOW = 4

    class FakeSCCClient:
        def list_findings(self, request):
            if scc_exc:
                raise scc_exc
            return scc_findings or []

    scc_mod.Finding = Finding
    scc_mod.SecurityCenterClient = FakeSCCClient

    cloud_mod = types.ModuleType("google.cloud")
    cloud_mod.storage = storage_mod
    cloud_mod.resourcemanager_v3 = rm_mod
    cloud_mod.securitycenter_v2 = scc_mod
    google_mod = types.ModuleType("google")
    google_mod.cloud = cloud_mod

    for name, mod in {
        "google": google_mod,
        "google.cloud": cloud_mod,
        "google.cloud.storage": storage_mod,
        "google.cloud.resourcemanager_v3": rm_mod,
        "google.cloud.securitycenter_v2": scc_mod,
    }.items():
        monkeypatch.setitem(sys.modules, name, mod)

    return Finding  # for building findings in tests


def make_bucket(enforced: bool):
    return SimpleNamespace(
        iam_configuration=SimpleNamespace(
            public_access_prevention="enforced" if enforced else "inherited"))


class TestGcpProvider:
    def test_buckets_all_enforced_achieved(self, monkeypatch):
        install_fake_gcp(monkeypatch,
                         buckets=[make_bucket(True), make_bucket(True)],
                         iam_policy=SimpleNamespace(bindings=[]))
        from uk_caf_collector.providers import gcp
        checks, _ = run(gcp.collect(project_id="p-1", org_id=None))
        gcs = next(c for c in checks if c.check_id == "GCP_GCS_PUBLIC_PREVENTION")
        assert gcs.status == CheckStatus.ACHIEVED

    def test_inherited_bucket_not_achieved(self, monkeypatch):
        install_fake_gcp(monkeypatch,
                         buckets=[make_bucket(True), make_bucket(False)],
                         iam_policy=SimpleNamespace(bindings=[]))
        from uk_caf_collector.providers import gcp
        checks, _ = run(gcp.collect(project_id="p-1", org_id=None))
        gcs = next(c for c in checks if c.check_id == "GCP_GCS_PUBLIC_PREVENTION")
        assert gcs.status == CheckStatus.NOT_ACHIEVED
        assert gcs.raw_telemetry["buckets_enforced"] == 1

    def test_external_owner_binding_detected(self, monkeypatch):
        binding = SimpleNamespace(role="roles/owner", members=["user:outsider@example.com"])
        install_fake_gcp(monkeypatch, buckets=[make_bucket(True)],
                         iam_policy=SimpleNamespace(bindings=[binding]))
        from uk_caf_collector.providers import gcp
        checks, _ = run(gcp.collect(project_id="p-1", org_id=None))
        iam = next(c for c in checks if c.check_id == "GCP_IAM_EXTERNAL_PRIVILEGED")
        assert iam.status == CheckStatus.NOT_ACHIEVED
        assert iam.raw_telemetry["findings"][0]["role"] == "roles/owner"

    def test_scc_org_id_omitted_unverified(self, monkeypatch):
        install_fake_gcp(monkeypatch, buckets=[make_bucket(True)],
                         iam_policy=SimpleNamespace(bindings=[]))
        from uk_caf_collector.providers import gcp
        checks, _ = run(gcp.collect(project_id="p-1", org_id=None))
        scc = next(c for c in checks if c.check_id == "GCP_SCC_MONITORING")
        assert scc.status == CheckStatus.UNVERIFIED_VIA_API
        assert scc.caf_outcomes == ["C1.d"]  # mapped, not blank
        assert scc.iso27001 == ["A.8.16"]
        assert scc.nhs_dspt == ["6.3.3"]

    def test_scc_403_graceful_fallback(self, monkeypatch):
        """The spec edge case: org permission 403 must degrade cleanly,
        never crash."""
        install_fake_gcp(monkeypatch, buckets=[make_bucket(True)],
                         iam_policy=SimpleNamespace(bindings=[]),
                         scc_exc=RuntimeError("403 Permission denied on organizations/123"))
        from uk_caf_collector.providers import gcp
        checks, _ = run(gcp.collect(project_id="p-1", org_id="123", location="eu"))
        scc = next(c for c in checks if c.check_id == "GCP_SCC_MONITORING")
        assert scc.status == CheckStatus.UNVERIFIED_VIA_API
        assert "403" in scc.raw_telemetry["note"]

    def test_scc_active_critical_finding_alerted(self, monkeypatch):
        Finding = install_fake_gcp(monkeypatch, buckets=[make_bucket(True)],
                                   iam_policy=SimpleNamespace(bindings=[]))
        finding = SimpleNamespace(
            name="organizations/123/sources/1/findings/abc",
            category="PUBLIC_BUCKET_ACL", severity=int(Finding.Severity.CRITICAL),
            event_time=None, parent_name="organizations/123/sources/1")
        # patch scc client to return this finding
        scc_mod = sys.modules["google.cloud.securitycenter_v2"]

        class ClientWithFindings:
            def list_findings(self, request):
                return [SimpleNamespace(finding=finding)]

        scc_mod.SecurityCenterClient = ClientWithFindings
        from uk_caf_collector.providers import gcp
        checks, alerts = run(gcp.collect(project_id="p-1", org_id="123", location="global"))
        scc = next(c for c in checks if c.check_id == "GCP_SCC_MONITORING")
        assert scc.status == CheckStatus.ACHIEVED
        assert len(alerts) == 1
        assert alerts[0].severity == "CRITICAL"
        assert alerts[0].source_provider == "GCP_SCC"


# ----------------------------------------------------------------------
# guard self-test — the waiver restriction itself is under test
# ----------------------------------------------------------------------

class TestGuardSelfTest:
    def test_waiver_in_mock_py_is_permitted(self, tmp_path):
        from test_readonly_guard import _violations_in_file
        f = tmp_path / "mock.py"
        f.write_text('roles = ["Mail.ReadWrite.All"]  # readonly-guard:allow — sample\n',
                     encoding="utf-8")
        assert _violations_in_file(f) == []

    def test_waiver_in_real_provider_fails(self, tmp_path):
        from test_readonly_guard import _violations_in_file
        for name in ("azure.py", "aws.py", "gcp.py"):
            f = tmp_path / name
            f.write_text(
                'x = client.delete_thing()  # readonly-guard:allow — trying to sneak\n',
                encoding="utf-8")
            problems = _violations_in_file(f)
            assert problems, f"waiver in {name} must NOT suppress violations"
            assert any("forbidden" in p for p in problems)

    def test_write_call_in_real_provider_fails_without_waiver(self, tmp_path):
        from test_readonly_guard import _violations_in_file
        f = tmp_path / "gcp.py"
        f.write_text("client.create_bucket(name)\n", encoding="utf-8")
        assert _violations_in_file(f)
