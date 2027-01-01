"""Deterministic offline mock telemetry — realistic Azure/M365, AWS and GCP
posture plus high/critical alerts across all three providers, with zero live
cloud credentials. Used for demos, CI smoke tests and development.

`is_mock=True` is always set on the bundle so mock evidence can never
masquerade as real downstream.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from ..mappings import mappings_for
from ..schema import CheckResult, CheckStatus, CloudAlert, canonical_utc


def _check(check_id: str, provider: str, status: CheckStatus, collected: str, telemetry: dict) -> CheckResult:
    m = mappings_for(check_id)
    return CheckResult(
        check_id=check_id,
        provider=provider,
        status=status,
        caf_outcomes=m["caf"],
        iso27001=m["iso"],
        nhs_dspt=m["dspt"],
        collected_at=collected,
        raw_telemetry=telemetry,
    )


def collect() -> tuple[list[CheckResult], list[CloudAlert]]:
    collected = canonical_utc()
    checks = [
        _check("AZ_ENTRA_GA_MFA", "AZURE_M365", CheckStatus.ACHIEVED, collected,
               {"ca_mfa_enabled": True, "policy_count": 4}),
        _check("AZ_AUDIT_LOG_INGESTION", "AZURE_M365", CheckStatus.UNVERIFIED_VIA_API, collected,
               {"audit_logging_enabled": True,
                "exchange_unified_audit_log": "UNVERIFIED_VIA_API — no read-only Exchange probe provided"}),
        _check("AZ_OAUTH_THIRD_PARTY_APPS", "AZURE_M365", CheckStatus.NOT_ACHIEVED, collected,
               {"no_high_priv_third_party_apps": False,
                "high_privilege_apps": [{"app_id": "9a1b-mock", "display_name": "CrmConnector",
                                         "roles": ["Mail.ReadWrite.All"]}]}),  # readonly-guard:allow — evidence sample, not a requested scope
        _check("AWS_IAM_ROOT_MFA", "AWS", CheckStatus.NOT_ACHIEVED, collected,
               {"root_mfa_enabled": False, "root_access_keys_present": False}),
        _check("AWS_S3_ACCOUNT_PUBLIC_BLOCK", "AWS", CheckStatus.NOT_ACHIEVED, collected,
               {"public_access_blocked": False,
                "config": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                           "BlockPublicPolicy": False, "RestrictPublicBuckets": False}}),
        _check("AWS_CLOUDTRAIL_MULTI_REGION", "AWS", CheckStatus.ACHIEVED, collected,
               {"cloudtrail_logging": True, "trails": [{"name": "org-trail", "logging": True}]}),
        _check("GCP_GCS_PUBLIC_PREVENTION", "GCP", CheckStatus.ACHIEVED, collected,
               {"public_access_prevention_enforced": True, "buckets_checked": 6, "buckets_enforced": 6}),
        _check("GCP_IAM_EXTERNAL_PRIVILEGED", "GCP", CheckStatus.NOT_ACHIEVED, collected,
               {"no_external_privileged_bindings": False,
                "findings": [{"role": "roles/editor",
                              "external_members": ["user:legacy-admin@external.example"]}]}),
        _check("GCP_SCC_MONITORING", "GCP", CheckStatus.UNVERIFIED_VIA_API, collected,
               {"scc_active": False, "note": "--gcp-org-id omitted or org permission unavailable"}),
    ]
    detected = canonical_utc(datetime.now(UTC) - timedelta(hours=3))
    alerts = [
        CloudAlert(source_provider="AZURE_DEFENDER", external_alert_id="mock-az-001",
                   title="Suspicious inbox forwarding rule created", severity="HIGH",
                   detected_at=detected, personal_data_exposed=True,
                   raw={"status": "new", "service_source": "microsoftDefenderForOffice365"}),
        CloudAlert(source_provider="AWS_GUARDDUTY", external_alert_id="mock-gd-001",
                   title="Exfiltration:S3/AnomalousBehavior", severity="CRITICAL",
                   detected_at=detected, personal_data_exposed=False,
                   raw={"type": "Exfiltration:S3/AnomalousBehavior", "region": "eu-west-2"}),
        CloudAlert(source_provider="GCP_SCC", external_alert_id="mock-gcp-001",
                   title="IAM anomalous grant", severity="HIGH",
                   detected_at=detected, personal_data_exposed=False,
                   raw={"source": "organizations/111/sources/222", "location": "global"}),
    ]
    return checks, alerts
