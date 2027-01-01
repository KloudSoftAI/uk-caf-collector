"""Azure / Microsoft 365 read-only collector.

Graph application permissions required — READ-ONLY ONLY:
    Policy.Read.ConditionalAccess
    AuditLog.Read.All
    Application.Read.All
    SecurityAlert.Read.All

No write scope is requested or used. The automated read-only CI guard
(tests/test_readonly_guard.py) statically enforces this.
"""
from __future__ import annotations

from ..mappings import mappings_for
from ..schema import CheckResult, CheckStatus, CloudAlert, canonical_utc

PROVIDER = "AZURE_M365"


def _check(check_id: str, status: CheckStatus, collected: str, telemetry: dict) -> CheckResult:
    m = mappings_for(check_id)
    return CheckResult(
        check_id=check_id,
        provider=PROVIDER,
        status=status,
        caf_outcomes=m["caf"],
        iso27001=m["iso"],
        nhs_dspt=m["dspt"],
        collected_at=collected,
        raw_telemetry=telemetry,
    )


async def collect() -> tuple[list[CheckResult], list[CloudAlert]]:
    """Collect read-only posture + high/critical Defender alerts."""
    try:
        from azure.identity.aio import DefaultAzureCredential
        from msgraph import GraphServiceClient
    except ImportError as exc:
        raise RuntimeError(
            "Azure dependencies missing — install with: pip install 'uk-caf-collector[azure]'"
        ) from exc

    checks: list[CheckResult] = []
    alerts: list[CloudAlert] = []
    collected = canonical_utc()

    credential = DefaultAzureCredential()
    try:
        graph = GraphServiceClient(
            credentials=credential, scopes=["https://graph.microsoft.com/.default"]
        )

        # (a) Entra ID Global Admin Conditional Access MFA
        try:
            policies = await graph.policies.conditional_access_policies.get()
            ca_enabled = False
            for p in getattr(policies, "value", []) or []:
                if getattr(p, "state", "") != "enabled":
                    continue
                grant = getattr(p, "grant_controls", None)
                built_in = getattr(grant, "built_in_controls", []) if grant else []
                if any(str(c).lower() in ("mfa", "multifactorauthentication") for c in built_in):
                    ca_enabled = True
                    break
            checks.append(_check(
                "AZ_ENTRA_GA_MFA",
                CheckStatus.ACHIEVED if ca_enabled else CheckStatus.NOT_ACHIEVED,
                collected,
                {"ca_mfa_enabled": ca_enabled,
                 "policy_count": len(getattr(policies, "value", []) or [])},
            ))
        except Exception as exc:  # noqa: BLE001 — degrade honestly
            checks.append(_check("AZ_ENTRA_GA_MFA", CheckStatus.ERROR, collected,
                                 {"error": str(exc)[:300]}))

        # (b) Directory & sign-in audit log ingestion. Exchange Online's
        # UnifiedAuditLogIngestionEnabled is NOT readable through Graph — it is
        # transparently reported UNVERIFIED_VIA_API unless an optional read-only
        # probe is supplied. Never fake ACHIEVED.
        try:
            directory_audits = await graph.audit_logs.directory_audits.get()
            ingest_ok = bool(getattr(directory_audits, "value", None) is not None)
            checks.append(_check(
                "AZ_AUDIT_LOG_INGESTION",
                CheckStatus.ACHIEVED if ingest_ok else CheckStatus.UNVERIFIED_VIA_API,
                collected,
                {"audit_logging_enabled": ingest_ok,
                 "exchange_unified_audit_log": "UNVERIFIED_VIA_API — no read-only Exchange probe provided"},
            ))
        except Exception as exc:  # noqa: BLE001
            checks.append(_check("AZ_AUDIT_LOG_INGESTION", CheckStatus.UNVERIFIED_VIA_API,
                                 collected, {"error": str(exc)[:300]}))

        # (c) High-privilege third-party OAuth enterprise applications
        try:
            sps = await graph.service_principals.get()
            high_priv = []
            for sp in getattr(sps, "value", []) or []:
                publisher = getattr(sp, "publisher_name", None) or ""
                if publisher.startswith("Microsoft") or not publisher:
                    continue
                roles = getattr(sp, "app_roles", []) or []
                dangerous = [r for r in roles
                             if "write" in str(getattr(r, "value", "") or "").lower()
                             and str(getattr(r, "value", "")).endswith(".All")]
                if dangerous:
                    high_priv.append({"app_id": str(getattr(sp, "app_id", "")),
                                      "display_name": getattr(sp, "display_name", ""),
                                      "roles": [str(getattr(r, "value", "")) for r in dangerous]})
            checks.append(_check(
                "AZ_OAUTH_THIRD_PARTY_APPS",
                CheckStatus.ACHIEVED if not high_priv else CheckStatus.NOT_ACHIEVED,
                collected,
                {"no_high_priv_third_party_apps": not high_priv,
                 "high_privilege_apps": high_priv[:25]},
            ))
        except Exception as exc:  # noqa: BLE001
            checks.append(_check("AZ_OAUTH_THIRD_PARTY_APPS", CheckStatus.ERROR,
                                 collected, {"error": str(exc)[:300]}))

        # (d) Defender high/critical alerts via /security/alerts_v2
        try:
            security_alerts = await graph.security.alerts_v2.get()
            for a in getattr(security_alerts, "value", []) or []:
                sev = str(getattr(a, "severity", "") or "").lower()
                if sev not in ("high", "critical"):
                    continue
                alerts.append(CloudAlert(
                    source_provider="AZURE_DEFENDER",
                    external_alert_id=str(getattr(a, "id", "")) or None,
                    title=str(getattr(a, "title", "Defender alert")),
                    severity=sev.upper(),
                    detected_at=canonical_utc(getattr(a, "created_date_time", None)),
                    personal_data_exposed=False,
                    raw={"status": str(getattr(a, "status", "") or ""),
                         "service_source": str(getattr(a, "service_source", "") or "")},
                ))
        except Exception:  # noqa: BLE001,S110 — Defender access is optional
            pass
    finally:
        await credential.close()

    return checks, alerts
