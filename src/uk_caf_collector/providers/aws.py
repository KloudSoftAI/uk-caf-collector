"""AWS read-only collector.

Least-privilege: attach the AWS-managed **SecurityAudit** policy (or the
minimal custom read-only policy documented in the README) — NEVER the
over-broad ReadOnlyAccess policy. Every call below is a read-only
Get/Describe/List operation.
"""
from __future__ import annotations

from datetime import UTC, datetime

from ..mappings import mappings_for
from ..schema import CheckResult, CheckStatus, CloudAlert, canonical_utc

PROVIDER = "AWS"
GUARDDUTY_HIGH_SEVERITY = 7.0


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


async def collect(regions: list[str] | None = None) -> tuple[list[CheckResult], list[CloudAlert]]:
    regions = regions or ["eu-west-2"]
    try:
        import boto3
    except ImportError as exc:
        raise RuntimeError(
            "AWS dependencies missing — install with: pip install 'uk-caf-collector[aws]'"
        ) from exc

    checks: list[CheckResult] = []
    alerts: list[CloudAlert] = []
    collected = canonical_utc()

    # (a) Root account MFA — iam.get_account_summary()
    try:
        iam = boto3.client("iam")
        summary = iam.get_account_summary().get("SummaryMap", {})
        root_mfa = bool(summary.get("AccountMFAEnabled", 0))
        checks.append(_check(
            "AWS_IAM_ROOT_MFA",
            CheckStatus.ACHIEVED if root_mfa else CheckStatus.NOT_ACHIEVED,
            collected,
            {"root_mfa_enabled": root_mfa,
             "root_access_keys_present": bool(summary.get("AccountAccessKeysPresent", 0))},
        ))
    except Exception as exc:  # noqa: BLE001
        checks.append(_check("AWS_IAM_ROOT_MFA", CheckStatus.ERROR, collected,
                             {"error": str(exc)[:300]}))

    # (b) sts.get_caller_identity() -> s3control.get_public_access_block()
    try:
        sts = boto3.client("sts")
        account_id = sts.get_caller_identity()["Account"]
        s3control = boto3.client("s3control", region_name=regions[0])
        cfg = s3control.get_public_access_block(AccountId=account_id).get(
            "PublicAccessBlockConfiguration", {})
        all_blocked = all(bool(cfg.get(k)) for k in (
            "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
        checks.append(_check(
            "AWS_S3_ACCOUNT_PUBLIC_BLOCK",
            CheckStatus.ACHIEVED if all_blocked else CheckStatus.NOT_ACHIEVED,
            collected,
            {"public_access_blocked": all_blocked, "config": cfg},
        ))
    except Exception as exc:  # noqa: BLE001
        checks.append(_check("AWS_S3_ACCOUNT_PUBLIC_BLOCK", CheckStatus.ERROR, collected,
                             {"error": str(exc)[:300]}))

    # (c) Multi-region CloudTrail active logging
    try:
        trail_logging = False
        trail_detail = []
        ct = boto3.client("cloudtrail", region_name=regions[0])
        trails = ct.describe_trails(includeShadowTrails=True).get("trailList", [])
        for t in trails:
            if not t.get("IsMultiRegionTrail"):
                continue
            status = ct.get_trail_status(Name=t["TrailARN"])
            active = bool(status.get("IsLogging"))
            trail_detail.append({"name": t.get("Name"), "logging": active})
            trail_logging = trail_logging or active
        checks.append(_check(
            "AWS_CLOUDTRAIL_MULTI_REGION",
            CheckStatus.ACHIEVED if trail_logging else CheckStatus.NOT_ACHIEVED,
            collected,
            {"cloudtrail_logging": trail_logging, "trails": trail_detail},
        ))
    except Exception as exc:  # noqa: BLE001
        checks.append(_check("AWS_CLOUDTRAIL_MULTI_REGION", CheckStatus.ERROR, collected,
                             {"error": str(exc)[:300]}))

    # (d) GuardDuty findings severity >= 7.0 across configured regions
    for region in regions:
        try:
            gd = boto3.client("guardduty", region_name=region)
            detectors = gd.list_detectors().get("DetectorIds", [])
            for detector_id in detectors:
                finding_ids = gd.list_findings(
                    DetectorId=detector_id,
                    FindingCriteria={"Criterion": {"severity": {"Gte": 7}}},
                ).get("FindingIds", [])
                if not finding_ids:
                    continue
                findings = gd.get_findings(
                    DetectorId=detector_id, FindingIds=finding_ids[:50]).get("Findings", [])
                for f in findings:
                    if float(f.get("Severity", 0)) < GUARDDUTY_HIGH_SEVERITY:
                        continue
                    sev = "CRITICAL" if float(f.get("Severity", 0)) >= 8.0 else "HIGH"
                    detected = f.get("CreatedAt")
                    if isinstance(detected, str):
                        try:
                            detected = datetime.fromisoformat(detected)  # py3.12 fromisoformat handles Z natively
                        except ValueError:
                            detected = None
                    if detected is not None and detected.tzinfo is None:
                        detected = detected.replace(tzinfo=UTC)
                    alerts.append(CloudAlert(
                        source_provider="AWS_GUARDDUTY",
                        external_alert_id=str(f.get("Id", "")) or None,
                        title=str(f.get("Title", "GuardDuty finding")),
                        severity=sev,
                        detected_at=canonical_utc(detected),
                        personal_data_exposed=False,
                        raw={"type": str(f.get("Type", "")), "region": region},
                    ))
        except Exception:  # noqa: BLE001,S110 — GuardDuty is optional per-region
            pass

    return checks, alerts
