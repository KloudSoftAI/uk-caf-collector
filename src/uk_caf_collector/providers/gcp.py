"""GCP read-only collector.

Required read-only roles: Security Reviewer (roles/iam.securityReviewer)
and SCC Findings Viewer (roles/securitycenter.findingsViewer) — no editor,
no owner, no write permission anywhere. Every degradation path returns
UNVERIFIED_VIA_API or PARTIAL cleanly — never crashes, never fakes.
"""
from __future__ import annotations

from ..mappings import mappings_for
from ..schema import CheckResult, CheckStatus, CloudAlert, canonical_utc

PROVIDER = "GCP"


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


async def collect(project_id: str | None = None, org_id: str | None = None,
                  location: str = "global") -> tuple[list[CheckResult], list[CloudAlert]]:
    try:
        from google.cloud import resourcemanager_v3, storage
    except ImportError as exc:
        raise RuntimeError(
            "GCP dependencies missing — install with: pip install 'uk-caf-collector[gcp]'"
        ) from exc

    checks: list[CheckResult] = []
    alerts: list[CloudAlert] = []
    collected = canonical_utc()

    # (a) GCS public access prevention
    try:
        storage_client = storage.Client(project=project_id)
        buckets_checked = 0
        enforced = 0
        for bucket in storage_client.list_buckets():
            buckets_checked += 1
            if bucket.iam_configuration.public_access_prevention == "enforced":
                enforced += 1
        all_enforced = buckets_checked > 0 and enforced == buckets_checked
        checks.append(_check(
            "GCP_GCS_PUBLIC_PREVENTION",
            CheckStatus.ACHIEVED if all_enforced else (
                CheckStatus.NOT_ACHIEVED if buckets_checked else CheckStatus.UNVERIFIED_VIA_API),
            collected,
            {"public_access_prevention_enforced": all_enforced,
             "buckets_checked": buckets_checked, "buckets_enforced": enforced},
        ))
    except Exception as exc:  # noqa: BLE001
        checks.append(_check("GCP_GCS_PUBLIC_PREVENTION", CheckStatus.ERROR,
                             collected, {"error": str(exc)[:300]}))

    # (b) External IAM roles/owner & roles/editor primitive bindings
    try:
        if not project_id:
            raise ValueError("--gcp-project-id required for IAM binding review")
        rm = resourcemanager_v3.ProjectsClient()
        policy = rm.get_iam_policy(request={"resource": f"projects/{project_id}"})
        public_members = ("allUsers", "allAuthenticatedUsers")
        findings = []
        for binding in policy.bindings:
            members = [str(m) for m in binding.members]
            role = str(binding.role)
            if any(m in public_members for m in members):
                findings.append({"role": role, "public": True})
            if role in ("roles/owner", "roles/editor"):
                external = [m for m in members if m.startswith("user:")]
                if external:
                    findings.append({"role": role, "external_members": external[:10]})
        clean = not findings
        checks.append(_check(
            "GCP_IAM_EXTERNAL_PRIVILEGED",
            CheckStatus.ACHIEVED if clean else CheckStatus.NOT_ACHIEVED,
            collected,
            {"no_external_privileged_bindings": clean, "findings": findings[:25]},
        ))
    except Exception as exc:  # noqa: BLE001
        checks.append(_check("GCP_IAM_EXTERNAL_PRIVILEGED", CheckStatus.ERROR,
                             collected, {"error": str(exc)[:300]}))

    # (c) Security Command Center v2 ACTIVE HIGH/CRITICAL findings with
    # --gcp-location. Missing org id or a 403 degrades cleanly — never crashes.
    if org_id:
        try:
            from google.cloud import securitycenter_v2
            scc = securitycenter_v2.SecurityCenterClient()
            parent = f"organizations/{org_id}/locations/{location}"
            state = securitycenter_v2.Finding.State.ACTIVE
            severity_names = (
                securitycenter_v2.Finding.Severity.HIGH.name,
                securitycenter_v2.Finding.Severity.CRITICAL.name,
            )
            found = 0
            for finding_result in scc.list_findings(
                request={"parent": parent, "filter": f'state="{state.name}"'}
            ):
                f = finding_result.finding
                sev = securitycenter_v2.Finding.Severity(f.severity).name
                if sev not in severity_names:
                    continue
                found += 1
                if len(alerts) < 50:
                    alerts.append(CloudAlert(
                        source_provider="GCP_SCC",
                        external_alert_id=str(f.name) or None,
                        title=str(f.category or "SCC finding"),
                        severity=sev,
                        detected_at=canonical_utc(getattr(f, "event_time", None)),
                        personal_data_exposed=False,
                        raw={"source": str(getattr(f, "parent_name", "")), "location": location},
                    ))
            checks.append(_check(
                "GCP_SCC_MONITORING",
                CheckStatus.ACHIEVED,
                collected,
                {"scc_active": True, "high_critical_findings": found, "location": location},
            ))
        except Exception as exc:  # noqa: BLE001 — includes org-permission 403
            checks.append(_check(
                "GCP_SCC_MONITORING",
                CheckStatus.UNVERIFIED_VIA_API if "403" in str(exc) else CheckStatus.PARTIAL,
                collected,
                {"scc_active": False, "note": str(exc)[:300]},
            ))
    else:
        checks.append(_check(
            "GCP_SCC_MONITORING",
            CheckStatus.UNVERIFIED_VIA_API,
            collected,
            {"scc_active": False, "note": "--gcp-org-id omitted or org permission unavailable"},
        ))

    return checks, alerts
