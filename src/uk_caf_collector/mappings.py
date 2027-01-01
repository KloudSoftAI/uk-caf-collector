"""Framework mappings — NCSC CAF v4.0 Core Profile, ISO/IEC 27001:2022 Annex A,
NHS IT Supplier DSPT v9.

CAF v4.0 Core Profile baseline (30 October 2026): 41 contributing outcomes —
30 at Achieved, 11 at Partially achieved. The seven outcomes this collector
evidences, with their Core Profile targets:

    A4.a Supply Chain                    -> PARTIALLY_ACHIEVED
    B3.a Understanding Data              -> PARTIALLY_ACHIEVED
    C1.d Triage of Security Alerts       -> PARTIALLY_ACHIEVED
    B2.a Identity Verification & Auth    -> ACHIEVED
    C1.a Monitoring Coverage             -> ACHIEVED
    D1.a Response Preparation            -> ACHIEVED
    D2.a Incident Lessons & Improvements -> ACHIEVED

CAF is NOT a certification scheme. These mappings indicate evidence
relevance only — human review remains final.
"""
from __future__ import annotations

from .schema import CoreProfileTarget

CORE_PROFILE_TARGETS: dict[str, CoreProfileTarget] = {
    "A4.a": CoreProfileTarget.PARTIALLY_ACHIEVED,
    "B3.a": CoreProfileTarget.PARTIALLY_ACHIEVED,
    "C1.d": CoreProfileTarget.PARTIALLY_ACHIEVED,
    "B2.a": CoreProfileTarget.ACHIEVED,
    "C1.a": CoreProfileTarget.ACHIEVED,
    "D1.a": CoreProfileTarget.ACHIEVED,
    "D2.a": CoreProfileTarget.ACHIEVED,
}

ISO_27001_2022: dict[str, str] = {
    "A.5.21": "Managing information security in the ICT supply chain",
    "A.5.23": "Information security for use of cloud services",
    "A.5.26": "Response to information security incidents",
    "A.8.5":  "Secure authentication",
    "A.8.12": "Data leakage prevention",
    "A.8.13": "Information backup",
    "A.8.15": "Logging",
    "A.8.16": "Monitoring activities",
    "A.8.24": "Use of cryptography",
}

NHS_DSPT_V9: dict[str, str] = {
    "4.5.3": "IT supplier security assurance",
    "6.3.3": "Cloud service security controls",
    "7.1":   "Monitoring and audit of systems",
    "9.6":   "Incident response and reporting",
}

# check_id -> (caf outcomes, iso controls, dspt refs)
CHECK_MAPPINGS: dict[str, dict[str, list[str]]] = {
    # --- Azure / Microsoft 365 ---
    "AZ_ENTRA_GA_MFA": {
        "caf": ["B2.a"],
        "iso": ["A.8.5"],
        "dspt": ["6.3.3"],
    },
    "AZ_AUDIT_LOG_INGESTION": {
        "caf": ["C1.a", "D1.a"],
        "iso": ["A.8.15", "A.8.16"],
        "dspt": ["7.1"],
    },
    "AZ_OAUTH_THIRD_PARTY_APPS": {
        "caf": ["A4.a", "B2.a"],
        "iso": ["A.5.21", "A.5.23"],
        "dspt": ["4.5.3"],
    },
    # --- AWS ---
    "AWS_IAM_ROOT_MFA": {
        "caf": ["B2.a"],
        "iso": ["A.8.5"],
        "dspt": ["6.3.3"],
    },
    "AWS_S3_ACCOUNT_PUBLIC_BLOCK": {
        "caf": ["B3.a"],
        "iso": ["A.5.23", "A.8.12"],
        "dspt": ["6.3.3"],
    },
    "AWS_CLOUDTRAIL_MULTI_REGION": {
        "caf": ["C1.a", "D1.a"],
        "iso": ["A.8.15", "A.8.16"],
        "dspt": ["7.1"],
    },
    # --- GCP ---
    "GCP_GCS_PUBLIC_PREVENTION": {
        "caf": ["B3.a"],
        "iso": ["A.5.23", "A.8.12"],
        "dspt": ["6.3.3"],
    },
    "GCP_IAM_EXTERNAL_PRIVILEGED": {
        "caf": ["B2.a", "A4.a"],
        "iso": ["A.8.5", "A.5.23"],
        "dspt": ["6.3.3"],
    },
    "GCP_SCC_MONITORING": {
        "caf": ["C1.d"],
        "iso": ["A.8.16"],
        "dspt": ["6.3.3"],
    },
    # --- alert triage evidence (all providers' alert streams) ---
    "ALERT_TRIAGE_STREAM": {
        "caf": ["C1.d", "D2.a"],
        "iso": ["A.5.26", "A.8.16"],
        "dspt": ["7.1", "9.6"],
    },
}


def mappings_for(check_id: str) -> dict[str, list[str]]:
    return CHECK_MAPPINGS.get(check_id, {"caf": [], "iso": [], "dspt": []})
