# uk-caf-collector

**Read-only multi-cloud evidence collector** mapping Azure/M365, AWS, and GCP
telemetry to the **NCSC Cyber Assessment Framework (CAF) v4.0 Core Profile**,
**ISO/IEC 27001:2022 Annex A**, and the **NHS IT Supplier DSPT v9**.

Free, MIT-licensed, and fully standalone: it runs entirely on your machine
with your own ambient read-only cloud credentials — no account, no SaaS
login, no data leaving your environment unless you explicitly `--push` the
output to your own assurance platform.

```mermaid
flowchart LR
    subgraph customer["Customer environment — zero credentials leave this boundary"]
        CLI[uk-caf-collector] --> AZ[Microsoft Graph<br/>read-only]
        CLI --> AWS[AWS APIs<br/>SecurityAudit]
        CLI --> GCP[GCP APIs<br/>securityReviewer]
        CLI --> BUNDLE[(EvidenceBundle JSON<br/>schema 1.0 · sha256 sealed)]
        BUNDLE --> LOCAL[Rich table / JSON / Markdown<br/>local export]
    end
    BUNDLE -- "optional --push<br/>HTTPS POST + X-API-Key<br/>evidence only — never credentials" --> INGEST[Your assurance platform<br/>/api/v1/resilience/ingest]
```

## 30-second quickstart (no cloud account needed)

```bash
pip install -e .
uk-caf-collector --azure --aws --gcp --mock
```

`--mock` uses deterministic offline telemetry — the full pipeline, formats,
schema validation, and hash sealing, with zero credentials. Output:

```
┏━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━┓
┃ Check                 ┃ Provider  ┃ Status       ┃ CAF v4.0┃ ISO 27001:2022   ┃
┡━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━┩
│ AZ_ENTRA_GA_MFA       │ AZURE_M365│ ACHIEVED     │ B2.a    │ A.8.5            │
│ AWS_IAM_ROOT_MFA      │ AWS       │ ACHIEVED     │ B2.a    │ A.8.5            │
│ …                     │ …         │ …            │ …       │ …                │
└───────────────────────┴───────────┴──────────────┴─────────┴──────────────────┘
```

Export for your audit file:

```bash
uk-caf-collector --azure --aws --gcp --mock --format json --output evidence.json
uk-caf-collector --azure --aws --gcp --mock --format markdown --output evidence.md
```

## Real collection (read-only, ambient credentials)

```bash
pip install -e ".[azure,aws,gcp]"   # or ".[all]"

# Azure/M365 — uses az login / workload identity / managed identity
uk-caf-collector --azure

# AWS — uses your AWS shared config / instance profile
uk-caf-collector --aws --aws-regions eu-west-2,eu-west-1

# GCP — uses application default credentials
uk-caf-collector --gcp --gcp-project-id my-project --gcp-org-id 123456789 --gcp-location eu
```

## Least-privilege setup

| Cloud | Grant exactly this — nothing more |
|---|---|
| **Azure/M365** | App registration with **Application** (not Delegated) Microsoft Graph permissions: `Policy.Read.ConditionalAccess`, `AuditLog.Read.All`, `Application.Read.All`, `SecurityAlert.Read.All` — all read-only. Admin consent required. |
| **AWS** | AWS-managed **`SecurityAudit`** policy, or the minimal custom policy below. Never `ReadOnlyAccess` — it is far broader than needed. |
| **GCP** | `roles/iam.securityReviewer` + `roles/cloudsecuritycenter.findingsViewer` — both predefined read-only roles. |

Minimal AWS IAM policy if you prefer not to use `SecurityAudit`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:GetAccountSummary",
        "sts:GetCallerIdentity",
        "s3control:GetPublicAccessBlock",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "guardduty:ListDetectors",
        "guardduty:ListFindings",
        "guardduty:GetFindings"
      ],
      "Resource": "*"
    }
  ]
}
```

**Read-only is enforced in CI**, not just documented: an AST scanner tests
every provider file on every PR and fails the build on any `create_/put_/
delete_/update_/patch/set_/modify_/attach_/detach_/remove_` call or any
`ReadWrite`/`Write.All` scope. See [SECURITY.md](SECURITY.md).

## What it checks

| Check | Cloud | CAF v4.0 Core Profile target | ISO/IEC 27001:2022 Annex A | NHS DSPT v9 |
|---|---|---|---|---|
| `AZ_ENTRA_GA_MFA` — Conditional Access MFA for privileged roles | Azure/M365 | B2.a → **Achieved** | A.8.5 | 6.3.3 |
| `AZ_AUDIT_LOG_INGESTION` — directory + sign-in audit logging | Azure/M365 | C1.a → **Achieved** | A.8.15, A.8.16 | 4.5.3 |
| `AZ_OAUTH_THIRD_PARTY_APPS` — high-privilege third-party OAuth grants | Azure/M365 | A4.a → **Partially achieved** | A.5.21, A.5.23 | 9.6 |
| `AZ_DEFENDER_ALERTS` — Defender high/critical alerts surfaced | Azure/M365 | D1.a → **Achieved** | A.8.15, A.8.16 | 4.5.3 |
| `AWS_IAM_ROOT_MFA` — root account MFA | AWS | B2.a → **Achieved** | A.8.5 | 6.3.3 |
| `AWS_S3_ACCOUNT_PUBLIC_BLOCK` — account-level public access block | AWS | B3.a → **Partially achieved** | A.8.12, A.8.13 | 7.1 |
| `AWS_CLOUDTRAIL_MULTI_REGION` — multi-region audit trail | AWS | C1.a → **Achieved** | A.8.15 | 4.5.3 |
| `AWS_GUARDDUTY_HIGH_FINDINGS` — severity ≥ 7.0 findings surfaced | AWS | D1.a → **Achieved** | A.8.16 | 4.5.3 |
| `GCP_GCS_PUBLIC_PREVENTION` — GCS public access prevention | GCP | B3.a → **Partially achieved** | A.8.12, A.8.13 | 7.1 |
| `GCP_IAM_EXTERNAL_PRIVILEGED` — external owner/editor bindings | GCP | A4.a → **Partially achieved** | A.5.21, A.5.26 | 9.6 |
| `GCP_SCC_MONITORING` — SCC v2 active HIGH/CRITICAL findings | GCP | D2.a → **Achieved** | A.8.16 | 4.5.3 |
| response/recovery readiness indicators | all | C1.d → **Partially achieved** | A.5.26, A.8.24 | 4.5.3 |

### Honesty invariant

A check that cannot verify its control reports **`UNVERIFIED_VIA_API`** or
**`PARTIAL`** — never a fabricated `ACHIEVED`. Example: Exchange Online's
`UnifiedAuditLogIngestionEnabled` is not exposed through Microsoft Graph, so
`AZ_AUDIT_LOG_INGESTION` reports it transparently as unverifiable unless you
supply a read-only probe. Similarly, omitting `--gcp-org-id` degrades the SCC
check to `UNVERIFIED_VIA_API` rather than crashing or pretending.

## CAF disclaimer

CAF is **not a certification scheme** — the NCSC does not certify
organisations against it. The Core Profile targets (30 Achieved, 11 Partially
achieved outcomes in the CAF v4.0 baseline) are self-assessment reference
points, and **human review remains final**: this tool collects and maps
evidence, it does not attest compliance. The UK **Cyber Security and
Resilience Bill** was agreed by both Houses of Parliament in December 2026
and awaits Royal Assent and commencement — regulated operators should
monitor its final provisions, which may alter sector-specific duties beyond
the CAF baseline.

## Standalone free vs optional `--push`

The tool is complete on its own: collect, review, export, file for audit.
Optionally, if you use a resilience assurance platform that accepts the
`EvidenceBundle` schema, you can push evidence straight into its ledger:

```bash
export RESILIENCE_API_KEY=…   # preferred over --api-key (shell history)
uk-caf-collector --azure --aws --gcp --push --api-url https://your-platform.example
```

This POSTs the validated bundle over HTTPS to
`{api-url}/api/v1/resilience/ingest` with an `X-API-Key` header. Only
normalised evidence is transmitted — never cloud credentials — and the key
is never printed in output or errors. Everything works identically without
ever using `--push`.

## Development

```bash
pip install -e ".[dev]"
ruff check .        # lint — zero errors required
pytest -v           # full suite incl. the read-only AST guard
```

Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Security
reports: [SECURITY.md](SECURITY.md). MIT-licensed.
