# Security policy — uk-caf-collector

This tool collects security evidence about cloud estates. Its own security
model therefore matters as much as what it measures.

## 1. Zero-credential push boundary

All collection happens **locally** with ambient read-only credentials from your
own environment (Azure CLI / workload identity, AWS shared config, GCP
application default credentials). No cloud credential ever leaves your
machine. The only network write this tool performs — and only when you pass
`--push` — is one HTTPS POST of the normalised `EvidenceBundle` JSON to your
own assurance platform's `/api/v1/resilience/ingest` endpoint, authenticated
with an `X-API-Key` header.

```
  ┌── your machine ──────────────────────────┐
  │  ambient read-only cloud creds (never    │
  │  transmitted anywhere)                   │
  │        │                                 │
  │        ▼                                 │
  │  uk-caf-collector ──► EvidenceBundle     │
  │        │   --push?                       │
  └────────┼─────────────────────────────────┘
           ▼  HTTPS POST + X-API-Key  (optional)
  your assurance platform ingestion endpoint
```

The API key is never printed to stdout, stderr, or included in any exception
text. Supply it via `RESILIENCE_API_KEY` to avoid shell-history exposure.

## 2. Exact read-only scopes

**Azure / Microsoft 365** — Microsoft Graph Application permissions, read-only only:

| Scope | Used for |
|---|---|
| `Policy.Read.ConditionalAccess` | Conditional Access MFA policy evaluation |
| `AuditLog.Read.All` | directory audit + sign-in log ingestion evidence |
| `Application.Read.All` | high-privilege third-party OAuth app inventory |
| `SecurityAlert.Read.All` | Defender high/critical alerts (`/security/alerts_v2`) |

No `ReadWrite.*`, no `*.Write.All` — enforced in CI.

**AWS** — use the AWS-managed `SecurityAudit` policy, or the minimal custom
policy in the README. We deliberately do **not** recommend `ReadOnlyAccess`:
it is far broader than needed (it can read object contents in many services).

**GCP** — `roles/iam.securityReviewer` + `roles/cloudsecuritycenter.findingsViewer`.
Both are read-only predefined roles.

## 3. Automated read-only CI guard

`tests/test_readonly_guard.py` scans every file under
`src/uk_caf_collector/providers/` with a Python AST walker plus regex pass and
**fails the build** if it finds any call matching `create_*`, `put_*`,
`delete_*`, `update_*`, `patch`, `set_*`, `modify_*`, `attach_*`, `detach_*`,
`remove_*`, bare `.post(`, or any OAuth scope matching `ReadWrite` /
`Write.All`. This guard runs on every push and pull request — a write
capability cannot be merged even by accident.

## 4. Canonical SHA-256 ledger hashing

Every check observation can be chained into an append-only evidence ledger
using `compute_canonical_hash(tenant_id, check_id, raw_telemetry, prev_hash,
collected_at_canonical)`:

```
payload = json.dumps(
    {
        "tenant_id": tenant_id,
        "check_id": check_id,
        "raw_telemetry": raw_telemetry,
        "prev_hash": prev_hash,
        "collected_at_canonical": collected_at_canonical,
    },
    sort_keys=True, separators=(",", ":"), ensure_ascii=False,
)
digest = sha256(payload.encode("utf-8")).hexdigest()
```

Canonical serialisation (sorted keys, no whitespace, UTF-8 passthrough) means
the hash is byte-stable across platforms and Python versions. The bundle
itself carries `bundle_sha256`, computed the same way over all fields except
the digest itself — a single bit of tampering anywhere in the bundle changes
the digest.

## 5. Responsible disclosure

Report vulnerabilities privately to **<YOUR_REAL_SECURITY_EMAIL>** (or open a
GitHub Security Advisory on this repository). Please do not open public
issues for security findings. We aim to acknowledge within 72 hours.
