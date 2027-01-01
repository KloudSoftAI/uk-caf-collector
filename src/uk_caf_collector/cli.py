"""uk-caf-collector — read-only multi-cloud CAF/ISO evidence collection CLI.

Zero cloud credentials ever leave the customer environment: collection happens
locally with ambient read-only credentials; only the normalised EvidenceBundle
JSON is pushed, and only when --push is explicitly given.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys

# Windows consoles default to cp1252, which cannot encode the box-drawing
# glyphs rich uses — reconfigure to UTF-8 so the table renders everywhere.
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass  # stream already closed or non-reconfigurable — cosmetic only

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __version__
from .providers import mock as mock_provider
from .schema import EvidenceBundle, canonical_utc, seal_bundle

app = typer.Typer(
    help="Read-only multi-cloud evidence collector (NCSC CAF v4.0 Core Profile / ISO 27001:2022).",
    invoke_without_command=True,
)
console = Console()
err_console = Console(stderr=True)

STATUS_STYLE = {
    "ACHIEVED": "bold green",
    "PARTIAL": "yellow",
    "NOT_ACHIEVED": "bold red",
    "UNVERIFIED_VIA_API": "cyan",
    "ERROR": "magenta",
}


async def collect_async(azure, aws, gcp, mock, aws_regions, gcp_project_id, gcp_org_id, gcp_location):
    checks, alerts, providers = [], [], []
    if mock:
        c, a = mock_provider.collect()
        checks += c
        alerts += a
        providers += ["AZURE_M365", "AWS", "GCP"]
        return checks, alerts, providers
    if azure:
        from .providers import azure as azure_provider
        c, a = await azure_provider.collect()
        checks += c
        alerts += a
        providers.append("AZURE_M365")
    if aws:
        from .providers import aws as aws_provider
        c, a = await aws_provider.collect(regions=aws_regions)
        checks += c
        alerts += a
        providers.append("AWS")
    if gcp:
        from .providers import gcp as gcp_provider
        c, a = await gcp_provider.collect(project_id=gcp_project_id, org_id=gcp_org_id,
                                          location=gcp_location)
        checks += c
        alerts += a
        providers.append("GCP")
    return checks, alerts, providers


def build_bundle(checks, alerts, providers, is_mock: bool) -> EvidenceBundle:
    bundle = EvidenceBundle(
        collector_version=__version__,
        is_mock=is_mock,
        collected_at_canonical=canonical_utc(),
        providers_run=providers,
        checks=checks,
        alerts=alerts,
    )
    return seal_bundle(bundle)


def render_table(bundle: EvidenceBundle) -> None:
    table = Table(title=f"uk-caf-collector v{bundle.collector_version} — evidence summary",
                  show_lines=False, expand=True)
    table.add_column("Check", style="bold", no_wrap=True)
    table.add_column("Provider", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("CAF v4.0", no_wrap=True)
    table.add_column("ISO 27001:2022", no_wrap=True)
    for c in bundle.checks:
        style = STATUS_STYLE.get(c.status.value, "")
        table.add_row(c.check_id, c.provider, f"[{style}]{c.status.value}[/{style}]",
                      ", ".join(c.caf_outcomes) or "—", ", ".join(c.iso27001) or "—")
    console.print(table)

    counts: dict[str, int] = {}
    for c in bundle.checks:
        counts[c.status.value] = counts.get(c.status.value, 0) + 1
    summary = "  ".join(f"[{STATUS_STYLE.get(k, '')}]{k}: {v}[/{STATUS_STYLE.get(k, '')}]"
                        for k, v in sorted(counts.items()))
    console.print(Panel(
        f"{summary}\nhigh/critical alerts: {len(bundle.alerts)}   "
        f"mock: {'YES — not real evidence' if bundle.is_mock else 'no'}   "
        f"bundle sha256: {bundle.bundle_sha256[:16]}…",
        title="Summary", expand=True))
    if bundle.is_mock:
        console.print("[yellow]⚠ mock telemetry — demonstration only, never audit evidence[/yellow]")


def render_markdown(bundle: EvidenceBundle) -> str:
    lines = [
        f"# Evidence bundle — {bundle.collected_at_canonical}",
        "",
        f"- collector: uk-caf-collector v{bundle.collector_version}",
        f"- schema: {bundle.schema_version} · mock: {str(bundle.is_mock).lower()}",
        f"- bundle sha256: `{bundle.bundle_sha256}`",
        "",
        "| Check | Provider | Status | CAF v4.0 | ISO/IEC 27001:2022 | NHS DSPT |",
        "|---|---|---|---|---|---|",
    ]
    for c in bundle.checks:
        lines.append(f"| {c.check_id} | {c.provider} | {c.status.value} | "
                     f"{', '.join(c.caf_outcomes) or '—'} | {', '.join(c.iso27001) or '—'} | "
                     f"{', '.join(c.nhs_dspt) or '—'} |")
    lines += ["", f"High/critical alerts: **{len(bundle.alerts)}**"]
    for a in bundle.alerts:
        lines.append(f"- `{a.severity}` **{a.title}** ({a.source_provider}, {a.detected_at})")
    lines += ["", "> CAF is not a certification scheme; human review remains final."]
    return "\n".join(lines)


@app.callback()
def main(
    azure: bool = typer.Option(False, "--azure", help="Collect from Azure/M365 (read-only Graph)"),
    aws: bool = typer.Option(False, "--aws", help="Collect from AWS (read-only SecurityAudit)"),
    gcp: bool = typer.Option(False, "--gcp", help="Collect from GCP (read-only reviewer roles)"),
    aws_regions: str = typer.Option("eu-west-2", "--aws-regions", help="Comma-separated AWS regions"),
    gcp_project_id: str | None = typer.Option(None, "--gcp-project-id"),
    gcp_org_id: str | None = typer.Option(None, "--gcp-org-id"),
    gcp_location: str = typer.Option("global", "--gcp-location", help="SCC location: global or eu"),
    mock: bool = typer.Option(False, "--mock", help="Deterministic offline telemetry — no credentials"),
    fmt: str = typer.Option("table", "--format", help="table | json | markdown"),
    output: str | None = typer.Option(None, "--output", "-o", help="Write output to file"),
    push: bool = typer.Option(False, "--push", help="POST the bundle to your assurance platform"),
    api_url: str | None = typer.Option(None, "--api-url", help="Platform base URL (HTTPS)"),
    api_key: str | None = typer.Option(None, "--api-key", help="Collector API key (or RESILIENCE_API_KEY env)"),
):
    if fmt not in ("table", "json", "markdown"):
        err_console.print(f"error: --format must be table|json|markdown, got {fmt!r}")
        raise typer.Exit(code=2)
    if not any([azure, aws, gcp, mock]):
        err_console.print("Select at least one provider: --azure --aws --gcp or --mock")
        raise typer.Exit(code=2)

    regions = [r.strip() for r in aws_regions.split(",") if r.strip()]
    try:
        checks, alerts, providers = asyncio.run(
            collect_async(azure, aws, gcp, mock, regions, gcp_project_id, gcp_org_id, gcp_location)
        )
    except RuntimeError as exc:
        err_console.print(f"error: {exc}")
        raise typer.Exit(code=1) from exc

    bundle = build_bundle(checks, alerts, providers, is_mock=mock)

    # --- render / export ---
    if fmt == "table":
        render_table(bundle)
        rendered = None
    elif fmt == "markdown":
        rendered = render_markdown(bundle)
        print(rendered)  # plain print — rich would inject ANSI control chars
    else:
        rendered = bundle.model_dump_json(indent=2)
        print(rendered)  # machine-parseable stdout must stay pristine JSON

    if output:
        if fmt == "json" or rendered is None:
            payload = bundle.model_dump_json(indent=2)
        else:
            payload = rendered
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(payload + "\n")
        console.print(f"[green]written → {output}[/green]")

    # --- optional push ---
    if push:
        key = api_key or os.environ.get("RESILIENCE_API_KEY")
        if not api_url or not key:
            err_console.print("error: --push requires --api-url and --api-key (or RESILIENCE_API_KEY)")
            raise typer.Exit(code=2)
        try:
            result = push_bundle(bundle, api_url.rstrip("/"), key)
        except Exception as exc:  # noqa: BLE001 — redaction boundary: never leak key or response body
            status = getattr(getattr(exc, "response", None), "status_code", "") or "connection error"
            err_console.print(
                f"error: push failed — {type(exc).__name__}: {status} "
                f"(check --api-url and key validity)")
            raise typer.Exit(code=1) from None
        console.print("[green]push accepted[/green] " + json.dumps(result))


def push_bundle(bundle: EvidenceBundle, api_url: str, api_key: str) -> dict:
    """The ONLY network write this tool performs: POSTing the validated
    EvidenceBundle over HTTPS to the customer's own assurance platform
    ingestion endpoint. The API key is never printed, logged, or included
    in any error output."""
    import httpx
    bundle = EvidenceBundle.model_validate(bundle.model_dump())  # validate before send
    resp = httpx.post(
        f"{api_url}/api/v1/resilience/ingest",
        json=json.loads(bundle.model_dump_json()),
        headers={"X-API-Key": api_key},
        timeout=30.0,
    )
    resp.raise_for_status()
    return resp.json()


if __name__ == "__main__":
    app()
