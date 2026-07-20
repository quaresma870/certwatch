"""certwatch CLI."""

from __future__ import annotations

import sys
from pathlib import Path

import click
from rich.console import Console

console = Console()

_TEMPLATE = """\
# certwatch authorization file.
#
# This file does not authorize anything until every field below is
# filled in truthfully and explicit, written sign-off has been
# obtained from the owner of every target listed in scope.targets.

engagement_id: ""
authorized_by: ""
authorized_contact_email: ""
client: ""

scope:
  targets:
    - ""                     # e.g. "example.com", "example.com:8443"
  excluded_targets: []
  allowed_categories:
    - recon

window:
  start: ""
  end: ""

confirmation_phrase: ""
"""


@click.group()
@click.version_option(package_name="certwatch")
def cli():
    """🔒 certwatch — TLS certificate lifecycle & Certificate Transparency monitoring."""


@cli.command()
@click.option("--output", "-o", default="authorization.yml", show_default=True)
@click.option("--force", is_flag=True)
def init(output, force):
    """Create an authorization.yml template."""
    path = Path(output)
    if path.exists() and not force:
        console.print(f"[red]{path} already exists.[/red] Use --force to overwrite.")
        sys.exit(1)
    path.write_text(_TEMPLATE, encoding="utf-8")
    console.print(f"[green]✔[/green] Template written: [bold]{path}[/bold]")
    console.print(
        "\n[yellow]This file does not authorize anything yet.[/yellow] "
        "Fill in every field, get explicit sign-off, then run:\n"
        f"  [cyan]certwatch validate-scope --authorization {path}[/cyan]\n"
    )


@cli.command(name="validate-scope")
@click.option("--authorization", "-a", default="authorization.yml", show_default=True)
def validate_scope(authorization):
    """Validate an authorization.yml."""
    from certwatch.core.authorization import AuthorizationError, load_authorization

    try:
        auth = load_authorization(authorization)
    except AuthorizationError as exc:
        console.print(f"[red]✘ Invalid authorization file:[/red] {exc}")
        sys.exit(1)
    console.print(f"[green]✔[/green] Valid authorization file: [bold]{authorization}[/bold]")
    console.print(f"  Engagement: {auth.engagement_id} ({auth.client})")
    console.print(f"  Targets: {', '.join(auth.scope.targets)}")
    if not auth.is_within_window():
        console.print("  [yellow]⚠ Current time is outside this authorization's window.[/yellow]")


@cli.command()
@click.argument("targets", nargs=-1, required=True)
@click.option("--authorization", "-a", default="authorization.yml", show_default=True)
@click.option("--audit-log", default=None)
@click.option("--timeout", default=10.0, show_default=True, type=float)
@click.option("--insecure", is_flag=True, help="Skip certificate verification (self-signed/internal-CA targets).")
@click.option("--no-legacy-check", is_flag=True, help="Skip the legacy TLS protocol probe.")
@click.option("--json", "json_output", default=None, type=click.Path())
def scan(targets, authorization, audit_log, timeout, insecure, no_legacy_check, json_output):
    """Scan one or more TLS targets for certificate expiry and legacy protocol support."""
    from certwatch.core.authorization import AuthorizationError, load_authorization
    from certwatch.core.engagement import Engagement, ScopeViolation
    from certwatch.plugins.cert_health import CertHealthModule
    from certwatch.reports.terminal import print_results

    try:
        auth = load_authorization(authorization)
    except AuthorizationError as exc:
        console.print(f"[red]✘ Invalid authorization file:[/red] {exc}")
        sys.exit(1)

    log_path = audit_log or f"{auth.engagement_id}.audit.jsonl"
    eng = Engagement(auth, log_path)

    all_findings = []
    exit_code = 0
    for target in targets:
        plugin = CertHealthModule(
            eng, timeout=timeout, verify=not insecure, check_legacy=not no_legacy_check,
        )
        try:
            result = plugin.run(target)
        except ScopeViolation as exc:
            console.print(f"[red]✘ {exc}[/red]")
            exit_code = 1
            continue
        if any(f.severity.value in ("CRITICAL", "HIGH") for f in result.findings):
            exit_code = 1
        all_findings.extend(result.findings)
        print_results(target, [result])

    if json_output:
        import json as json_module
        with open(json_output, "w") as f:
            json_module.dump([f.to_dict() for f in all_findings], f, indent=2)
        console.print(f"[green]✔[/green] Wrote {len(all_findings)} finding(s) to {json_output}")

    sys.exit(exit_code)


@cli.command(name="check-ct-log")
@click.argument("domain")
@click.option("--json", "json_output", default=None, type=click.Path())
def check_ct_log(domain, json_output):
    """List every Certificate Transparency log entry for a domain (via crt.sh).

    No authorization.yml needed — this queries a public, third-party CT
    log search service, not the domain's own infrastructure.
    """
    from certwatch.core.ct_log import CTLogQueryError, query_ct_log

    try:
        entries = query_ct_log(domain)
    except CTLogQueryError as exc:
        console.print(f"[red]✘ CT log query failed:[/red] {exc}")
        sys.exit(1)

    console.print(f"\n[bold]{len(entries)} CT log entr{'y' if len(entries) == 1 else 'ies'} for {domain}[/bold]\n")
    seen_issuers = set()
    for e in entries[:50]:
        console.print(f"  {e.not_before[:10]} → {e.not_after[:10]}  {e.common_name}  [{e.issuer_name}]")
        seen_issuers.add(e.issuer_name)
    if len(entries) > 50:
        console.print(f"  ... and {len(entries) - 50} more")
    console.print(f"\n  Distinct issuers seen: {len(seen_issuers)}")
    for issuer in sorted(seen_issuers):
        console.print(f"    - {issuer}")

    if json_output:
        import json as json_module
        with open(json_output, "w") as f:
            json_module.dump(
                [{"id": e.id, "issuer_name": e.issuer_name, "common_name": e.common_name,
                  "not_before": e.not_before, "not_after": e.not_after} for e in entries],
                f, indent=2,
            )
        console.print(f"\n[green]✔[/green] Wrote {len(entries)} entries to {json_output}")


def main():
    cli()


if __name__ == "__main__":
    main()
