"""
CLI entrypoint for apk-auditor.
"""

import sys
import os
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


import typer
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

import os
import json
from pathlib import Path

from apk_auditor import __version__
from apk_auditor.analyzer import analyze
from apk_auditor.secrets import scan_secrets
from apk_auditor.patcher import patch_frida
from apk_auditor.models import AuditReport

app = typer.Typer(help="APK Auditor CLI", add_completion=False)
console = Console()

def version_callback(value: bool):
    if value:
        console.print(f"apk-auditor version {__version__}")
        raise typer.Exit()

@app.callback()
def main(
    version: bool = typer.Option(
        None, "--version", callback=version_callback, is_eager=True, help="Show version."
    ),
):
    pass

@app.command()
def audit(
    apk_path: str = typer.Argument(..., help="Path to APK file"),
    output_dir: str = typer.Option("./audit_report", "--output", "-o", help="Output directory"),
    secrets: bool = typer.Option(True, "--secrets", help="Scan for secrets"),
    vulns: bool = typer.Option(True, "--vulns", help="Check vulnerabilities"),
):
    """Full APK audit: vulns and/or secrets."""
    console.print(f"[bold]Auditing {apk_path}[/bold]")

    Path(output_dir).mkdir(parents=True, exist_ok=True)

    report = analyze(apk_path)
    if secrets:
        report.secrets = scan_secrets(apk_path)
    report.summary["total_secrets"] = len(report.secrets)

    # Summary
    summary_table = Table("Metric", "Count", title="Summary")
    summary_table.add_row("Vulnerabilities", str(report.summary["total_vulns"]))
    summary_table.add_row("High/Critical Vulns", str(report.summary["high_critical"]))
    summary_table.add_row("Secrets", str(report.summary["total_secrets"]))
    console.print(summary_table)

    # Vulns
    if report.vulnerabilities:
        vulns_table = Table("Severity", "Name", "Description", title="Vulnerabilities")
        for v in report.vulnerabilities:
            desc = v.description[:80] + "..." if len(v.description) > 80 else v.description
            vulns_table.add_row(v.severity.value.upper(), v.name, desc)
        console.print(vulns_table)

    # Secrets
    if report.secrets:
        secrets_table = Table("Type", "File", "Confidence", title="Secrets")
        for s in report.secrets:
            secrets_table.add_row(s.type, s.file_path, f"{s.confidence:.2f}")
        console.print(secrets_table)

    # Save JSON
    with open(Path(output_dir) / "report.json", "w") as f:
        json.dump(report.model_dump(), f, indent=2)
    console.print(Panel(f"Full report saved to [blue]{output_dir}/report.json[/blue]"))

@app.command()
def secrets_scan(
    apk_path: str = typer.Argument(..., help="Path to APK file"),
    output_dir: str = typer.Option("./secrets_report", "--output", "-o"),
):
    """Scan for hardcoded secrets."""
    console.print(f"[bold]Scanning secrets in {apk_path}[/bold]")

    secrets_list = scan_secrets(apk_path)

    Path(output_dir).mkdir(parents=True, exist_ok=True)

    if secrets_list:
        secrets_table = Table("Type", "File", "Confidence", title="Secrets Found")
        for s in secrets_list:
            secrets_table.add_row(s.type, s.file_path, f"{s.confidence:.2f}")
        console.print(secrets_table)

        report_data = {"secrets": [s.model_dump() for s in secrets_list]}
        with open(Path(output_dir) / "secrets.json", "w") as f:
            json.dump(report_data, f, indent=2)
        console.print(Panel(f"Report saved to [blue]{output_dir}/secrets.json[/blue]"))
    else:
        console.print("[green]No secrets found![/green]")

@app.command()
def vulns_scan(
    apk_path: str = typer.Argument(..., help="Path to APK file"),
    output_dir: str = typer.Option("./vulns_report", "--output", "-o"),
):
    """Scan for security vulnerabilities."""
    console.print(f"[bold]Scanning vulns in {apk_path}[/bold]")

    report = analyze(apk_path)

    Path(output_dir).mkdir(parents=True, exist_ok=True)

    summary_table = Table("Metric", "Count", title="Vuln Summary")
    summary_table.add_row("Total", str(report.summary["total_vulns"]))
    summary_table.add_row("High/Critical", str(report.summary["high_critical"]))
    console.print(summary_table)

    if report.vulnerabilities:
        vulns_table = Table("Severity", "Name", "Description", title="Vulnerabilities")
        for v in report.vulnerabilities:
            desc = v.description[:80] + "..." if len(v.description) > 80 else v.description
            vulns_table.add_row(v.severity.value.upper(), v.name, desc)
        console.print(vulns_table)

        with open(Path(output_dir) / "vulns.json", "w") as f:
            json.dump(report.model_dump(), f, indent=2)
        console.print(Panel(f"Report saved to [blue]{output_dir}/vulns.json[/blue]"))
    else:
        console.print("[green]No vulnerabilities found![/green]")

@app.command()
def frida_patch(
    apk_path: str = typer.Argument(..., help="Path to input APK"),
    output_apk: str = typer.Option("patched.apk", "--output", "-o", help="Output patched APK"),
    frida_script: str = typer.Option(None, "--frida-script", help="Optional Frida script to embed"),
    keystore: str = typer.Option(None, "--keystore", help="Custom keystore for signing (default debug)"),
):
    """Patch Frida gadget into APK."""
    console.print(f"[bold]Patching Frida into {apk_path} → {output_apk}[/bold]")
    patch_frida(apk_path, output_apk, frida_script, keystore)

if __name__ == "__main__":
    app()
