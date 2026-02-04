"""Command-line interface for VulnHunter."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Optional

import click

from vulnhunter import __version__
from vulnhunter.config import Config, OutputFormat, LLMProvider
from vulnhunter.core.scanner import Scanner
from vulnhunter.core.patcher import Patcher
from vulnhunter.reports.generator import ReportGenerator


def get_console():
    """Get rich console, falling back to basic output."""
    try:
        from rich.console import Console
        return Console()
    except ImportError:
        return None


@click.group()
@click.version_option(version=__version__, prog_name="vulnhunter")
def main():
    """VulnHunter - AI-powered vulnerability detection and patching framework.

    Scan Python codebases for security vulnerabilities and generate patches.
    """
    pass


@main.command()
@click.argument("target", type=click.Path(exists=True))
@click.option(
    "--output", "-o",
    type=click.Path(),
    help="Output file path for the report",
)
@click.option(
    "--format", "-f",
    type=click.Choice(["json", "markdown", "html"]),
    default="markdown",
    help="Output format (default: markdown)",
)
@click.option(
    "--patch/--no-patch",
    default=False,
    help="Generate security patches for vulnerabilities",
)
@click.option(
    "--vuln-types",
    type=str,
    help="Comma-separated list of vulnerability types to scan for",
)
@click.option(
    "--exclude",
    type=str,
    help="Comma-separated list of directories to exclude",
)
@click.option(
    "--llm/--no-llm",
    default=False,
    help="Use LLM for deep analysis (requires API key)",
)
@click.option(
    "--provider",
    type=click.Choice(["openai", "anthropic"]),
    default="openai",
    help="LLM provider to use (default: openai)",
)
@click.option(
    "--verbose", "-v",
    is_flag=True,
    help="Enable verbose output",
)
@click.option(
    "--quiet", "-q",
    is_flag=True,
    help="Suppress output except for errors",
)
def scan(
    target: str,
    output: Optional[str],
    format: str,
    patch: bool,
    vuln_types: Optional[str],
    exclude: Optional[str],
    llm: bool,
    provider: str,
    verbose: bool,
    quiet: bool,
):
    """Scan a file or directory for security vulnerabilities.

    TARGET is the path to the file or directory to scan.

    Examples:

        vulnhunter scan ./my-project

        vulnhunter scan ./app.py --format json --output report.json

        vulnhunter scan ./src --patch --llm --provider anthropic
    """
    console = get_console()

    # Build configuration
    config = Config.from_env()
    config.output.verbose = verbose
    config.output.format = OutputFormat(format)

    if vuln_types:
        config.scan.vuln_types = [v.strip() for v in vuln_types.split(",")]

    if exclude:
        config.scan.exclude_dirs.extend([d.strip() for d in exclude.split(",")])

    if llm:
        config.llm.provider = LLMProvider(provider)

    # Validate config
    errors = config.validate()
    if llm and errors:
        click.echo(f"Configuration errors: {', '.join(errors)}", err=True)
        sys.exit(1)

    target_path = Path(target).resolve()

    if not quiet:
        if console:
            console.print(f"[bold]VulnHunter[/bold] v{__version__}")
            console.print(f"Scanning: [cyan]{target_path}[/cyan]")
        else:
            click.echo(f"VulnHunter v{__version__}")
            click.echo(f"Scanning: {target_path}")

    # Run scan
    scanner = Scanner(config=config)
    result = asyncio.run(scanner.scan_async(target_path))

    # Generate patches if requested
    patches = None
    if patch and result.vulnerabilities:
        if not quiet:
            if console:
                console.print("[yellow]Generating patches...[/yellow]")
            else:
                click.echo("Generating patches...")

        patcher = Patcher(config=config)
        if patcher.is_available():
            patches = asyncio.run(patcher.generate_patches(result.vulnerabilities))
        else:
            click.echo("Warning: LLM not available for patch generation", err=True)

    # Generate report
    report_gen = ReportGenerator(config=config)

    if not quiet:
        report_gen.print_summary(result)

    output_path = Path(output) if output else None
    report_content = report_gen.generate(
        result=result,
        patches=patches,
        output_path=output_path,
        format=OutputFormat(format),
    )

    # Output report
    if output_path:
        if not quiet:
            click.echo(f"\nReport saved to: {output_path}")
    elif not quiet:
        click.echo("\n" + "=" * 60)
        click.echo(report_content)

    # Exit with error code if critical/high vulnerabilities found
    if result.has_critical_or_high:
        sys.exit(1)


@main.command()
@click.argument("target", type=click.Path(exists=True))
@click.option(
    "--output", "-o",
    type=click.Path(),
    help="Output file for patches",
)
@click.option(
    "--apply/--no-apply",
    default=False,
    help="Apply patches directly to files (use with caution)",
)
@click.option(
    "--provider",
    type=click.Choice(["openai", "anthropic"]),
    default="openai",
    help="LLM provider to use",
)
def patch(
    target: str,
    output: Optional[str],
    apply: bool,
    provider: str,
):
    """Generate security patches for vulnerabilities in TARGET.

    First scans for vulnerabilities, then generates LLM-powered patches.

    Examples:

        vulnhunter patch ./my-project --output patches.diff

        vulnhunter patch ./app.py --provider anthropic
    """
    console = get_console()

    config = Config.from_env()
    config.llm.provider = LLMProvider(provider)

    errors = config.validate()
    if errors:
        click.echo(f"Configuration errors: {', '.join(errors)}", err=True)
        click.echo("Set OPENAI_API_KEY or ANTHROPIC_API_KEY environment variable.")
        sys.exit(1)

    target_path = Path(target).resolve()

    if console:
        console.print(f"[bold]VulnHunter Patch Generator[/bold]")
        console.print(f"Scanning: [cyan]{target_path}[/cyan]")
    else:
        click.echo("VulnHunter Patch Generator")
        click.echo(f"Scanning: {target_path}")

    # Scan for vulnerabilities
    scanner = Scanner(config=config)
    result = asyncio.run(scanner.scan_async(target_path))

    if not result.vulnerabilities:
        click.echo("No vulnerabilities found. Nothing to patch.")
        sys.exit(0)

    click.echo(f"Found {len(result.vulnerabilities)} vulnerabilities. Generating patches...")

    # Generate patches
    patcher = Patcher(config=config)
    patches = asyncio.run(patcher.generate_patches(result.vulnerabilities))

    valid_patches = [p for p in patches if p.is_valid and p.has_changes]

    if not valid_patches:
        click.echo("No valid patches could be generated.")
        sys.exit(1)

    click.echo(f"Generated {len(valid_patches)} valid patches.")

    # Output patches
    if output:
        output_path = Path(output)
        patcher.create_patch_file(valid_patches, output_path)
        click.echo(f"Patches saved to: {output_path}")
    else:
        for p in valid_patches:
            click.echo(f"\n--- Patch for: {p.vulnerability.title} ---")
            click.echo(f"File: {p.vulnerability.file_path}:{p.vulnerability.line_number}")
            click.echo(f"Explanation: {p.explanation}")
            click.echo("\nDiff:")
            click.echo(p.diff)

    if apply:
        click.echo("\nApplying patches...")
        applied = 0
        for p in valid_patches:
            try:
                content = p.vulnerability.file_path.read_text()
                new_content = patcher.apply_patch(p, content)
                if new_content and new_content != content:
                    p.vulnerability.file_path.write_text(new_content)
                    applied += 1
                    click.echo(f"  Applied: {p.vulnerability.file_path}")
            except Exception as e:
                click.echo(f"  Failed: {p.vulnerability.file_path} - {e}", err=True)

        click.echo(f"\nApplied {applied}/{len(valid_patches)} patches.")


@main.command()
def detectors():
    """List available vulnerability detectors."""
    config = Config.from_env()
    scanner = Scanner(config=config)

    click.echo("Available Detectors:")
    click.echo("=" * 40)

    from vulnhunter.detectors import (
        InjectionDetector,
        SecretsDetector,
        InsecureConfigDetector,
        CodeQualityDetector,
    )

    detectors_info = [
        (InjectionDetector, "injection"),
        (SecretsDetector, "secrets"),
        (InsecureConfigDetector, "insecure_config"),
        (CodeQualityDetector, "code_quality"),
    ]

    for detector_class, vuln_type in detectors_info:
        click.echo(f"\n[{vuln_type}] {detector_class.name}")
        click.echo(f"  {detector_class.description}")


@main.command()
def init():
    """Initialize VulnHunter configuration in current directory."""
    env_example = Path(".env.example")
    env_file = Path(".env")

    if env_file.exists():
        click.echo(".env file already exists.")
        if not click.confirm("Overwrite?"):
            sys.exit(0)

    config_content = """# VulnHunter Configuration

# LLM Provider API Keys (at least one required for --llm and patch features)
OPENAI_API_KEY=
ANTHROPIC_API_KEY=

# Default LLM Provider (openai or anthropic)
VULNHUNTER_LLM_PROVIDER=openai

# Default models
VULNHUNTER_OPENAI_MODEL=gpt-4o
VULNHUNTER_ANTHROPIC_MODEL=claude-sonnet-4-20250514

# Scanning options
VULNHUNTER_MAX_FILE_SIZE=1048576
VULNHUNTER_EXCLUDE_DIRS=.git,.venv,venv,node_modules,__pycache__

# Output options
VULNHUNTER_OUTPUT_FORMAT=markdown
VULNHUNTER_VERBOSE=false
"""

    env_file.write_text(config_content)
    click.echo(f"Created {env_file}")
    click.echo("\nEdit .env to add your API keys for LLM-powered features.")


if __name__ == "__main__":
    main()
