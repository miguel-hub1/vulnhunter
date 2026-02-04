"""Report generation for VulnHunter scan results."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Optional, Any

from vulnhunter.config import Config, OutputFormat, Severity
from vulnhunter.core.scanner import ScanResult
from vulnhunter.core.patcher import Patch


class ReportGenerator:
    """Generates reports from scan results."""

    def __init__(self, config: Optional[Config] = None):
        self.config = config or Config.from_env()

    def generate(
        self,
        result: ScanResult,
        patches: Optional[list[Patch]] = None,
        output_path: Optional[Path] = None,
        format: Optional[OutputFormat] = None,
    ) -> str:
        """
        Generate a report from scan results.

        Args:
            result: Scan result to report on
            patches: Optional list of generated patches
            output_path: Optional path to write report to
            format: Output format (overrides config if provided)

        Returns:
            Report content as string
        """
        output_format = format or self.config.output.format

        if output_format == OutputFormat.JSON:
            content = self._generate_json(result, patches)
        elif output_format == OutputFormat.HTML:
            content = self._generate_html(result, patches)
        else:  # Default to markdown
            content = self._generate_markdown(result, patches)

        if output_path:
            output_path.write_text(content, encoding="utf-8")

        return content

    def _generate_json(
        self,
        result: ScanResult,
        patches: Optional[list[Patch]] = None,
    ) -> str:
        """Generate JSON report."""
        report: dict[str, Any] = {
            "vulnhunter_version": "0.1.0",
            "scan_time": result.scan_time.isoformat(),
            "target": str(result.target_path),
            "stats": {
                "files_scanned": result.stats.files_scanned,
                "files_skipped": result.stats.files_skipped,
                "total_lines": result.stats.total_lines,
                "vulnerabilities_found": result.stats.vulnerabilities_found,
                "by_severity": {
                    "critical": result.stats.critical_count,
                    "high": result.stats.high_count,
                    "medium": result.stats.medium_count,
                    "low": result.stats.low_count,
                    "info": result.stats.info_count,
                },
                "scan_duration_seconds": result.stats.scan_duration_seconds,
            },
            "vulnerabilities": [v.to_dict() for v in result.vulnerabilities],
            "errors": result.errors,
        }

        if patches:
            report["patches"] = [p.to_dict() for p in patches if p.is_valid]

        return json.dumps(report, indent=2, default=str)

    def _generate_markdown(
        self,
        result: ScanResult,
        patches: Optional[list[Patch]] = None,
    ) -> str:
        """Generate Markdown report."""
        lines: list[str] = []

        # Header
        lines.append("# VulnHunter Security Scan Report")
        lines.append("")
        lines.append(f"**Scan Date:** {result.scan_time.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"**Target:** `{result.target_path}`")
        lines.append("")

        # Summary
        lines.append("## Summary")
        lines.append("")
        lines.append(f"- **Files Scanned:** {result.stats.files_scanned}")
        lines.append(f"- **Total Lines:** {result.stats.total_lines:,}")
        lines.append(f"- **Vulnerabilities Found:** {result.stats.vulnerabilities_found}")
        lines.append(f"- **Scan Duration:** {result.stats.scan_duration_seconds:.2f}s")
        lines.append("")

        # Severity breakdown
        lines.append("### Severity Breakdown")
        lines.append("")
        lines.append("| Severity | Count |")
        lines.append("|----------|-------|")
        lines.append(f"| Critical | {result.stats.critical_count} |")
        lines.append(f"| High | {result.stats.high_count} |")
        lines.append(f"| Medium | {result.stats.medium_count} |")
        lines.append(f"| Low | {result.stats.low_count} |")
        lines.append(f"| Info | {result.stats.info_count} |")
        lines.append("")

        # Vulnerabilities
        if result.vulnerabilities:
            lines.append("## Vulnerabilities")
            lines.append("")

            # Group by severity
            for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
                vulns = result.get_by_severity(severity)
                if not vulns:
                    continue

                lines.append(f"### {severity.value.upper()} ({len(vulns)})")
                lines.append("")

                for i, vuln in enumerate(vulns, 1):
                    lines.append(f"#### {i}. {vuln.title}")
                    lines.append("")
                    lines.append(f"**File:** `{vuln.file_path}:{vuln.line_number}`")
                    lines.append(f"**Type:** {vuln.vuln_type}")
                    if vuln.cwe_id:
                        lines.append(f"**CWE:** {vuln.cwe_id}")
                    lines.append(f"**Confidence:** {vuln.confidence:.0%}")
                    lines.append("")
                    lines.append(f"**Description:** {vuln.description}")
                    lines.append("")

                    if vuln.code_snippet:
                        lines.append("**Code:**")
                        lines.append("```python")
                        lines.append(vuln.code_snippet)
                        lines.append("```")
                        lines.append("")

                    lines.append(f"**Recommendation:** {vuln.recommendation}")
                    lines.append("")

                    # Add patch if available
                    if patches:
                        patch = next(
                            (p for p in patches if p.vulnerability == vuln and p.is_valid),
                            None
                        )
                        if patch and patch.has_changes:
                            lines.append("**Suggested Fix:**")
                            lines.append("```diff")
                            lines.append(patch.diff)
                            lines.append("```")
                            lines.append("")

                    lines.append("---")
                    lines.append("")
        else:
            lines.append("## No Vulnerabilities Found")
            lines.append("")
            lines.append("No security vulnerabilities were detected in the scanned code.")
            lines.append("")

        # Errors
        if result.errors:
            lines.append("## Scan Errors")
            lines.append("")
            for error in result.errors:
                lines.append(f"- {error}")
            lines.append("")

        # Footer
        lines.append("---")
        lines.append("*Generated by VulnHunter*")

        return "\n".join(lines)

    def _generate_html(
        self,
        result: ScanResult,
        patches: Optional[list[Patch]] = None,
    ) -> str:
        """Generate HTML report."""
        severity_colors = {
            Severity.CRITICAL: "#dc3545",
            Severity.HIGH: "#fd7e14",
            Severity.MEDIUM: "#ffc107",
            Severity.LOW: "#17a2b8",
            Severity.INFO: "#6c757d",
        }

        html_parts: list[str] = []

        # HTML head
        html_parts.append("""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VulnHunter Security Report</title>
    <style>
        * { box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            line-height: 1.6;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background: #f5f5f5;
        }
        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 20px;
        }
        .header h1 { margin: 0 0 10px 0; }
        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 20px;
        }
        .stat-card {
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        .stat-card h3 { margin: 0; color: #666; font-size: 14px; }
        .stat-card .value { font-size: 32px; font-weight: bold; color: #333; }
        .severity-badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            color: white;
            font-weight: bold;
            font-size: 12px;
            text-transform: uppercase;
        }
        .vuln-card {
            background: white;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 15px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            border-left: 4px solid;
        }
        .vuln-card h3 { margin: 0 0 10px 0; }
        .vuln-meta { color: #666; font-size: 14px; margin-bottom: 10px; }
        pre {
            background: #2d2d2d;
            color: #f8f8f2;
            padding: 15px;
            border-radius: 5px;
            overflow-x: auto;
            font-size: 13px;
        }
        .recommendation {
            background: #e8f5e9;
            border-left: 4px solid #4caf50;
            padding: 10px 15px;
            margin-top: 15px;
        }
        .diff-add { color: #4caf50; }
        .diff-remove { color: #f44336; }
    </style>
</head>
<body>""")

        # Header
        html_parts.append(f"""
    <div class="header">
        <h1>VulnHunter Security Report</h1>
        <p>Scan Date: {result.scan_time.strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p>Target: <code>{result.target_path}</code></p>
    </div>""")

        # Stats
        html_parts.append("""
    <div class="stats">""")

        html_parts.append(f"""
        <div class="stat-card">
            <h3>Files Scanned</h3>
            <div class="value">{result.stats.files_scanned}</div>
        </div>
        <div class="stat-card">
            <h3>Total Lines</h3>
            <div class="value">{result.stats.total_lines:,}</div>
        </div>
        <div class="stat-card">
            <h3>Vulnerabilities</h3>
            <div class="value">{result.stats.vulnerabilities_found}</div>
        </div>
        <div class="stat-card">
            <h3>Scan Duration</h3>
            <div class="value">{result.stats.scan_duration_seconds:.1f}s</div>
        </div>""")

        html_parts.append("    </div>")

        # Severity summary
        html_parts.append("""
    <div class="stats">""")

        for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
            count = len(result.get_by_severity(severity))
            color = severity_colors[severity]
            html_parts.append(f"""
        <div class="stat-card">
            <h3 style="color: {color}">{severity.value.upper()}</h3>
            <div class="value" style="color: {color}">{count}</div>
        </div>""")

        html_parts.append("    </div>")

        # Vulnerabilities
        html_parts.append("    <h2>Vulnerabilities</h2>")

        if result.vulnerabilities:
            for vuln in sorted(result.vulnerabilities, key=lambda v: list(Severity).index(v.severity)):
                color = severity_colors[vuln.severity]
                html_parts.append(f"""
    <div class="vuln-card" style="border-left-color: {color}">
        <span class="severity-badge" style="background: {color}">{vuln.severity.value}</span>
        <h3>{self._escape_html(vuln.title)}</h3>
        <div class="vuln-meta">
            <strong>File:</strong> {self._escape_html(str(vuln.file_path))}:{vuln.line_number} |
            <strong>Type:</strong> {vuln.vuln_type}
            {f'| <strong>CWE:</strong> {vuln.cwe_id}' if vuln.cwe_id else ''}
        </div>
        <p>{self._escape_html(vuln.description)}</p>""")

                if vuln.code_snippet:
                    html_parts.append(f"""
        <pre>{self._escape_html(vuln.code_snippet)}</pre>""")

                html_parts.append(f"""
        <div class="recommendation">
            <strong>Recommendation:</strong> {self._escape_html(vuln.recommendation)}
        </div>
    </div>""")
        else:
            html_parts.append("""
    <div class="stat-card">
        <p>No security vulnerabilities were detected in the scanned code.</p>
    </div>""")

        # Footer
        html_parts.append("""
    <footer style="text-align: center; padding: 20px; color: #666;">
        Generated by VulnHunter
    </footer>
</body>
</html>""")

        return "\n".join(html_parts)

    def _escape_html(self, text: str) -> str:
        """Escape HTML special characters."""
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#39;")
        )

    def print_summary(self, result: ScanResult) -> None:
        """Print a summary to the console using rich."""
        try:
            from rich.console import Console
            from rich.table import Table
            from rich.panel import Panel

            console = Console()

            # Summary panel
            summary_text = f"""
Files Scanned: {result.stats.files_scanned}
Total Lines: {result.stats.total_lines:,}
Scan Duration: {result.stats.scan_duration_seconds:.2f}s
            """
            console.print(Panel(summary_text.strip(), title="Scan Summary"))

            # Severity table
            table = Table(title="Vulnerabilities by Severity")
            table.add_column("Severity", style="bold")
            table.add_column("Count", justify="right")

            severity_styles = {
                "critical": "bold red",
                "high": "bold orange1",
                "medium": "bold yellow",
                "low": "bold blue",
                "info": "bold dim",
            }

            table.add_row("Critical", str(result.stats.critical_count), style=severity_styles["critical"])
            table.add_row("High", str(result.stats.high_count), style=severity_styles["high"])
            table.add_row("Medium", str(result.stats.medium_count), style=severity_styles["medium"])
            table.add_row("Low", str(result.stats.low_count), style=severity_styles["low"])
            table.add_row("Info", str(result.stats.info_count), style=severity_styles["info"])
            table.add_row("Total", str(result.stats.vulnerabilities_found), style="bold")

            console.print(table)

        except ImportError:
            # Fallback to plain text
            print("\n=== Scan Summary ===")
            print(f"Files Scanned: {result.stats.files_scanned}")
            print(f"Vulnerabilities Found: {result.stats.vulnerabilities_found}")
            print(f"  Critical: {result.stats.critical_count}")
            print(f"  High: {result.stats.high_count}")
            print(f"  Medium: {result.stats.medium_count}")
            print(f"  Low: {result.stats.low_count}")
            print(f"  Info: {result.stats.info_count}")
