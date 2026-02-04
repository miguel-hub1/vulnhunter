"""Tests for the main scanner."""

import pytest
from pathlib import Path
import tempfile
import os

from vulnhunter.core.scanner import Scanner, ScanResult
from vulnhunter.config import Config, Severity


@pytest.fixture
def temp_project():
    """Create a temporary project with vulnerable files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        # Create a vulnerable Python file
        vuln_file = Path(tmpdir) / "vulnerable.py"
        vuln_file.write_text('''
import os

def run_cmd(user_input):
    os.system(f"echo {user_input}")

API_KEY = "sk-1234567890abcdefghijklmnopqrstuvwxyz1234567890ab"

DEBUG = True
''')

        # Create a safe Python file
        safe_file = Path(tmpdir) / "safe.py"
        safe_file.write_text('''
import os

def get_api_key():
    return os.environ.get("API_KEY")

DEBUG = os.getenv("DEBUG", "False").lower() == "true"
''')

        yield tmpdir


@pytest.fixture
def scanner():
    config = Config.from_env()
    return Scanner(config=config)


def test_scanner_initialization(scanner):
    """Test scanner initializes correctly."""
    assert scanner is not None
    assert scanner.config is not None


@pytest.mark.asyncio
async def test_scan_directory(scanner, temp_project):
    """Test scanning a directory."""
    result = await scanner.scan_async(temp_project)

    assert isinstance(result, ScanResult)
    assert result.stats.files_scanned >= 2
    assert result.stats.vulnerabilities_found > 0


@pytest.mark.asyncio
async def test_scan_single_file(scanner, temp_project):
    """Test scanning a single file."""
    vuln_file = Path(temp_project) / "vulnerable.py"
    result = await scanner.scan_async(vuln_file)

    assert isinstance(result, ScanResult)
    assert result.stats.files_scanned == 1
    assert result.stats.vulnerabilities_found > 0


@pytest.mark.asyncio
async def test_scan_result_properties(scanner, temp_project):
    """Test ScanResult properties."""
    result = await scanner.scan_async(temp_project)

    assert result.has_vulnerabilities == (len(result.vulnerabilities) > 0)

    # Test filtering by severity
    for severity in Severity:
        by_severity = result.get_by_severity(severity)
        assert all(v.severity == severity for v in by_severity)

    # Test filtering by type
    injection_vulns = result.get_by_type("injection")
    assert all(v.vuln_type == "injection" for v in injection_vulns)


@pytest.mark.asyncio
async def test_scan_nonexistent_path(scanner):
    """Test scanning a nonexistent path."""
    result = await scanner.scan_async("/nonexistent/path/12345")

    assert len(result.errors) > 0


@pytest.mark.asyncio
async def test_scan_empty_directory(scanner):
    """Test scanning an empty directory."""
    with tempfile.TemporaryDirectory() as tmpdir:
        result = await scanner.scan_async(tmpdir)

        assert result.stats.files_scanned == 0
        assert result.stats.vulnerabilities_found == 0


def test_get_detector_names(scanner):
    """Test getting detector names."""
    names = scanner.get_detector_names()

    assert "injection" in names
    assert "secrets" in names
    assert "insecure_config" in names
    assert "code_quality" in names


@pytest.mark.asyncio
async def test_scan_respects_exclude_dirs(temp_project):
    """Test that excluded directories are skipped."""
    # Create a file in an excluded directory
    venv_dir = Path(temp_project) / ".venv"
    venv_dir.mkdir()
    (venv_dir / "excluded.py").write_text('API_KEY = "sk-secret"')

    config = Config.from_env()
    config.scan.exclude_dirs = [".venv"]
    scanner = Scanner(config=config)

    result = await scanner.scan_async(temp_project)

    # The .venv file should not be scanned
    scanned_paths = [v.file_path for v in result.vulnerabilities]
    assert not any(".venv" in str(p) for p in scanned_paths)


@pytest.mark.asyncio
async def test_scan_with_vuln_type_filter(temp_project):
    """Test filtering by vulnerability type."""
    config = Config.from_env()
    config.scan.vuln_types = ["injection"]
    scanner = Scanner(config=config)

    result = await scanner.scan_async(temp_project)

    # Should only have injection vulnerabilities
    for vuln in result.vulnerabilities:
        assert vuln.vuln_type == "injection"
