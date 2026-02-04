"""Tests for injection detector."""

import pytest
from pathlib import Path

from vulnhunter.detectors.injection import InjectionDetector
from vulnhunter.utils.file_utils import FileInfo


@pytest.fixture
def detector():
    return InjectionDetector()


@pytest.fixture
def vulnerable_file():
    content = '''
import os
import subprocess

def run_command(user_input):
    os.system(f"echo {user_input}")

def run_subprocess(cmd):
    subprocess.run(cmd, shell=True)

def unsafe_eval(expr):
    return eval(expr)

def sql_query(user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
'''
    return FileInfo(
        path=Path("test.py"),
        relative_path=Path("test.py"),
        size=len(content),
        content=content,
        lines=content.splitlines(),
    )


@pytest.fixture
def safe_file():
    content = '''
import subprocess

def safe_subprocess(filename):
    subprocess.run(["cat", filename], shell=False)

def safe_query(user_id):
    query = "SELECT * FROM users WHERE id = ?"
    cursor.execute(query, (user_id,))
'''
    return FileInfo(
        path=Path("safe.py"),
        relative_path=Path("safe.py"),
        size=len(content),
        content=content,
        lines=content.splitlines(),
    )


@pytest.mark.asyncio
async def test_detects_os_system(detector, vulnerable_file):
    """Test detection of os.system command injection."""
    vulns = await detector.detect(vulnerable_file)
    os_system_vulns = [v for v in vulns if "os.system" in v.title]
    assert len(os_system_vulns) >= 1


@pytest.mark.asyncio
async def test_detects_subprocess_shell(detector, vulnerable_file):
    """Test detection of subprocess with shell=True."""
    vulns = await detector.detect(vulnerable_file)
    subprocess_vulns = [v for v in vulns if "subprocess" in v.title.lower()]
    assert len(subprocess_vulns) >= 1


@pytest.mark.asyncio
async def test_detects_eval(detector, vulnerable_file):
    """Test detection of eval code injection."""
    vulns = await detector.detect(vulnerable_file)
    eval_vulns = [v for v in vulns if "eval" in v.title.lower()]
    assert len(eval_vulns) >= 1


@pytest.mark.asyncio
async def test_detects_sql_injection(detector, vulnerable_file):
    """Test detection of SQL injection."""
    vulns = await detector.detect(vulnerable_file)
    sql_vulns = [v for v in vulns if "sql" in v.title.lower()]
    assert len(sql_vulns) >= 1


@pytest.mark.asyncio
async def test_safe_code_minimal_findings(detector, safe_file):
    """Test that safe code has minimal/no findings."""
    vulns = await detector.detect(safe_file)
    # Safe code should have few or no high-confidence findings
    high_confidence = [v for v in vulns if v.confidence > 0.8]
    assert len(high_confidence) == 0


@pytest.mark.asyncio
async def test_vulnerability_has_required_fields(detector, vulnerable_file):
    """Test that vulnerabilities have all required fields."""
    vulns = await detector.detect(vulnerable_file)
    assert len(vulns) > 0

    for vuln in vulns:
        assert vuln.title
        assert vuln.description
        assert vuln.file_path
        assert vuln.line_number > 0
        assert vuln.vuln_type == "injection"
        assert vuln.detector_name == "injection"
