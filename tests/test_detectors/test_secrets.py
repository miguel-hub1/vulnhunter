"""Tests for secrets detector."""

import pytest
from pathlib import Path

from vulnhunter.detectors.secrets import SecretsDetector
from vulnhunter.utils.file_utils import FileInfo


@pytest.fixture
def detector():
    return SecretsDetector()


@pytest.fixture
def vulnerable_file():
    content = '''
# API Keys
OPENAI_KEY = "sk-1234567890abcdefghijklmnopqrstuvwxyz1234567890ab"
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

# Passwords
PASSWORD = "super_secret_password_123"
DATABASE_URL = "postgresql://admin:secretpass@localhost/db"

# Private key
KEY = """-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA...
-----END RSA PRIVATE KEY-----"""
'''
    return FileInfo(
        path=Path("secrets.py"),
        relative_path=Path("secrets.py"),
        size=len(content),
        content=content,
        lines=content.splitlines(),
    )


@pytest.fixture
def safe_file():
    content = '''
import os

# Safe: environment variables
API_KEY = os.environ.get("API_KEY")
SECRET = os.getenv("SECRET_KEY")

# Safe: placeholders
EXAMPLE_KEY = "your-api-key-here"
TEST_KEY = "xxxxxxxxxxxxxxxxxxxx"

# Safe: test values
DEBUG_TOKEN = "test-token-for-development"
'''
    return FileInfo(
        path=Path("safe_config.py"),
        relative_path=Path("safe_config.py"),
        size=len(content),
        content=content,
        lines=content.splitlines(),
    )


@pytest.mark.asyncio
async def test_detects_openai_key(detector, vulnerable_file):
    """Test detection of OpenAI API key."""
    vulns = await detector.detect(vulnerable_file)
    openai_vulns = [v for v in vulns if "openai" in v.title.lower()]
    assert len(openai_vulns) >= 1


@pytest.mark.asyncio
async def test_detects_aws_key(detector, vulnerable_file):
    """Test detection of AWS access key."""
    vulns = await detector.detect(vulnerable_file)
    aws_vulns = [v for v in vulns if "aws" in v.title.lower()]
    assert len(aws_vulns) >= 1


@pytest.mark.asyncio
async def test_detects_github_token(detector, vulnerable_file):
    """Test detection of GitHub token."""
    vulns = await detector.detect(vulnerable_file)
    github_vulns = [v for v in vulns if "github" in v.title.lower()]
    assert len(github_vulns) >= 1


@pytest.mark.asyncio
async def test_detects_hardcoded_password(detector, vulnerable_file):
    """Test detection of hardcoded password."""
    vulns = await detector.detect(vulnerable_file)
    password_vulns = [v for v in vulns if "password" in v.title.lower()]
    assert len(password_vulns) >= 1


@pytest.mark.asyncio
async def test_detects_private_key(detector, vulnerable_file):
    """Test detection of private key."""
    vulns = await detector.detect(vulnerable_file)
    key_vulns = [v for v in vulns if "private key" in v.title.lower()]
    assert len(key_vulns) >= 1


@pytest.mark.asyncio
async def test_safe_code_allowlisted(detector, safe_file):
    """Test that safe/allowlisted patterns are not flagged."""
    vulns = await detector.detect(safe_file)
    # Environment variable patterns should be allowlisted
    # Placeholder patterns should be allowlisted
    assert len(vulns) == 0


@pytest.mark.asyncio
async def test_secrets_are_redacted(detector, vulnerable_file):
    """Test that secrets are redacted in descriptions."""
    vulns = await detector.detect(vulnerable_file)
    for vuln in vulns:
        # Check that full secret isn't exposed
        if "sk-1234567890" in vuln.description:
            # Should be redacted with asterisks
            assert "*" in vuln.description
