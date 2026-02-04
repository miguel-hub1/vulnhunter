"""Pytest configuration and shared fixtures."""

import pytest
import tempfile
from pathlib import Path

from vulnhunter.config import Config


@pytest.fixture
def config():
    """Create a test configuration."""
    return Config.from_env()


@pytest.fixture
def temp_dir():
    """Create a temporary directory for tests."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def sample_vulnerable_code():
    """Sample vulnerable Python code for testing."""
    return '''
import os
import subprocess
import pickle

# Command injection
def run_command(user_input):
    os.system(f"echo {user_input}")

# SQL injection
def get_user(user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return query

# Hardcoded secrets
API_KEY = "sk-1234567890abcdefghijklmnopqrstuvwxyz1234567890ab"
PASSWORD = "super_secret_password"

# Insecure config
DEBUG = True

# Unsafe deserialization
def load_data(data):
    return pickle.loads(data)

# Weak crypto
import hashlib
def hash_password(pwd):
    return hashlib.md5(pwd.encode()).hexdigest()
'''


@pytest.fixture
def sample_safe_code():
    """Sample safe Python code for testing."""
    return '''
import os
import subprocess
import hashlib
import secrets

def run_command(cmd_name):
    """Safe: using list arguments."""
    subprocess.run(["echo", cmd_name], shell=False)

def get_user(user_id):
    """Safe: parameterized query."""
    query = "SELECT * FROM users WHERE id = ?"
    return query, (user_id,)

# Safe: using environment variables
API_KEY = os.environ.get("API_KEY")
DEBUG = os.getenv("DEBUG", "False").lower() == "true"

def hash_password(pwd):
    """Safe: using SHA-256."""
    return hashlib.sha256(pwd.encode()).hexdigest()

def generate_token():
    """Safe: using secrets module."""
    return secrets.token_hex(32)
'''
