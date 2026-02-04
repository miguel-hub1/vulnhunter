"""Test fixture: Vulnerable code with code quality security issues."""

import pickle
import yaml
import random
import xml.etree.ElementTree as ET


# Vulnerable: Unsafe deserialization with pickle
def load_pickle_data(data):
    """Vulnerable: Pickle deserialization of untrusted data."""
    return pickle.loads(data)


def load_pickle_file(filepath):
    """Vulnerable: Loading pickle from file."""
    with open(filepath, "rb") as f:
        return pickle.load(f)


# Vulnerable: Unsafe YAML loading
def load_yaml_unsafe(yaml_string):
    """Vulnerable: YAML load without safe loader."""
    return yaml.load(yaml_string)


# Vulnerable: Path traversal
def read_user_file(filename):
    """Vulnerable: Path traversal - no validation."""
    with open("/var/data/" + filename, "r") as f:
        return f.read()


def read_file_formatted(user_path):
    """Vulnerable: Path traversal with f-string."""
    filepath = f"/uploads/{user_path}"
    with open(filepath, "r") as f:
        return f.read()


# Vulnerable: SSRF
def fetch_url(url):
    """Vulnerable: SSRF - fetching user-provided URL."""
    import requests
    return requests.get(url).text


def fetch_api(endpoint):
    """Vulnerable: SSRF with string formatting."""
    import requests
    url = f"https://api.example.com/{endpoint}"
    return requests.get(url).json()


# Vulnerable: XML parsing (XXE)
def parse_xml(xml_string):
    """Vulnerable: XML parsing without XXE protection."""
    return ET.fromstring(xml_string)


def parse_xml_file(filepath):
    """Vulnerable: XML file parsing."""
    tree = ET.parse(filepath)
    return tree.getroot()


# Vulnerable: Assert for security
def check_admin(user):
    """Vulnerable: Using assert for security check."""
    assert user.is_admin, "User must be admin"
    return True


def validate_token(token):
    """Vulnerable: Assert for validation."""
    assert token == "valid_token", "Invalid token"
    return True


# Vulnerable: Insecure random for security
def generate_token():
    """Vulnerable: Using random for security token."""
    token = "".join(random.choice("abcdef0123456789") for _ in range(32))
    return token


def generate_session_id():
    """Vulnerable: Random for session ID."""
    return random.randint(100000, 999999)


# Vulnerable: Bare except
def process_data(data):
    """Vulnerable: Bare except clause."""
    try:
        result = data["key"]
    except:
        result = None
    return result


# Safe examples for comparison
import secrets
import defusedxml.ElementTree as DefusedET


def load_yaml_safe(yaml_string):
    """Safe: Using safe_load."""
    return yaml.safe_load(yaml_string)


def read_file_safe(filename, base_dir="/var/data"):
    """Safe: Path validation."""
    import os
    filepath = os.path.realpath(os.path.join(base_dir, filename))
    if not filepath.startswith(os.path.realpath(base_dir)):
        raise ValueError("Invalid path")
    with open(filepath, "r") as f:
        return f.read()


def generate_token_safe():
    """Safe: Using secrets module."""
    return secrets.token_hex(32)


def check_admin_safe(user):
    """Safe: Using explicit exception."""
    if not user.is_admin:
        raise PermissionError("User must be admin")
    return True


def process_data_safe(data):
    """Safe: Catching specific exception."""
    try:
        result = data["key"]
    except KeyError:
        result = None
    return result
