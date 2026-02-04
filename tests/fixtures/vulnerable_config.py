"""Test fixture: Vulnerable code with insecure configurations."""

from flask import Flask
import hashlib
import ssl
import requests

app = Flask(__name__)

# Vulnerable: Debug mode enabled
DEBUG = True
app.debug = True

# Vulnerable: Hardcoded secret key
SECRET_KEY = "hardcoded-secret-key-for-flask"

# Vulnerable: Weak cryptography - MD5
def hash_password_md5(password):
    """Vulnerable: Using MD5 for password hashing."""
    return hashlib.md5(password.encode()).hexdigest()


# Vulnerable: Weak cryptography - SHA1
def hash_data_sha1(data):
    """Vulnerable: Using SHA1."""
    return hashlib.sha1(data.encode()).hexdigest()


# Vulnerable: SSL verification disabled
def fetch_insecure(url):
    """Vulnerable: SSL verification disabled."""
    response = requests.get(url, verify=False)
    return response.text


# Vulnerable: Certificate validation disabled
def create_insecure_context():
    """Vulnerable: Creating insecure SSL context."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


# Vulnerable: Permissive CORS
CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*"
}


# Vulnerable: Binding to all interfaces
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)


# Safe examples for comparison
import os

# Safe: Using environment variable for debug
SAFE_DEBUG = os.getenv("DEBUG", "False").lower() == "true"

# Safe: Using environment variable for secret key
SAFE_SECRET_KEY = os.environ.get("SECRET_KEY")


def hash_password_safe(password):
    """Safe: Using SHA-256."""
    return hashlib.sha256(password.encode()).hexdigest()


def fetch_secure(url):
    """Safe: SSL verification enabled (default)."""
    response = requests.get(url)  # verify=True by default
    return response.text
