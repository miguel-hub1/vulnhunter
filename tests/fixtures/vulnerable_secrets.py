"""Test fixture: Vulnerable code with hardcoded secrets."""

# Vulnerable: Hardcoded API keys
OPENAI_API_KEY = "sk-1234567890abcdefghijklmnopqrstuvwxyz1234567890ab"
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

# Vulnerable: Hardcoded password
DATABASE_PASSWORD = "super_secret_password_123!"

# Vulnerable: Hardcoded database URL with credentials
DATABASE_URL = "postgresql://admin:secretpassword@localhost:5432/mydb"

# Vulnerable: Stripe API key
STRIPE_KEY = "sk_live_abcdefghijklmnopqrstuvwxyz"

# Vulnerable: Private key in code
PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MxDPxPvPv+n
... (truncated for example)
-----END RSA PRIVATE KEY-----"""

# Vulnerable: Basic auth header
AUTH_HEADER = "Authorization: Basic YWRtaW46cGFzc3dvcmQ="


class Config:
    """Vulnerable configuration class."""

    # Vulnerable: Hardcoded secret key
    SECRET_KEY = "my-super-secret-key-12345"

    # Vulnerable: API key in class
    api_key = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"


# Safe examples for comparison
import os

# Safe: Using environment variables
SAFE_API_KEY = os.environ.get("API_KEY")
SAFE_SECRET = os.getenv("SECRET_KEY", "default-for-dev")

# Safe: Placeholder values
EXAMPLE_KEY = "your-api-key-here"
TEST_TOKEN = "xxxxxxxxxxxxxxxxxxxx"
