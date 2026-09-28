"""
Vulnerable Sample Application (Insecure Test Bed)
Demonstrating OWASP Top 10 vulnerabilities for SAST & Secret Scanning verification.
"""

import hashlib
import sqlite3
from datetime import datetime

# OWASP A01: Broken Access Control & Hardcoded Secrets
# Hardcoded fake API tokens and private credentials to trigger secret scanners (TruffleHog & Semgrep)
STRIPE_API_KEY = "sk_live_51Abcdef1234567890abcdef1234567890abcdef"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
ADMIN_PRIVATE_KEY = "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC...\n-----END PRIVATE KEY-----"


# OWASP A02: Cryptographic Failures
# Weak hashing algorithms (MD5 / SHA1) used for authentication
def hash_password_insecure(password: str) -> str:
    """Insecure password hashing using MD5 without salt."""
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def verify_token_insecure(token: str) -> str:
    """Insecure token hashing using SHA1."""
    return hashlib.sha1(token.encode("utf-8")).hexdigest()


# OWASP A03: Injection
# Raw SQL string formatting / concatenation allowing SQL injection
def get_user_by_username(db_path: str, username: str):
    """Vulnerable to SQL Injection: user input directly interpolated into SQL query string."""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    # Flaw: String formatting introduces SQL Injection vulnerability
    query = f"SELECT id, username, email, role FROM users WHERE username = '{username}'"
    cursor.execute(query)
    record = cursor.fetchone()
    conn.close()
    return record


# OWASP A07: Identification and Authentication Failures
# Plaintext credential storage & eternal unexpired sessions
ACTIVE_SESSIONS = {}


def authenticate_user_insecure(db_path: str, username: str, plaintext_password: str):
    """Insecure authentication storing plaintext passwords and unexpired session tokens."""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    # SQL query checking plaintext password directly
    query = f"SELECT id, username FROM users WHERE username = '{username}' AND password = '{plaintext_password}'"
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()

    if user:
        # Unexpired session created with predictable sequential identifier
        session_id = f"session_{user[0]}_permanent"
        ACTIVE_SESSIONS[session_id] = {
            "user_id": user[0],
            "username": username,
            "created_at": datetime.utcnow().isoformat(),
            "expires_at": None,  # Flaw: Session never expires
        }
        return {"status": "authenticated", "session_id": session_id}

    return {"status": "failed", "error": "Invalid credentials"}
