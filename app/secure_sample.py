"""
Secure Sample Application (Remediated Code)
Demonstrating secure implementation adhering to OWASP Top 10 standards:
- Secrets isolated via environment variables
- Parameterized database queries with bound parameters
- Modern salted hashing with bcrypt
- Ephemeral, expiring sessions with cryptographically secure tokens
"""

import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional
import bcrypt


# OWASP A01 Remediated: Secrets isolated via environment variables
def get_stripe_api_key() -> str:
    """Retrieve Stripe API key from environment variables without hardcoded defaults."""
    api_key = os.environ.get("STRIPE_API_KEY")
    if not api_key:
        raise ValueError("Missing mandatory environment variable: STRIPE_API_KEY")
    return api_key


def get_database_url() -> str:
    """Retrieve Database URL from environment variables."""
    return os.environ.get("DATABASE_URL", "sqlite:///prod.db")


# OWASP A02 Remediated: Modern salted hashing using bcrypt
def hash_password_secure(password: str) -> str:
    """Hash password using bcrypt with automatic salt generation and work factor."""
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password_secure(password: str, hashed_password: str) -> bool:
    """Verify password against bcrypt hash in constant time."""
    return bcrypt.checkpw(password.encode("utf-8"), hashed_password.encode("utf-8"))


# OWASP A03 Remediated: Parameterized queries with bound parameters
def get_user_by_username(db_path: str, username: str) -> Optional[Dict[str, Any]]:
    """Secure query execution utilizing parameterized queries to prevent SQL Injection."""
    with sqlite3.connect(db_path) as conn:
        cursor = conn.cursor()
        # Parameterized query with '?' placeholder
        cursor.execute(
            "SELECT id, username, email, role FROM users WHERE username = ?",
            (username,),
        )
        row = cursor.fetchone()
        if row:
            return {"id": row[0], "username": row[1], "email": row[2], "role": row[3]}
        return None


# OWASP A07 Remediated: Expiring sessions with cryptographically secure session tokens
ACTIVE_SESSIONS: Dict[str, Dict[str, Any]] = {}
SESSION_DURATION_MINUTES = 30


def authenticate_user_secure(
    db_path: str, username: str, candidate_password: str
) -> Dict[str, Any]:
    """Secure authentication with bcrypt verification and time-bounded sessions."""
    with sqlite3.connect(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, username, password_hash FROM users WHERE username = ?",
            (username,),
        )
        user = cursor.fetchone()

    if not user:
        return {"status": "failed", "error": "Invalid credentials"}

    user_id, uname, stored_hash = user[0], user[1], user[2]
    if not verify_password_secure(candidate_password, stored_hash):
        return {"status": "failed", "error": "Invalid credentials"}

    # Generate cryptographically secure random session token
    session_id = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=SESSION_DURATION_MINUTES)

    ACTIVE_SESSIONS[session_id] = {
        "user_id": user_id,
        "username": uname,
        "created_at": now.isoformat(),
        "expires_at": expires_at.isoformat(),
    }

    return {"status": "authenticated", "session_id": session_id, "expires_at": expires_at.isoformat()}
