"""A tiny clinic-reminder service used to demonstrate a secure CI/CD pipeline.

All data is synthetic. Each function is the fixed version of a weakness that
Bandit flags in examples/insecure_app.py.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import subprocess

ITERATIONS = 600_000  # OWASP 2023 guidance for PBKDF2-HMAC-SHA256


def hash_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    """Hash a password with a random salt (fixes weak MD5 hashing)."""
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return salt, digest


def verify_password(password: str, salt: bytes, expected: bytes) -> bool:
    """Compare in constant time so timing does not leak the hash."""
    return hmac.compare_digest(hash_password(password, salt)[1], expected)


def ping_host(host: str) -> list[str]:
    """Build a ping command safely (fixes shell injection).

    The host must be a real IP address, and the command is a list, so no shell
    ever sees user input. Returns the command instead of running it so tests
    stay offline.
    """
    ipaddress.ip_address(host)  # raises ValueError for "8.8.8.8; rm -rf /"
    return ["ping", "-c", "1", host]


def run(cmd: list[str]) -> int:
    # Reviewed: list arguments, no shell, host validated by ping_host().
    return subprocess.run(cmd, check=False).returncode  # nosec B603


def load_settings(text: str) -> dict:
    """Parse settings as JSON (fixes unsafe pickle/eval deserialization)."""
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("settings must be a JSON object")
    return data
