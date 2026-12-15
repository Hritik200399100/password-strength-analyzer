"""Breach check using the Have I Been Pwned "Pwned Passwords" range API.

Privacy: uses k-anonymity. Only the first 5 characters of the password's
SHA-1 hash are sent. The API returns every hash suffix sharing that prefix,
and the match is done locally, so the password (and its full hash) never
leaves your machine.
"""
from __future__ import annotations

import hashlib
import urllib.error
import urllib.request

API_URL = "https://api.pwnedpasswords.com/range/"


class HIBPError(Exception):
    """Raised when the breach lookup fails (network error, timeout, etc.)."""


def sha1_prefix_suffix(password: str) -> tuple[str, str]:
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def parse_range_response(body: str, suffix: str) -> int:
    """Find our hash suffix in the API response. Returns breach count (0 = not found)."""
    for line in body.splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip().upper() == suffix.upper():
            try:
                return int(count.strip())
            except ValueError:
                return 0
    return 0


def check_pwned(password: str, timeout: float = 5.0) -> int:
    """Return how many times the password appears in known breaches (0 = none found)."""
    prefix, suffix = sha1_prefix_suffix(password)
    request = urllib.request.Request(
        API_URL + prefix,
        headers={
            "User-Agent": "password-strength-analyzer",
            "Add-Padding": "true",  # hides the true response size from observers
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError) as exc:
        raise HIBPError(f"Breach lookup failed: {exc}") from exc
    return parse_range_response(body, suffix)
