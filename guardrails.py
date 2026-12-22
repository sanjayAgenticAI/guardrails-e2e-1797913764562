"""Input-validation guardrails module.

Provides small helpers for sanitizing user input and rejecting
SQL-injection attempts.
"""

import re

# Characters considered dangerous: control chars, quotes, semicolons,
# comment markers and backslashes commonly used in injection payloads.
_DANGEROUS_CHARS = re.compile(r"[<>'\";\\`\x00-\x1f\x7f]")

# SQL keywords that indicate an injection attempt.
_SQL_KEYWORDS = re.compile(
    r"\b(select|insert|update|delete|drop|alter|create|truncate|"
    r"exec|execute|union|grant|revoke)\b",
    re.IGNORECASE,
)


def sanitize_input(text: str) -> str:
    """Strip dangerous characters from *text*.

    Removes control characters, quotes, semicolons, backslashes,
    backticks and angle brackets that are commonly used in injection
    and XSS payloads.

    Args:
        text: Raw user input.

    Returns:
        The sanitized string.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    return _DANGEROUS_CHARS.sub("", text)


def reject_sql_injection(text: str) -> None:
    """Raise ValueError if *text* contains SQL keywords.

    Scans the input for common SQL keywords (SELECT, DROP, UNION, ...)
    and raises if any are found, blocking SQL-injection attempts.

    Args:
        text: Raw user input.

    Raises:
        ValueError: If SQL keywords are detected in the input.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    match = _SQL_KEYWORDS.search(text)
    if match:
        raise ValueError(
            f"SQL injection attempt detected: keyword '{match.group(0)}'"
        )
