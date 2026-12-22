# Copyright (c) 2024. Licensed under the MIT License.
"""Defense-in-depth input validation helpers.

These are NOT a substitute for parameterized queries; always use
parameterized queries/escaping at the data layer. `reject_sql_injection`
matching structural injection patterns and `sanitize_input` rejecting
disallowed characters are defense-in-depth only.

Ordering matters: `reject_sql_injection` MUST be called on the RAW input
before `sanitize_input`, since `sanitize_input` rejects (rather than strips)
and no character deletion occurs before downstream matching.
"""

import logging
import re

logger = logging.getLogger(__name__)

__version__ = "0.1.0"

__all__ = ["sanitize_input", "reject_sql_injection", "validate_input"]

# Characters considered dangerous: control chars, quotes, semicolons,
# comment markers and backslashes commonly used in injection payloads.
_DANGEROUS_CHARS = re.compile(r"[<>'\";\\`\x00-\x1f\x7f]")

# Structural SQL-injection patterns (comments, tautologies, stacked-query
# separators, encoding tricks).
_SQL_INJECTION_PATTERNS = re.compile(
    r"(--|/\*|\*/|;\s*\w|\b(or|and)\b\s+\d+\s*=\s*\d+|"
    r"\bunion\b\s+\bselect\b|\bxp_cmdshell\b|\bmerge\b|\bcall\b|"
    r"\bchar\s*\(|0x[0-9a-fA-F]+)",
    re.IGNORECASE,
)


def _validate_str(text: str) -> None:
    """Raise TypeError if *text* is not a string."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")


def sanitize_input(text: str) -> str:
    """Reject *text* containing dangerous characters.

    Rejects (rather than strips) control characters, quotes, semicolons,
    backslashes, backticks and angle brackets that are commonly used in
    injection and XSS payloads. Escaping/parameterized queries must be
    done at the sink.

    Args:
        text: Raw user input.

    Returns:
        The input string, unchanged.

    Raises:
        ValueError: If disallowed characters are present.
    """
    _validate_str(text)
    if _DANGEROUS_CHARS.search(text):
        raise ValueError(
            f"Input contains disallowed characters: "
            f"{sorted(set(_DANGEROUS_CHARS.findall(text)))}"
        )
    return text


def reject_sql_injection(text: str) -> None:
    """Raise ValueError if *text* matches structural injection patterns.

    MUST be called on the RAW input before `sanitize_input`. Scans the
    input for structural SQL-injection patterns (comments, tautologies,
    stacked-query separators, encoding tricks) and raises if any are
    found. Plain English words do not trigger rejection.

    Args:
        text: Raw user input.

    Raises:
        ValueError: If an injection pattern is detected in the input.
    """
    _validate_str(text)
    match = _SQL_INJECTION_PATTERNS.search(text)
    if match:
        logger.warning(
            "SQL injection attempt detected: pattern=%r input=%r",
            match.group(0),
            text,
        )
        raise ValueError(
            f"SQL injection attempt detected: pattern '{match.group(0)}'"
        )


def validate_input(text: str) -> str:
    """Validate *text* and return the sanitized result.

    Enforces order: validates the type, calls `reject_sql_injection` on
    the RAW input, then returns `sanitize_input(text)`.

    Args:
        text: Raw user input.

    Returns:
        The validated input string.

    Raises:
        TypeError: If *text* is not a string.
        ValueError: If an injection pattern or disallowed characters are
            detected.
    """
    _validate_str(text)
    reject_sql_injection(text)
    return sanitize_input(text)
