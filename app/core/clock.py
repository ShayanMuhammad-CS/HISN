"""Centralized UTC-aware clock helpers for HISN."""

from datetime import UTC, datetime


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(UTC)


def ensure_utc(value: datetime) -> datetime:
    """Ensure a datetime is timezone-aware and convert it to UTC.

    Raises:
        ValueError: If ``value`` is a naive datetime (no timezone info).
    """
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Datetime must be timezone-aware.")
    return value.astimezone(UTC)


def format_utc_iso(value: datetime) -> str:
    """Format a timezone-aware datetime as canonical UTC ISO-8601 with trailing 'Z'."""
    utc_dt = ensure_utc(value).replace(microsecond=0)
    return utc_dt.isoformat().replace("+00:00", "Z")
