from datetime import UTC, datetime, timedelta, timezone, tzinfo

import pytest

from app.core.clock import ensure_utc, format_utc_iso, utc_now


class _NullOffsetTZ(tzinfo):
    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str | None:
        return "NULL"


def test_utc_now_is_timezone_aware_utc() -> None:
    now = utc_now()

    assert isinstance(now, datetime)
    assert now.tzinfo is UTC
    assert now.utcoffset() == timedelta(0)


def test_ensure_utc_rejects_naive_datetime() -> None:
    naive = datetime(2026, 12, 23, 15, 0, 0)

    with pytest.raises(ValueError, match="timezone-aware"):
        ensure_utc(naive)


def test_ensure_utc_rejects_tzinfo_with_null_offset() -> None:
    ambiguous = datetime(2026, 12, 23, 15, 0, 0, tzinfo=_NullOffsetTZ())

    with pytest.raises(ValueError, match="timezone-aware"):
        ensure_utc(ambiguous)


def test_ensure_utc_is_idempotent_for_utc_datetime() -> None:
    original = datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC)

    converted = ensure_utc(original)

    assert converted.tzinfo is UTC
    assert converted == original


def test_ensure_utc_converts_non_utc_offset_to_utc() -> None:
    pkt = timezone(timedelta(hours=5))
    local_dt = datetime(2026, 12, 23, 20, 0, 0, tzinfo=pkt)

    converted = ensure_utc(local_dt)

    assert converted.tzinfo is UTC
    assert converted == datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC)


def test_format_utc_iso_uses_z_suffix() -> None:
    pkt = timezone(timedelta(hours=5))
    local_dt = datetime(2026, 12, 23, 20, 0, 0, 987654, tzinfo=pkt)

    assert format_utc_iso(local_dt) == "2026-12-23T15:00:00Z"


def test_format_utc_iso_rejects_naive_datetime() -> None:
    naive = datetime(2026, 12, 23, 15, 0, 0)

    with pytest.raises(ValueError, match="timezone-aware"):
        format_utc_iso(naive)
