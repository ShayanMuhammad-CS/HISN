import json
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal

import pytest
from pydantic import ValidationError

from app.core.canonical import (
    CanonicalTransactionPayload,
    serialize_canonical_transaction,
)

TX_ID = "550e8400-e29b-41d4-a716-446655440000"
CHALLENGE = "dGVzdC1jaGFsbGVuZ2Utbm9uY2UtMDAwMDAwMDAwMDA"
EXPIRES_UTC = datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC)


def _base_dict(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "version": 1,
        "transaction_id": TX_ID,
        "customer_id": 101,
        "sender_account_id": 102,
        "recipient_account_id": 204,
        "amount": Decimal("250.00"),
        "currency": "PKR",
        "challenge": CHALLENGE,
        "expires_at": EXPIRES_UTC,
    }
    data.update(overrides)
    return data


def test_exact_canonical_utf8_bytes_match_architecture_example() -> None:
    payload = CanonicalTransactionPayload(**_base_dict())

    raw = serialize_canonical_transaction(payload)

    expected = (
        f'{{"amount":"250.00","challenge":"{CHALLENGE}","currency":"PKR",'
        f'"customer_id":101,"expires_at":"2026-12-23T15:00:00Z",'
        f'"recipient_account_id":204,"sender_account_id":102,'
        f'"transaction_id":"{TX_ID}","version":1}}'
    ).encode()

    assert isinstance(raw, bytes)
    assert raw == expected


def test_equivalent_valid_inputs_produce_identical_bytes() -> None:
    pkt = timezone(timedelta(hours=5))
    from_model = CanonicalTransactionPayload(**_base_dict())
    from_dict = _base_dict(
        transaction_id=TX_ID.upper(),
        amount="250",
        expires_at=datetime(2026, 12, 23, 20, 0, 0, 999999, tzinfo=pkt),
    )
    from_decimal_one_dp = _base_dict(
        amount=Decimal("250.0"),
        expires_at="2026-12-23T20:00:00+05:00",
    )

    b1 = serialize_canonical_transaction(from_model)
    b2 = serialize_canonical_transaction(from_dict)
    b3 = serialize_canonical_transaction(from_decimal_one_dp)

    assert b1 == b2 == b3


def test_rejects_float_amount() -> None:
    with pytest.raises(ValidationError):
        serialize_canonical_transaction(_base_dict(amount=250.0))


def test_rejects_bool_for_ids_and_amount() -> None:
    with pytest.raises(ValidationError):
        serialize_canonical_transaction(_base_dict(amount=True))

    with pytest.raises(ValidationError):
        serialize_canonical_transaction(_base_dict(customer_id=True))

    with pytest.raises(ValidationError):
        serialize_canonical_transaction(_base_dict(sender_account_id=False))


@pytest.mark.parametrize(
    "bad_amount",
    [
        Decimal("NaN"),
        Decimal("Infinity"),
        Decimal("-Infinity"),
        "NaN",
        "Infinity",
        "-Infinity",
        Decimal("0.00"),
        Decimal("-10.00"),
        Decimal("10.123"),
        "10.123",
    ],
)
def test_rejects_non_finite_non_positive_or_overprecise_amounts(bad_amount: object) -> None:
    with pytest.raises(ValidationError):
        serialize_canonical_transaction(_base_dict(amount=bad_amount))


def test_rejects_naive_expiry_timestamp() -> None:
    naive = datetime(2026, 12, 23, 15, 0, 0)

    with pytest.raises(ValidationError):
        serialize_canonical_transaction(_base_dict(expires_at=naive))


def test_rejects_missing_required_field() -> None:
    for field in (
        "version",
        "transaction_id",
        "customer_id",
        "sender_account_id",
        "recipient_account_id",
        "amount",
        "currency",
        "challenge",
        "expires_at",
    ):
        data = _base_dict()
        del data[field]
        with pytest.raises(ValidationError):
            serialize_canonical_transaction(data)


@pytest.mark.parametrize(
    "extra_field,extra_value",
    [
        ("signature_b64", "abc"),
        ("private_key", "secret"),
        ("state", "EXECUTED"),
        ("transaction_type", "INTERNAL"),
    ],
)
def test_rejects_unexpected_or_server_only_fields(
    extra_field: str,
    extra_value: str,
) -> None:
    with pytest.raises(ValidationError):
        serialize_canonical_transaction(_base_dict(**{extra_field: extra_value}))


def test_rejects_same_sender_and_recipient_account() -> None:
    with pytest.raises(ValidationError):
        serialize_canonical_transaction(_base_dict(sender_account_id=102, recipient_account_id=102))


@pytest.mark.parametrize(
    "field,new_value",
    [
        ("transaction_id", "660e8400-e29b-41d4-a716-446655440000"),
        ("customer_id", 102),
        ("sender_account_id", 103),
        ("recipient_account_id", 205),
        ("amount", Decimal("250.01")),
        ("challenge", "b3RoZXItY2hhbGxlbmdlLW5vbmNlLTAwMDAwMDAwMDAw"),
        ("expires_at", datetime(2026, 12, 23, 15, 0, 1, tzinfo=UTC)),
    ],
)
def test_tampering_any_security_field_changes_serialized_bytes(
    field: str,
    new_value: object,
) -> None:
    baseline = serialize_canonical_transaction(_base_dict())
    tampered = serialize_canonical_transaction(_base_dict(**{field: new_value}))

    assert tampered != baseline


def test_rejects_invalid_version_currency_and_uuid() -> None:
    with pytest.raises(ValidationError):
        serialize_canonical_transaction(_base_dict(version=2))

    with pytest.raises(ValidationError):
        serialize_canonical_transaction(_base_dict(currency="USD"))

    with pytest.raises(ValidationError):
        serialize_canonical_transaction(_base_dict(transaction_id="not-a-uuid"))


def test_serialized_json_contains_no_nan_or_infinity_and_sorted_keys() -> None:
    raw = serialize_canonical_transaction(_base_dict())
    text = raw.decode("utf-8")
    parsed = json.loads(text)

    assert list(parsed.keys()) == sorted(parsed.keys())
    assert "NaN" not in text
    assert "Infinity" not in text


@pytest.mark.parametrize(
    "bad_challenge",
    [
        "",
        "abc=def",
        "abc====",
        "abc def",
        "abc\ndef",
        "abc\x00def",
        "abc\x1fdef",
        "abc+def",
        "abc/def",
        'abc"def',
        "abcédef",
        "abc🚀",
    ],
)
def test_rejects_non_base64url_challenge(bad_challenge: str) -> None:
    with pytest.raises(ValidationError):
        serialize_canonical_transaction(_base_dict(challenge=bad_challenge))


def test_accepts_decimal_18_2_maximum_amount() -> None:
    max_amount = Decimal("9999999999999999.99")
    raw = serialize_canonical_transaction(_base_dict(amount=max_amount))
    assert b'"amount":"9999999999999999.99"' in raw


@pytest.mark.parametrize(
    "too_large",
    [
        Decimal("10000000000000000.00"),
        "10000000000000000.00",
        "1E+30",
        "9" * 35,
        Decimal("9" * 35),
    ],
)
def test_rejects_amount_exceeding_decimal_18_2_max(too_large: object) -> None:
    with pytest.raises(ValidationError):
        serialize_canonical_transaction(_base_dict(amount=too_large))
