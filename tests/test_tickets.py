import base64
import json

import pytest

from app.core.exceptions import AuthenticationError
from app.core.tickets import (
    AES_256_KEY_BYTES,
    GCM_NONCE_BYTES,
    GCM_TAG_BYTES,
    TICKET_ALGORITHM,
    TICKET_ENVELOPE_VERSION,
    parse_ticket_header,
    seal_ticket,
    unseal_ticket,
)

KEY_A = bytes(range(32))
KEY_B = bytes(range(32, 64))
NONCE_1 = bytes(range(12))
NONCE_2 = bytes(range(12, 24))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode((data + "=" * (-len(data) % 4)).encode("ascii"))


def test_constants_match_architecture() -> None:
    assert AES_256_KEY_BYTES == 32
    assert GCM_NONCE_BYTES == 12
    assert GCM_TAG_BYTES == 16
    assert TICKET_ALGORITHM == "A256GCM"
    assert TICKET_ENVELOPE_VERSION == 1


def test_valid_round_trip_with_header_and_aad() -> None:
    payload = b'{"jti":"550e8400-e29b-41d4-a716-446655440000","sub":101}'
    aad = b"service:hisn-tx-gateway"

    token = seal_ticket(
        KEY_A,
        kid="as-key-1",
        ticket_type="TGT",
        plaintext=payload,
        aad=aad,
    )

    header = parse_ticket_header(token)
    assert header.v == 1
    assert header.alg == "A256GCM"
    assert header.kid == "as-key-1"
    assert header.typ == "TGT"

    recovered = unseal_ticket(
        token,
        KEY_A,
        expected_kid="as-key-1",
        expected_ticket_type="TGT",
        aad=aad,
    )
    assert recovered == payload


def test_seal_generates_distinct_nonces_and_ciphertexts() -> None:
    t1 = seal_ticket(KEY_A, kid="k1", ticket_type="SERVICE", plaintext=b"same")
    t2 = seal_ticket(KEY_A, kid="k1", ticket_type="SERVICE", plaintext=b"same")

    assert t1 != t2
    assert t1.split(".")[1] != t2.split(".")[1]


def test_wrong_key_rejected() -> None:
    token = seal_ticket(KEY_A, kid="k1", ticket_type="TGT", plaintext=b"secret-session-data")

    with pytest.raises(AuthenticationError):
        unseal_ticket(token, KEY_B)


def test_tampered_ciphertext_rejected() -> None:
    token = seal_ticket(KEY_A, kid="k1", ticket_type="SERVICE", plaintext=b"ticket-payload")
    header_b64, nonce_b64, ct_b64 = token.split(".")
    ct = bytearray(_b64url_decode(ct_b64))
    ct[0] ^= 0x01
    tampered = f"{header_b64}.{nonce_b64}.{_b64url_encode(bytes(ct))}"

    with pytest.raises(AuthenticationError):
        unseal_ticket(tampered, KEY_A)


def test_tampered_nonce_rejected() -> None:
    token = seal_ticket(
        KEY_A,
        kid="k1",
        ticket_type="SERVICE",
        plaintext=b"ticket-payload",
        nonce=NONCE_1,
    )
    header_b64, _, ct_b64 = token.split(".")
    tampered = f"{header_b64}.{_b64url_encode(NONCE_2)}.{ct_b64}"

    with pytest.raises(AuthenticationError):
        unseal_ticket(tampered, KEY_A)


def test_modified_or_missing_aad_rejected() -> None:
    token = seal_ticket(
        KEY_A,
        kid="k1",
        ticket_type="SERVICE",
        plaintext=b"ticket-payload",
        aad=b"svc:a",
    )

    with pytest.raises(AuthenticationError):
        unseal_ticket(token, KEY_A, aad=b"svc:b")

    with pytest.raises(AuthenticationError):
        unseal_ticket(token, KEY_A, aad=b"")


def test_tampered_header_rejected_even_if_reencoded() -> None:
    token = seal_ticket(KEY_A, kid="k1", ticket_type="TGT", plaintext=b"ticket-payload")
    _, nonce_b64, ct_b64 = token.split(".")
    forged_header = _b64url_encode(
        json.dumps(
            {"alg": "A256GCM", "kid": "k2", "typ": "TGT", "v": 1},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    )
    tampered = f"{forged_header}.{nonce_b64}.{ct_b64}"

    with pytest.raises(AuthenticationError):
        unseal_ticket(tampered, KEY_A)


def test_expected_kid_and_type_mismatch_rejected() -> None:
    token = seal_ticket(KEY_A, kid="as-key-1", ticket_type="TGT", plaintext=b"ticket-payload")

    with pytest.raises(AuthenticationError):
        unseal_ticket(token, KEY_A, expected_kid="as-key-2")

    with pytest.raises(AuthenticationError):
        unseal_ticket(token, KEY_A, expected_ticket_type="SERVICE")


@pytest.mark.parametrize(
    "bad_token",
    [
        "",
        "only-one-segment",
        "two.segments",
        "a.b.c.d",
        "not!b64.not!b64.not!b64",
        f"{_b64url_encode(b'not-json')}.{_b64url_encode(NONCE_1)}.{_b64url_encode(b'x' * 20)}",
        f"{_b64url_encode(b'{}')}.{_b64url_encode(NONCE_1)}.{_b64url_encode(b'x' * 20)}",
        (
            f"{_b64url_encode(b'{\"alg\":\"A256GCM\",\"kid\":\"k\",\"typ\":\"TGT\",\"v\":1}')}."
            f"{_b64url_encode(b'short')}.{_b64url_encode(b'x' * 20)}"
        ),
        (
            f"{_b64url_encode(b'{\"alg\":\"A256GCM\",\"kid\":\"k\",\"typ\":\"TGT\",\"v\":1}')}."
            f"{_b64url_encode(NONCE_1)}.{_b64url_encode(b'too-short')}"
        ),
    ],
)
def test_malformed_envelopes_rejected(bad_token: str) -> None:
    with pytest.raises(AuthenticationError):
        parse_ticket_header(bad_token)

    with pytest.raises(AuthenticationError):
        unseal_ticket(bad_token, KEY_A)


@pytest.mark.parametrize("bad_key", [b"", b"x" * 16, b"x" * 24, b"x" * 31, b"x" * 33])
def test_invalid_key_size_rejected(bad_key: bytes) -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        seal_ticket(bad_key, kid="k1", ticket_type="TGT", plaintext=b"payload")

    valid_token = seal_ticket(KEY_A, kid="k1", ticket_type="TGT", plaintext=b"payload")
    with pytest.raises(ValueError, match="32 bytes"):
        unseal_ticket(valid_token, bad_key)


@pytest.mark.parametrize("bad_nonce", [b"", b"x" * 8, b"x" * 11, b"x" * 13, b"x" * 16])
def test_invalid_nonce_size_rejected(bad_nonce: bytes) -> None:
    with pytest.raises(ValueError, match="12 bytes"):
        seal_ticket(
            KEY_A,
            kid="k1",
            ticket_type="TGT",
            plaintext=b"payload",
            nonce=bad_nonce,
        )


def test_invalid_input_types_rejected() -> None:
    with pytest.raises(TypeError):
        seal_ticket("not-bytes", kid="k1", ticket_type="TGT", plaintext=b"x")  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        seal_ticket(KEY_A, kid="k1", ticket_type="TGT", plaintext="not-bytes")  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        parse_ticket_header(123)  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        unseal_ticket("a.b.c", "not-bytes")  # type: ignore[arg-type]


def test_non_ascii_expected_kid_and_type_compared_safely() -> None:
    token = seal_ticket(
        KEY_A,
        kid="kérberos-1",
        ticket_type="tïcket-TGT",
        plaintext=b"non-ascii-check",
    )

    recovered = unseal_ticket(
        token,
        KEY_A,
        expected_kid="kérberos-1",
        expected_ticket_type="tïcket-TGT",
    )
    assert recovered == b"non-ascii-check"

    with pytest.raises(AuthenticationError):
        unseal_ticket(token, KEY_A, expected_kid="kérberos-2")

    with pytest.raises(AuthenticationError):
        unseal_ticket(token, KEY_A, expected_ticket_type="tïcket-SVC")


@pytest.mark.parametrize(
    "raw_header",
    [
        b'{"alg":"A256GCM","kid":"k1","kid":"k2","typ":"TGT","v":1}',
        b'{"v":1,"alg":"A256GCM","kid":"k1","typ":"TGT"}',
        b'{ "alg": "A256GCM", "kid": "k1", "typ": "TGT", "v": 1 }',
    ],
)
def test_duplicate_or_non_canonical_header_json_rejected(raw_header: bytes) -> None:
    token = f"{_b64url_encode(raw_header)}.{_b64url_encode(NONCE_1)}.{_b64url_encode(b'x' * 20)}"

    with pytest.raises(AuthenticationError):
        parse_ticket_header(token)

    with pytest.raises(AuthenticationError):
        unseal_ticket(token, KEY_A)
