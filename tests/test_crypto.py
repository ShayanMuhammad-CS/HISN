import hashlib
from datetime import UTC, datetime
from decimal import Decimal

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from app.core.canonical import serialize_canonical_transaction
from app.core.crypto import (
    MIN_RSA_MODULUS_BITS,
    RSA_PSS_SALT_LENGTH,
    load_rsa_public_key_pem,
    public_key_fingerprint_sha256,
    verify_rsa_pss_signature,
)


def _generate_rsa_keypair(key_size: int = 2048) -> tuple[rsa.RSAPrivateKey, bytes]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_key, public_pem


def _sign_pss(
    private_key: rsa.RSAPrivateKey,
    payload: bytes,
    salt_length: int = RSA_PSS_SALT_LENGTH,
) -> bytes:
    return private_key.sign(
        payload,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=salt_length,
        ),
        hashes.SHA256(),
    )


def _sample_canonical_payload(amount: str = "250.00") -> bytes:
    return serialize_canonical_transaction(
        {
            "version": 1,
            "transaction_id": "550e8400-e29b-41d4-a716-446655440000",
            "customer_id": 101,
            "sender_account_id": 102,
            "recipient_account_id": 204,
            "amount": Decimal(amount),
            "currency": "PKR",
            "challenge": "dGVzdC1jaGFsbGVuZ2Utbm9uY2UtMDAwMDAwMDAwMDA",
            "expires_at": datetime(2026, 12, 23, 15, 0, 0, tzinfo=UTC),
        }
    )


@pytest.fixture(scope="module")
def rsa2048_pair() -> tuple[rsa.RSAPrivateKey, bytes]:
    return _generate_rsa_keypair(2048)


@pytest.fixture(scope="module")
def other_rsa2048_pair() -> tuple[rsa.RSAPrivateKey, bytes]:
    return _generate_rsa_keypair(2048)


def test_constants_match_architecture() -> None:
    assert MIN_RSA_MODULUS_BITS == 2048
    assert RSA_PSS_SALT_LENGTH == 32


def test_valid_rsa2048_signature_verifies(
    rsa2048_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    private_key, public_pem = rsa2048_pair
    payload = _sample_canonical_payload()
    signature = _sign_pss(private_key, payload, salt_length=32)

    assert verify_rsa_pss_signature(public_pem, payload, signature) is True
    assert verify_rsa_pss_signature(public_pem.decode("ascii"), payload, signature) is True
    assert verify_rsa_pss_signature(load_rsa_public_key_pem(public_pem), payload, signature) is True


def test_modified_payload_fails_verification(
    rsa2048_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    private_key, public_pem = rsa2048_pair
    payload = _sample_canonical_payload("250.00")
    tampered = _sample_canonical_payload("250.01")
    signature = _sign_pss(private_key, payload)

    assert verify_rsa_pss_signature(public_pem, tampered, signature) is False


def test_modified_signature_fails_verification(
    rsa2048_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    private_key, public_pem = rsa2048_pair
    payload = _sample_canonical_payload()
    sig = bytearray(_sign_pss(private_key, payload))
    sig[-1] ^= 0xFF

    assert verify_rsa_pss_signature(public_pem, payload, bytes(sig)) is False
    assert verify_rsa_pss_signature(public_pem, payload, b"") is False


def test_wrong_public_key_fails_verification(
    rsa2048_pair: tuple[rsa.RSAPrivateKey, bytes],
    other_rsa2048_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    private_key, _ = rsa2048_pair
    _, other_public_pem = other_rsa2048_pair
    payload = _sample_canonical_payload()
    signature = _sign_pss(private_key, payload)

    assert verify_rsa_pss_signature(other_public_pem, payload, signature) is False


def test_salt_length_32_enforced(
    rsa2048_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    private_key, public_pem = rsa2048_pair
    payload = _sample_canonical_payload()
    wrong_salt_sig = _sign_pss(private_key, payload, salt_length=0)

    assert verify_rsa_pss_signature(public_pem, payload, wrong_salt_sig) is False


@pytest.mark.parametrize(
    "bad_pem",
    [
        b"",
        b"   ",
        b"not a pem key",
        b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
    ],
)
def test_malformed_pem_rejected(bad_pem: bytes) -> None:
    with pytest.raises(ValueError):
        load_rsa_public_key_pem(bad_pem)


def test_private_key_pem_rejected(
    rsa2048_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    private_key, _ = rsa2048_pair
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    with pytest.raises(ValueError, match="(?i)private"):
        load_rsa_public_key_pem(private_pem)


def test_non_rsa_public_key_rejected() -> None:
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_pub_pem = ec_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with pytest.raises(ValueError, match="RSA"):
        load_rsa_public_key_pem(ec_pub_pem)


def test_rsa_key_below_2048_bits_rejected() -> None:
    _, weak_pub_pem = _generate_rsa_keypair(1024)

    with pytest.raises(ValueError, match="2048"):
        load_rsa_public_key_pem(weak_pub_pem)


def test_fingerprint_matches_independent_sha256_over_der_spki(
    rsa2048_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    private_key, public_pem = rsa2048_pair
    der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    expected = hashlib.sha256(der).hexdigest()

    assert public_key_fingerprint_sha256(public_pem) == expected
    assert len(expected) == 64


def test_equivalent_pem_formatting_produces_identical_fingerprint(
    rsa2048_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    _, public_pem = rsa2048_pair
    crlf_pem = public_pem.decode("ascii").replace("\n", "\r\n")
    padded_pem = f"\n  {public_pem.decode('ascii')}  \n"

    fp1 = public_key_fingerprint_sha256(public_pem)
    fp2 = public_key_fingerprint_sha256(crlf_pem)
    fp3 = public_key_fingerprint_sha256(padded_pem)

    assert fp1 == fp2 == fp3


def test_concatenated_public_key_pem_blocks_rejected(
    rsa2048_pair: tuple[rsa.RSAPrivateKey, bytes],
    other_rsa2048_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    _, pub1 = rsa2048_pair
    _, pub2 = other_rsa2048_pair
    combined = pub1 + b"\n" + pub2

    with pytest.raises(ValueError, match="exactly one"):
        load_rsa_public_key_pem(combined)


def test_trailing_or_leading_garbage_around_pem_rejected(
    rsa2048_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    _, pub = rsa2048_pair

    with pytest.raises(ValueError):
        load_rsa_public_key_pem(pub + b"trailing-garbage")

    with pytest.raises(ValueError):
        load_rsa_public_key_pem(b"leading-garbage\n" + pub)


def test_pkcs1_rsa_public_key_pem_rejected(
    rsa2048_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    private_key, _ = rsa2048_pair
    pkcs1_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.PKCS1,
    )

    with pytest.raises(ValueError, match="SubjectPublicKeyInfo"):
        load_rsa_public_key_pem(pkcs1_pem)


def test_direct_private_key_object_and_non_bytes_inputs_rejected(
    rsa2048_pair: tuple[rsa.RSAPrivateKey, bytes],
) -> None:
    private_key, public_pem = rsa2048_pair
    payload = _sample_canonical_payload()
    signature = _sign_pss(private_key, payload)

    with pytest.raises(TypeError):
        public_key_fingerprint_sha256(private_key)  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        verify_rsa_pss_signature(private_key, payload, signature)  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        verify_rsa_pss_signature(public_pem, "not-bytes", signature)  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        verify_rsa_pss_signature(public_pem, payload, "not-bytes")  # type: ignore[arg-type]
