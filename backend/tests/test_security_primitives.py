import pytest
from app.security.passwords import hash_password, verify_password

def test_password_hash_is_not_plaintext():
    encoded = hash_password("correct-horse-battery")
    assert encoded != "correct-horse-battery"
    assert verify_password("correct-horse-battery", encoded)
    assert not verify_password("wrong-password", encoded)

def test_short_password_rejected():
    with pytest.raises(ValueError):
        hash_password("short")
