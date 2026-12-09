"""SecureAccess -> Food Atlas client: token contents and failure handling (no network needed)."""
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.services import foodatlas
from app.services.foodatlas import FoodAtlasClient, FoodAtlasError, sign_admin_token

_key = Ed25519PrivateKey.generate()
PRIV = _key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
PUB = _key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
ADMIN = {"id": "64b0c0ffee0000000000abcd", "username": "alice", "role": "Administrator"}
SID = "64b0c0ffee0000000000dcba"


def sign(admin):
    return sign_admin_token(admin, private_key_pem=PRIV, issuer="secureaccess", audience="food-atlas-admin", ttl_seconds=60)


def test_token_names_the_admin_and_is_short_lived():
    claims = jwt.decode(sign(ADMIN), PUB, algorithms=["EdDSA"], audience="food-atlas-admin", issuer="secureaccess")
    assert claims["sub"] == ADMIN["id"] and claims["username"] == "alice" and claims["role"] == "Administrator"
    assert claims["exp"] - claims["iat"] == 60 and claims["jti"]


def test_every_token_is_unique():
    assert sign(ADMIN) != sign(ADMIN)


def test_pem_with_escaped_newlines_works():
    token = sign_admin_token(ADMIN, private_key_pem=PRIV.replace("\n", "\\n"), issuer="i", audience="a")
    assert jwt.decode(token, PUB, algorithms=["EdDSA"], audience="a", issuer="i")["username"] == "alice"


def make_client(monkeypatch, behaviour):
    calls = []

    def fake_request(method, url, **kwargs):
        calls.append((method, url, kwargs))
        return behaviour(method, url, kwargs)

    monkeypatch.setattr(foodatlas.httpx, "request", fake_request)
    return FoodAtlasClient("https://fa.example.com/", sign, 5), calls


def test_request_shape(monkeypatch):
    client, calls = make_client(monkeypatch, lambda *a: httpx.Response(200, json={"changed": True}))
    assert client.approve(ADMIN, SID) == {"changed": True}
    method, url, kw = calls[0]
    assert (method, url) == ("POST", f"https://fa.example.com/api/internal/admin/submissions/{SID}/approve")
    assert kw["headers"]["Authorization"].startswith("Bearer ") and kw["follow_redirects"] is False


def test_reject_sends_reason(monkeypatch):
    client, calls = make_client(monkeypatch, lambda *a: httpx.Response(200, json={"changed": True}))
    client.reject(ADMIN, SID, "Duplicate")
    assert calls[0][2]["json"] == {"reason": "Duplicate"}


def test_bad_submission_id_never_reaches_the_network(monkeypatch):
    client, calls = make_client(monkeypatch, lambda *a: httpx.Response(200, json={}))
    for bad in ("../../etc/passwd", "123", "", SID.upper(), SID + "/x"):
        with pytest.raises(FoodAtlasError) as e:
            client.approve(ADMIN, bad)
        assert e.value.status_code == 404
    assert calls == []


@pytest.mark.parametrize("upstream,expected", [(404, 404), (409, 409), (422, 422), (401, 502), (403, 502), (503, 502), (500, 502)])
def test_upstream_errors_are_mapped(monkeypatch, upstream, expected):
    client, _ = make_client(monkeypatch, lambda *a: httpx.Response(upstream, json={"detail": "This submission was already rejected."}))
    with pytest.raises(FoodAtlasError) as e:
        client.approve(ADMIN, SID)
    assert e.value.status_code == expected


def test_conflict_detail_is_passed_through(monkeypatch):
    client, _ = make_client(monkeypatch, lambda *a: httpx.Response(409, json={"detail": "This submission was already rejected."}))
    with pytest.raises(FoodAtlasError) as e:
        client.approve(ADMIN, SID)
    assert "already rejected" in e.value.detail


def test_timeout_and_connection_errors(monkeypatch):
    def timeout(*a):
        raise httpx.TimeoutException("slow")

    def down(*a):
        raise httpx.ConnectError("refused")

    client, _ = make_client(monkeypatch, timeout)
    with pytest.raises(FoodAtlasError) as e:
        client.list_submissions(ADMIN)
    assert e.value.status_code == 504
    client, _ = make_client(monkeypatch, down)
    with pytest.raises(FoodAtlasError) as e:
        client.list_submissions(ADMIN)
    assert e.value.status_code == 503


def test_unconfigured_client_fails_clearly():
    with pytest.raises(FoodAtlasError) as e:
        FoodAtlasClient("", sign, 5).list_submissions(ADMIN)
    assert e.value.status_code == 503



def test_get_stats_uses_private_admin_endpoint(monkeypatch):
    expected = {
        "total_restaurants": 125,
        "pending_requests": 7,
        "accepted_requests": 40,
        "denied_requests": 3,
    }
    client, calls = make_client(
        monkeypatch,
        lambda *a: httpx.Response(200, json=expected),
    )
    assert client.get_stats(ADMIN) == expected
    method, url, kwargs = calls[0]
    assert method == "GET"
    assert url == "https://fa.example.com/api/internal/admin/submissions/stats"
    assert kwargs["headers"]["Authorization"].startswith("Bearer ")
