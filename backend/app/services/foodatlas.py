"""Server-to-server client for Food Atlas' private admin API.

Security properties:
  * Every request carries a NEW token that lives about a minute and names the admin who
    clicked, so Food Atlas can record exactly who approved or rejected.
  * Signed with a private key that exists only here; Food Atlas holds just the public key.
  * Redirects are never followed (a redirect must not carry the token somewhere else).
  * The URL comes from configuration, and the submission id is validated as 24 hex
    characters before it is placed in a path.
Nothing in here imports FastAPI, so it can be tested on its own.
"""
import re
import time
import uuid

import httpx
import jwt

from app.core.config import settings

SUBMISSION_ID = re.compile(r"^[0-9a-f]{24}$")
ALGORITHM = "EdDSA"


class FoodAtlasError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def normalize_pem(value: str) -> str:
    return value.replace("\\n", "\n").strip()


def sign_admin_token(admin: dict, *, private_key_pem: str, issuer: str, audience: str, ttl_seconds: int = 60, now: int | None = None) -> str:
    issued = int(now if now is not None else time.time())
    claims = {
        "iss": issuer,
        "aud": audience,
        "sub": str(admin["id"]),
        "username": admin["username"],
        "role": admin["role"],
        "iat": issued,
        "exp": issued + ttl_seconds,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(claims, normalize_pem(private_key_pem), algorithm=ALGORITHM)


class FoodAtlasClient:
    def __init__(self, base_url: str, sign, timeout_seconds: int):
        self.base_url = base_url.strip().rstrip("/")
        self._sign = sign  # callable(admin) -> token
        self._timeout = httpx.Timeout(timeout_seconds, connect=10.0)

    # ------------------------------------------------------------------ internals
    def _request(self, admin: dict, method: str, path: str, **kwargs) -> dict:
        if not self.base_url:
            raise FoodAtlasError(503, "Restaurant review is not configured (FOOD_ATLAS_API_URL is empty).")
        try:
            response = httpx.request(
                method,
                f"{self.base_url}{path}",
                headers={"Authorization": f"Bearer {self._sign(admin)}"},
                timeout=self._timeout,
                follow_redirects=False,
                **kwargs,
            )
        except httpx.TimeoutException:
            raise FoodAtlasError(504, "Food Atlas took too long to answer (a free host may be waking up). Please try again in a moment.")
        except httpx.HTTPError:
            raise FoodAtlasError(503, "Food Atlas is unreachable right now. Nothing was lost; please try again later.")

        code = response.status_code
        if code < 400:
            return response.json()
        if code in (404, 409):
            raise FoodAtlasError(code, _detail(response, "Request was not accepted."))
        if code == 422:
            raise FoodAtlasError(422, "Food Atlas rejected the data that was sent.")
        if code in (401, 403, 503):
            raise FoodAtlasError(502, "Food Atlas did not accept the admin credentials. Check the signing-key configuration on both sides.")
        raise FoodAtlasError(502, "Food Atlas returned an unexpected error.")

    # ------------------------------------------------------------------ public API
    def list_submissions(self, admin: dict, status: str = "pending", limit: int = 50, skip: int = 0) -> dict:
        return self._request(admin, "GET", "/api/internal/admin/submissions", params={"status": status, "limit": limit, "skip": skip})

    def get_stats(self, admin: dict) -> dict:
        """Return aggregate restaurant and moderation counts from Food Atlas."""
        return self._request(admin, "GET", "/api/internal/admin/submissions/stats")

    def approve(self, admin: dict, submission_id: str) -> dict:
        self._check_id(submission_id)
        return self._request(admin, "POST", f"/api/internal/admin/submissions/{submission_id}/approve")

    def reject(self, admin: dict, submission_id: str, reason: str) -> dict:
        self._check_id(submission_id)
        return self._request(admin, "POST", f"/api/internal/admin/submissions/{submission_id}/reject", json={"reason": reason})

    @staticmethod
    def _check_id(submission_id: str) -> None:
        if not SUBMISSION_ID.fullmatch(submission_id or ""):
            raise FoodAtlasError(404, "Submission not found")


def _detail(response, fallback: str) -> str:
    try:
        detail = response.json().get("detail")
    except Exception:
        return fallback
    return detail if isinstance(detail, str) else fallback


def build_client() -> FoodAtlasClient:
    def sign(admin: dict) -> str:
        return sign_admin_token(
            admin,
            private_key_pem=settings.admin_signing_private_key,
            issuer=settings.admin_token_issuer,
            audience=settings.admin_token_audience,
            ttl_seconds=settings.admin_token_ttl_seconds,
        )

    return FoodAtlasClient(settings.food_atlas_api_url, sign, settings.food_atlas_timeout_seconds)
