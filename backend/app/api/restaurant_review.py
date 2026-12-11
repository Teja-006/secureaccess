"""Admin-only restaurant review. This is the ONLY place in SecureAccess that talks to Food Atlas.

Flow for every action:
  1. SecureAccess checks the caller's session and role (Administrator only).
  2. SecureAccess signs a one-minute token naming that admin and calls Food Atlas.
  3. Food Atlas verifies the signature independently and records the decision.
  4. SecureAccess writes an audit event (who, what, when, result).
No restaurant data is stored in SecureAccess."""
from typing import Annotated
from threading import Lock
from time import monotonic

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from pydantic import BaseModel, Field

from app.core.config import settings
from app.security.auth import require_roles
from app.services.audit import audit
from app.services.foodatlas import FoodAtlasClient, FoodAtlasError, build_client

router = APIRouter(prefix="/api/restaurant-review", tags=["restaurant review"])

SubmissionId = Annotated[str, Path(pattern=r"^[0-9a-f]{24}$")]
_client: FoodAtlasClient | None = None

# Food Atlas aggregates change only when submissions/restaurants change.
# Cache briefly to avoid making repeated server-to-server calls on dashboard
# mounts and concurrent requests. Manual Overview refresh bypasses this cache.
_STATS_CACHE_TTL_SECONDS = 20
_stats_cache_lock = Lock()
_stats_cache_value: dict | None = None
_stats_cache_at = 0.0


def get_client() -> FoodAtlasClient:
    global _client
    if _client is None:
        _client = build_client()
    return _client


def reviewer(user=Depends(require_roles("Administrator"))):
    if settings.require_mfa_for_review and not user.get("mfa_enabled"):
        raise HTTPException(status_code=403, detail="Turn on MFA for your account before reviewing restaurants.")
    return user


class RejectInput(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


def _audit(user: dict, action: str, result: str, submission_id: str, **meta) -> None:
    """Never let an audit hiccup undo or hide a decision that Food Atlas already recorded
    (Food Atlas keeps its own decision record too)."""
    try:
        audit(
            "RESTAURANT_REVIEW", action, result,
            actor_id=user["id"], resource=submission_id,
            metadata={"actor_username": user["username"], **meta},
        )
    except Exception as exc:  # noqa: BLE001
        print(f"Audit write failed for {action}: {type(exc).__name__}")


def _summary(result: dict) -> dict:
    sub = result.get("submission") or {}
    return {
        "restaurant_name": (sub.get("data") or {}).get("name"),
        "submitter_uid": (sub.get("submitter") or {}).get("uid"),
        "changed": result.get("changed"),
    }


@router.get("/stats")
def stats(
    force_refresh: bool = Query(False),
    user=Depends(reviewer),
    fa: FoodAtlasClient = Depends(get_client),
):
    """Return short-lived cached aggregates; manual refresh can bypass the cache."""
    global _stats_cache_value, _stats_cache_at

    with _stats_cache_lock:
        now = monotonic()
        if (
            not force_refresh
            and _stats_cache_value is not None
            and now - _stats_cache_at < _STATS_CACHE_TTL_SECONDS
        ):
            return dict(_stats_cache_value)

        try:
            result = fa.get_stats(user)
        except FoodAtlasError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail)

        _stats_cache_value = dict(result)
        _stats_cache_at = monotonic()
        return dict(_stats_cache_value)


@router.get("/submissions")
def list_submissions(
    status: str = Query("pending", pattern="^(pending|approved|rejected|withdrawn|all)$"),
    limit: int = Query(50, ge=1, le=100),
    skip: int = Query(0, ge=0),
    user=Depends(reviewer),
    fa: FoodAtlasClient = Depends(get_client),
):
    try:
        return fa.list_submissions(user, status, limit, skip)
    except FoodAtlasError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)


@router.post("/submissions/{submission_id}/approve")
def approve(submission_id: SubmissionId, user=Depends(reviewer), fa: FoodAtlasClient = Depends(get_client)):
    try:
        result = fa.approve(user, submission_id)
    except FoodAtlasError as exc:
        _audit(user, "approve_restaurant", "DENIED" if exc.status_code == 409 else "FAILURE", submission_id, error=exc.detail)
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)
    _audit(user, "approve_restaurant", "SUCCESS", submission_id, **_summary(result))
    return result


@router.post("/submissions/{submission_id}/reject")
def reject(submission_id: SubmissionId, body: RejectInput, user=Depends(reviewer), fa: FoodAtlasClient = Depends(get_client)):
    try:
        result = fa.reject(user, submission_id, body.reason.strip())
    except FoodAtlasError as exc:
        _audit(user, "reject_restaurant", "DENIED" if exc.status_code == 409 else "FAILURE", submission_id, error=exc.detail)
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)
    _audit(user, "reject_restaurant", "SUCCESS", submission_id, reason=body.reason.strip(), **_summary(result))
    return result
