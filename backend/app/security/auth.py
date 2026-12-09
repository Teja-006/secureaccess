import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from bson import ObjectId
from fastapi import Depends, HTTPException, Request

from app.database.mongo import get_db
from app.core.config import settings


ROLES = {
    "Administrator",
    "Security Analyst",
    "Developer",
    "Viewer",
}


def utcnow():
    return datetime.now(timezone.utc)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def issue_session(db, user):
    token = secrets.token_urlsafe(36)

    db.sessions.insert_one({
        "token_hash": token_digest(token),
        "user_id": str(user["_id"]),
        "created_at": utcnow(),
        "expires_at": utcnow() + timedelta(
            hours=settings.session_ttl_hours
        ),
    })

    return token


def current_user(
    request: Request,
    db=Depends(get_db),
):
    # Prefer the token belonging to this browser tab.
    authorization = request.headers.get("Authorization", "")

    if authorization.startswith("Bearer "):
        token = authorization[7:]
    else:
        # Compatibility fallback for older clients.
        token = request.cookies.get("secureaccess_session")

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Authentication required",
        )

    session = db.sessions.find_one({
        "token_hash": token_digest(token),
        "expires_at": {"$gt": utcnow()},
    })

    if not session:
        raise HTTPException(
            status_code=401,
            detail="Session is invalid or expired",
        )

    try:
        user_object_id = ObjectId(str(session["user_id"]))
    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Session user is invalid",
        )

    user = db.users.find_one({
        "_id": user_object_id,
        "status": "Active",
    })

    if not user:
        db.sessions.delete_one({
            "_id": session["_id"],
        })

        raise HTTPException(
            status_code=401,
            detail="Account is disabled or unavailable",
        )

    user["id"] = str(user.pop("_id"))

    return user


def require_roles(*roles):
    def dependency(user=Depends(current_user)):
        if user.get("role") not in roles:
            raise HTTPException(
                status_code=403,
                detail="Insufficient permissions",
            )

        return user

    return dependency