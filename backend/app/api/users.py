import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, EmailStr

from app.database.mongo import get_db
from app.security.auth import require_roles, ROLES
from app.security.passwords import hash_password
from app.services.audit import audit
from app.core.config import settings

router = APIRouter(prefix="/api/users", tags=["users"])


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=40, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: EmailStr
    password: str = Field(min_length=6, max_length=128)
    role: str = "Viewer"


class UserUpdate(BaseModel):
    role: str | None = None
    status: str | None = None
    mfa_enabled: bool | None = None


@router.get("")
def list_users(
    user=Depends(require_roles("Administrator", "Security Analyst")),
    db=Depends(get_db),
):
    return [
        {
            "id": str(u["_id"]),
            "username": u["username"],
            "email": u["email"],
            "role": u["role"],
            "status": u["status"],
            "mfa_enabled": u.get("mfa_enabled", False),
        }
        for u in db.users.find(
            {},
            {
                "password_hash": 0,
                "totp_secret": 0,
                "pending_totp_secret": 0,
                "totp_secret_encrypted": 0,
                "pending_totp_secret_encrypted": 0,
                "totp_last_step": 0,
                "mfa_code_hash": 0,
            },
        )
    ]


@router.post("")
def create_user(
    payload: UserCreate,
    actor=Depends(require_roles("Administrator")),
    db=Depends(get_db),
):
    if payload.role not in ROLES:
        raise HTTPException(422, "Unknown role")
    if db.users.find_one({"$or": [{"username": payload.username}, {"email": str(payload.email)}]}):
        raise HTTPException(409, "Username or email already exists")

    result = db.users.insert_one({
        "username": payload.username,
        "email": str(payload.email),
        "password_hash": hash_password(payload.password),
        "role": payload.role,
        "status": "Active",
        "mfa_enabled": False,
    })
    audit(
        "USER", "create_user", actor_id=actor["id"],
        resource=str(result.inserted_id), metadata={"role": payload.role},
    )
    return {"id": str(result.inserted_id), "message": "User created"}


@router.post("/{user_id}/mfa-code")
def generate_mfa_code(
    user_id: str,
    actor=Depends(require_roles("Administrator")),
    db=Depends(get_db),
):
    """Enable temporary-code MFA and return a random code once to the admin."""
    try:
        oid = ObjectId(user_id)
    except Exception:
        raise HTTPException(400, "Invalid user ID")

    target = db.users.find_one({"_id": oid})
    if not target:
        raise HTTPException(404, "User not found")
    if target.get("status") != "Active":
        raise HTTPException(400, "Cannot enable MFA for a disabled account")

    code = f"{secrets.randbelow(1_000_000):06d}"
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=5)
    code_hash = hashlib.sha256(
        f"{settings.app_secret_key}:{str(target['_id'])}:{code}".encode("utf-8")
    ).hexdigest()

    db.users.update_one(
        {"_id": oid},
        {
            "$set": {
                "mfa_enabled": True,
                "mfa_code_hash": code_hash,
                "mfa_code_expires_at": expires_at,
            },
            "$unset": {
                "totp_secret": "",
                "pending_totp_secret": "",
                "totp_secret_encrypted": "",
                "pending_totp_secret_encrypted": "",
                "totp_last_step": "",
            },
        },
    )

    audit(
        "MFA", "generate_mfa_code", "SUCCESS",
        actor_id=actor["id"],
        resource=user_id,
        metadata={
            "target_username": target.get("username"),
            "expires_in_minutes": 5,
        },
    )

    return {
        "message": "MFA enabled. Give this temporary code to the user now.",
        "username": target.get("username"),
        "code": code,
        "expires_at": expires_at.isoformat(),
        "expires_in_seconds": 300,
    }


@router.patch("/{user_id}")
def update_user(
    user_id: str,
    payload: UserUpdate,
    actor=Depends(require_roles("Administrator")),
    db=Depends(get_db),
):
    try:
        oid = ObjectId(user_id)
    except Exception:
        raise HTTPException(400, "Invalid user ID")

    target = db.users.find_one({"_id": oid})
    if not target:
        raise HTTPException(404, "User not found")

    changes = {}

    if payload.role is not None:
        if payload.role not in ROLES:
            raise HTTPException(422, "Unknown role")
        changes["role"] = payload.role

    if payload.status is not None:
        if payload.status not in {"Active", "Disabled"}:
            raise HTTPException(422, "Status must be Active or Disabled")
        if payload.status == "Disabled" and str(target["_id"]) == actor["id"]:
            raise HTTPException(400, "You cannot disable your own administrator account.")
        changes["status"] = payload.status

    if payload.mfa_enabled is True:
        raise HTTPException(422, "Use Generate MFA code to enable temporary-code MFA.")
    if payload.mfa_enabled is False:
        changes["mfa_enabled"] = False

    if not changes:
        raise HTTPException(422, "No changes supplied")

    update_doc = {"$set": changes}
    if changes.get("mfa_enabled") is False:
        update_doc["$unset"] = {
            "mfa_code_hash": "",
            "mfa_code_expires_at": "",
            "totp_secret": "",
            "pending_totp_secret": "",
            "totp_secret_encrypted": "",
            "pending_totp_secret_encrypted": "",
            "totp_last_step": "",
        }

    db.users.update_one({"_id": oid}, update_doc)

    if changes.get("status") == "Disabled":
        db.sessions.delete_many({"user_id": user_id})

    audit(
        "USER", "update_user",
        actor_id=actor["id"], resource=user_id, metadata=changes,
    )
    return {"message": "User updated"}
