import base64, io, time
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from app.database.mongo import get_db
from app.security.auth import current_user, require_roles
from app.security.crypto import decrypt_secret, encrypt_secret
from app.services.audit import audit

router = APIRouter(prefix="/api/mfa", tags=["MFA"])


class VerifyInput(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


@router.post("/enroll")
def enroll(user=Depends(current_user), db=Depends(get_db)):
    import pyotp, qrcode
    # Without this check, anyone holding a stolen session could replace the owner's authenticator.
    if user.get("mfa_enabled"):
        raise HTTPException(409, "MFA is already enabled. Ask an administrator to reset it before enrolling again.")
    secret = pyotp.random_base32()
    # The secret is stored encrypted (same Fernet key as the vault), never in plain text.
    db.users.update_one(
        {"username": user["username"]},
        {"$set": {"pending_totp_secret_encrypted": encrypt_secret(secret)}, "$unset": {"pending_totp_secret": ""}},
    )
    uri = pyotp.TOTP(secret).provisioning_uri(name=user["email"], issuer_name="SecureAccess")
    image = qrcode.make(uri)
    buf = io.BytesIO(); image.save(buf, format="PNG")
    qr = base64.b64encode(buf.getvalue()).decode()
    return {"secret_for_manual_entry": secret, "otpauth_uri": uri, "qr_code_data_url": "data:image/png;base64," + qr, "note": "Store the secret safely. MFA is not enabled until verified."}


@router.post("/verify-enrollment")
def verify_enrollment(payload: VerifyInput, user=Depends(current_user), db=Depends(get_db)):
    import pyotp
    if user.get("mfa_enabled"):
        raise HTTPException(409, "MFA is already enabled.")
    record = db.users.find_one({"username": user["username"]})
    encrypted = record.get("pending_totp_secret_encrypted")
    secret = decrypt_secret(encrypted) if encrypted else record.get("pending_totp_secret")
    if not secret or not pyotp.TOTP(secret).verify(payload.code, valid_window=1):
        audit("MFA", "verify_enrollment", "FAILURE", user["id"])
        raise HTTPException(400, "Invalid code or no pending enrollment")
    db.users.update_one(
        {"username": user["username"]},
        {
            # totp_last_step: the code just used cannot be replayed to log in.
            "$set": {"totp_secret_encrypted": encrypt_secret(secret), "mfa_enabled": True, "totp_last_step": int(time.time()) // 30 + 1},
            "$unset": {
                "pending_totp_secret": "", "pending_totp_secret_encrypted": "", "totp_secret": "",
                # An authenticator app replaces the admin-generated code method.
                "mfa_code_hash": "", "mfa_code_expires_at": "",
            },
        },
    )
    audit("MFA", "enable_mfa", "SUCCESS", user["id"])
    return {"message": "MFA enabled"}
