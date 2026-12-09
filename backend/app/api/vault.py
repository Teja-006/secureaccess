from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from app.database.mongo import get_db
from app.security.auth import require_roles
from app.security.crypto import encrypt_secret, decrypt_secret
from app.services.audit import audit

router = APIRouter(prefix="/api/vault", tags=["secret vault"])
WRITERS = ("Administrator", "Developer")

class VaultInput(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    description: str = Field(default="", max_length=500)
    secret: str = Field(min_length=1, max_length=4000)

@router.get("")
def list_entries(user=Depends(require_roles("Administrator", "Security Analyst", "Developer")), db=Depends(get_db)):
    return [{"id": str(x["_id"]), "name": x["name"], "description": x.get("description", ""), "created_at": x.get("created_at"), "owner_id": x.get("owner_id")} for x in db.vault_entries.find()]

@router.post("")
def create_entry(payload: VaultInput, user=Depends(require_roles(*WRITERS)), db=Depends(get_db)):
    from datetime import datetime, timezone
    doc = {"name": payload.name, "description": payload.description, "secret_encrypted": encrypt_secret(payload.secret), "owner_id": user["id"], "created_at": datetime.now(timezone.utc)}
    result = db.vault_entries.insert_one(doc)
    audit("VAULT", "create_secret", actor_id=user["id"], resource=str(result.inserted_id))
    return {"id": str(result.inserted_id), "message": "Secret stored encrypted"}

@router.post("/{entry_id}/reveal")
def reveal_entry(entry_id: str, user=Depends(require_roles(*WRITERS)), db=Depends(get_db)):
    from bson import ObjectId
    try: oid = ObjectId(entry_id)
    except Exception: raise HTTPException(400, "Invalid entry ID")
    entry = db.vault_entries.find_one({"_id": oid})
    if not entry: raise HTTPException(404, "Vault entry not found")
    audit("VAULT", "reveal_secret", actor_id=user["id"], resource=entry_id)
    return {"id": entry_id, "name": entry["name"], "secret": decrypt_secret(entry["secret_encrypted"])}

@router.delete("/{entry_id}")
def delete_entry(entry_id: str, user=Depends(require_roles("Administrator")), db=Depends(get_db)):
    from bson import ObjectId
    try: oid = ObjectId(entry_id)
    except Exception: raise HTTPException(400, "Invalid entry ID")
    result = db.vault_entries.delete_one({"_id": oid})
    if not result.deleted_count: raise HTTPException(404, "Vault entry not found")
    audit("VAULT", "delete_secret", actor_id=user["id"], resource=entry_id)
    return {"message": "Secret deleted"}
