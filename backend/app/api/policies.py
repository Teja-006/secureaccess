from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from app.database.mongo import get_db
from app.security.auth import require_roles
from app.services.audit import audit

router = APIRouter(prefix="/api/policies", tags=["conditional access simulator"])

class PolicyInput(BaseModel):
    name: str = Field(min_length=3, max_length=100)
    enabled: bool = True
    priority: int = Field(default=100, ge=1, le=10000)
    rule_type: str
    value: str = ""

class EvaluationInput(BaseModel):
    username: str
    role: str = "Viewer"
    country: str = "SIMULATED"
    mfa_verified: bool = False
    device_compliant: bool = True
    account_enabled: bool = True
    sensitive_operation: bool = False

@router.get("")
def list_policies(user=Depends(require_roles("Administrator", "Security Analyst", "Developer")), db=Depends(get_db)):
    return [{"id": str(p["_id"]), "name": p["name"], "enabled": p["enabled"], "priority": p["priority"], "rule_type": p["rule_type"], "value": p.get("value", "")} for p in db.access_policies.find().sort("priority", 1)]

@router.post("")
def create_policy(payload: PolicyInput, user=Depends(require_roles("Administrator")), db=Depends(get_db)):
    if payload.rule_type not in {"BLOCK_COUNTRY", "ALLOW_COUNTRY", "REQUIRE_MFA", "BLOCK_NONCOMPLIANT", "ADMIN_MFA"}:
        raise HTTPException(422, "Unsupported policy rule_type")
    if db.access_policies.find_one({"name": payload.name}):
        raise HTTPException(409, "Policy name already exists")
    result = db.access_policies.insert_one(payload.model_dump())
    audit("POLICY", "create_policy", actor_id=user["id"], resource=str(result.inserted_id))
    return {"id": str(result.inserted_id), "message": "Policy created"}

@router.post("/evaluate")
def evaluate(payload: EvaluationInput, user=Depends(require_roles("Administrator", "Security Analyst", "Developer")), db=Depends(get_db)):
    decision, reasons = "ALLOW", []
    if not payload.account_enabled:
        decision, reasons = "DENY", ["Account is disabled"]
    else:
        policies = list(db.access_policies.find({"enabled": True}).sort("priority", 1))
        for p in policies:
            rt, value = p["rule_type"], p.get("value", "")
            if rt == "BLOCK_COUNTRY" and payload.country.casefold() == value.casefold():
                decision, reasons = "DENY", [f'{p["name"]}: simulated country is blocked']; break
            if rt == "ALLOW_COUNTRY" and payload.country.casefold() != value.casefold():
                decision, reasons = "DENY", [f'{p["name"]}: sign-in is outside allowed simulated location']; break
            if rt == "BLOCK_NONCOMPLIANT" and not payload.device_compliant:
                decision, reasons = "DENY", [f'{p["name"]}: simulated device is not compliant']; break
            if rt in {"REQUIRE_MFA", "ADMIN_MFA"} and not payload.mfa_verified and (rt == "REQUIRE_MFA" or payload.role == "Administrator"):
                decision, reasons = "REQUIRE MFA", [f'{p["name"]}: additional verification is required']; break
        if decision == "ALLOW" and payload.sensitive_operation and not payload.mfa_verified:
            decision, reasons = "REQUIRE MFA", ["Sensitive operation requires MFA in this simulation"]
    result = {"decision": decision, "reasons": reasons or ["No enabled policy denied this scenario"], "simulated": True}
    audit("POLICY_EVALUATION", "evaluate", "SUCCESS" if decision == "ALLOW" else "DENIED", user["id"], payload.username, {"decision": decision, "country": payload.country})
    return result

@router.delete("/{policy_id}")
def delete_policy(policy_id: str, user=Depends(require_roles("Administrator")), db=Depends(get_db)):
    from bson import ObjectId
    try: oid = ObjectId(policy_id)
    except Exception: raise HTTPException(400, "Invalid policy ID")
    if not db.access_policies.delete_one({"_id": oid}).deleted_count: raise HTTPException(404, "Policy not found")
    audit("POLICY", "delete_policy", actor_id=user["id"], resource=policy_id)
    return {"message": "Policy deleted"}
