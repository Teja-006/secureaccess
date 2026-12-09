from fastapi import APIRouter, Depends, Query
from bson import ObjectId

from app.database.mongo import get_db
from app.security.auth import require_roles

router = APIRouter(
    prefix="/api/security-events",
    tags=["audit events"]
)


@router.get("")
def events(
    limit: int = Query(50, ge=1, le=200),
    result: str | None = None,
    event_type: str | None = None,
    user=Depends(
        require_roles("Administrator", "Security Analyst")
    ),
    db=Depends(get_db)
):
    query = {}

    if result:
        query["result"] = result

    if event_type:
        query["event_type"] = event_type

    rows = []

    cursor = (
        db.audit_events.find(query)
        .sort("created_at", -1)
        .limit(limit)
    )

    for e in cursor:
        actor_id = e.get("actor_id")
        metadata = e.get("metadata") or {}

        # Prefer a username snapshot if the audit event has one.
        actor_username = (
            e.get("actor_username")
            or metadata.get("actor_username")
            or metadata.get("username")
        )

        # Otherwise, resolve the actor ID against the users collection.
        if not actor_username and actor_id:
            actor = None

            try:
                actor = db.users.find_one(
                    {"_id": ObjectId(str(actor_id))},
                    {"username": 1}
                )
            except Exception:
                # The actor ID might not be a MongoDB ObjectId.
                actor = db.users.find_one(
                    {"username": str(actor_id)},
                    {"username": 1}
                )

            if actor:
                actor_username = actor.get("username")

        rows.append({
            "id": str(e["_id"]),
            "event_type": e.get("event_type"),
            "action": e.get("action"),
            "result": e.get("result"),
            "actor_id": str(actor_id) if actor_id else None,
            "actor_username": actor_username or "Unknown",
            "resource": e.get("resource"),
            "metadata": metadata,
            "created_at": (
                e.get("created_at").isoformat()
                if e.get("created_at")
                else None
            )
        })

    return {
        "items": rows,
        "count": len(rows)
    }