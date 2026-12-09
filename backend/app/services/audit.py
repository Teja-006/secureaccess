from datetime import datetime, timezone
from app.database.mongo import get_db

def audit(event_type, action, result="SUCCESS", actor_id=None, resource=None, metadata=None):
    get_db().audit_events.insert_one({
        "event_type": event_type,
        "action": action,
        "result": result,
        "actor_id": actor_id,
        "resource": resource,
        "metadata": metadata or {},
        "created_at": datetime.now(timezone.utc),
    })
