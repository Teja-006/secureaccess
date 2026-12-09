from fastapi import APIRouter, Depends

from app.database.mongo import get_db
from app.security.auth import require_roles

router = APIRouter(
    prefix="/api/dashboard",
    tags=["dashboard"]
)


# -------------------------------------------------------
# DASHBOARD STATISTICS
# Accessible to all four roles
# -------------------------------------------------------

@router.get("/stats")
def stats(
    user=Depends(
        require_roles(
            "Administrator",
            "Security Analyst",
            "Developer",
            "Viewer"
        )
    ),
    db=Depends(get_db)
):
    total = db.users.count_documents({})

    active = db.users.count_documents({
        "status": "Active"
    })

    disabled = db.users.count_documents({
        "status": "Disabled"
    })

    success = db.audit_events.count_documents({
        "event_type": "LOGIN",
        "result": "SUCCESS"
    })

    failed = db.audit_events.count_documents({
        "event_type": "LOGIN",
        "result": "FAILURE"
    })

    denied = db.audit_events.count_documents({
        "result": "DENIED"
    })


    return {
        "users_total": total,
        "users_active": active,
        "users_disabled": disabled,
        "successful_logins": success,
        "failed_logins": failed,
        "access_denied": denied,
        "vault_entries": db.vault_entries.count_documents({})
    }


# -------------------------------------------------------
# ROLE PERMISSIONS
# -------------------------------------------------------

@router.get("/roles")
def roles(
    user=Depends(
        require_roles(
            "Administrator",
            "Security Analyst",
            "Developer",
            "Viewer"
        )
    )
):
    return {
        "permissions": {
            "Administrator": [
                "manage users and roles",
                "create/reveal/delete secrets",
                "view security logs and analytics"
            ],

            "Security Analyst": [
                "view users",
                "view security analytics",
                "view security logs"
            ],

            "Developer": [
                "view dashboard statistics",
                "create/list/reveal vault entries"
            ],

            "Viewer": [
                "view dashboard statistics"
            ]
        }
    }