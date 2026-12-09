"""Login throttling kept in MongoDB, so it works across restarts and several server processes.

Each failed login stores one small document (auto-deleted after an hour by a TTL index).
A login is refused while any of these counters, within the time window, is too high:
  * per (IP + username)  - stops one machine guessing one account
  * per username         - slows guessing spread over many IPs
  * per IP               - stops one machine trying many accounts
Failed MFA codes count too, so a 6-digit code cannot be brute-forced.

Behind a proxy (Render, Railway, ...) start uvicorn with --proxy-headers so request.client
is the real visitor; otherwise every visitor shares the proxy's IP address.
"""
from datetime import datetime, timedelta, timezone

from fastapi import Request

from app.core.config import settings


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _key(username: str) -> str:
    return (username or "").strip().lower()[:80]


def _since() -> datetime:
    return datetime.now(timezone.utc) - timedelta(minutes=settings.login_window_minutes)


def is_locked(db, ip: str, username: str) -> bool:
    since, user = _since(), _key(username)
    window = {"$gte": since}
    return (
        db.login_failures.count_documents({"ip": ip, "username": user, "created_at": window}) >= settings.login_max_failures
        or db.login_failures.count_documents({"username": user, "created_at": window}) >= settings.login_max_failures_per_username
        or db.login_failures.count_documents({"ip": ip, "created_at": window}) >= settings.login_max_failures_per_ip
    )


def record_failure(db, ip: str, username: str) -> None:
    db.login_failures.insert_one({"ip": ip, "username": _key(username), "created_at": datetime.now(timezone.utc)})


def clear_failures(db, ip: str, username: str) -> None:
    db.login_failures.delete_many({"ip": ip, "username": _key(username)})
