from pymongo import MongoClient
from pymongo.errors import PyMongoError
from app.core.config import settings

_client = None
_db = None

def connect_db():
    global _client, _db
    try:
        _client = MongoClient(settings.mongodb_uri, serverSelectionTimeoutMS=3000)
        _client.admin.command("ping")
        _db = _client[settings.mongodb_database]
        _db.users.create_index("username", unique=True)
        _db.users.create_index("email", unique=True)
        _db.sessions.create_index("token_hash", unique=True)
        # MongoDB deletes expired sessions by itself (expireAfterSeconds=0 means "at expires_at").
        _db.sessions.create_index("expires_at", expireAfterSeconds=0)
        # Failed-login records are only needed briefly; they vanish after an hour.
        _db.login_failures.create_index("created_at", expireAfterSeconds=3600)
        _db.login_failures.create_index([("ip", 1), ("username", 1), ("created_at", 1)])
        _db.login_failures.create_index([("username", 1), ("created_at", 1)])
        _db.audit_events.create_index("created_at")
        _db.vault_entries.create_index("created_at")
        return _db
    except PyMongoError as exc:
        if _client:
            _client.close()
        _client = None
        _db = None
        raise RuntimeError(
            "MongoDB is unavailable. Start MongoDB Community Server or set MONGODB_URI "
            "to a valid MongoDB Atlas connection string. No in-memory fallback is used."
        ) from exc

def get_db():
    if _db is None:
        raise RuntimeError("Database is not initialized")
    return _db

def close_db():
    global _client, _db
    if _client:
        _client.close()
    _client = None
    _db = None
