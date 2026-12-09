"""Login throttling rules (uses a tiny in-memory stand-in for the MongoDB collection)."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.core.config import settings
from app.security.ratelimit import clear_failures, is_locked, record_failure


class FakeFailures:
    def __init__(self):
        self.docs = []

    def insert_one(self, doc):
        self.docs.append(dict(doc))

    def _match(self, d, flt):
        for k, cond in flt.items():
            if isinstance(cond, dict):
                if "$gte" in cond and not d[k] >= cond["$gte"]:
                    return False
            elif d.get(k) != cond:
                return False
        return True

    def count_documents(self, flt):
        return sum(1 for d in self.docs if self._match(d, flt))

    def delete_many(self, flt):
        self.docs = [d for d in self.docs if not self._match(d, flt)]


def make_db():
    return SimpleNamespace(login_failures=FakeFailures())


def fail(db, ip, user, n):
    for _ in range(n):
        record_failure(db, ip, user)


def test_locks_after_limit_for_same_ip_and_user():
    db = make_db()
    fail(db, "1.1.1.1", "admin", settings.login_max_failures - 1)
    assert not is_locked(db, "1.1.1.1", "admin")
    fail(db, "1.1.1.1", "admin", 1)
    assert is_locked(db, "1.1.1.1", "admin")


def test_one_attacker_does_not_lock_the_real_owner_on_another_ip():
    db = make_db()
    fail(db, "6.6.6.6", "admin", settings.login_max_failures)
    assert is_locked(db, "6.6.6.6", "admin")
    assert not is_locked(db, "2.2.2.2", "admin")  # the real admin, elsewhere, can still sign in


def test_username_is_case_insensitive():
    db = make_db()
    fail(db, "1.1.1.1", "Admin", settings.login_max_failures)
    assert is_locked(db, "1.1.1.1", "admin")


def test_guessing_across_many_usernames_from_one_ip_is_stopped():
    db = make_db()
    for i in range(settings.login_max_failures_per_ip):
        fail(db, "9.9.9.9", f"user{i}", 1)
    assert is_locked(db, "9.9.9.9", "brand-new-name")


def test_guessing_one_account_from_many_ips_is_slowed():
    db = make_db()
    for i in range(settings.login_max_failures_per_username):
        fail(db, f"10.0.0.{i}", "admin", 1)
    assert is_locked(db, "10.0.0.250", "admin")
    assert not is_locked(db, "10.0.0.250", "someone-else")


def test_old_failures_are_forgotten():
    db = make_db()
    fail(db, "1.1.1.1", "admin", settings.login_max_failures)
    old = datetime.now(timezone.utc) - timedelta(minutes=settings.login_window_minutes + 1)
    for d in db.login_failures.docs:
        d["created_at"] = old
    assert not is_locked(db, "1.1.1.1", "admin")


def test_success_clears_only_that_ip_and_user():
    db = make_db()
    fail(db, "1.1.1.1", "admin", 3)
    fail(db, "2.2.2.2", "admin", 3)
    clear_failures(db, "1.1.1.1", "admin")
    assert db.login_failures.count_documents({"ip": "1.1.1.1"}) == 0
    assert db.login_failures.count_documents({"ip": "2.2.2.2"}) == 3
