"""Local accounts and revocable eight-hour sessions."""
import hashlib
import re
import secrets
import sqlite3
import time
from collections import deque
from threading import Lock

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from .storage import audit

ACCOUNT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,47}")
LIFETIME = 8 * 3600
COOKIE = "vigil_local"


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Accounts:
    def __init__(self, store):
        self.store = store
        self.hasher = PasswordHasher()
        self.dummy = self.hasher.hash(secrets.token_urlsafe())
        self.failures = deque()
        self.lock = Lock()

    def users(self):
        with self.store.connect() as db:
            return [dict(row) for row in db.execute(
                "SELECT name,role,disabled FROM users ORDER BY name")]

    def create(self, actor, name, password, role):
        if not ACCOUNT.fullmatch(name):
            raise ValueError("Use 1–48 letters, digits, dots, underscores or hyphens. Start with a letter or digit.")
        if not 12 <= len(password) <= 256 or not password.strip():
            raise ValueError("Use a password of 12–256 characters.")
        name = name.lower()
        encoded = self.hasher.hash(password)
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if actor is None:
                if role != "admin" or db.execute("SELECT 1 FROM users").fetchone():
                    raise ValueError("Initial setup has already completed.")
            else:
                self.require_admin(db, actor)
            try:
                db.execute("INSERT INTO users(name,password,role) VALUES(?,?,?)",
                           (name, encoded, role))
            except sqlite3.IntegrityError as exc:
                raise ValueError("Account already exists or invalid role.") from exc
            audit(db, actor or "setup", "user.created", f"{name} ({role})")

    @staticmethod
    def require_admin(db, actor):
        if not db.execute("SELECT 1 FROM users WHERE name=? AND role='admin' AND disabled=0",
                          (actor,)).fetchone():
            raise PermissionError("Administrator access required.")

    def set_disabled(self, actor, name, disabled):
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.require_admin(db, actor)
            if actor == name:
                raise ValueError("An administrator cannot disable their own account.")
            if not db.execute("UPDATE users SET disabled=? WHERE name=?", (disabled, name)).rowcount:
                raise ValueError("Unknown account.")
            if disabled:
                db.execute("DELETE FROM sessions WHERE name=?", (name,))
            audit(db, actor, "user.disabled" if disabled else "user.enabled", name)

    def login(self, name, password):
        name = name.lower()
        with self.lock, self.store.connect() as db:
            now = time.time()
            while self.failures and self.failures[0] < now - 60:
                self.failures.popleft()
            attempts = db.execute("""SELECT count(*) FROM audit WHERE actor=?
                                  AND action='login.failed' AND ts>?""",(name,now-60)).fetchone()[0]
            if attempts >= 8 or len(self.failures) >= 40:
                audit(db, name, "login.throttled")
                return None
            user = db.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
            try:
                valid = self.hasher.verify(user["password"] if user else self.dummy, password)
            except (InvalidHashError, VerificationError):
                valid = False
            if not valid or not user or user["disabled"]:
                self.failures.append(now)
                audit(db, name, "login.failed")
                return None
            token = secrets.token_urlsafe(32)
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM users WHERE name=? AND disabled=0", (name,)).fetchone():
                audit(db, name, "login.failed")
                return None
            db.execute("DELETE FROM sessions WHERE expires<=?",(now,))
            db.execute("""DELETE FROM sessions WHERE rowid IN
                (SELECT rowid FROM sessions WHERE name=? ORDER BY expires DESC,rowid DESC LIMIT -1 OFFSET 7)""",
                (name,))
            db.execute("INSERT INTO sessions VALUES(?,?,?)",
                       (digest(token), name, int(now) + LIFETIME))
            audit(db, name, "login")
            return token

    def resolve(self, token):
        if not token or len(token)>128:
            return None
        with self.store.connect() as db:
            row = db.execute("""SELECT users.name, role FROM users JOIN sessions USING(name)
                                WHERE digest=? AND expires>? AND disabled=0""",
                             (digest(token), time.time())).fetchone()
            return dict(row) if row else None

    def revoke_others(self, name, token):
        with self.store.connect() as db:
            removed = db.execute("DELETE FROM sessions WHERE name=? AND digest<>?",
                                 (name,digest(token))).rowcount
            audit(db,name,"sessions.revoked",str(removed))
            return removed

    def logout(self, name, token):
        with self.store.connect() as db:
            db.execute("DELETE FROM sessions WHERE digest=?", (digest(token),))
            audit(db, name, "logout")
