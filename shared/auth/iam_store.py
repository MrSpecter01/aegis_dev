"""Durable database-backed runtime IAM store for users, hashed API keys, and JIT TTL scopes."""

import hashlib
import json
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Literal, Optional, Tuple
from pydantic import BaseModel, Field

from shared.db.connection import DurableDB

logger = logging.getLogger("aegis.auth.iam")

ROLE_DEFAULT_SCOPES: Dict[str, List[str]] = {
    "admin": ["*"],
    "operator": [
        "incidents:read",
        "incidents:write",
        "incidents:demo",
        "approvals:decide",
        "system:read",
        "system:halt",
        "topology:read",
        "config:read",
        "config:read_deep",
        "audit:read",
    ],
    "viewer": [
        "incidents:read",
        "system:read",
        "topology:read",
        "config:read",
        "audit:read",
    ],
}

ALL_GRANTABLE_SCOPES: List[str] = [
    "incidents:read",
    "incidents:write",
    "incidents:transition",
    "incidents:demo",
    "approvals:decide",
    "system:read",
    "system:halt",
    "topology:read",
    "topology:write",
    "config:read",
    "config:read_deep",
    "config:providers:read",
    "config:write",
    "audit:read",
]

VALID_ROLES = ("admin", "operator", "viewer")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _to_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _parse_utc(value: str) -> datetime:
    cleaned = str(value or "").strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    parsed = datetime.fromisoformat(cleaned)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def hash_api_key(raw_key: str) -> str:
    """Return SHA-256 hex digest of a plaintext API key."""
    return hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest()


class TempGrant(BaseModel):
    """Time-bound JIT permission grant attached to a runtime user."""

    scope: str
    expires_at: str
    granted_by: str = ""
    reason: str = ""


class IAMRoleRecord(BaseModel):
    """Custom reusable role definition stored in DurableDB."""

    name: str
    display_name: str = ""
    description: str = ""
    scopes: List[str] = Field(default_factory=list)
    created_at: str
    updated_at: str


class IAMUserRecord(BaseModel):
    """Runtime user stored in DurableDB with base role, permanent overrides, and TTL grants."""

    id: str
    username: str
    display_name: str = ""
    role: str = "viewer"
    enabled: bool = True
    telegram_user_id: Optional[str] = None
    extra_scopes: List[str] = Field(default_factory=list)
    revoked_scopes: List[str] = Field(default_factory=list)
    temp_grants: List[TempGrant] = Field(default_factory=list)
    created_at: str
    updated_at: str


class IAMKeyRecord(BaseModel):
    """Hashed API key metadata stored in DurableDB (plaintext is never persisted)."""

    key_id: str
    user_id: str
    label: str = ""
    created_at: str
    revoked: bool = False
    revoked_at: Optional[str] = None


def compute_effective_scopes(
    role: str,
    extra_scopes: Optional[List[str]] = None,
    revoked_scopes: Optional[List[str]] = None,
    temp_grants: Optional[List[TempGrant]] = None,
    now: Optional[datetime] = None,
    role_scopes: Optional[List[str]] = None,
) -> List[str]:
    """Compute effective scopes from base role + extra + unexpired TTL grants minus revoked."""
    ref_now = (now or _utc_now()).astimezone(timezone.utc)
    extras = [s for s in (extra_scopes or []) if s]
    revoked = set(s for s in (revoked_scopes or []) if s)
    active_temps: List[str] = []
    for grant in temp_grants or []:
        try:
            if _parse_utc(grant.expires_at) > ref_now and grant.scope:
                active_temps.append(grant.scope)
        except Exception:
            continue

    base = list(
        role_scopes
        if role_scopes is not None
        else ROLE_DEFAULT_SCOPES.get(role, ROLE_DEFAULT_SCOPES["viewer"])
    )
    if role == "admin" or "*" in base or "*" in extras or "*" in active_temps:
        if "*" not in revoked:
            return ["*"]

    combined = (set(base) | set(extras) | set(active_temps)) - revoked
    combined.discard("*")
    return sorted(combined)


def prune_expired_grants(
    temp_grants: Optional[List[TempGrant]],
    now: Optional[datetime] = None,
) -> List[TempGrant]:
    """Filter out expired temporary grants relative to `now`."""
    ref_now = (now or _utc_now()).astimezone(timezone.utc)
    kept: List[TempGrant] = []
    for grant in temp_grants or []:
        try:
            if _parse_utc(grant.expires_at) > ref_now:
                kept.append(grant)
        except Exception:
            continue
    return kept


_ROLE_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,39}$")


class IAMStore:
    """Manages runtime users, custom roles, SHA-256 hashed API keys, and JIT scope grants in DurableDB."""

    def __init__(self, db: DurableDB) -> None:
        if db is None:
            raise RuntimeError("DurableDB instance is required for IAMStore")
        self.db = db

    @staticmethod
    def _parse_json_list(raw: Any) -> List[str]:
        if isinstance(raw, list):
            return [str(s) for s in raw if s]
        try:
            loaded = json.loads(raw or "[]")
            return [str(s) for s in loaded if s] if isinstance(loaded, list) else []
        except Exception:
            return []

    @classmethod
    def _normalize_custom_role_name(cls, name: str) -> str:
        clean = (name or "").strip().lower()
        if not _ROLE_NAME_RE.match(clean):
            raise ValueError(
                "Custom role name must be 2-40 characters, start with a-z, and contain only a-z, 0-9, '-', or '_'"
            )
        if clean in VALID_ROLES or clean == "all":
            raise ValueError(f"Role name '{clean}' is reserved")
        return clean

    def _row_to_role(self, row: Dict[str, Any]) -> IAMRoleRecord:
        return IAMRoleRecord(
            name=str(row["name"]),
            display_name=str(row.get("display_name") or row["name"]),
            description=str(row.get("description") or ""),
            scopes=self._parse_json_list(row.get("scopes_json")),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def list_roles(self) -> List[IAMRoleRecord]:
        rows = self.db.fetchall("SELECT * FROM iam_roles ORDER BY name ASC")
        return [self._row_to_role(r) for r in rows]

    def get_role(self, name: str) -> Optional[IAMRoleRecord]:
        clean = (name or "").strip().lower()
        if not clean:
            return None
        row = self.db.fetchone("SELECT * FROM iam_roles WHERE name = ?", (clean,))
        return self._row_to_role(row) if row is not None else None

    def create_role(
        self,
        name: str,
        scopes: List[str],
        display_name: str = "",
        description: str = "",
    ) -> IAMRoleRecord:
        clean_name = self._normalize_custom_role_name(name)
        if self.get_role(clean_name) is not None:
            raise ValueError(f"Custom role '{clean_name}' already exists")
        clean_scopes = sorted(set(str(s).strip() for s in (scopes or []) if str(s).strip()))
        disp = (display_name or "").strip() or clean_name
        desc = (description or "").strip()
        now_iso = _to_iso(_utc_now())
        self.db.execute(
            """
            INSERT INTO iam_roles (name, display_name, description, scopes_json, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (clean_name, disp, desc, json.dumps(clean_scopes), now_iso, now_iso),
        )
        return IAMRoleRecord(
            name=clean_name,
            display_name=disp,
            description=desc,
            scopes=clean_scopes,
            created_at=now_iso,
            updated_at=now_iso,
        )

    def update_role(
        self,
        name: str,
        scopes: Optional[List[str]] = None,
        display_name: Optional[str] = None,
        description: Optional[str] = None,
    ) -> Optional[IAMRoleRecord]:
        clean = (name or "").strip().lower()
        if clean in VALID_ROLES:
            raise ValueError(f"Built-in role '{clean}' cannot be modified")
        existing = self.get_role(clean)
        if existing is None:
            return None
        if scopes is not None:
            existing.scopes = sorted(set(str(s).strip() for s in scopes if str(s).strip()))
        if display_name is not None:
            existing.display_name = display_name.strip() or existing.name
        if description is not None:
            existing.description = description.strip()
        existing.updated_at = _to_iso(_utc_now())
        self.db.execute(
            """
            UPDATE iam_roles
               SET display_name = ?,
                   description = ?,
                   scopes_json = ?,
                   updated_at = ?
             WHERE name = ?
            """,
            (
                existing.display_name,
                existing.description,
                json.dumps(existing.scopes),
                existing.updated_at,
                existing.name,
            ),
        )
        return existing

    def delete_role(self, name: str) -> bool:
        clean = (name or "").strip().lower()
        if clean in VALID_ROLES:
            raise ValueError(f"Built-in role '{clean}' cannot be deleted")
        existing = self.get_role(clean)
        if existing is None:
            return False
        assigned = self.db.fetchone(
            "SELECT COUNT(*) AS cnt FROM iam_users WHERE LOWER(role) = LOWER(?)",
            (clean,),
        )
        count = int(assigned.get("cnt", 0)) if assigned else 0
        if count > 0:
            raise ValueError(
                f"Cannot delete custom role '{clean}' while {count} user(s) are assigned to it"
            )
        self.db.execute("DELETE FROM iam_roles WHERE name = ?", (clean,))
        return True

    def resolve_role_scopes(self, role: str) -> List[str]:
        clean = (role or "").strip().lower()
        if clean in ROLE_DEFAULT_SCOPES:
            return list(ROLE_DEFAULT_SCOPES[clean])
        custom = self.get_role(clean)
        if custom is not None:
            return list(custom.scopes)
        return list(ROLE_DEFAULT_SCOPES["viewer"])

    def _validate_role_exists(self, role: str) -> str:
        clean = (role or "").strip().lower()
        if clean in VALID_ROLES:
            return clean
        if self.get_role(clean) is not None:
            return clean
        raise ValueError(f"Unknown role '{role}'; expected one of {VALID_ROLES} or a created custom role")

    def _load_grants_for_user(self, user_id: str, now: Optional[datetime] = None) -> List[TempGrant]:
        rows = self.db.fetchall(
            "SELECT scope, expires_at, granted_by, reason FROM iam_temp_grants WHERE user_id = ?",
            (user_id,),
        )
        grants = [
            TempGrant(
                scope=str(r["scope"]),
                expires_at=str(r["expires_at"]),
                granted_by=str(r.get("granted_by") or ""),
                reason=str(r.get("reason") or ""),
            )
            for r in rows
        ]
        return prune_expired_grants(grants, now=now)

    def _row_to_user(
        self,
        row: Dict[str, Any],
        grants_by_user: Optional[Dict[str, List[TempGrant]]] = None,
        now: Optional[datetime] = None,
    ) -> IAMUserRecord:
        uid = str(row["id"])
        grants = (
            prune_expired_grants(grants_by_user.get(uid, []), now=now)
            if grants_by_user is not None
            else self._load_grants_for_user(uid, now=now)
        )
        return IAMUserRecord(
            id=uid,
            username=str(row["username"]),
            display_name=str(row.get("display_name") or row["username"]),
            role=str(row.get("role") or "viewer"),  # type: ignore[arg-type]
            enabled=bool(row.get("enabled")),
            telegram_user_id=row.get("telegram_user_id") or None,
            extra_scopes=self._parse_json_list(row.get("extra_scopes")),
            revoked_scopes=self._parse_json_list(row.get("revoked_scopes")),
            temp_grants=grants,
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def list_users(self, now: Optional[datetime] = None) -> List[IAMUserRecord]:
        user_rows = self.db.fetchall("SELECT * FROM iam_users ORDER BY created_at ASC")
        grant_rows = self.db.fetchall("SELECT user_id, scope, expires_at, granted_by, reason FROM iam_temp_grants")
        grants_by_user: Dict[str, List[TempGrant]] = {}
        for gr in grant_rows:
            grants_by_user.setdefault(str(gr["user_id"]), []).append(
                TempGrant(
                    scope=str(gr["scope"]),
                    expires_at=str(gr["expires_at"]),
                    granted_by=str(gr.get("granted_by") or ""),
                    reason=str(gr.get("reason") or ""),
                )
            )
        return [self._row_to_user(row, grants_by_user=grants_by_user, now=now) for row in user_rows]

    def get_user(self, user_id: str, now: Optional[datetime] = None) -> Optional[IAMUserRecord]:
        row = self.db.fetchone("SELECT * FROM iam_users WHERE id = ?", (user_id,))
        if row is None:
            return None
        return self._row_to_user(row, now=now)

    def create_user(
        self,
        username: str,
        role: str = "viewer",
        display_name: str = "",
        enabled: bool = True,
        telegram_user_id: Optional[str] = None,
        extra_scopes: Optional[List[str]] = None,
        revoked_scopes: Optional[List[str]] = None,
    ) -> IAMUserRecord:
        clean_username = username.strip()
        if not clean_username:
            raise ValueError("Username must not be empty")
        role = self._validate_role_exists(role)

        existing = self.db.fetchone(
            "SELECT id FROM iam_users WHERE LOWER(username) = LOWER(?)",
            (clean_username,),
        )
        if existing is not None:
            raise ValueError(f"User '{clean_username}' already exists")

        now_iso = _to_iso(_utc_now())
        user_id = f"usr-{secrets.token_hex(6)}"
        tg_id = telegram_user_id.strip() if telegram_user_id and telegram_user_id.strip() else None
        extra_clean = sorted(set(s for s in (extra_scopes or []) if s))
        revoked_clean = sorted(set(s for s in (revoked_scopes or []) if s))
        disp = (display_name or "").strip() or clean_username

        try:
            self.db.execute(
                """
                INSERT INTO iam_users (
                    id, username, display_name, role, enabled,
                    telegram_user_id, extra_scopes, revoked_scopes,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    clean_username,
                    disp,
                    role,
                    1 if enabled else 0,
                    tg_id,
                    json.dumps(extra_clean),
                    json.dumps(revoked_clean),
                    now_iso,
                    now_iso,
                ),
            )
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise ValueError(f"User '{clean_username}' already exists") from exc
            raise

        return IAMUserRecord(
            id=user_id,
            username=clean_username,
            display_name=disp,
            role=role,
            enabled=enabled,
            telegram_user_id=tg_id,
            extra_scopes=extra_clean,
            revoked_scopes=revoked_clean,
            temp_grants=[],
            created_at=now_iso,
            updated_at=now_iso,
        )

    def update_user(
        self,
        user_id: str,
        display_name: Optional[str] = None,
        role: Optional[str] = None,
        enabled: Optional[bool] = None,
        telegram_user_id: Optional[str] = None,
        clear_telegram_user_id: bool = False,
        extra_scopes: Optional[List[str]] = None,
        revoked_scopes: Optional[List[str]] = None,
    ) -> Optional[IAMUserRecord]:
        user = self.get_user(user_id)
        if user is None:
            return None

        if display_name is not None:
            user.display_name = display_name.strip() or user.username
        if role is not None:
            user.role = self._validate_role_exists(role)
        if enabled is not None:
            user.enabled = bool(enabled)
        if clear_telegram_user_id:
            user.telegram_user_id = None
        elif telegram_user_id is not None:
            user.telegram_user_id = telegram_user_id.strip() or None
        if extra_scopes is not None:
            user.extra_scopes = sorted(set(s for s in extra_scopes if s))
        if revoked_scopes is not None:
            user.revoked_scopes = sorted(set(s for s in revoked_scopes if s))
        user.updated_at = _to_iso(_utc_now())

        self.db.execute(
            """
            UPDATE iam_users
               SET display_name = ?,
                   role = ?,
                   enabled = ?,
                   telegram_user_id = ?,
                   extra_scopes = ?,
                   revoked_scopes = ?,
                   updated_at = ?
             WHERE id = ?
            """,
            (
                user.display_name,
                user.role,
                1 if user.enabled else 0,
                user.telegram_user_id,
                json.dumps(user.extra_scopes),
                json.dumps(user.revoked_scopes),
                user.updated_at,
                user.id,
            ),
        )
        return user

    def delete_user(self, user_id: str) -> bool:
        user = self.get_user(user_id)
        if user is None:
            return False
        now_iso = _to_iso(_utc_now())
        self.db.execute(
            "UPDATE iam_api_keys SET revoked = 1, revoked_at = ? WHERE user_id = ? AND revoked = 0",
            (now_iso, user_id),
        )
        self.db.execute("DELETE FROM iam_temp_grants WHERE user_id = ?", (user_id,))
        self.db.execute("DELETE FROM iam_users WHERE id = ?", (user_id,))
        return True

    def add_temp_grant(
        self,
        user_id: str,
        scope: str,
        ttl_minutes: int,
        granted_by: str = "",
        reason: str = "",
        now: Optional[datetime] = None,
    ) -> Optional[IAMUserRecord]:
        clean_scope = scope.strip()
        if not clean_scope:
            raise ValueError("Scope must not be empty")
        if ttl_minutes <= 0:
            raise ValueError("ttl_minutes must be positive")

        user = self.get_user(user_id, now=now)
        if user is None:
            return None

        ref_now = (now or _utc_now()).astimezone(timezone.utc)
        expires_at = _to_iso(ref_now + timedelta(minutes=int(ttl_minutes)))
        now_iso = _to_iso(ref_now)
        clean_reason = reason.strip()

        self.db.execute(
            "DELETE FROM iam_temp_grants WHERE user_id = ? AND scope = ?",
            (user.id, clean_scope),
        )
        self.db.execute(
            """
            INSERT INTO iam_temp_grants (user_id, scope, expires_at, granted_by, reason)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user.id, clean_scope, expires_at, granted_by, clean_reason),
        )
        new_revoked = [s for s in user.revoked_scopes if s != clean_scope]
        self.db.execute(
            "UPDATE iam_users SET revoked_scopes = ?, updated_at = ? WHERE id = ?",
            (json.dumps(new_revoked), now_iso, user.id),
        )
        return self.get_user(user.id, now=ref_now)

    def revoke_temp_grant(self, user_id: str, scope: str, now: Optional[datetime] = None) -> Optional[IAMUserRecord]:
        user = self.get_user(user_id, now=now)
        if user is None:
            return None
        clean_scope = scope.strip()
        now_iso = _to_iso((now or _utc_now()).astimezone(timezone.utc))
        self.db.execute(
            "DELETE FROM iam_temp_grants WHERE user_id = ? AND scope = ?",
            (user.id, clean_scope),
        )
        self.db.execute(
            "UPDATE iam_users SET updated_at = ? WHERE id = ?",
            (now_iso, user.id),
        )
        return self.get_user(user.id, now=now)

    def create_key(self, user_id: str, label: str = "") -> Tuple[Optional[IAMKeyRecord], Optional[str]]:
        user = self.get_user(user_id)
        if user is None:
            return None, None

        plaintext = f"aegis_rt_{secrets.token_urlsafe(32)}"
        digest = hash_api_key(plaintext)
        record = IAMKeyRecord(
            key_id=f"key-{secrets.token_hex(5)}",
            user_id=user.id,
            label=(label or "").strip() or "default",
            created_at=_to_iso(_utc_now()),
            revoked=False,
            revoked_at=None,
        )
        self.db.execute(
            """
            INSERT INTO iam_api_keys (key_hash, key_id, user_id, label, created_at, revoked, revoked_at)
            VALUES (?, ?, ?, ?, ?, 0, NULL)
            """,
            (digest, record.key_id, record.user_id, record.label, record.created_at),
        )
        return record, plaintext

    def list_user_keys(self, user_id: str) -> List[IAMKeyRecord]:
        rows = self.db.fetchall(
            """
            SELECT key_id, user_id, label, created_at, revoked, revoked_at
              FROM iam_api_keys
             WHERE user_id = ?
             ORDER BY created_at DESC
            """,
            (user_id,),
        )
        return [
            IAMKeyRecord(
                key_id=str(r["key_id"]),
                user_id=str(r["user_id"]),
                label=str(r.get("label") or ""),
                created_at=str(r["created_at"]),
                revoked=bool(r.get("revoked")),
                revoked_at=r.get("revoked_at") or None,
            )
            for r in rows
        ]

    def revoke_key(self, user_id: str, key_id: str) -> Optional[IAMKeyRecord]:
        row = self.db.fetchone(
            """
            SELECT key_id, user_id, label, created_at, revoked, revoked_at
              FROM iam_api_keys
             WHERE user_id = ? AND key_id = ?
            """,
            (user_id, key_id),
        )
        if row is None:
            return None
        if not bool(row.get("revoked")):
            now_iso = _to_iso(_utc_now())
            self.db.execute(
                "UPDATE iam_api_keys SET revoked = 1, revoked_at = ? WHERE user_id = ? AND key_id = ?",
                (now_iso, user_id, key_id),
            )
            row["revoked"] = 1
            row["revoked_at"] = now_iso
        return IAMKeyRecord(
            key_id=str(row["key_id"]),
            user_id=str(row["user_id"]),
            label=str(row.get("label") or ""),
            created_at=str(row["created_at"]),
            revoked=bool(row.get("revoked")),
            revoked_at=row.get("revoked_at") or None,
        )

    def _user_to_principal(
        self,
        user: IAMUserRecord,
        key_id: str,
        now: Optional[datetime] = None,
    ):
        from shared.auth.registry import AuthPrincipal

        scopes = compute_effective_scopes(
            role=user.role,
            extra_scopes=user.extra_scopes,
            revoked_scopes=user.revoked_scopes,
            temp_grants=user.temp_grants,
            now=now,
            role_scopes=self.resolve_role_scopes(user.role),
        )
        return AuthPrincipal(
            id=user.id,
            username=user.username,
            display_name=user.display_name or user.username,
            entity_type="operator",
            role=user.role,
            scopes=scopes,
            key_id=key_id,
            telegram_user_id=user.telegram_user_id,
        )

    def authenticate_key(self, raw_key: str, now: Optional[datetime] = None):
        """Authenticate a plaintext API key against DurableDB; returns AuthPrincipal or None."""
        cleaned = (raw_key or "").strip()
        if not cleaned:
            return None
        digest = hash_api_key(cleaned)
        key_row = self.db.fetchone(
            "SELECT key_id, user_id, revoked FROM iam_api_keys WHERE key_hash = ?",
            (digest,),
        )
        if key_row is None or bool(key_row.get("revoked")):
            return None

        user = self.get_user(str(key_row["user_id"]), now=now)
        if user is None or not user.enabled:
            return None
        return self._user_to_principal(user, key_id=str(key_row["key_id"]), now=now)

    def find_user_by_telegram_id(self, telegram_user_id: str, now: Optional[datetime] = None):
        tid = str(telegram_user_id or "").strip()
        if not tid:
            return None
        row = self.db.fetchone(
            "SELECT * FROM iam_users WHERE telegram_user_id = ? AND enabled = 1",
            (tid,),
        )
        if row is None:
            return None
        user = self._row_to_user(row, now=now)
        return self._user_to_principal(user, key_id="telegram", now=now)
