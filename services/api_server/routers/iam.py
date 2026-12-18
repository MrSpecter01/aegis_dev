"""Admin-only Runtime IAM API: users, SHA-256 hashed API keys, permanent & TTL scope grants."""

import asyncio
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from shared.audit.tracker import record_interaction_async
from shared.auth.iam_store import (
    ALL_GRANTABLE_SCOPES,
    IAMStore,
    IAMUserRecord,
    ROLE_DEFAULT_SCOPES,
    compute_effective_scopes,
)
from shared.auth.registry import IdentityRegistry
from shared.config.loader import ConfigManager
from services.api_server.auth_context import resolve_request_actor

router = APIRouter()

_ALLOWED_SCOPES = set(ALL_GRANTABLE_SCOPES) | {"*"}


def _get_store(request: Request) -> IAMStore:
    db = getattr(request.app.state, "db", None)
    if db is None:
        raise HTTPException(status_code=503, detail="Durable database unavailable for runtime IAM operations")
    return IAMStore(db)


def _validate_scopes(scopes: Optional[List[str]]) -> List[str]:
    cleaned: List[str] = []
    for raw in scopes or []:
        s = str(raw or "").strip()
        if not s:
            continue
        if s not in _ALLOWED_SCOPES:
            raise HTTPException(status_code=400, detail=f"Unknown permission scope '{s}'")
        cleaned.append(s)
    return sorted(set(cleaned))


def _serialize_user(user: IAMUserRecord, store: IAMStore) -> Dict[str, Any]:
    effective = compute_effective_scopes(
        role=user.role,
        extra_scopes=user.extra_scopes,
        revoked_scopes=user.revoked_scopes,
        temp_grants=user.temp_grants,
        role_scopes=store.resolve_role_scopes(user.role),
    )
    keys = [k.model_dump() for k in store.list_user_keys(user.id)]
    data = user.model_dump()
    data["effective_scopes"] = effective
    data["keys"] = keys
    data["source"] = "runtime"
    return data


async def _audit_iam(
    request: Request,
    action: str,
    target: str,
    details: Dict[str, Any],
) -> None:
    redis_client = getattr(request.app.state, "redis", None)
    principal = getattr(request.state, "principal", None)
    actor, actor_meta = resolve_request_actor(request, None, "dashboard")
    await record_interaction_async(
        redis_client,
        direction="inbound",
        category="iam_admin",
        actor=actor,
        entity_type=principal.entity_type if principal else "operator",
        key_id=actor_meta.get("key_id", ""),
        target=target,
        action=action,
        external=True,
        status="ok",
        details=details,
    )


class CreateUserRequest(BaseModel):
    username: str
    display_name: str = ""
    role: str = "viewer"
    enabled: bool = True
    telegram_user_id: Optional[str] = None
    extra_scopes: List[str] = Field(default_factory=list)
    revoked_scopes: List[str] = Field(default_factory=list)
    issue_key: bool = True
    key_label: str = "initial"


class UpdateUserRequest(BaseModel):
    display_name: Optional[str] = None
    role: Optional[str] = None
    enabled: Optional[bool] = None
    telegram_user_id: Optional[str] = None
    clear_telegram_user_id: bool = False
    extra_scopes: Optional[List[str]] = None
    revoked_scopes: Optional[List[str]] = None


class CreateRoleRequest(BaseModel):
    name: str
    display_name: str = ""
    description: str = ""
    scopes: List[str] = Field(default_factory=list)


class UpdateRoleRequest(BaseModel):
    display_name: Optional[str] = None
    description: Optional[str] = None
    scopes: Optional[List[str]] = None


class CreateTempGrantRequest(BaseModel):
    scope: str
    ttl_minutes: int = 60
    reason: str = ""


class CreateKeyRequest(BaseModel):
    label: str = "rotated"


@router.get("/iam/scopes")
async def get_iam_scopes(request: Request):
    """List grantable scopes, default role-to-scope mappings, and custom roles."""
    custom_roles: List[Dict[str, Any]] = []
    db = getattr(request.app.state, "db", None)
    if db is not None:
        store = IAMStore(db)
        roles = await asyncio.to_thread(store.list_roles)
        custom_roles = [r.model_dump() for r in roles]
    return {
        "scopes": ALL_GRANTABLE_SCOPES,
        "role_defaults": ROLE_DEFAULT_SCOPES,
        "custom_roles": custom_roles,
    }


@router.get("/iam/roles")
async def list_iam_roles(request: Request):
    """List custom reusable roles stored in DurableDB."""
    store = _get_store(request)
    roles = await asyncio.to_thread(store.list_roles)
    return {
        "roles": [r.model_dump() for r in roles],
        "builtin_roles": list(ROLE_DEFAULT_SCOPES.keys()),
    }


@router.post("/iam/roles")
async def create_iam_role(req: CreateRoleRequest, request: Request):
    """Create a custom reusable role with explicit permission scopes."""
    store = _get_store(request)
    cleaned_scopes = _validate_scopes(req.scopes)
    try:
        role = await asyncio.to_thread(
            store.create_role,
            name=req.name,
            scopes=cleaned_scopes,
            display_name=req.display_name,
            description=req.description,
        )
    except ValueError as exc:
        msg = str(exc)
        status = 409 if "already exists" in msg.lower() else 400
        raise HTTPException(status_code=status, detail=msg) from exc

    await _audit_iam(
        request,
        action="create_role",
        target=f"/v1/iam/roles/{role.name}",
        details={"role": role.name, "scopes": role.scopes},
    )
    return {"role": role.model_dump()}


@router.patch("/iam/roles/{role_name}")
async def update_iam_role(role_name: str, req: UpdateRoleRequest, request: Request):
    """Update display metadata or permission scopes of an existing custom role."""
    store = _get_store(request)
    cleaned_scopes = _validate_scopes(req.scopes) if req.scopes is not None else None
    try:
        updated = await asyncio.to_thread(
            store.update_role,
            name=role_name,
            scopes=cleaned_scopes,
            display_name=req.display_name,
            description=req.description,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if updated is None:
        raise HTTPException(status_code=404, detail=f"Custom role '{role_name}' not found")

    await _audit_iam(
        request,
        action="update_role",
        target=f"/v1/iam/roles/{updated.name}",
        details={"role": updated.name, "scopes": updated.scopes},
    )
    return {"role": updated.model_dump()}


@router.delete("/iam/roles/{role_name}")
async def delete_iam_role(role_name: str, request: Request):
    """Delete an unassigned custom role."""
    store = _get_store(request)
    try:
        deleted = await asyncio.to_thread(store.delete_role, role_name)
    except ValueError as exc:
        msg = str(exc)
        status = 409 if "assigned" in msg.lower() else 400
        raise HTTPException(status_code=status, detail=msg) from exc

    if not deleted:
        raise HTTPException(status_code=404, detail=f"Custom role '{role_name}' not found")

    await _audit_iam(
        request,
        action="delete_role",
        target=f"/v1/iam/roles/{role_name}",
        details={"role": role_name},
    )
    return {"status": "deleted", "role": role_name}


@router.get("/iam/users")
async def list_iam_users(request: Request):
    """List durable-database-backed runtime users and static bootstrap identities."""
    store = _get_store(request)
    runtime_users = await asyncio.to_thread(store.list_users)
    serialized_runtime = []
    for u in runtime_users:
        serialized_runtime.append(await asyncio.to_thread(_serialize_user, u, store))

    registry = getattr(request.app.state, "identity_registry", None)
    if registry is None:
        cfg = ConfigManager()
        registry = IdentityRegistry.from_config(
            getattr(cfg, "identities", None),
            legacy_api_key=getattr(getattr(cfg.system, "system", None), "api_key", ""),
        )
    static_public = registry.list_public_identities()
    static_users = [
        {
            **op,
            "source": "static",
            "effective_scopes": op.get("scopes", []),
            "extra_scopes": [],
            "revoked_scopes": [],
            "temp_grants": [],
            "keys": [],
        }
        for op in static_public.get("operators", [])
    ]
    return {
        "users": serialized_runtime,
        "static_users": static_users,
    }


@router.post("/iam/users")
async def create_iam_user(req: CreateUserRequest, request: Request):
    """Create a runtime IAM user and optionally mint an initial one-time API key."""
    store = _get_store(request)
    extra = _validate_scopes(req.extra_scopes)
    revoked = _validate_scopes(req.revoked_scopes)

    try:
        user = await asyncio.to_thread(
            store.create_user,
            username=req.username,
            role=req.role,
            display_name=req.display_name,
            enabled=req.enabled,
            telegram_user_id=req.telegram_user_id,
            extra_scopes=extra,
            revoked_scopes=revoked,
        )
    except ValueError as exc:
        msg = str(exc)
        status = 409 if "already exists" in msg.lower() else 400
        raise HTTPException(status_code=status, detail=msg) from exc

    created_key = None
    plaintext_key = None
    if req.issue_key:
        rec, plaintext = await asyncio.to_thread(store.create_key, user.id, req.key_label)
        created_key = rec.model_dump() if rec else None
        plaintext_key = plaintext

    serialized = await asyncio.to_thread(_serialize_user, user, store)
    await _audit_iam(
        request,
        action="create_user",
        target=f"/v1/iam/users/{user.id}",
        details={"username": user.username, "role": user.role, "issued_key": bool(plaintext_key)},
    )
    resp: Dict[str, Any] = {"user": serialized}
    if created_key is not None and plaintext_key is not None:
        resp["key"] = created_key
        resp["api_key"] = plaintext_key
    return resp


@router.patch("/iam/users/{user_id}")
async def update_iam_user(user_id: str, req: UpdateUserRequest, request: Request):
    """Update role, enabled status, Telegram ID, or permanent scope overrides for a runtime user."""
    store = _get_store(request)
    extra = _validate_scopes(req.extra_scopes) if req.extra_scopes is not None else None
    revoked = _validate_scopes(req.revoked_scopes) if req.revoked_scopes is not None else None

    try:
        updated = await asyncio.to_thread(
            store.update_user,
            user_id=user_id,
            display_name=req.display_name,
            role=req.role,
            enabled=req.enabled,
            telegram_user_id=req.telegram_user_id,
            clear_telegram_user_id=req.clear_telegram_user_id,
            extra_scopes=extra,
            revoked_scopes=revoked,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if updated is None:
        raise HTTPException(status_code=404, detail=f"Runtime user '{user_id}' not found")

    serialized = await asyncio.to_thread(_serialize_user, updated, store)
    await _audit_iam(
        request,
        action="update_user",
        target=f"/v1/iam/users/{user_id}",
        details={
            "username": updated.username,
            "role": updated.role,
            "enabled": updated.enabled,
            "extra_scopes": updated.extra_scopes,
            "revoked_scopes": updated.revoked_scopes,
        },
    )
    return {"user": serialized}


@router.delete("/iam/users/{user_id}")
async def delete_iam_user(user_id: str, request: Request):
    """Delete a runtime IAM user and immediately revoke all of their API keys."""
    store = _get_store(request)
    deleted = await asyncio.to_thread(store.delete_user, user_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Runtime user '{user_id}' not found")

    await _audit_iam(
        request,
        action="delete_user",
        target=f"/v1/iam/users/{user_id}",
        details={"user_id": user_id},
    )
    return {"status": "deleted", "user_id": user_id}


@router.post("/iam/users/{user_id}/grants")
async def add_iam_temp_grant(user_id: str, req: CreateTempGrantRequest, request: Request):
    """Attach a time-bound JIT permission grant with a TTL in minutes to a runtime user."""
    store = _get_store(request)
    scopes = _validate_scopes([req.scope])
    if not scopes:
        raise HTTPException(status_code=400, detail="A valid scope is required")
    if req.ttl_minutes <= 0 or req.ttl_minutes > 43200:
        raise HTTPException(status_code=400, detail="ttl_minutes must be between 1 and 43200 (30 days)")

    actor, _ = resolve_request_actor(request, None, "dashboard")
    try:
        updated = await asyncio.to_thread(
            store.add_temp_grant,
            user_id=user_id,
            scope=scopes[0],
            ttl_minutes=req.ttl_minutes,
            granted_by=actor,
            reason=req.reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if updated is None:
        raise HTTPException(status_code=404, detail=f"Runtime user '{user_id}' not found")

    serialized = await asyncio.to_thread(_serialize_user, updated, store)
    await _audit_iam(
        request,
        action="grant_temp_scope",
        target=f"/v1/iam/users/{user_id}/grants",
        details={
            "username": updated.username,
            "scope": scopes[0],
            "ttl_minutes": req.ttl_minutes,
            "reason": req.reason,
        },
    )
    return {"user": serialized}


@router.delete("/iam/users/{user_id}/grants/{scope:path}")
async def revoke_iam_temp_grant(user_id: str, scope: str, request: Request):
    """Revoke an active temporary JIT grant from a runtime user."""
    store = _get_store(request)
    updated = await asyncio.to_thread(store.revoke_temp_grant, user_id, scope)
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Runtime user '{user_id}' not found")

    serialized = await asyncio.to_thread(_serialize_user, updated, store)
    await _audit_iam(
        request,
        action="revoke_temp_scope",
        target=f"/v1/iam/users/{user_id}/grants/{scope}",
        details={"username": updated.username, "scope": scope},
    )
    return {"user": serialized}


@router.post("/iam/users/{user_id}/keys")
async def create_iam_user_key(user_id: str, req: CreateKeyRequest, request: Request):
    """Mint a new API key for a runtime user; returns plaintext once."""
    store = _get_store(request)
    rec, plaintext = await asyncio.to_thread(store.create_key, user_id, req.label)
    if rec is None or plaintext is None:
        raise HTTPException(status_code=404, detail=f"Runtime user '{user_id}' not found")

    await _audit_iam(
        request,
        action="create_api_key",
        target=f"/v1/iam/users/{user_id}/keys",
        details={"key_id": rec.key_id, "label": rec.label},
    )
    return {"key": rec.model_dump(), "api_key": plaintext}


@router.delete("/iam/users/{user_id}/keys/{key_id}")
async def revoke_iam_user_key(user_id: str, key_id: str, request: Request):
    """Immediately revoke an API key for a runtime user."""
    store = _get_store(request)
    revoked = await asyncio.to_thread(store.revoke_key, user_id, key_id)
    if revoked is None:
        raise HTTPException(status_code=404, detail=f"Key '{key_id}' not found for user '{user_id}'")

    await _audit_iam(
        request,
        action="revoke_api_key",
        target=f"/v1/iam/users/{user_id}/keys/{key_id}",
        details={"key_id": key_id, "user_id": user_id},
    )
    return {"key": revoked.model_dump()}
