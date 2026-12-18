"""Unit tests for DurableDB-backed Runtime IAM, persistent audit logs, and Redis hardening."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from services.api_server.main import validate_production_secrets
from services.api_server.middleware import APIKeyMiddleware
from services.api_server.routers.config_routes import router as config_router
from services.api_server.routers.iam import router as iam_router
from services.api_server.routers.system import router as system_router
from shared.audit.tracker import list_interactions, record_interaction, set_audit_db
from shared.auth.iam_store import (
    IAMStore,
    TempGrant,
    compute_effective_scopes,
    hash_api_key,
)
from shared.auth.registry import IdentityRegistry
from shared.config.loader import ConfigManager
from shared.config.schemas import (
    IdentitiesConfig,
    OperatorIdentityConfig,
    SystemConfig,
    SystemConfigDetails,
)
from shared.db import DurableDB


class _StubRedis:
    """Minimal Redis stub for endpoints that touch hot incident state (not IAM)."""

    def __init__(self) -> None:
        self._kv: Dict[str, bytes] = {}
        self._streams: Dict[str, list] = {}

    @staticmethod
    def _b(val: Any) -> bytes:
        return bytes(val) if isinstance(val, (bytes, bytearray)) else str(val).encode("utf-8")

    def get(self, key: str) -> Optional[bytes]:
        return self._kv.get(key)

    def set(self, key: str, value: Any, **_kwargs) -> bool:
        self._kv[key] = self._b(value)
        return True

    def incr(self, key: str) -> int:
        cur = int(self._kv.get(key, b"0").decode("utf-8")) + 1
        self._kv[key] = str(cur).encode("utf-8")
        return cur

    def xadd(self, stream: str, payload: Dict[str, Any]) -> str:
        self._streams.setdefault(stream, []).append(payload)
        return f"1-{len(self._streams[stream])}"


def _build_memory_db() -> DurableDB:
    db = DurableDB("sqlite:///:memory:")
    db.init_schema()
    return db


def _build_test_app(
    monkeypatch: pytest.MonkeyPatch,
    db: DurableDB,
    redis_client: Optional[Any] = None,
) -> FastAPI:
    monkeypatch.setenv("AEGIS_TEST_ADMIN_KEY", "test-admin-secret")
    monkeypatch.setenv("AEGIS_TEST_OP_KEY", "test-operator-secret")
    monkeypatch.setenv("AEGIS_TEST_VIEWER_KEY", "test-viewer-secret")

    identities = IdentitiesConfig(
        operators=[
            OperatorIdentityConfig(
                id="op-admin",
                username="admin",
                role="admin",
                api_key_env="AEGIS_TEST_ADMIN_KEY",
            ),
            OperatorIdentityConfig(
                id="op-operator",
                username="oncall",
                role="operator",
                api_key_env="AEGIS_TEST_OP_KEY",
            ),
            OperatorIdentityConfig(
                id="op-viewer",
                username="viewer",
                role="viewer",
                api_key_env="AEGIS_TEST_VIEWER_KEY",
            ),
        ]
    )
    registry = IdentityRegistry.from_config(identities)
    app = FastAPI()
    app.state.db = db
    app.state.redis = redis_client
    app.state.config = ConfigManager()
    app.state.identity_registry = registry
    app.add_middleware(APIKeyMiddleware, registry=registry)
    app.include_router(system_router, prefix="/v1")
    app.include_router(config_router, prefix="/v1/config")
    app.include_router(iam_router, prefix="/v1")
    return app


def test_iam_store_key_hashing_revocation_and_telegram_lookup():
    db = _build_memory_db()
    store = IAMStore(db)

    user = store.create_user(
        username="alice",
        role="operator",
        display_name="Alice On-Call",
        telegram_user_id="998877",
    )
    with pytest.raises(ValueError, match="already exists"):
        store.create_user(username="ALICE", role="viewer")

    key_rec, raw_key = store.create_key(user.id, label="laptop")
    assert key_rec is not None and raw_key is not None
    assert raw_key.startswith("aegis_rt_")

    # Stored hash does not expose plaintext key
    row = db.fetchone("SELECT key_hash, key_id FROM iam_api_keys WHERE key_id = ?", (key_rec.key_id,))
    assert row is not None
    assert row["key_hash"] == hash_api_key(raw_key)
    assert row["key_hash"] != raw_key

    # Authenticates cleanly and resolves Telegram ID
    principal = store.authenticate_key(raw_key)
    assert principal is not None
    assert principal.username == "alice"
    assert principal.role == "operator"
    assert "config:read_deep" in principal.scopes

    tg_principal = store.find_user_by_telegram_id("998877")
    assert tg_principal is not None
    assert tg_principal.username == "alice"

    # Disabling user blocks authentication immediately
    store.update_user(user.id, enabled=False)
    assert store.authenticate_key(raw_key) is None
    assert store.find_user_by_telegram_id("998877") is None

    # Re-enable works, then key revocation blocks immediately
    store.update_user(user.id, enabled=True)
    assert store.authenticate_key(raw_key) is not None
    store.revoke_key(user.id, key_rec.key_id)
    assert store.authenticate_key(raw_key) is None

    # Deleting user removes user and revokes any active keys
    _, second_key = store.create_key(user.id, label="ci")
    assert second_key is not None
    assert store.authenticate_key(second_key) is not None
    assert store.delete_user(user.id) is True
    assert store.authenticate_key(second_key) is None
    assert store.get_user(user.id) is None


def test_compute_effective_scopes_overrides_and_ttl_expiry():
    now = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    active = TempGrant(
        scope="incidents:demo",
        expires_at=(now + timedelta(minutes=30)).isoformat(),
        granted_by="admin",
    )
    expired = TempGrant(
        scope="incidents:transition",
        expires_at=(now - timedelta(minutes=1)).isoformat(),
        granted_by="admin",
    )

    scopes = compute_effective_scopes(
        role="viewer",
        extra_scopes=["incidents:write"],
        revoked_scopes=["audit:read"],
        temp_grants=[active, expired],
        now=now,
    )
    assert "incidents:demo" in scopes
    assert "incidents:write" in scopes
    assert "incidents:transition" not in scopes
    assert "audit:read" not in scopes


def test_api_rbac_runtime_ttl_grants_and_config_redaction(monkeypatch: pytest.MonkeyPatch):
    db = _build_memory_db()
    stub_redis = _StubRedis()
    app = _build_test_app(monkeypatch, db, redis_client=stub_redis)
    client = TestClient(app)

    admin_hdr = {"X-API-Key": "test-admin-secret"}
    op_hdr = {"X-API-Key": "test-operator-secret"}
    viewer_hdr = {"X-API-Key": "test-viewer-secret"}

    # 1. IAM admin endpoints fail closed for non-admins
    assert client.get("/v1/iam/users", headers=op_hdr).status_code == 403
    assert client.get("/v1/iam/users", headers=viewer_hdr).status_code == 403
    assert client.get("/v1/iam/users", headers=admin_hdr).status_code == 200

    # 2. Providers config restricted to admin (config:providers:read)
    assert client.get("/v1/config/providers", headers=viewer_hdr).status_code == 403
    assert client.get("/v1/config/providers", headers=op_hdr).status_code == 403
    assert client.get("/v1/config/providers", headers=admin_hdr).status_code == 200

    # 3. Deep config redacted for viewer, full for operator & admin
    v_agents = client.get("/v1/config/agents", headers=viewer_hdr)
    assert v_agents.status_code == 200
    assert v_agents.json().get("redacted") is True

    v_mcp = client.get("/v1/config/mcp", headers=viewer_hdr)
    assert v_mcp.status_code == 200
    assert v_mcp.json().get("redacted") is True
    for srv in v_mcp.json().get("mcp_servers", {}).values():
        assert "server_url" not in srv

    v_sys = client.get("/v1/config", headers=viewer_hdr)
    assert v_sys.status_code == 200
    assert v_sys.json().get("redacted") is True
    assert "redis" not in v_sys.json()

    op_agents = client.get("/v1/config/agents", headers=op_hdr)
    assert op_agents.status_code == 200
    assert "redacted" not in op_agents.json()

    # 4. Create runtime viewer -> cannot trigger demo incident -> grant TTL -> succeeds -> expire TTL -> 403
    create_resp = client.post(
        "/v1/iam/users",
        headers=admin_hdr,
        json={"username": "guest-qa", "role": "viewer", "issue_key": True},
    )
    assert create_resp.status_code == 200
    guest_data = create_resp.json()
    guest_id = guest_data["user"]["id"]
    guest_key = guest_data["api_key"]
    guest_hdr = {"X-API-Key": guest_key}

    assert client.post("/v1/system/demo-incident", headers=guest_hdr).status_code == 403

    grant_resp = client.post(
        f"/v1/iam/users/{guest_id}/grants",
        headers=admin_hdr,
        json={"scope": "incidents:demo", "ttl_minutes": 15, "reason": "QA sandbox demo"},
    )
    assert grant_resp.status_code == 200
    assert "incidents:demo" in grant_resp.json()["user"]["effective_scopes"]

    # Even if Redis is completely cleared, runtime IAM auth still works from DurableDB!
    stub_redis._kv.clear()
    monkeypatch.setattr(
        "services.api_server.notifications.dispatch_notification_background",
        lambda **_kwargs: None,
    )
    demo_ok = client.post("/v1/system/demo-incident", headers=guest_hdr)
    assert demo_ok.status_code == 200
    assert demo_ok.json()["incident_id"].startswith("demo-")

    # Expire the TTL grant directly in DurableDB and verify 403 immediately
    expired_ts = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
    db.execute("UPDATE iam_temp_grants SET expires_at = ? WHERE user_id = ?", (expired_ts, guest_id))
    assert client.post("/v1/system/demo-incident", headers=guest_hdr).status_code == 403


def test_audit_interactions_persist_in_durable_db_without_redis():
    db = _build_memory_db()
    set_audit_db(db)
    try:
        aud_id = record_interaction(
            None,
            direction="inbound",
            category="iam_admin",
            actor="admin",
            target="/v1/iam/users",
            action="create_user",
            external=True,
            status="ok",
            details={"username": "alice", "api_key": "should-be-redacted"},
        )
        assert aud_id is not None and aud_id.startswith("aud-")

        items = list_interactions(None, limit=10)
        assert len(items) == 1
        assert items[0]["actor"] == "admin"
        assert items[0]["details"]["api_key"] == "***REDACTED***"
    finally:
        set_audit_db(None)


def test_validate_production_secrets_requires_redis_password_and_database_url(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AEGIS_ENV", "production")
    monkeypatch.delenv("AEGIS_ALERTMANAGER_API_KEY", raising=False)
    monkeypatch.delenv("REDIS_PASSWORD", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)

    cfg = SystemConfig(
        system=SystemConfigDetails(
            environment="production",
            api_key="real-prod-secret-value-123",
            cors_allowed_origins=["https://aegis.corp.example"],
            cors_allow_credentials=True,
        )
    )
    wrapper = type("Cfg", (), {"system": cfg})()

    with pytest.raises(RuntimeError, match="REDIS_PASSWORD"):
        validate_production_secrets(wrapper)

    monkeypatch.setenv("REDIS_PASSWORD", "strong-redis-secret")
    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        validate_production_secrets(wrapper)

    monkeypatch.setenv("DATABASE_URL", "postgresql://aegis:secret@postgres:5432/aegis")
    validate_production_secrets(wrapper)


def test_demo_incident_is_sandboxed(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        "services.api_server.notifications.dispatch_notification_background",
        lambda **_kwargs: None,
    )
    db = _build_memory_db()
    stub_redis = _StubRedis()
    app = _build_test_app(monkeypatch, db, redis_client=stub_redis)
    client = TestClient(app)
    resp = client.post("/v1/system/demo-incident", headers={"X-API-Key": "test-admin-secret"})
    assert resp.status_code == 200
    body = resp.json()
    inc_id = body["incident_id"]
    assert inc_id.startswith("demo-")
    assert body["data"]["is_demo"] is True
    assert body["data"]["affected_namespace"] == "demo-sandbox"
    assert body["data"]["affected_service"] == "demo-checkout-service"
    assert f"incident:{inc_id}:state" in stub_redis._kv


@pytest.mark.asyncio
async def test_demo_incident_never_dispatches_phase2_stream(monkeypatch: pytest.MonkeyPatch):
    import json
    import redis as redis_pkg
    from services.api_server.state_machine import IncidentMachine

    class _SpyRedis(redis_pkg.Redis):
        def __init__(self) -> None:
            self.kv: Dict[str, bytes] = {
                "incident:demo-20261218-0001:state": json.dumps({
                    "incident_id": "demo-20261218-0001",
                    "is_demo": True,
                    "state": "AWAITING_APPROVAL",
                    "visited_states": ["NEW", "AWAITING_APPROVAL"],
                }).encode("utf-8"),
            }
            self.xadd_calls: list[tuple[str, Dict[str, Any]]] = []

        def get(self, name: Any, *_args: Any, **_kwargs: Any) -> Any:
            return self.kv.get(str(name))

        def set(self, name: Any, value: Any, *_args: Any, **_kwargs: Any) -> bool:
            self.kv[str(name)] = value if isinstance(value, (bytes, bytearray)) else str(value).encode("utf-8")
            return True

        def xadd(self, name: Any, fields: Dict[str, Any], *_args: Any, **_kwargs: Any) -> str:
            self.xadd_calls.append((str(name), dict(fields)))
            return "1-0"

    monkeypatch.setattr(
        "services.api_server.notifications.dispatch_notification_background",
        lambda **_kwargs: None,
    )
    monkeypatch.setattr(
        "services.api_server.state_machine.append_ledger_entry",
        lambda *_args, **_kwargs: None,
    )
    spy = _SpyRedis()
    machine = IncidentMachine("demo-20261218-0001", spy, state="AWAITING_APPROVAL")
    await machine.trigger("approved", "qa-tester", {"action_id": "act-demo-001"})
    assert machine.state == "EXECUTING"
    assert spy.xadd_calls == []


@pytest.mark.asyncio
async def test_phase1_merge_skips_context_write_when_closed_or_dropped():
    import json
    from services.phase1_worker.flow import Phase1Flow
    from shared.models.enums import AgentRole
    from shared.models.findings import AgentFinding

    stub_redis = _StubRedis()
    # Case 1: incident already CLOSED
    stub_redis.set("incident:inc-20261218-0099:state", json.dumps({"state": "CLOSED"}))
    stub_redis.set("incident:inc-20261218-0099:context", json.dumps({"preserved": True}))
    flow_closed = Phase1Flow(incident_id="inc-20261218-0099", redis_client=stub_redis)
    flow_closed.a1_finding = AgentFinding(
        agent_role=AgentRole.INFRASTRUCTURE_INVESTIGATOR,
        hypothesis="h1",
        confidence=0.8,
    )
    await flow_closed.merge_results(
        (
            AgentFinding(agent_role=AgentRole.LOG_TRACE_INVESTIGATOR, hypothesis="h2", confidence=0.7),
            AgentFinding(agent_role=AgentRole.CHANGE_CONFIG_INVESTIGATOR, hypothesis="h3", confidence=0.6),
        )
    )
    assert json.loads(stub_redis.get("incident:inc-20261218-0099:context").decode("utf-8")) == {"preserved": True}

    # Case 2: incident dropped flag set
    stub_redis.set("incident:inc-20261218-0100:dropped", "1")
    flow_dropped = Phase1Flow(incident_id="inc-20261218-0100", redis_client=stub_redis)
    await flow_dropped.merge_results(
        (
            AgentFinding(agent_role=AgentRole.LOG_TRACE_INVESTIGATOR, hypothesis="h2", confidence=0.7),
            AgentFinding(agent_role=AgentRole.CHANGE_CONFIG_INVESTIGATOR, hypothesis="h3", confidence=0.6),
        )
    )
    assert stub_redis.get("incident:inc-20261218-0100:context") is None


def test_custom_roles_crud_guards_and_key_auth():
    db = _build_memory_db()
    store = IAMStore(db)

    # Reject reserved built-in names and invalid formats
    with pytest.raises(ValueError, match="reserved"):
        store.create_role("admin", ["incidents:read"])
    with pytest.raises(ValueError, match="2-40"):
        store.create_role("Bad Role!", ["incidents:read"])

    role = store.create_role(
        name="review-agent",
        display_name="Review Agent",
        description="Read incidents + demo rehearsal",
        scopes=["incidents:read", "incidents:demo", "audit:read"],
    )
    assert role.name == "review-agent"
    assert [r.name for r in store.list_roles()] == ["review-agent"]

    with pytest.raises(ValueError, match="already exists"):
        store.create_role("review-agent", ["incidents:read"])

    user = store.create_user(
        username="agent-reviewer-1",
        role="review-agent",
        extra_scopes=["topology:read"],
        revoked_scopes=["audit:read"],
    )
    _, raw_key = store.create_key(user.id, label="mcp")
    assert raw_key is not None

    principal = store.authenticate_key(raw_key)
    assert principal is not None
    assert principal.role == "review-agent"
    assert set(principal.scopes) == {"incidents:read", "incidents:demo", "topology:read"}

    # Deleting an assigned custom role must fail cleanly
    with pytest.raises(ValueError, match="assigned"):
        store.delete_role("review-agent")

    # Updating role scopes immediately reflects on key authentication
    store.update_role("review-agent", scopes=["incidents:read", "system:read"])
    principal2 = store.authenticate_key(raw_key)
    assert principal2 is not None
    assert set(principal2.scopes) == {"incidents:read", "system:read", "topology:read"}

    # Reassign user -> custom role can now be deleted
    store.update_user(user.id, role="viewer")
    assert store.delete_role("review-agent") is True
    assert store.delete_role("review-agent") is False
    with pytest.raises(ValueError, match="cannot be deleted"):
        store.delete_role("viewer")
    with pytest.raises(ValueError, match="cannot be modified"):
        store.update_role("operator", scopes=["incidents:read"])


def test_api_iam_custom_roles_crud_and_scope_enforcement(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        "services.api_server.notifications.dispatch_notification_background",
        lambda **_kwargs: None,
    )
    db = _build_memory_db()
    stub_redis = _StubRedis()
    app = _build_test_app(monkeypatch, db, redis_client=stub_redis)
    client = TestClient(app)

    admin_hdr = {"X-API-Key": "test-admin-secret"}
    op_hdr = {"X-API-Key": "test-operator-secret"}

    # Non-admin blocked from custom role endpoints
    assert client.get("/v1/iam/roles", headers=op_hdr).status_code == 403
    assert client.post("/v1/iam/roles", headers=op_hdr, json={"name": "bot", "scopes": ["incidents:read"]}).status_code == 403

    # Unknown scope rejected cleanly
    bad_scope = client.post(
        "/v1/iam/roles",
        headers=admin_hdr,
        json={"name": "bad-bot", "scopes": ["nonexistent:scope"]},
    )
    assert bad_scope.status_code == 400

    # Create custom role -> create user with it -> verify /v1/auth/me + RBAC enforcement
    created_role = client.post(
        "/v1/iam/roles",
        headers=admin_hdr,
        json={
            "name": "sre-bot",
            "display_name": "SRE Review Bot",
            "description": "Reads incidents and runs demo sandbox",
            "scopes": ["incidents:read", "incidents:demo", "system:read"],
        },
    )
    assert created_role.status_code == 200
    assert created_role.json()["role"]["name"] == "sre-bot"

    scopes_resp = client.get("/v1/iam/scopes", headers=admin_hdr)
    assert scopes_resp.status_code == 200
    assert any(r["name"] == "sre-bot" for r in scopes_resp.json()["custom_roles"])

    u_resp = client.post(
        "/v1/iam/users",
        headers=admin_hdr,
        json={"username": "bot-1", "role": "sre-bot", "issue_key": True},
    )
    assert u_resp.status_code == 200
    bot_id = u_resp.json()["user"]["id"]
    bot_hdr = {"X-API-Key": u_resp.json()["api_key"]}

    me = client.get("/v1/auth/me", headers=bot_hdr)
    assert me.status_code == 200
    assert me.json()["role"] == "sre-bot"
    assert "incidents:demo" in me.json()["scopes"]
    assert client.post("/v1/system/demo-incident", headers=bot_hdr).status_code == 200
    assert client.get("/v1/config/providers", headers=bot_hdr).status_code == 403

    # Cannot delete role while assigned (409), succeeds after reassigning
    assert client.delete("/v1/iam/roles/sre-bot", headers=admin_hdr).status_code == 409
    assert client.patch("/v1/iam/roles/sre-bot", headers=admin_hdr, json={"scopes": ["incidents:read"]}).status_code == 200
    assert client.post("/v1/system/demo-incident", headers=bot_hdr).status_code == 403
    assert client.patch(f"/v1/iam/users/{bot_id}", headers=admin_hdr, json={"role": "viewer"}).status_code == 200
    assert client.delete("/v1/iam/roles/sre-bot", headers=admin_hdr).status_code == 200
