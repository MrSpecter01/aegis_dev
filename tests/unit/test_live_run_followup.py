"""Unit tests for follow-up fixes surfaced by the live full-system run."""

import base64
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
import typer

from services.api_server import cli as api_cli
from services.mcp.tools.kubernetes import _resolve_tls_verify
from services.phase1_worker.main import Phase1WorkerService
from services.phase2_worker.graph import Phase2GraphState, create_remediation_graph
from services.phase2_worker.main import Phase2WorkerService
from services.telegram_bot.handlers import approval_callback
from services.telegram_bot.notifier import TelegramNotifier
from shared.models.actions import ActionProposal
from tests.helpers.fake_llm import FakeLLM


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.acked: list[tuple[str, str, str]] = []

    def get(self, key: str):
        return self.kv.get(key)

    def set(self, key: str, value: str, **_kwargs):
        self.kv[key] = value
        return True

    def xack(self, stream: str, group: str, msg_id: str):
        self.acked.append((stream, group, msg_id))
        return 1


@pytest.mark.asyncio
async def test_chronic_recurrence_fast_escalation_skips_merging_and_remediation(monkeypatch):
    """Chronic recurrence must escalate directly from TRIAGE without triggering MERGING/REMEDIATION."""
    fake_redis = _FakeRedis()
    fake_cfg = SimpleNamespace(
        system=SimpleNamespace(
            redis=SimpleNamespace(url="redis://localhost:6379", db=0),
            system=SimpleNamespace(api_url="http://aegis-api:8081", api_key="k"),
            ingestion=SimpleNamespace(recurrence_threshold=3),
        )
    )
    monkeypatch.setattr("services.phase1_worker.main.get_config", lambda: fake_cfg)
    monkeypatch.setattr("services.phase1_worker.main.get_incident", lambda _r, iid: {"incident_id": iid, "state": "TRIAGE", "severity": "P1"})

    worker = Phase1WorkerService(redis_client=fake_redis, api_url="http://aegis-api:8081", api_key="k")
    posted: list[tuple[str, str, dict | None]] = []

    async def fake_post_transition(incident_id: str, event: str, metadata=None) -> bool:
        posted.append((incident_id, event, metadata))
        return True

    worker._post_transition = AsyncMock(side_effect=fake_post_transition)  # type: ignore[method-assign]

    alert_meta = {
        "chronic_recurrence": True,
        "recurrence_count": 3,
        "recent_recurrences": [
            {"incident_id": "inc-1", "state": "ESCALATED"},
            {"incident_id": "inc-2", "state": "CLOSED"},
        ],
    }
    await worker.process_job(
        "1-0",
        {
            "incident_id": "inc-chronic-1",
            "affected_service": "cartservice",
            "affected_namespace": "boutique",
            "alert_metadata": alert_meta,
            "topology_subgraph": {},
        },
    )

    assert "incident:inc-chronic-1:context" in fake_redis.kv
    events = [ev for _iid, ev, _meta in posted]
    assert events == ["escalate"]
    meta = posted[0][2]
    assert meta is not None
    assert meta["reason"] == "chronic_recurrence_threshold_exceeded"
    assert "primary_hypothesis" in meta
    assert fake_redis.acked == [("stream:phase1:jobs", "phase1-workers", "1-0")]


def _run_verify_with_mock_mcp(monkeypatch, *, post_status: int, token: str = ""):
    if token:
        monkeypatch.setenv("AEGIS_MCP_AUTH_TOKEN", token)
    else:
        monkeypatch.delenv("AEGIS_MCP_AUTH_TOKEN", raising=False)

    fake_cfg = SimpleNamespace(
        system=SimpleNamespace(
            redis=SimpleNamespace(url="redis://localhost:6379", db=0),
            qdrant=SimpleNamespace(url="http://qdrant:6333"),
            ollama=SimpleNamespace(url="http://ollama:11434"),
        ),
        mcp=SimpleNamespace(
            mcp_servers={
                "k8s": SimpleNamespace(
                    transport="streamable_http",
                    server_url="http://aegis-mcp:9000/mcp",
                    tools=["get_pods"],
                )
            }
        ),
    )
    monkeypatch.setattr(api_cli, "ConfigManager", lambda: fake_cfg)

    fake_r = MagicMock()
    fake_r.ping.return_value = True
    monkeypatch.setattr(api_cli.redis, "from_url", lambda *_a, **_kw: fake_r)

    post_headers_seen: list[dict[str, str]] = []

    class _Resp:
        def __init__(self, status_code: int, payload=None):
            self.status_code = status_code
            self._payload = payload or {}

        def json(self):
            return self._payload

    class _FakeHttpxClient:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url: str, **_kwargs):
            if url.endswith("/collections"):
                return _Resp(200, {"result": {"collections": []}})
            if url.endswith("/api/tags"):
                return _Resp(200, {"models": [{"name": "llama3"}]})
            if url.endswith("/health"):
                return _Resp(200, {"status": "ok"})
            return _Resp(404)

        def post(self, _url: str, headers=None, **_kwargs):
            post_headers_seen.append(dict(headers or {}))
            return _Resp(post_status)

    monkeypatch.setattr(api_cli.httpx, "Client", _FakeHttpxClient)

    captured: list[str] = []
    monkeypatch.setattr(api_cli.console, "print", lambda *args, **_kw: captured.append(str(args[0]) if args else ""))

    exit_code = 0
    try:
        api_cli.verify()
    except typer.Exit as exc:
        exit_code = exc.exit_code
    return exit_code, captured, post_headers_seen


def test_cli_verify_fails_when_mcp_auth_misconfigured_503(monkeypatch):
    code, _captured, _headers = _run_verify_with_mock_mcp(monkeypatch, post_status=503, token="")
    assert code == 1


def test_cli_verify_fails_when_mcp_auth_rejected_401(monkeypatch):
    code, _captured, headers = _run_verify_with_mock_mcp(monkeypatch, post_status=401, token="bad-tok")
    assert code == 1
    assert headers == [
        {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "Authorization": "Bearer bad-tok",
        }
    ]


def test_cli_verify_passes_when_mcp_auth_succeeds_or_returns_400(monkeypatch):
    code, _captured, headers = _run_verify_with_mock_mcp(monkeypatch, post_status=400, token="good-tok")
    assert code == 0
    assert headers[0]["Authorization"] == "Bearer good-tok"


def test_resolve_tls_verify_decodes_inline_certificate_authority_data(monkeypatch):
    monkeypatch.delenv("KUBERNETES_INSECURE_SKIP_TLS_VERIFY", raising=False)
    monkeypatch.delenv("KUBERNETES_CA_CERT", raising=False)
    pem_bytes = b"-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----\n"
    b64 = base64.b64encode(pem_bytes).decode("ascii")
    resolved = _resolve_tls_verify(kubeconfig_cluster={"certificate-authority-data": b64})
    assert isinstance(resolved, str)
    ca_path = Path(resolved)
    assert ca_path.exists()
    assert ca_path.read_bytes() == pem_bytes


def test_resolve_tls_verify_invalid_base64_fails_closed(monkeypatch):
    monkeypatch.delenv("KUBERNETES_INSECURE_SKIP_TLS_VERIFY", raising=False)
    monkeypatch.delenv("KUBERNETES_CA_CERT", raising=False)
    resolved = _resolve_tls_verify(kubeconfig_cluster={"certificate-authority-data": "!!!not-valid-base64!!!"})
    assert resolved is True


@pytest.mark.asyncio
async def test_phase2_graph_empty_actions_returns_no_action_needed():
    proposal = ActionProposal(
        incident_id="inc-noop-1",
        actions=[],
        confidence=0.95,
        risk_assessment="Zero risk; pod healthy",
        rationale="Alert contradicted by live diagnostics; pod is Running with 0 restarts.",
    )
    fake_llm = FakeLLM(response_text=proposal.model_dump_json())
    mock_qdrant = AsyncMock(return_value={"results": []})
    mock_executor = AsyncMock()
    graph = create_remediation_graph(
        llm=fake_llm,
        qdrant_fn=mock_qdrant,
        write_executor_fn=mock_executor,
    )
    initial_state: Phase2GraphState = {
        "incident_id": "inc-noop-1",
        "severity": "P1",
        "merged_finding": {"primary_hypothesis": "False positive alert"},
        "retry_count": 0,
    }
    final_state = await graph.ainvoke(initial_state)
    assert final_state["outcome"] == "no_action_needed"
    assert final_state.get("action_id") is None
    mock_executor.assert_not_called()


@pytest.mark.asyncio
async def test_phase2_worker_no_action_needed_skips_awaiting_approval_and_notifies(monkeypatch):
    class _FakePhase2Redis(_FakeRedis):
        def __init__(self):
            super().__init__()
            self.lists: dict[str, list[str]] = {}

        def lindex(self, key: str, idx: int):
            lst = self.lists.get(key, [])
            return lst[idx] if lst else None

        def rpush(self, key: str, val: str):
            self.lists.setdefault(key, []).append(val)
            return len(self.lists[key])

    fake_redis = _FakePhase2Redis()
    fake_cfg = SimpleNamespace(
        system=SimpleNamespace(
            redis=SimpleNamespace(url="redis://localhost:6379", db=0),
            system=SimpleNamespace(api_url="http://aegis-api:8081", api_key="k"),
            ledger=SimpleNamespace(redis_ttl_seconds=86400),
            telegram=SimpleNamespace(enabled=True, bot_url="http://aegis-telegram-bot:8088"),
        ),
        sag=SimpleNamespace(max_retries={"P1": 3}),
    )
    monkeypatch.setattr("services.phase2_worker.main.get_config", lambda: fake_cfg)
    monkeypatch.setattr("services.phase2_worker.main.get_incident", lambda _r, iid: {"incident_id": iid, "state": "REMEDIATION", "severity": "P1", "affected_service": "shippingservice"})
    monkeypatch.setattr("services.phase2_worker.main.load_runbooks_index", lambda: [])
    monkeypatch.setattr("shared.harness.checkpointer.build_checkpointer", lambda *_a, **_kw: None)

    dispatched: list[tuple[str, str, dict]] = []

    async def fake_dispatch(event: str, incident_id: str, data=None, config=None, bot_url_override=None) -> bool:
        dispatched.append((event, incident_id, data or {}))
        return True

    monkeypatch.setattr("services.phase2_worker.main.dispatch_notification", fake_dispatch)

    fake_graph = AsyncMock()
    fake_graph.ainvoke = AsyncMock(
        return_value={
            "outcome": "no_action_needed",
            "action_proposal": {
                "incident_id": "inc-noop-2",
                "actions": [],
                "confidence": 0.95,
                "risk_assessment": "Zero risk",
                "rationale": "Pod healthy",
            },
        }
    )

    worker = Phase2WorkerService(redis_client=fake_redis, api_url="http://aegis-api:8081", api_key="k", graph=fake_graph)
    worker._post_transition = AsyncMock(return_value=True)  # type: ignore[method-assign]

    await worker.process_job(
        "2-0",
        {
            "incident_id": "inc-noop-2",
            "severity": "P1",
            "merged_finding": {"primary_hypothesis": "Healthy"},
        },
    )

    worker._post_transition.assert_not_called()
    assert len(dispatched) == 1
    assert dispatched[0][0] == "no_action_needed"
    assert dispatched[0][1] == "inc-noop-2"
    ledger_raw = fake_redis.lists.get("incident:inc-noop-2:ledger", [])
    assert len(ledger_raw) == 1
    assert json.loads(ledger_raw[0])["event_type"] == "no_action_needed"


@pytest.mark.asyncio
async def test_telegram_notifier_no_action_needed_renders_steer_and_close_only():
    mock_bot = MagicMock()
    mock_bot.send_message = AsyncMock(return_value=SimpleNamespace(message_id=42))
    notifier = TelegramNotifier(bot=mock_bot, default_chat_id="12345")

    ok = await notifier.dispatch(
        event="no_action_needed",
        incident_id="inc-noop-3",
        data={
            "incident": {"incident_id": "inc-noop-3", "affected_service": "shippingservice", "severity": "P1"},
            "proposal": {
                "actions": [],
                "confidence": 0.95,
                "risk_assessment": "Zero risk",
                "rationale": "Pod Running cleanly.",
            },
        },
    )

    assert ok is True
    mock_bot.send_message.assert_awaited_once()
    call_kwargs = mock_bot.send_message.call_args.kwargs
    assert "NO ACTION REQUIRED" in call_kwargs["text"]
    markup = call_kwargs["reply_markup"]
    cb_data = [btn.callback_data for row in markup.inline_keyboard for btn in row]
    assert cb_data == ["steer:inc-noop-3:none", "close:inc-noop-3:none"]


@pytest.mark.asyncio
async def test_telegram_close_callback_posts_close_endpoint(monkeypatch):
    posted_calls: list[tuple[str, dict]] = []

    class _FakeResp:
        status_code = 200
        headers = {"content-type": "application/json"}

        @staticmethod
        def json():
            return {"actor": "admin"}

    class _FakeAsyncClient:
        def __init__(self, **_kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

        async def post(self, url: str, json=None, headers=None):
            posted_calls.append((url, json or {}))
            return _FakeResp()

    monkeypatch.setattr("services.telegram_bot.handlers.httpx.AsyncClient", _FakeAsyncClient)

    query = MagicMock()
    query.data = "close:inc-noop-4:none"
    query.from_user = SimpleNamespace(id=101, username="anand", full_name="Anand")
    query.message = SimpleNamespace(text="NO ACTION REQUIRED")
    query.answer = AsyncMock()
    query.edit_message_text = AsyncMock()

    update = SimpleNamespace(
        effective_chat=SimpleNamespace(id=12345),
        effective_user=query.from_user,
        callback_query=query,
    )
    context = SimpleNamespace(
        bot_data={
            "chat_id": "12345",
            "aegis_api_url": "http://aegis-api:8081",
            "aegis_api_key": "k",
        }
    )

    await approval_callback(update, context)

    assert len(posted_calls) == 1
    assert posted_calls[0][0] == "http://aegis-api:8081/v1/incidents/inc-noop-4/close"
    assert posted_calls[0][1]["channel"] == "telegram"
    query.answer.assert_awaited_with("Incident closed!")
    query.edit_message_text.assert_awaited_once()
