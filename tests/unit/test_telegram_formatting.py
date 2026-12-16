"""Unit tests for Telegram length capping, rationale trimming, and callback Markdown escaping."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from services.telegram_bot.handlers import approval_callback
from services.telegram_bot.notifier import (
    TELEGRAM_MAX_MESSAGE_LEN,
    TELEGRAM_RATIONALE_MAX_LEN,
    TelegramNotifier,
    _truncate_text,
)


def test_truncate_text_prefers_word_boundary():
    long_text = "Roll back currencyservice deployment revision because container image tag is invalid. " * 6
    trimmed = _truncate_text(long_text, TELEGRAM_RATIONALE_MAX_LEN)
    assert len(trimmed) <= TELEGRAM_RATIONALE_MAX_LEN
    assert trimmed.endswith("…")


@pytest.mark.asyncio
async def test_send_safe_message_caps_oversized_text_under_telegram_limit():
    mock_bot = MagicMock()
    mock_bot.send_message = AsyncMock(return_value=SimpleNamespace(message_id=10))
    notifier = TelegramNotifier(bot=mock_bot, default_chat_id="12345")

    oversized = "A" * 5200
    await notifier._send_safe_message("12345", oversized)

    mock_bot.send_message.assert_awaited_once()
    sent_kwargs = mock_bot.send_message.call_args.kwargs
    sent_text = sent_kwargs["text"]
    assert len(sent_text) <= TELEGRAM_MAX_MESSAGE_LEN
    assert "[truncated" in sent_text
    assert "Read Full Details" in sent_text

    markup = sent_kwargs["reply_markup"]
    buttons = [btn for row in markup.inline_keyboard for btn in row]
    cb_data = [btn.callback_data for btn in buttons]
    assert len(cb_data) == 1
    assert buttons[0].text == "📄 Read Full Details"
    assert cb_data[0].startswith("full:")
    cid = cb_data[0].split(":", 1)[1]
    assert notifier.get_full_content(cid) == oversized


@pytest.mark.asyncio
async def test_approval_and_no_action_notifications_trim_long_rationale():
    mock_bot = MagicMock()
    mock_bot.send_message = AsyncMock(return_value=SimpleNamespace(message_id=11))
    notifier = TelegramNotifier(bot=mock_bot, default_chat_id="12345")

    long_rationale = " ".join(["Investigated ImagePullBackOff on currencyservice pod."] * 20)
    incident = {"incident_id": "inc-trim-1", "affected_service": "currencyservice", "severity": "P1"}

    await notifier.send_approval_request(
        incident=incident,
        action={
            "action_id": "act-trim-1",
            "proposal": {
                "actions": [{"tool_name": "rollback_release", "target_resource": "boutique/currencyservice", "parameters": {"revision": 0}}],
                "rationale": f"{long_rationale}\n\n[Runbook Reference]\nid/title: foo",
                "confidence": 0.9,
                "risk_assessment": "Low risk.",
            },
        },
    )
    approval_kwargs = mock_bot.send_message.call_args.kwargs
    approval_text = approval_kwargs["text"]
    rat_line = next(line for line in approval_text.splitlines() if line.startswith("• *Rationale:*"))
    assert "… (truncated)" in rat_line
    assert len(rat_line) < 360
    approval_btns = [btn for row in approval_kwargs["reply_markup"].inline_keyboard for btn in row]
    approval_cbs = [btn.callback_data for btn in approval_btns]
    assert any(cb.startswith("full:") for cb in approval_cbs)
    full_btn = next(btn for btn in approval_btns if btn.callback_data.startswith("full:"))
    assert full_btn.text == "📄 Read Full Rationale"
    cid = full_btn.callback_data.split(":", 1)[1]
    assert notifier.get_full_content(cid) == long_rationale

    # Short rationale does NOT attach a full: button
    mock_bot.send_message.reset_mock()
    await notifier.send_approval_request(
        incident=incident,
        action={
            "action_id": "act-short-1",
            "proposal": {
                "actions": [{"tool_name": "restart_pod", "target_resource": "boutique/currencyservice", "parameters": {"pod_name": "p1"}}],
                "rationale": "Restart deadlocked currencyservice pod.",
                "confidence": 0.9,
                "risk_assessment": "Low risk.",
            },
        },
    )
    short_text = mock_bot.send_message.call_args.kwargs["text"]
    assert "(truncated)" not in short_text
    short_cbs = [btn.callback_data for row in mock_bot.send_message.call_args.kwargs["reply_markup"].inline_keyboard for btn in row]
    assert not any(cb.startswith("full:") for cb in short_cbs)

    mock_bot.send_message.reset_mock()
    await notifier.send_no_action_needed(
        incident=incident,
        proposal={
            "actions": [],
            "rationale": long_rationale,
            "confidence": 0.95,
            "risk_assessment": "Zero risk.",
        },
    )
    noop_kwargs = mock_bot.send_message.call_args.kwargs
    noop_text = noop_kwargs["text"]
    noop_rat = next(line for line in noop_text.splitlines() if line.startswith("• *Rationale:*"))
    assert "… (truncated)" in noop_rat
    assert len(noop_rat) < 360
    noop_btns = [btn for row in noop_kwargs["reply_markup"].inline_keyboard for btn in row]
    noop_cbs = [btn.callback_data for btn in noop_btns]
    assert any(cb.startswith("full:") for cb in noop_cbs)
    assert next(btn for btn in noop_btns if btn.callback_data.startswith("full:")).text == "📄 Read Full Rationale"


@pytest.mark.asyncio
async def test_approval_callback_escapes_underscores_in_rendered_message_text(monkeypatch):
    class _FakeResp:
        status_code = 200
        headers = {"content-type": "application/json"}

        @staticmethod
        def json():
            return {"actor": "Anand_V"}

    class _FakeAsyncClient:
        def __init__(self, **_kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

        async def post(self, url: str, json=None, headers=None):
            return _FakeResp()

    monkeypatch.setattr("services.telegram_bot.handlers.httpx.AsyncClient", _FakeAsyncClient)

    query = MagicMock()
    query.data = "approve:inc-fmt-1:act-fmt-1"
    query.from_user = SimpleNamespace(id=101, username="anand_v", full_name="Anand V")
    # Simulated rendered Telegram message.text (Telegram strips code backticks, leaving raw underscores)
    query.message = SimpleNamespace(
        text="🛡️ ACTION APPROVAL REQUIRED\n• Proposed Operation: rollback_release on boutique/currencyservice\n• Action ID: act_fmt_1"
    )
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

    query.edit_message_text.assert_awaited_once()
    kwargs = query.edit_message_text.call_args.kwargs
    assert kwargs["parse_mode"] == "Markdown"
    assert r"rollback\_release" in kwargs["text"]
    assert r"Anand\_V" in kwargs["text"]
    assert "*Approved by" in kwargs["text"]


@pytest.mark.asyncio
async def test_full_content_callback_replies_chunked_and_handles_missing():
    notifier = TelegramNotifier(bot=MagicMock(), default_chat_id="12345")
    oversized_content = ("Line with diagnostic evidence detail.\n" * 200).strip()
    assert len(oversized_content) > TELEGRAM_MAX_MESSAGE_LEN
    cid = notifier.store_full_content(oversized_content)

    query = MagicMock()
    query.data = f"full:{cid}"
    query.from_user = SimpleNamespace(id=101, username="anand", full_name="Anand")
    query.message = MagicMock()
    query.message.reply_text = AsyncMock()
    query.answer = AsyncMock()

    update = SimpleNamespace(
        effective_chat=SimpleNamespace(id=12345),
        effective_user=query.from_user,
        callback_query=query,
    )
    context = SimpleNamespace(bot_data={"chat_id": "12345", "notifier": notifier})

    await approval_callback(update, context)

    query.answer.assert_awaited_with("Sending full details...")
    assert query.message.reply_text.await_count >= 2
    reconstructed = "\n".join(call.args[0] for call in query.message.reply_text.call_args_list)
    assert all(len(call.args[0]) <= TELEGRAM_MAX_MESSAGE_LEN for call in query.message.reply_text.call_args_list)
    assert all(call.kwargs.get("parse_mode") is None for call in query.message.reply_text.call_args_list)
    assert "Line with diagnostic evidence detail." in reconstructed

    # Missing / expired content ID triggers alert
    query_missing = MagicMock()
    query_missing.data = "full:doesnotexist"
    query_missing.from_user = query.from_user
    query_missing.message = MagicMock()
    query_missing.message.reply_text = AsyncMock()
    query_missing.answer = AsyncMock()
    update_missing = SimpleNamespace(
        effective_chat=SimpleNamespace(id=12345),
        effective_user=query.from_user,
        callback_query=query_missing,
    )
    await approval_callback(update_missing, context)
    query_missing.answer.assert_awaited_with("Full content expired or unavailable.", show_alert=True)
    query_missing.message.reply_text.assert_not_awaited()
