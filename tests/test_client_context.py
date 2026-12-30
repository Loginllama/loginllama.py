import hashlib
import hmac
from types import SimpleNamespace

from loginllama.client_context import (
    hash_session_id,
    parse_client_context,
    read_client_context,
)
from loginllama.loginllama import LoginLlama, verify_webhook_signature


def test_parses_what_the_browser_helper_sends():
    assert parse_client_context(
        '{"device_id": "tm_abc", "timezone": "Europe/London"}'
    ) == {"device_id": "tm_abc", "timezone": "Europe/London"}


def test_drops_a_time_zone_the_api_would_refuse():
    assert parse_client_context('{"timezone": "Not/AZone"}') == {}


def test_drops_a_device_id_too_long_or_not_a_string():
    assert parse_client_context({"device_id": "x" * 129}) == {}
    assert parse_client_context({"device_id": 42}) == {}


def test_ignores_anything_that_is_not_json():
    assert parse_client_context("not json") == {}
    assert parse_client_context(None) == {}


def test_reads_the_header_from_django_and_flask():
    django = SimpleNamespace(META={"HTTP_X_LOGINLLAMA_CLIENT": '{"device_id": "d"}'})
    flask = SimpleNamespace(headers={"X-LoginLlama-Client": '{"device_id": "f"}'})
    assert read_client_context(django) == {"device_id": "d"}
    assert read_client_context(flask) == {"device_id": "f"}


def test_check_sends_the_hashed_session_and_client_context(monkeypatch):
    client = LoginLlama(api_token="key")
    sent = {}

    def fake_post(self, url, params):
        sent.update(params)
        return {"status": "success", "risk_score": 0, "codes": []}

    monkeypatch.setattr("loginllama.api.Api.post", fake_post)
    request = SimpleNamespace(
        META={
            "REMOTE_ADDR": "203.0.113.9",
            "HTTP_USER_AGENT": "Mozilla/5.0",
            "HTTP_X_LOGINLLAMA_CLIENT": '{"device_id": "tm", "timezone": "Asia/Tokyo"}',
        }
    )

    client.check("user", request=request, session_id="sess_1")

    assert sent["session_id"] == hash_session_id("sess_1")
    assert sent["device_id"] == "tm"
    assert sent["timezone"] == "Asia/Tokyo"


def test_check_returns_the_recommended_action(monkeypatch):
    client = LoginLlama(api_token="key")
    monkeypatch.setattr(
        "loginllama.api.Api.post",
        lambda self, url, params: {
            "status": "error",
            "risk_score": 6,
            "codes": [],
            "recommended_action": "step_up",
        },
    )

    result = client.check("user", ip_address="203.0.113.9", user_agent="UA")

    assert result.recommended_action == "step_up"


NOW = 1_800_000_000
PAYLOAD = b'{"event":"login.checked"}'


def sign(timestamp, secret="secret", body=PAYLOAD):
    return hmac.new(
        secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256
    ).hexdigest()


def test_accepts_a_fresh_signed_webhook():
    ts = str(NOW - 10)
    assert verify_webhook_signature(PAYLOAD, sign(ts), "secret", ts, now=NOW)


def test_refuses_a_replayed_webhook():
    ts = str(NOW - 301)
    assert not verify_webhook_signature(PAYLOAD, sign(ts), "secret", ts, now=NOW)


def test_refuses_a_tampered_or_unstamped_webhook():
    ts = str(NOW)
    assert not verify_webhook_signature(b"{}", sign(ts), "secret", ts, now=NOW)
    assert not verify_webhook_signature(PAYLOAD, sign(ts), "secret", None, now=NOW)
