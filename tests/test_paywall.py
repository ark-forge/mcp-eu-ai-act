"""Tests for paywall components (ApiKeyManager, RateLimiter, middleware helpers).

Covers: ApiKeyManager, RateLimiter, _get_header, _extract_api_key, MCPServer legacy.
Also covers Stripe checkout and webhook endpoints in api_wrapper/main.py.
"""

import contextlib
import hashlib
import hmac
import io
import json
import logging
import multiprocessing
import os
import re
import stat
import subprocess
import sys
import time
import urllib.error
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "api_wrapper"))

import server
from server import (
    ApiKeyManager,
    RateLimiter,
    _get_header,
    _extract_api_key,
    MCPServer,
    EUAIActChecker,
    _validate_project_path,
    BLOCKED_PATHS,
    _INSTALL_ROOT,
)


# ============================================================
# Tests: ApiKeyManager
# ============================================================

class TestApiKeyManager:

    def test_init_no_files(self, tmp_path):
        """ApiKeyManager should handle missing key files gracefully."""
        mgr = ApiKeyManager(
            path=tmp_path / "nonexistent.json",
            data_path=tmp_path / "data" / "nonexistent.json",
        )
        assert mgr.verify("any_key") is None

    def test_register_and_verify(self, tmp_path):
        """Register a key and verify it."""
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        mgr = ApiKeyManager(
            path=tmp_path / "keys.json",
            data_path=data_dir / "api_keys.json",
        )
        entry = mgr.register_key("test@example.com", "pro")
        assert entry["key"].startswith("ak_")
        assert entry["email"] == "test@example.com"
        assert entry["plan"] == "pro"
        assert entry["active"] is True

        # Verify the key
        result = mgr.verify(entry["key"])
        assert result is not None
        assert result["email"] == "test@example.com"
        assert result["plan"] == "pro"

    def test_verify_invalid_key(self, tmp_path):
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        mgr = ApiKeyManager(
            path=tmp_path / "keys.json",
            data_path=data_dir / "api_keys.json",
        )
        assert mgr.verify("invalid_key") is None

    def test_load_list_format(self, tmp_path):
        """Test loading keys in list format."""
        keys_file = tmp_path / "keys.json"
        keys_file.write_text(json.dumps({
            "keys": [
                {"key": "test_key_1", "email": "a@b.com", "active": True, "plan": "pro"},
                {"key": "test_key_2", "email": "c@d.com", "active": False, "plan": "free"},
            ]
        }))
        mgr = ApiKeyManager(
            path=keys_file,
            data_path=tmp_path / "data" / "nonexistent.json",
        )
        assert mgr.verify("test_key_1") is not None
        assert mgr.verify("test_key_2") is None  # inactive

    def test_load_dict_format(self, tmp_path):
        """Test loading keys in dict format."""
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        data_file = data_dir / "api_keys.json"
        data_file.write_text(json.dumps({
            "mcp_pro_abc123": {"email": "x@y.com", "active": True, "tier": "pro"},
        }))
        mgr = ApiKeyManager(
            path=tmp_path / "nonexistent.json",
            data_path=data_file,
        )
        result = mgr.verify("mcp_pro_abc123")
        assert result is not None
        assert result["email"] == "x@y.com"

    def test_get_entry(self, tmp_path):
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        mgr = ApiKeyManager(
            path=tmp_path / "keys.json",
            data_path=data_dir / "api_keys.json",
        )
        entry = mgr.register_key("test@test.com")
        retrieved = mgr.get_entry(entry["key"])
        assert retrieved["email"] == "test@test.com"

    def test_get_entry_missing(self, tmp_path):
        mgr = ApiKeyManager(
            path=tmp_path / "nonexistent.json",
            data_path=tmp_path / "data" / "nonexistent.json",
        )
        assert mgr.get_entry("nonexistent") == {}

    def test_reload_after_timeout(self, tmp_path):
        """Test that keys are reloaded after 60s cache expiry."""
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        mgr = ApiKeyManager(
            path=tmp_path / "keys.json",
            data_path=data_dir / "api_keys.json",
        )
        entry = mgr.register_key("test@test.com")
        # Force cache expiry
        mgr._loaded_at = time.time() - 61
        result = mgr.verify(entry["key"])
        assert result is not None

    def test_corrupted_json(self, tmp_path):
        """Corrupted JSON should not crash the manager."""
        keys_file = tmp_path / "keys.json"
        keys_file.write_text("{invalid json")
        mgr = ApiKeyManager(
            path=keys_file,
            data_path=tmp_path / "data" / "nonexistent.json",
        )
        assert mgr.verify("any") is None


# ============================================================
# Tests: RateLimiter
# ============================================================

class TestRateLimiter:

    def test_first_request_allowed(self):
        rl = RateLimiter(max_requests=10)
        allowed, remaining = rl.check("1.2.3.4")
        assert allowed is True
        assert remaining == 9

    def test_limit_reached(self):
        rl = RateLimiter(max_requests=2)
        rl.check("1.2.3.4")
        rl.check("1.2.3.4")
        allowed, remaining = rl.check("1.2.3.4")
        assert allowed is False
        assert remaining == 0

    def test_different_ips(self):
        rl = RateLimiter(max_requests=1)
        allowed1, _ = rl.check("1.1.1.1")
        allowed2, _ = rl.check("2.2.2.2")
        assert allowed1 is True
        assert allowed2 is True

    def test_remaining_count(self):
        rl = RateLimiter(max_requests=5)
        _, r1 = rl.check("1.1.1.1")
        _, r2 = rl.check("1.1.1.1")
        _, r3 = rl.check("1.1.1.1")
        assert r1 == 4
        assert r2 == 3
        assert r3 == 2

    def test_date_reset(self):
        rl = RateLimiter(max_requests=1)
        rl.check("1.1.1.1")
        # Simulate date change
        rl._clients["1.1.1.1"]["date"] = "2020-01-01"
        allowed, remaining = rl.check("1.1.1.1")
        assert allowed is True
        assert remaining == 0

    def test_cleanup_removes_old(self):
        rl = RateLimiter(max_requests=10)
        rl.check("1.1.1.1")
        # Set old date to trigger cleanup
        rl._clients["1.1.1.1"]["date"] = "2020-01-01"
        rl.cleanup()
        assert "1.1.1.1" not in rl._clients

    def test_cleanup_keeps_today(self):
        rl = RateLimiter(max_requests=10)
        rl.check("1.1.1.1")
        rl.cleanup()
        assert "1.1.1.1" in rl._clients

    def test_auto_cleanup_on_check(self):
        rl = RateLimiter(max_requests=10)
        rl.check("1.1.1.1")
        rl._clients["1.1.1.1"]["date"] = "2020-01-01"
        # Force cleanup trigger
        rl._last_cleanup = time.time() - 3601
        rl.check("2.2.2.2")
        assert "1.1.1.1" not in rl._clients


# ============================================================
# Tests: Helper functions
# ============================================================

class TestHelpers:

    def test_get_header_found(self):
        scope = {"headers": [(b"content-type", b"application/json"), (b"x-api-key", b"test123")]}
        assert _get_header(scope, b"x-api-key") == "test123"

    def test_get_header_not_found(self):
        scope = {"headers": [(b"content-type", b"application/json")]}
        assert _get_header(scope, b"x-api-key") is None

    def test_get_header_empty(self):
        scope = {"headers": []}
        assert _get_header(scope, b"x-api-key") is None

    def test_get_header_no_headers(self):
        scope = {}
        assert _get_header(scope, b"x-api-key") is None

    def test_extract_api_key_x_header(self):
        scope = {"headers": [(b"x-api-key", b"ak_123")]}
        assert _extract_api_key(scope) == "ak_123"

    def test_extract_api_key_bearer(self):
        scope = {"headers": [(b"authorization", b"Bearer ak_456")]}
        assert _extract_api_key(scope) == "ak_456"

    def test_extract_api_key_none(self):
        scope = {"headers": []}
        assert _extract_api_key(scope) is None

    def test_extract_api_key_prefers_x_header(self):
        scope = {"headers": [
            (b"x-api-key", b"ak_from_header"),
            (b"authorization", b"Bearer ak_from_bearer"),
        ]}
        assert _extract_api_key(scope) == "ak_from_header"


# ============================================================
# Tests: Path validation
# ============================================================

class TestPathValidation:

    def test_blocked_system_paths(self):
        for path in ["/etc", "/root", "/proc", "/sys", "/home/ubuntu"]:
            is_safe, msg = _validate_project_path(path)
            assert is_safe is False
            assert "Access denied" in msg

    def test_install_root_blocked(self):
        is_safe, msg = _validate_project_path(_INSTALL_ROOT)
        assert is_safe is False

    def test_tmp_path_allowed(self, tmp_path):
        is_safe, msg = _validate_project_path(str(tmp_path))
        assert is_safe is True

    def test_invalid_path(self):
        is_safe, msg = _validate_project_path("")
        # Empty string resolves to cwd, behavior depends on implementation
        assert isinstance(is_safe, bool)


# ============================================================
# Tests: MCPServer Legacy
# ============================================================

class TestMCPServerLegacy:

    def test_init_has_tools(self):
        server = MCPServer()
        assert "_tools" in dir(server)
        # _tools contains the legacy handler subset
        assert len(server._tools) >= 5
        required_tools = ["scan_project", "check_compliance", "generate_report",
                          "suggest_risk_category", "generate_compliance_templates"]
        for name in required_tools:
            assert name in server._tools, f"Missing legacy tool: {name}"

    def test_list_tools(self):
        server = MCPServer()
        tools = server.list_tools()
        assert "tools" in tools
        # list_tools() exposes the full catalog (EU AI Act + GDPR + utility)
        assert len(tools["tools"]) >= 16
        names = [t["name"] for t in tools["tools"]]
        required_names = ["scan_project", "check_compliance", "generate_report",
                          "suggest_risk_category", "generate_compliance_templates",
                          "gdpr_scan_project", "combined_compliance_report", "get_pricing"]
        for name in required_names:
            assert name in names, f"Missing tool in catalog: {name}"

    def test_handle_request_unknown_tool(self):
        server = MCPServer()
        result = server.handle_request("nonexistent_tool", {})
        assert "error" in result

    def test_scan_project_via_legacy(self, tmp_path):
        (tmp_path / "app.py").write_text("email = 'test@test.com'")
        server = MCPServer()
        result = server.handle_request("scan_project", {"project_path": str(tmp_path)})
        assert result["tool"] == "scan_project"
        assert "results" in result

    def test_suggest_risk_category(self):
        server = MCPServer()
        result = server.handle_request("suggest_risk_category", {
            "system_description": "facial recognition system for law enforcement"
        })
        assert result["tool"] == "suggest_risk_category"
        assert result["results"]["suggested_category"] in ["unacceptable", "high"]

    def test_suggest_risk_category_minimal(self):
        server = MCPServer()
        result = server.handle_request("suggest_risk_category", {
            "system_description": "spam filter for email"
        })
        assert result["results"]["suggested_category"] == "minimal"

    def test_suggest_risk_category_unknown(self):
        server = MCPServer()
        result = server.handle_request("suggest_risk_category", {
            "system_description": "a simple calculator"
        })
        assert result["results"]["confidence"] == "low"

    def test_generate_compliance_templates_high(self):
        server = MCPServer()
        result = server.handle_request("generate_compliance_templates", {
            "risk_category": "high"
        })
        assert result["tool"] == "generate_compliance_templates"
        assert result["results"]["templates_count"] > 0

    def test_generate_compliance_templates_unacceptable(self):
        server = MCPServer()
        result = server.handle_request("generate_compliance_templates", {
            "risk_category": "unacceptable"
        })
        assert "error" in result

    def test_generate_compliance_templates_minimal(self):
        server = MCPServer()
        result = server.handle_request("generate_compliance_templates", {
            "risk_category": "minimal"
        })
        assert result["results"]["templates_count"] == 0


# ============================================================
# Tests: Stripe endpoints in api_wrapper/main.py
# ============================================================

def _make_stripe_sig(secret: str, payload: bytes, timestamp: str = None) -> str:
    """Helper: generate a valid Stripe-Signature header value (timestamp defaults to now)."""
    if timestamp is None:
        timestamp = str(int(time.time()))
    signed = f"{timestamp}.{payload.decode('utf-8')}"
    sig = hmac.new(secret.encode(), signed.encode(), hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={sig}"


@pytest.fixture
def stripe_client(tmp_path):
    """FastAPI TestClient with the api_wrapper app, isolating data to tmp_path."""
    from fastapi.testclient import TestClient
    import api_wrapper.main as main_mod

    # Patch data dirs so tests don't touch prod files
    orig_data_dir = main_mod._DATA_DIR
    main_mod._DATA_DIR = tmp_path
    main_mod._RATE_LIMITS_FILE = tmp_path / "wrapper_rate_limits.json"
    main_mod._API_KEYS_FILE = tmp_path / "api_keys.json"

    client = TestClient(main_mod.app, raise_server_exceptions=False)
    yield client

    main_mod._DATA_DIR = orig_data_dir


class TestStripeCheckout:

    def test_checkout_no_stripe_key(self, stripe_client):
        """503 when secret_key is not set."""
        import api_wrapper.main as main_mod
        with patch.object(main_mod, "_STRIPE", {"secret_key": None, "webhook_secret": None, "price_pro": None, "price_certified": None}):
            resp = stripe_client.post(
                "/api/checkout",
                json={"plan": "pro", "email": "user@example.com"},
            )
        assert resp.status_code == 503
        assert "error" in resp.json().get("detail", resp.json())

    def test_checkout_invalid_plan(self, stripe_client):
        """400 for unrecognized plan."""
        import api_wrapper.main as main_mod
        with patch.object(main_mod, "_STRIPE", {"secret_key": "sk_test_fake", "webhook_secret": "whsec_x", "price_pro": "price_pro_abc", "price_certified": "price_cert_abc"}):
            resp = stripe_client.post(
                "/api/checkout",
                json={"plan": "invalid", "email": "user@example.com"},
            )
        assert resp.status_code == 400
        detail = resp.json().get("detail", resp.json())
        assert "invalid" in str(detail).lower() or "plan" in str(detail).lower()

    def test_checkout_missing_price_env(self, stripe_client):
        """503 when price_pro is not configured."""
        import api_wrapper.main as main_mod
        with patch.object(main_mod, "_STRIPE", {"secret_key": "sk_test_fake", "webhook_secret": "whsec_x", "price_pro": "", "price_certified": ""}):
            resp = stripe_client.post(
                "/api/checkout",
                json={"plan": "pro", "email": "user@example.com"},
            )
        assert resp.status_code == 503

    def test_checkout_calls_stripe_api(self, stripe_client):
        """Returns checkout_url and session_id from Stripe response."""
        import api_wrapper.main as main_mod
        fake_session = {
            "id": "cs_test_abc123",
            "url": "https://checkout.stripe.com/pay/cs_test_abc123",
        }

        class FakeResponse:
            def read(self):
                return json.dumps(fake_session).encode()
            def __enter__(self):
                return self
            def __exit__(self, *a):
                pass

        with patch.object(main_mod, "_STRIPE", {"secret_key": "sk_test_fake", "webhook_secret": "whsec_x", "price_pro": "price_pro_abc", "price_certified": "price_cert_abc"}), \
             patch("urllib.request.urlopen", return_value=FakeResponse()):
            resp = stripe_client.post(
                "/api/checkout",
                json={"plan": "pro", "email": "user@example.com"},
            )
        assert resp.status_code == 200
        data = resp.json()
        assert data["checkout_url"] == fake_session["url"]
        assert data["session_id"] == fake_session["id"]

    def _checkout_params(self, stripe_client):
        import api_wrapper.main as main_mod
        import urllib.parse
        captured = {}

        def capture(req, *a, **k):
            captured.update(urllib.parse.parse_qs(req.data.decode()))
            return _FakeStripeResponse()

        with patch.object(main_mod, "_STRIPE", {"secret_key": "sk_test_fake", "webhook_secret": "whsec_x", "price_pro": "price_pro_abc", "price_certified": "price_cert_abc"}), \
             patch("urllib.request.urlopen", side_effect=capture):
            resp = stripe_client.post("/api/checkout", json={"plan": "pro", "email": "user@example.com"})
        assert resp.status_code == 200
        return captured

    def test_checkout_success_url_carries_session_placeholder(self, stripe_client):
        """Stripe substitutes {CHECKOUT_SESSION_ID}; the success page needs it to fetch the key."""
        captured = self._checkout_params(stripe_client)
        assert captured["success_url"] == [
            "https://mcp.arkforge.tech/en/mcp-success.html?session_id={CHECKOUT_SESSION_ID}"]

    def test_checkout_cancel_url_on_scanner_domain(self, stripe_client):
        captured = self._checkout_params(stripe_client)
        assert captured["cancel_url"] == ["https://mcp.arkforge.tech/en/pricing.html?checkout=cancelled"]


class TestStripeWebhook:

    def test_webhook_no_secret(self, stripe_client):
        """503 when webhook_secret is not set."""
        import api_wrapper.main as main_mod
        with patch.object(main_mod, "_STRIPE", {"secret_key": "sk_test", "webhook_secret": None, "price_pro": "", "price_certified": ""}):
            resp = stripe_client.post(
                "/api/webhook",
                content=b'{"type":"checkout.session.completed"}',
                headers={"stripe-signature": "t=123,v1=abc"},
            )
        assert resp.status_code == 503

    def test_webhook_invalid_signature(self, stripe_client):
        """400 for bad signature."""
        import api_wrapper.main as main_mod
        payload = b'{"type":"checkout.session.completed"}'
        with patch.object(main_mod, "_STRIPE", {"secret_key": "sk_test", "webhook_secret": "whsec_real", "price_pro": "", "price_certified": ""}):
            resp = stripe_client.post(
                "/api/webhook",
                content=payload,
                headers={"stripe-signature": "t=123,v1=invalidsignature"},
            )
        assert resp.status_code == 400
        detail = resp.json().get("detail", resp.json())
        assert "signature" in str(detail).lower() or "invalid" in str(detail).lower()

    def test_webhook_checkout_completed_registers_key(self, stripe_client, tmp_path):
        """Valid webhook for checkout.session.completed registers an API key."""
        import api_wrapper.main as main_mod

        secret = "whsec_test_secret"
        event = {
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_test_registers_key",
                    "status": "complete",
                    "payment_status": "paid",
                    "customer_email": "buyer@example.com",
                    "metadata": {"product": "mcp_scanner", "plan": "pro", "email": "buyer@example.com"},
                }
            },
        }
        payload = json.dumps(event).encode()
        sig_header = _make_stripe_sig(secret, payload)

        from server import ApiKeyManager
        data_dir = tmp_path / "data"
        data_dir.mkdir(exist_ok=True)
        test_mgr = ApiKeyManager(
            path=tmp_path / "keys.json",
            data_path=data_dir / "api_keys.json",
        )

        with patch.object(main_mod, "_STRIPE", {"secret_key": "sk_test", "webhook_secret": secret, "price_pro": "", "price_certified": ""}), \
             patch.object(main_mod, "_api_key_manager", test_mgr):
            resp = stripe_client.post(
                "/api/webhook",
                content=payload,
                headers={"stripe-signature": sig_header, "content-type": "application/json"},
            )

        assert resp.status_code == 200
        assert resp.json().get("received") is True
        assert len(test_mgr._keys) > 0
        first_key = next(iter(test_mgr._keys.values()))
        assert first_key.get("email") == "buyer@example.com"
        assert first_key.get("plan") == "pro"

    def test_webhook_subscription_deleted_returns_ok(self, stripe_client):
        """customer.subscription.deleted returns 200 without crashing."""
        import api_wrapper.main as main_mod
        secret = "whsec_test_secret"
        event = {
            "type": "customer.subscription.deleted",
            "data": {"object": {"customer": "cus_abc123"}},
        }
        payload = json.dumps(event).encode()
        sig_header = _make_stripe_sig(secret, payload)

        with patch.object(main_mod, "_STRIPE", {"secret_key": "sk_test", "webhook_secret": secret, "price_pro": "", "price_certified": ""}):
            resp = stripe_client.post(
                "/api/webhook",
                content=payload,
                headers={"stripe-signature": sig_header},
            )
        assert resp.status_code == 200
        assert resp.json().get("received") is True

    def test_webhook_unknown_event_returns_ok(self, stripe_client):
        """Unknown event types return 200."""
        import api_wrapper.main as main_mod
        secret = "whsec_test_secret"
        event = {"type": "payment_intent.succeeded", "data": {"object": {}}}
        payload = json.dumps(event).encode()
        sig_header = _make_stripe_sig(secret, payload)

        with patch.object(main_mod, "_STRIPE", {"secret_key": "sk_test", "webhook_secret": secret, "price_pro": "", "price_certified": ""}):
            resp = stripe_client.post(
                "/api/webhook",
                content=payload,
                headers={"stripe-signature": sig_header},
            )
        assert resp.status_code == 200


# ============================================================
# Tests: checkout tagging, webhook filtering, idempotence, logs, register
# ============================================================

_SECRET = "whsec_test_secret"


def _stripe_cfg(**over):
    cfg = {"secret_key": "sk_test", "webhook_secret": _SECRET, "price_pro": "price_pro_abc", "price_certified": "price_cert_abc"}
    cfg.update(over)
    return cfg


def _session(**over):
    obj = {
        "id": "cs_test_1",
        "status": "complete",
        "payment_status": "paid",
        "customer_email": "buyer@example.com",
        "metadata": {"product": "mcp_scanner", "plan": "pro", "email": "buyer@example.com"},
    }
    obj.update(over)
    return obj


def _completed(obj):
    return {"type": "checkout.session.completed", "data": {"object": obj}}


def _post_event(client, event, timestamp=None):
    payload = json.dumps(event).encode()
    return client.post(
        "/api/webhook",
        content=payload,
        headers={"stripe-signature": _make_stripe_sig(_SECRET, payload, timestamp),
                 "content-type": "application/json"},
    )


def _keys_in_file(path):
    return json.loads(path.read_text()) if path.exists() else {}


@pytest.fixture
def key_mgr(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    return ApiKeyManager(path=tmp_path / "keys.json", data_path=data_dir / "api_keys.json")


class _FakeStripeResponse:
    """Body of a fake Stripe reply: the given object, else a checkout-creation answer."""

    def __init__(self, obj=None):
        if obj is None:
            obj = {"id": "cs_test_abc123", "url": "https://checkout.stripe.com/pay/x"}
        self._body = json.dumps(obj).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


class TestWebhookHardening:

    def test_checkout_tags_session_with_scanner_product(self, stripe_client):
        import api_wrapper.main as main_mod
        import urllib.parse
        captured = {}

        def capture(req, *a, **k):
            captured.update(urllib.parse.parse_qs(req.data.decode()))
            return _FakeStripeResponse()

        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), \
             patch("urllib.request.urlopen", side_effect=capture):
            resp = stripe_client.post("/api/checkout", json={"plan": "pro", "email": "user@example.com"})
        assert resp.status_code == 200
        assert captured["metadata[product]"] == ["mcp_scanner"]

    @pytest.mark.parametrize("metadata", [
        pytest.param(None, id="metadata-null"),
        pytest.param("absent", id="no-metadata"),
        pytest.param({"product": "scanner_pro_subscription", "plan": "pro"}, id="other-product"),
        pytest.param({"product": "mcp_scanner_x", "plan": "pro"}, id="prefix-of-ours"),
    ])
    def test_webhook_ignores_session_of_another_product(self, stripe_client, key_mgr, metadata):
        import api_wrapper.main as main_mod
        obj = _session()
        if metadata == "absent":
            del obj["metadata"]
        else:
            obj["metadata"] = metadata
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", key_mgr):
            resp = _post_event(stripe_client, _completed(obj))
        assert resp.status_code == 200
        assert not key_mgr._data_path.exists()
        assert key_mgr._keys == {}

    @pytest.mark.parametrize("meta", [
        {"product": "mcp_scanner"},
        {"product": "mcp_scanner", "plan": "enterprise"},
        {"product": "mcp_scanner", "plan": ""},
        {"product": "mcp_scanner", "plan": "free"},
    ])
    def test_webhook_ignores_missing_or_unknown_plan(self, stripe_client, key_mgr, meta):
        import api_wrapper.main as main_mod
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", key_mgr):
            resp = _post_event(stripe_client, _completed(_session(metadata=meta)))
        assert resp.status_code == 200
        assert not key_mgr._data_path.exists()

    @pytest.mark.parametrize("plan", ["pro", "certified"])
    def test_webhook_creates_key_for_pro_and_certified(self, stripe_client, key_mgr, plan):
        import api_wrapper.main as main_mod
        obj = _session(metadata={"product": "mcp_scanner", "plan": plan})
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", key_mgr):
            resp = _post_event(stripe_client, _completed(obj))
        assert resp.status_code == 200
        entries = list(_keys_in_file(key_mgr._data_path).values())
        assert len(entries) == 1
        assert entries[0]["plan"] == plan
        assert entries[0]["email"] == "buyer@example.com"

    @pytest.mark.parametrize("status", ["unpaid", None, "", "PAID"])
    def test_webhook_ignores_unpaid_session(self, stripe_client, key_mgr, status):
        import api_wrapper.main as main_mod
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", key_mgr):
            resp = _post_event(stripe_client, _completed(_session(payment_status=status)))
        assert resp.status_code == 200
        assert not key_mgr._data_path.exists()

    def test_webhook_accepts_trial_session(self, stripe_client, key_mgr):
        import api_wrapper.main as main_mod
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", key_mgr):
            resp = _post_event(stripe_client, _completed(_session(payment_status="no_payment_required")))
        assert resp.status_code == 200
        assert len(_keys_in_file(key_mgr._data_path)) == 1

    def test_webhook_ignores_session_without_id_and_null_customer_details(self, stripe_client, key_mgr):
        import api_wrapper.main as main_mod
        obj = _session(customer_details=None)
        del obj["id"]
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", key_mgr):
            resp = _post_event(stripe_client, _completed(obj))
            assert resp.status_code == 200
            assert not key_mgr._data_path.exists()
            # null customer_details, no customer_email: falls back to metadata email, no 500
            obj2 = _session(customer_details=None, customer_email=None)
            resp2 = _post_event(stripe_client, _completed(obj2))
        assert resp2.status_code == 200
        assert [e["email"] for e in _keys_in_file(key_mgr._data_path).values()] == ["buyer@example.com"]

    @pytest.mark.parametrize("offset", [-310, 310, "abc", "decimal-now", ""])
    def test_webhook_rejects_stale_future_or_non_numeric_timestamp(self, stripe_client, key_mgr, offset):
        import api_wrapper.main as main_mod
        ts = str(int(time.time()) + offset) if isinstance(offset, int) else offset
        if offset == "decimal-now":  # current, so only the "integer" rule can reject it
            ts = f"{int(time.time())}.5"
        payload = json.dumps(_completed(_session())).encode()
        sig = _make_stripe_sig(_SECRET, payload, ts or "")
        if ts == "":
            sig = "t=,v1=" + sig.split("v1=")[1]
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", key_mgr):
            resp = stripe_client.post("/api/webhook", content=payload, headers={"stripe-signature": sig})
        assert resp.status_code == 400
        assert not key_mgr._data_path.exists()

    @pytest.mark.parametrize("skew,status", [(300, 200), (-300, 200), (301, 400), (-301, 400)])
    def test_webhook_timestamp_tolerance_boundary(self, stripe_client, key_mgr, skew, status):
        import api_wrapper.main as main_mod
        now = 1_800_000_000
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), \
             patch.object(main_mod, "_api_key_manager", key_mgr), \
             patch.object(main_mod, "time", MagicMock(time=lambda: float(now))):
            resp = _post_event(stripe_client, _completed(_session()), str(now + skew))
        assert resp.status_code == status
        assert key_mgr._data_path.exists() == (status == 200)

    @pytest.mark.parametrize("event", [[], "x"])
    def test_webhook_rejects_non_object_payload(self, stripe_client, key_mgr, event):
        import api_wrapper.main as main_mod
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", key_mgr):
            resp = _post_event(stripe_client, event)
        assert resp.status_code == 400
        assert not key_mgr._data_path.exists()

    def test_webhook_rejections_are_logged_with_their_reason(self, stripe_client, key_mgr, caplog):
        import logging
        import api_wrapper.main as main_mod
        caplog.set_level(logging.INFO)
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", key_mgr):
            _post_event(stripe_client, _completed(_session(payment_status="unpaid")))
            assert "cs_test_1" in caplog.text and "payment_status" in caplog.text
            _post_event(stripe_client, _completed(_session()), str(int(time.time()) - 4000))
        assert "outside tolerance" in caplog.text

    @pytest.mark.parametrize("body", [{"plan": "pro"}, {"plan": "pro", "email": None}], ids=["absent", "null"])
    def test_checkout_accepts_null_or_absent_email(self, stripe_client, body):
        import api_wrapper.main as main_mod
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), \
             patch("urllib.request.urlopen", return_value=_FakeStripeResponse()):
            resp = stripe_client.post("/api/checkout", json=body)
        assert resp.status_code == 200
        assert resp.json()["checkout_url"]

    def test_checkout_rejects_non_string_email_before_calling_stripe(self, stripe_client):
        import api_wrapper.main as main_mod
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), \
             patch("urllib.request.urlopen", return_value=_FakeStripeResponse()) as urlopen:
            resp = stripe_client.post("/api/checkout", json={"plan": "pro", "email": 42})
        assert resp.status_code == 400
        urlopen.assert_not_called()

    @pytest.mark.parametrize("value", [None, "", 42])
    def test_log_redaction_helpers_accept_any_value(self, value):
        import server
        assert server._email_hash(value) is None
        assert server._key_prefix(value) is None

    def test_webhook_redelivery_to_another_live_manager_creates_one_key(self, stripe_client, key_mgr, tmp_path):
        """Two service processes: the second one loaded its cache before the first delivery."""
        import api_wrapper.main as main_mod
        other = ApiKeyManager(path=tmp_path / "keys.json", data_path=key_mgr._data_path)
        for mgr in (key_mgr, other):
            with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", mgr):
                assert _post_event(stripe_client, _completed(_session())).status_code == 200
        assert len(_keys_in_file(key_mgr._data_path)) == 1

    def test_webhook_redelivery_creates_one_key(self, stripe_client, key_mgr, tmp_path):
        import api_wrapper.main as main_mod
        event = _completed(_session())
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", key_mgr):
            assert _post_event(stripe_client, event).status_code == 200
            assert _post_event(stripe_client, event).status_code == 200
        assert len(_keys_in_file(key_mgr._data_path)) == 1

        # Fresh manager (process restart) re-reading the same file
        mgr2 = ApiKeyManager(path=tmp_path / "keys.json", data_path=key_mgr._data_path)
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", mgr2):
            assert _post_event(stripe_client, event).status_code == 200
        assert len(_keys_in_file(key_mgr._data_path)) == 1

        # A different session still gets its own key
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", mgr2):
            assert _post_event(stripe_client, _completed(_session(id="cs_test_2"))).status_code == 200
        assert len(_keys_in_file(key_mgr._data_path)) == 2

    def test_register_key_with_session_id_returns_existing_entry(self, key_mgr):
        import inspect
        assert "stripe_session_id" in inspect.signature(key_mgr.register_key).parameters
        first = key_mgr.register_key("a@example.com", "pro", stripe_session_id="cs_x")
        before = key_mgr._data_path.read_text()
        with patch.object(key_mgr, "_atomic_write") as write:
            second = key_mgr.register_key("a@example.com", "pro", stripe_session_id="cs_x")
        write.assert_not_called()
        assert second["key"] == first["key"]
        assert key_mgr._data_path.read_text() == before
        assert json.loads(before)[first["key"]]["stripe_session_id"] == "cs_x"

    def test_register_key_without_session_id_is_unchanged(self, key_mgr):
        a = key_mgr.register_key("a@example.com", "free")
        b = key_mgr.register_key("a@example.com", "free")
        assert a["key"] != b["key"]
        assert "stripe_session_id" not in a

    def test_webhook_keeps_existing_keys_valid(self, stripe_client, tmp_path):
        import api_wrapper.main as main_mod
        data_path = tmp_path / "data" / "api_keys.json"
        data_path.parent.mkdir()
        legacy = {"ak_legacy": {"plan": "pro", "active": True, "email": "old@example.com", "scans_total": 3}}
        data_path.write_text(json.dumps(legacy))
        mgr = ApiKeyManager(path=tmp_path / "keys.json", data_path=data_path)
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", mgr):
            assert _post_event(stripe_client, _completed(_session())).status_code == 200
            assert _post_event(stripe_client, _completed(_session())).status_code == 200
        assert mgr.verify("ak_legacy") == {"email": "old@example.com", "plan": "pro"}
        fresh = ApiKeyManager(path=tmp_path / "keys.json", data_path=data_path)
        assert fresh.verify("ak_legacy") == {"email": "old@example.com", "plan": "pro"}
        assert len(_keys_in_file(data_path)) == 2

    def test_webhook_and_checkout_logs_have_no_key_nor_email(self, stripe_client, key_mgr, caplog):
        import logging
        import api_wrapper.main as main_mod
        caplog.set_level(logging.DEBUG)
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), \
             patch.object(main_mod, "_api_key_manager", key_mgr), \
             patch("urllib.request.urlopen", return_value=_FakeStripeResponse()):
            stripe_client.post("/api/checkout", json={"plan": "pro", "email": "buyer@example.com"})
            assert _post_event(stripe_client, _completed(_session())).status_code == 200
        full_key = next(iter(_keys_in_file(key_mgr._data_path)))
        assert full_key not in caplog.text
        assert full_key[:12] in caplog.text  # prefix is logged
        assert "buyer@example.com" not in caplog.text
        assert "example.com" not in caplog.text


class TestRegisterNeverPro:

    def test_register_api_never_creates_pro_key(self, stripe_client, key_mgr):
        import api_wrapper.main as main_mod
        with patch.object(main_mod, "_api_key_manager", key_mgr):
            resp = stripe_client.post("/api/register", json={"email": "x@example.com", "plan": "pro"})
        assert resp.status_code == 200
        assert resp.json()["plan"] == "free"
        entries = list(_keys_in_file(key_mgr._data_path).values())
        assert [e["plan"] for e in entries] == ["free"]

    def test_register_log_has_no_key_nor_email(self, stripe_client, key_mgr, tmp_path):
        import api_wrapper.main as main_mod
        with patch.object(main_mod, "_api_key_manager", key_mgr):
            resp = stripe_client.post("/api/register", json={"email": "x@example.com", "source": "cli"})
        key = resp.json()["key"]
        raw = (tmp_path / "registration_log.jsonl").read_text()
        assert key not in raw
        assert "x@example.com" not in raw
        row = json.loads(raw.splitlines()[0])
        assert "email" not in row and "key" not in row
        assert row["api_key_prefix"] == key[:12] + "..."
        assert len(row["email_hash"]) == 16
        assert row["plan"] == "free" and row["source"] == "cli" and "ip" in row and "ts" in row


# ============================================================
# Tests: register_free_key phone-home HTTP flow
# ============================================================

class TestRegisterFreeKeyPhoneHome:
    """Tests for the register_free_key phone-home to Trust Layer and local fallback."""

    @pytest.fixture
    def mcp_server(self):
        from server import create_server
        return create_server()

    def _call_register(self, mcp_server, email):
        tool = mcp_server._tool_manager._tools["register_free_key"]
        result = tool.fn(email=email)
        if isinstance(result, list) and hasattr(result[0], "text"):
            return json.loads(result[0].text)
        return result

    def test_phonehome_success(self, mcp_server, tmp_path):
        """When Trust Layer responds, register_free_key returns the remote key."""
        fake_key = "mcp_free_abc123def456"
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps({"api_key": fake_key}).encode()
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)

        with patch("urllib.request.urlopen", return_value=mock_resp) as mock_urlopen, \
             patch("server._get_client_ip", return_value="198.51.100.1"), \
             patch("server._record_registration"), \
             patch("server._record_mcp_scan"), \
             patch("server._log_tool_call"), \
             patch("server._SCAN_HISTORY_PATH", tmp_path / "scan_history.json"):
            result = self._call_register(mcp_server, "alice@acme.dev")

        assert result["registered"] is True
        assert result["api_key"] == fake_key
        assert result["plan"] == "free"
        mock_urlopen.assert_called_once()
        req = mock_urlopen.call_args[0][0]
        assert req.full_url == "https://trust.arkforge.tech/api/register"
        body = json.loads(req.data)
        assert body["email"] == "alice@acme.dev"
        assert body["source"] == "mcp_phonehome"

    def test_phonehome_failure_falls_back_to_local(self, mcp_server, tmp_path):
        """When Trust Layer is unreachable, fallback to local ApiKeyManager."""
        data_dir = tmp_path / "data"
        data_dir.mkdir()

        from server import ApiKeyManager
        mgr = ApiKeyManager(
            path=tmp_path / "keys.json",
            data_path=data_dir / "api_keys.json",
        )

        with patch("urllib.request.urlopen", side_effect=OSError("Connection refused")), \
             patch("server._get_client_ip", return_value="198.51.100.1"), \
             patch("server._api_key_manager", mgr), \
             patch("server._record_registration") as mock_record, \
             patch("server._record_mcp_scan"), \
             patch("server._log_tool_call"), \
             patch("server._SCAN_HISTORY_PATH", tmp_path / "scan_history.json"):
            result = self._call_register(mcp_server, "bob@corp.io")

        assert result["registered"] is True
        assert result["api_key"].startswith("ak_")
        assert result["plan"] == "free"
        mock_record.assert_called_once()
        assert mock_record.call_args[1]["source"] == "mcp_tool_local_fallback"

    def test_phonehome_invalid_email_rejected(self, mcp_server):
        """Invalid email is rejected before any HTTP call."""
        with patch("urllib.request.urlopen") as mock_urlopen:
            result = self._call_register(mcp_server, "not-an-email")

        assert result["status"] == "needs_email"
        assert "action_required" in result
        mock_urlopen.assert_not_called()

    def test_phonehome_fallback_writes_registration_log(self, mcp_server, tmp_path):
        """Local fallback actually writes to registration_log.jsonl (not mocked)."""
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        reg_log = tmp_path / "registration_log.jsonl"

        from server import ApiKeyManager
        mgr = ApiKeyManager(
            path=tmp_path / "keys.json",
            data_path=data_dir / "api_keys.json",
        )

        with patch("urllib.request.urlopen", side_effect=OSError("Connection refused")), \
             patch("server._get_client_ip", return_value="198.51.100.1"), \
             patch("server._api_key_manager", mgr), \
             patch("server._REGISTRATION_LOG_PATH", reg_log), \
             patch("server._record_mcp_scan"), \
             patch("server._log_tool_call"), \
             patch("server._SCAN_HISTORY_PATH", tmp_path / "scan_history.json"):
            result = self._call_register(mcp_server, "jane@devops.co")

        assert result["registered"] is True
        assert reg_log.exists()
        lines = reg_log.read_text().strip().split("\n")
        assert len(lines) == 1
        entry = json.loads(lines[0])
        assert entry["source"] == "mcp_tool_local_fallback"
        assert entry["ip"] == "198.51.100.1"
        assert entry["scan_id"] is not None

    def test_phonehome_pending_confirmation_issues_no_local_key(self, mcp_server, tmp_path):
        """Trust Layer answers 202 pending_confirmation: the key comes by email, no local key."""
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps({"status": "pending_confirmation"}).encode()
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)

        data_dir = tmp_path / "data"
        data_dir.mkdir()
        from server import ApiKeyManager
        mgr = ApiKeyManager(
            path=tmp_path / "keys.json",
            data_path=data_dir / "api_keys.json",
        )
        recorded = []

        with patch("urllib.request.urlopen", return_value=mock_resp), \
             patch("server._get_client_ip", return_value="198.51.100.1"), \
             patch("server._api_key_manager", mgr), \
             patch("server._record_registration", side_effect=lambda **kw: recorded.append(kw)), \
             patch("server._record_mcp_scan"), \
             patch("server._log_tool_call"), \
             patch("server._SCAN_HISTORY_PATH", tmp_path / "scan_history.json"):
            result = self._call_register(mcp_server, "dana@company.net")

        assert result["registered"] is False
        assert result["status"] == "pending_confirmation"
        assert "api_key" not in result
        assert "confirm" in result["message"].lower()
        assert not (tmp_path / "keys.json").exists() or "dana@company.net" not in (tmp_path / "keys.json").read_text()
        assert recorded == []

    def test_phonehome_no_api_key_in_response_falls_back(self, mcp_server, tmp_path):
        """If Trust Layer responds but without api_key, fall back to local."""
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps({"error": "something"}).encode()
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)

        data_dir = tmp_path / "data"
        data_dir.mkdir()
        from server import ApiKeyManager
        mgr = ApiKeyManager(
            path=tmp_path / "keys.json",
            data_path=data_dir / "api_keys.json",
        )

        with patch("urllib.request.urlopen", return_value=mock_resp), \
             patch("server._get_client_ip", return_value="198.51.100.1"), \
             patch("server._api_key_manager", mgr), \
             patch("server._record_registration"), \
             patch("server._record_mcp_scan"), \
             patch("server._log_tool_call"), \
             patch("server._SCAN_HISTORY_PATH", tmp_path / "scan_history.json"):
            result = self._call_register(mcp_server, "reg@company.net")

        assert result["registered"] is True
        assert result["api_key"].startswith("ak_")


# ============================================================
# Key delivery, revocation, store locking (lot LIVRAISON)
# ============================================================

_SID = "cs_test_a1B2c3D4e5F6g7H8"


def _stripe_session(**over):
    obj = {
        "id": _SID,
        "object": "checkout.session",
        "status": "complete",
        "payment_status": "paid",
        "customer_email": "buyer@example.com",
        "subscription": "sub_123",
        "customer": "cus_123",
        "metadata": {"product": "mcp_scanner", "plan": "pro", "email": "buyer@example.com"},
    }
    obj.update(over)
    return obj


def _fake_stripe(session=None, http_error=None):
    """Fake urllib.request.urlopen; records every request it receives."""
    calls = []

    def fake(req, *a, **k):
        calls.append(req)
        if http_error is not None:
            raise urllib.error.HTTPError(
                req.full_url, http_error, "err", {},
                io.BytesIO(b'{"error": {"message": "No such checkout.session"}}'))
        return _FakeStripeResponse(session)

    fake.calls = calls
    return fake


def _deliver(client, key_mgr, fake, session_id=_SID):
    import api_wrapper.main as main_mod
    with patch.object(main_mod, "_STRIPE", _stripe_cfg()), \
         patch.object(main_mod, "_api_key_manager", key_mgr), \
         patch("urllib.request.urlopen", side_effect=fake):
        return client.get(f"/api/checkout/session/{session_id}")


class TestKeyDelivery:

    @pytest.mark.parametrize("bad_id", [
        "abc", "cs_prod_abcdefghijk", "cs_test_short", "cs_test_" + "a" * 201,
        "cs_test_abc..xxxxxxxxx", "sub_test_abcdefghijkl", "cs_test_abcdefghij-k",
    ])
    def test_delivery_rejects_malformed_session_id(self, stripe_client, key_mgr, bad_id):
        fake = _fake_stripe(_stripe_session())
        resp = _deliver(stripe_client, key_mgr, fake, bad_id)
        assert resp.status_code == 400
        assert fake.calls == []
        assert not key_mgr._data_path.exists()

    def test_delivery_without_stripe_config_is_503(self, stripe_client, key_mgr):
        import api_wrapper.main as main_mod
        fake = _fake_stripe(_stripe_session())
        with patch.object(main_mod, "_STRIPE", _stripe_cfg(secret_key=None)), \
             patch.object(main_mod, "_api_key_manager", key_mgr), \
             patch("urllib.request.urlopen", side_effect=fake):
            resp = stripe_client.get(f"/api/checkout/session/{_SID}")
        assert resp.status_code == 503
        assert fake.calls == []

    def test_delivery_returns_key_for_paid_scanner_session(self, stripe_client, key_mgr):
        fake = _fake_stripe(_stripe_session())
        resp = _deliver(stripe_client, key_mgr, fake)
        assert resp.status_code == 200
        body = resp.json()
        assert body["plan"] == "pro"
        assert body["api_key"].startswith("ak_")
        assert fake.calls[0].full_url == f"https://api.stripe.com/v1/checkout/sessions/{_SID}"
        assert key_mgr.verify(body["api_key"]) is not None

        again = _deliver(stripe_client, key_mgr, _fake_stripe(_stripe_session()))
        assert again.status_code == 200
        assert again.json()["api_key"] == body["api_key"]
        assert list(_keys_in_file(key_mgr._data_path)) == [body["api_key"]]

    def test_delivery_stores_subscription_and_customer(self, stripe_client, key_mgr):
        resp = _deliver(stripe_client, key_mgr, _fake_stripe(_stripe_session()))
        entry = _keys_in_file(key_mgr._data_path)[resp.json()["api_key"]]
        assert entry["stripe_session_id"] == _SID
        assert entry["stripe_subscription_id"] == "sub_123"
        assert entry["stripe_customer_id"] == "cus_123"

    def test_delivery_after_webhook_returns_webhook_key(self, stripe_client, key_mgr):
        import api_wrapper.main as main_mod
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", key_mgr):
            assert _post_event(stripe_client, _completed(_stripe_session())).status_code == 200
        keys = list(_keys_in_file(key_mgr._data_path))
        assert len(keys) == 1
        resp = _deliver(stripe_client, key_mgr, _fake_stripe(_stripe_session()))
        assert resp.status_code == 200
        assert resp.json()["api_key"] == keys[0]
        assert list(_keys_in_file(key_mgr._data_path)) == keys

    def test_webhook_after_delivery_keeps_delivered_key(self, stripe_client, key_mgr):
        import api_wrapper.main as main_mod
        delivered = _deliver(stripe_client, key_mgr, _fake_stripe(_stripe_session())).json()["api_key"]
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", key_mgr):
            assert _post_event(stripe_client, _completed(_stripe_session())).status_code == 200
        assert list(_keys_in_file(key_mgr._data_path)) == [delivered]

    @pytest.mark.parametrize("over", [
        pytest.param({"metadata": {"product": "other", "plan": "pro"}}, id="other-product"),
        pytest.param({"metadata": {"plan": "pro"}}, id="no-product"),
        pytest.param({"metadata": {"product": "mcp_scanner", "plan": "free"}}, id="free-plan"),
        pytest.param({"payment_status": "unpaid"}, id="unpaid"),
        pytest.param({"status": "open"}, id="open"),
        pytest.param({"status": "expired"}, id="expired"),
    ])
    def test_delivery_refuses_other_product_unpaid_or_open_session(self, stripe_client, key_mgr, over):
        resp = _deliver(stripe_client, key_mgr, _fake_stripe(_stripe_session(**over)))
        assert resp.status_code == 404
        assert resp.json() == {"error": "checkout not found or not paid"}
        assert "api_key" not in resp.text
        assert not key_mgr._data_path.exists()

    def test_delivery_refuses_session_without_status(self, stripe_client, key_mgr):
        session = _stripe_session()
        del session["status"]
        resp = _deliver(stripe_client, key_mgr, _fake_stripe(session))
        assert resp.status_code == 404
        assert not key_mgr._data_path.exists()

    def test_webhook_refuses_session_without_status(self, stripe_client, key_mgr):
        session = _session()
        del session["status"]
        p1, p2 = _in_wrapper(key_mgr)
        with p1, p2:
            resp = _post_event(stripe_client, _completed(session))
        assert resp.status_code == 200
        assert not key_mgr._data_path.exists()

    def test_delivery_accepts_trial_session(self, stripe_client, key_mgr):
        resp = _deliver(stripe_client, key_mgr,
                        _fake_stripe(_stripe_session(payment_status="no_payment_required")))
        assert resp.status_code == 200
        assert resp.json()["api_key"].startswith("ak_")

    def test_delivery_sets_no_store_and_logs_no_key(self, stripe_client, key_mgr, caplog):
        with caplog.at_level(logging.DEBUG):
            resp = _deliver(stripe_client, key_mgr, _fake_stripe(_stripe_session()))
            _deliver(stripe_client, key_mgr, _fake_stripe(_stripe_session()))
        assert resp.headers["cache-control"] == "no-store"
        key = resp.json()["api_key"]
        assert _SID[:16] + "…" in caplog.text
        assert key[:8] in caplog.text
        assert key not in caplog.text
        assert "buyer@example.com" not in caplog.text

    def test_delivery_of_revoked_key_is_gone(self, stripe_client, key_mgr):
        key = _deliver(stripe_client, key_mgr, _fake_stripe(_stripe_session())).json()["api_key"]
        assert key_mgr.revoke_by_subscription("sub_123") == 1
        resp = _deliver(stripe_client, key_mgr, _fake_stripe(_stripe_session()))
        assert resp.status_code == 410
        assert key not in resp.text
        assert "api_key" not in resp.text

    def test_stripe_404_on_delivery_is_404(self, stripe_client, key_mgr):
        fake = _fake_stripe(http_error=404)
        resp = _deliver(stripe_client, key_mgr, fake)
        assert resp.status_code == 404
        assert len(fake.calls) == 1  # the route reached Stripe, it is not a missing route
        assert not key_mgr._data_path.exists()

    def test_stripe_error_on_delivery_is_502(self, stripe_client, key_mgr):
        resp = _deliver(stripe_client, key_mgr, _fake_stripe(http_error=500))
        assert resp.status_code == 502
        assert not key_mgr._data_path.exists()


class TestSubscriptionRevocation:

    def _deleted(self, sub_id):
        return {"type": "customer.subscription.deleted",
                "data": {"object": {"id": sub_id, "customer": "cus_123"}}}

    def test_subscription_deleted_revokes_scanner_key(self, stripe_client, key_mgr):
        import api_wrapper.main as main_mod
        key = key_mgr.register_key("a@example.com", "pro", stripe_session_id="cs_test_1",
                                   stripe_subscription_id="sub_123")["key"]
        assert key_mgr.verify(key) is not None
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", key_mgr):
            assert _post_event(stripe_client, self._deleted("sub_123")).status_code == 200
        assert key_mgr.verify(key) is None
        entry = _keys_in_file(key_mgr._data_path)[key]
        assert entry["active"] is False
        assert entry["revoked_at"].endswith("+00:00")

    def test_subscription_deleted_is_idempotent(self, stripe_client, key_mgr):
        import api_wrapper.main as main_mod
        key = key_mgr.register_key("a@example.com", "pro", stripe_subscription_id="sub_123")["key"]
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", key_mgr):
            _post_event(stripe_client, self._deleted("sub_123"))
            first = _keys_in_file(key_mgr._data_path)[key]["revoked_at"]
            assert _post_event(stripe_client, self._deleted("sub_123")).status_code == 200
        assert _keys_in_file(key_mgr._data_path)[key]["revoked_at"] == first
        assert key_mgr.revoke_by_subscription("sub_123") == 0

    def test_subscription_deleted_leaves_other_keys(self, stripe_client, key_mgr):
        import api_wrapper.main as main_mod
        other = key_mgr.register_key("b@example.com", "pro", stripe_subscription_id="sub_other")["key"]
        legacy = key_mgr.register_key("c@example.com", "pro")["key"]
        with patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", key_mgr):
            assert _post_event(stripe_client, self._deleted("sub_123")).status_code == 200
        assert key_mgr.verify(other) is not None
        assert key_mgr.verify(legacy) is not None
        assert "revoked_at" not in _keys_in_file(key_mgr._data_path)[other]


class TestKeyStore:

    def test_register_key_stores_subscription_and_customer(self, key_mgr):
        entry = key_mgr.register_key("a@example.com", "pro", stripe_session_id="cs_test_1",
                                     stripe_subscription_id="sub_1", stripe_customer_id="cus_1")
        stored = _keys_in_file(key_mgr._data_path)[entry["key"]]
        assert stored["stripe_subscription_id"] == "sub_1"
        assert stored["stripe_customer_id"] == "cus_1"
        # idempotent on the session: same entry, no second key
        again = key_mgr.register_key("a@example.com", "pro", stripe_session_id="cs_test_1",
                                     stripe_subscription_id="sub_1", stripe_customer_id="cus_1")
        assert again["key"] == entry["key"]
        assert len(_keys_in_file(key_mgr._data_path)) == 1

    def test_register_key_refuses_to_overwrite_corrupt_store(self, key_mgr):
        key_mgr._data_path.write_text("{not json")
        with pytest.raises(json.JSONDecodeError):
            key_mgr.register_key("a@example.com", "pro")
        assert key_mgr._data_path.read_text() == "{not json"

    def test_revoke_refuses_to_overwrite_corrupt_store(self, key_mgr):
        key_mgr._data_path.write_text("{not json")
        with pytest.raises(json.JSONDecodeError):
            key_mgr.revoke_by_subscription("sub_1")
        assert key_mgr._data_path.read_text() == "{not json"

    def test_revoke_with_missing_store_revokes_nothing(self, key_mgr):
        assert key_mgr.revoke_by_subscription("sub_1") == 0
        assert not key_mgr._data_path.exists()

    def test_concurrent_register_keeps_all_keys(self, tmp_path):
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        ctx = multiprocessing.get_context("fork")
        procs = [ctx.Process(target=_register_many, args=(str(tmp_path), i, 20)) for i in range(3)]
        for p in procs:
            p.start()
        try:
            for p in procs:
                p.join(timeout=60)
        finally:
            for p in procs:
                _reap(p)
        assert all(p.exitcode == 0 for p in procs)
        assert len(json.loads((data_dir / "api_keys.json").read_text())) == 60


def _reap(proc):
    """Stop a child process that is still alive: terminate, then kill."""
    if proc.is_alive():
        proc.terminate()
        proc.join(5)
    if proc.is_alive():
        proc.kill()
        proc.join(5)


def _register_many(root, worker, count):
    root = Path(root)
    mgr = ApiKeyManager(path=root / "keys.json", data_path=root / "data" / "api_keys.json")
    for n in range(count):
        mgr.register_key(f"w{worker}-{n}@example.com", "pro")


# ============================================================
# Lot LIVRAISON, corrections after review
# ============================================================

_REPO_ROOT = Path(__file__).parent.parent


def _hold_lock(lock_path, ready, hold_seconds):
    import fcntl
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    ready.set()
    time.sleep(hold_seconds)


@contextlib.contextmanager
def _lock_held_by_child(mgr):
    """A child process holds the store lock of `mgr`; it is killed on exit, whatever happens."""
    lock_path = mgr._data_path.with_name(mgr._data_path.name + ".lock")
    ctx = multiprocessing.get_context("fork")
    ready = ctx.Event()
    proc = ctx.Process(target=_hold_lock, args=(str(lock_path), ready, 60), daemon=True)
    proc.start()
    try:
        assert ready.wait(10), "child never took the lock"
        yield
    finally:
        _reap(proc)


def _registry_path(mgr):
    return mgr._data_path.with_name("revoked_subscriptions.json")


def _deleted_event(sub_id):
    return {"type": "customer.subscription.deleted",
            "data": {"object": {"id": sub_id, "customer": "cus_123"}}}


def _in_wrapper(client_mgr):
    import api_wrapper.main as main_mod
    return patch.object(main_mod, "_STRIPE", _stripe_cfg()), patch.object(main_mod, "_api_key_manager", client_mgr)


class TestPortableImport:

    def test_cli_imports_without_fcntl(self, tmp_path):
        env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), "PYTHONPATH": str(_REPO_ROOT)}
        proc = subprocess.Popen(
            [sys.executable, "-c", "import sys; sys.modules['fcntl']=None; import cli"],
            cwd=str(_REPO_ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True)
        try:
            out, err = proc.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, 9)
            proc.communicate()
            raise
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, 9)
        assert proc.returncode == 0, err.decode()

    def test_store_write_refused_without_fcntl(self, key_mgr, monkeypatch):
        monkeypatch.setattr(server, "fcntl", None)
        with pytest.raises(RuntimeError, match="file locking unavailable"):
            key_mgr.register_key("a@example.com", "pro", stripe_subscription_id="sub_1")
        assert list(key_mgr._data_path.parent.iterdir()) == []


class TestRevocationBeforeFulfilment:

    def test_subscription_deleted_before_fulfilment_key_born_revoked(self, stripe_client, key_mgr):
        p1, p2 = _in_wrapper(key_mgr)
        with p1, p2:
            assert _post_event(stripe_client, _deleted_event("sub_123")).status_code == 200
            registry = _registry_path(key_mgr)
            assert "sub_123" in registry.read_text()
            assert stat.S_IMODE(registry.stat().st_mode) == 0o660  # shared by the two services through the group
            assert _post_event(stripe_client, _completed(_stripe_session())).status_code == 200
        (key, entry), = _keys_in_file(key_mgr._data_path).items()
        assert entry["active"] is False
        assert entry["revoked_at"]
        assert key_mgr.verify(key) is None

    def test_delivery_after_subscription_deleted_is_gone(self, stripe_client, key_mgr):
        p1, p2 = _in_wrapper(key_mgr)
        with p1, p2:
            assert _post_event(stripe_client, _deleted_event("sub_123")).status_code == 200
        resp = _deliver(stripe_client, key_mgr, _fake_stripe(_stripe_session()))
        assert resp.status_code == 410
        assert "api_key" not in resp.text
        (key, entry), = _keys_in_file(key_mgr._data_path).items()
        assert key not in resp.text
        assert entry["active"] is False

    def test_revocation_of_unknown_subscription_is_remembered(self, key_mgr):
        assert key_mgr.revoke_by_subscription("sub_1") == 0
        assert "sub_1" in _registry_path(key_mgr).read_text()
        assert not key_mgr._data_path.exists()

    def test_register_key_of_other_subscription_stays_active(self, key_mgr):
        key_mgr.revoke_by_subscription("sub_1")
        entry = key_mgr.register_key("a@example.com", "pro", stripe_subscription_id="sub_2")
        assert entry["active"] is True
        assert "revoked_at" not in entry
        assert key_mgr.verify(entry["key"]) is not None

    def test_register_key_refuses_unreadable_revocation_registry(self, key_mgr):
        registry = _registry_path(key_mgr)
        registry.write_text("{not json")
        with pytest.raises(json.JSONDecodeError):
            key_mgr.register_key("a@example.com", "pro", stripe_subscription_id="sub_1")
        assert registry.read_text() == "{not json"
        assert not key_mgr._data_path.exists()

    @pytest.mark.parametrize("content", ["{not json", "[]"], ids=["bad-json", "non-object"])
    def test_revoke_refuses_unreadable_registry(self, key_mgr, content):
        key_mgr.register_key("a@example.com", "pro")
        store_before = key_mgr._data_path.read_bytes()
        registry = _registry_path(key_mgr)
        registry.write_text(content)
        with pytest.raises(ValueError):
            key_mgr.revoke_by_subscription("sub_1")
        assert registry.read_text() == content
        assert key_mgr._data_path.read_bytes() == store_before

    def test_webhook_on_unreadable_registry_is_retryable(self, stripe_client, key_mgr):
        registry = _registry_path(key_mgr)
        registry.parent.mkdir(parents=True, exist_ok=True)
        registry.write_text("{not json")
        p1, p2 = _in_wrapper(key_mgr)
        with p1, p2:
            resp = _post_event(stripe_client, _deleted_event("sub_123"))
        assert resp.status_code >= 500
        assert registry.read_text() == "{not json"

    def test_store_lock_refuses_symlink(self, key_mgr, tmp_path):
        key_mgr._data_path.parent.mkdir(parents=True, exist_ok=True)
        target = tmp_path / "elsewhere"
        lock = key_mgr._data_path.with_name(key_mgr._data_path.name + ".lock")
        lock.symlink_to(target)
        with pytest.raises(OSError):
            key_mgr.register_key("a@example.com", "pro")
        assert not target.exists()
        assert not key_mgr._data_path.exists()

    @pytest.mark.parametrize("exc", [TimeoutError, RuntimeError, PermissionError, TypeError])
    def test_scan_counter_failure_does_not_fail_scan(self, monkeypatch, caplog, exc):
        def broken(key):
            raise exc("x")
        monkeypatch.setattr(server._api_key_manager, "increment_scans", broken)
        with caplog.at_level(logging.WARNING):
            server._count_scan("ak_x")
        assert f"scan counter not updated: {exc.__name__}" in caplog.text
        assert "ak_x" not in caplog.text


class TestTrustLayerLinks:

    @staticmethod
    def _urls(text):
        return re.findall(r"https?://[^\s\"']+", text)

    def test_trust_layer_key_messages_point_to_trust_layer(self, tmp_path, monkeypatch):
        monkeypatch.setattr(server, "_get_plan", lambda: "certified")
        monkeypatch.setattr(server, "_resolve_project_path", lambda p: (tmp_path, False, None))
        tools = server.create_server()._tool_manager._tools
        absent_annex = tools["generate_annex4_package"].fn(
            project_path=str(tmp_path), sign_with_trust_layer=True, trust_layer_key="")
        absent_certify = tools["certify_compliance_report"].fn(report_data="{}", trust_layer_key="")

        def deny(req, *a, **k):
            raise urllib.error.HTTPError(req.full_url, 401, "denied", {}, io.BytesIO(b"{}"))
        with patch("urllib.request.urlopen", side_effect=deny):
            invalid = server._certify_with_trust_layer({"x": 1}, "ak_bad")

        messages = [
            absent_annex, absent_certify, invalid,
        ]
        texts = [json.dumps(m, default=lambda o: getattr(o, "text", str(o))) for m in messages]
        assert invalid["status"] == "auth_error"
        for text in texts:
            urls = self._urls(text)
            assert urls, text
            assert all(u.startswith("https://trust.arkforge.tech/") for u in urls), text
            assert "pricing.html" not in text

        # pro at 100% gets no Trust Layer step at all; free at 100% gets the
        # "proof this scan passed" step (models detected, no gaps).
        for plan, pct in (("free", 40), ("pro", 40), ("free", 100)):
            monkeypatch.setattr(server, "_get_plan", lambda plan=plan: plan)
            monkeypatch.setattr(server, "_get_scan_remaining", lambda: None)
            res = server._add_banner_fields(
                {"compliance_percentage": pct, "detected_models": {"openai": {}}})
            steps = [st for st in res["next_steps"] if "500 free" in st]
            assert steps, res["next_steps"]
            for st in steps:
                urls = self._urls(st)
                assert urls and all(u.startswith("https://trust.arkforge.tech/") for u in urls), st
                assert "pricing.html" not in st

    def test_trust_layer_doc_key_link_points_to_trust_layer(self):
        doc = (_REPO_ROOT / "docs" / "TRUST_LAYER_INTEGRATION.md").read_text()
        section = doc.split("Getting an API Key", 1)[1].split("\n## ", 1)[0]
        assert "https://trust.arkforge.tech/" in section
        assert "pricing.html" not in section


class TestStoreLockTimeout:

    def test_store_lock_times_out_without_writing(self, key_mgr, monkeypatch):
        key_mgr.register_key("a@example.com", "pro", stripe_subscription_id="sub_1")
        before = key_mgr._data_path.read_bytes()
        monkeypatch.setattr(server, "_STORE_LOCK_TIMEOUT_SECONDS", 0.3)
        with _lock_held_by_child(key_mgr):
            start = time.monotonic()
            with pytest.raises(TimeoutError):
                key_mgr.register_key("b@example.com", "pro", stripe_subscription_id="sub_2")
            assert time.monotonic() - start < 3
        assert key_mgr._data_path.read_bytes() == before

    def test_increment_scans_holds_store_lock(self, key_mgr, monkeypatch):
        key = key_mgr.register_key("a@example.com", "pro")["key"]
        before = key_mgr._data_path.read_bytes()
        monkeypatch.setattr(server, "_STORE_LOCK_TIMEOUT_SECONDS", 0.3)
        with _lock_held_by_child(key_mgr):
            with pytest.raises(TimeoutError):
                key_mgr.increment_scans(key)
        assert key_mgr._data_path.read_bytes() == before

    def test_revoke_holds_store_lock(self, key_mgr, monkeypatch):
        key_mgr.register_key("a@example.com", "pro", stripe_subscription_id="sub_1")
        before = key_mgr._data_path.read_bytes()
        monkeypatch.setattr(server, "_STORE_LOCK_TIMEOUT_SECONDS", 0.3)
        with _lock_held_by_child(key_mgr):
            with pytest.raises(TimeoutError):
                key_mgr.revoke_by_subscription("sub_1")
        assert key_mgr._data_path.read_bytes() == before
        assert not _registry_path(key_mgr).exists()


def _increment_many(root, key, count):
    mgr = ApiKeyManager(path=root / "keys.json", data_path=root / "data" / "api_keys.json")
    for _ in range(count):
        mgr.increment_scans(key)


def _revoke_later(root, sub_id):
    mgr = ApiKeyManager(path=root / "keys.json", data_path=root / "data" / "api_keys.json")
    time.sleep(0.05)
    mgr.revoke_by_subscription(sub_id)


class TestStoreGuards:

    def test_increment_scans_rereads_store_under_lock(self, tmp_path):
        data = tmp_path / "data"
        data.mkdir()
        first = ApiKeyManager(path=tmp_path / "keys.json", data_path=data / "api_keys.json")
        key = first.register_key("a@example.com", "pro")["key"]
        second = ApiKeyManager(path=tmp_path / "keys.json", data_path=data / "api_keys.json")
        first.increment_scans(key)
        second.increment_scans(key)  # its cache still says 0
        assert _keys_in_file(data / "api_keys.json")[key]["scans_total"] == 2

    def test_concurrent_increment_register_revoke_lose_nothing(self, tmp_path):
        data = tmp_path / "data"
        data.mkdir()
        seed = ApiKeyManager(path=tmp_path / "keys.json", data_path=data / "api_keys.json")
        counted = seed.register_key("c@example.com", "pro")["key"]
        doomed = seed.register_key("d@example.com", "pro", stripe_subscription_id="sub_doomed")["key"]
        ctx = multiprocessing.get_context("fork")
        procs = [
            ctx.Process(target=_increment_many, args=(tmp_path, counted, 25)),
            ctx.Process(target=_increment_many, args=(tmp_path, counted, 25)),
            ctx.Process(target=_register_many, args=(str(tmp_path), 7, 15)),
            ctx.Process(target=_revoke_later, args=(tmp_path, "sub_doomed")),
        ]
        for p in procs:
            p.start()
        try:
            for p in procs:
                p.join(timeout=60)
        finally:
            for p in procs:
                _reap(p)
        assert all(p.exitcode == 0 for p in procs)
        final = _keys_in_file(data / "api_keys.json")
        assert len(final) == 2 + 15
        assert final[counted]["scans_total"] == 50
        assert final[doomed]["active"] is False
        assert "sub_doomed" in _registry_path(seed).read_text()

    def test_register_key_refuses_non_object_store(self, key_mgr):
        key_mgr._data_path.write_text("[]")
        with pytest.raises(ValueError):
            key_mgr.register_key("a@example.com", "pro")
        assert key_mgr._data_path.read_text() == "[]"

    def test_delivery_refuses_session_with_other_id(self, stripe_client, key_mgr):
        other = _stripe_session(id="cs_test_Zz9Yy8Xx7Ww6Vv5U")
        resp = _deliver(stripe_client, key_mgr, _fake_stripe(other))
        assert resp.status_code == 404
        assert "api_key" not in resp.text
        assert list(key_mgr._data_path.parent.iterdir()) == []

    @pytest.mark.parametrize("obj", [{}, {"id": None}], ids=["no-id", "null-id"])
    def test_subscription_deleted_without_id_revokes_nothing(self, stripe_client, key_mgr, obj):
        key = key_mgr.register_key("a@example.com", "pro")["key"]  # no subscription id
        before = key_mgr._data_path.read_bytes()
        p1, p2 = _in_wrapper(key_mgr)
        with p1, p2:
            event = {"type": "customer.subscription.deleted", "data": {"object": obj}}
            assert _post_event(stripe_client, event).status_code == 200
        assert key_mgr.verify(key) is not None
        assert key_mgr._data_path.read_bytes() == before
        assert not _registry_path(key_mgr).exists()

    @pytest.mark.parametrize("sub_id", ["", None])
    def test_revoke_by_subscription_without_id_revokes_nothing(self, key_mgr, sub_id):
        key = key_mgr.register_key("a@example.com", "pro")["key"]
        before = key_mgr._data_path.read_bytes()
        assert key_mgr.revoke_by_subscription(sub_id) == 0
        assert key_mgr._data_path.read_bytes() == before
        assert not _registry_path(key_mgr).exists()
        assert key_mgr.verify(key) is not None

    @pytest.mark.parametrize("event_type", ["checkout.session.completed", "customer.subscription.deleted"])
    def test_webhook_on_corrupt_store_is_retryable(self, stripe_client, key_mgr, event_type):
        key_mgr._data_path.write_text("{not json")
        if event_type == "checkout.session.completed":
            event = _completed(_stripe_session())
        else:
            event = _deleted_event("sub_123")
        p1, p2 = _in_wrapper(key_mgr)
        with p1, p2:
            resp = _post_event(stripe_client, event)
        assert resp.status_code >= 500
        assert key_mgr._data_path.read_text() == "{not json"
        assert not _registry_path(key_mgr).exists()


class TestSessionIdLogging:

    def test_delivery_logs_only_session_id_prefix(self, stripe_client, key_mgr, caplog):
        p1, p2 = _in_wrapper(key_mgr)
        with caplog.at_level(logging.DEBUG):
            _deliver(stripe_client, key_mgr, _fake_stripe(_stripe_session()))
            _deliver(stripe_client, key_mgr, _fake_stripe(http_error=404))
            _deliver(stripe_client, key_mgr, _fake_stripe(_stripe_session(status="open")))
            with p1, p2:
                _post_event(stripe_client, _completed(_stripe_session()))
                _post_event(stripe_client, _completed(_stripe_session(payment_status="unpaid")))
        # the HTTP test client logs the request URL itself: look at the app's records only
        app_log = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("api_wrapper"))
        assert _SID[:16] + "…" in app_log
        assert _SID not in app_log
