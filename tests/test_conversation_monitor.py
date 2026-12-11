import json
import io
import os
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

_TEST_DATA = tempfile.TemporaryDirectory(prefix="scamshield-monitor-test-")
os.environ.setdefault("DATA_DIR", _TEST_DATA.name)
os.environ.setdefault("DB_PATH", str(Path(_TEST_DATA.name) / "monitor-test.db"))
os.environ.setdefault("SECRET_KEY", "conversation-monitor-test-secret")
os.environ.setdefault("ADMIN_KEY", "")
os.environ.setdefault("NEWS_ENABLED", "false")
os.environ.setdefault("AI_PROVIDER", "gemini")
os.environ.setdefault("ALLOW_REGISTRATION", "true")

import server


class GeminiRetryTests(unittest.TestCase):
    def test_retries_primary_then_uses_flash_lite_fallback(self):
        failure1 = server.urllib.error.HTTPError(
            "https://example.invalid", 503, "Unavailable", {}, io.BytesIO(b'{"error":"busy"}')
        )
        failure2 = server.urllib.error.HTTPError(
            "https://example.invalid", 503, "Unavailable", {}, io.BytesIO(b'{"error":"busy"}')
        )
        success = io.BytesIO(json.dumps({
            "candidates": [{"content": {"parts": [{"text": "ok from fallback"}]}}]
        }).encode("utf-8"))
        with patch.multiple(
            server,
            GEMINI_API_KEY="test-key",
            GEMINI_MODEL="gemini-primary-test",
            GEMINI_FALLBACK_MODEL="gemini-fallback-test",
        ), patch.object(server.urllib.request, "urlopen", side_effect=[failure1, failure2, success]) as call, patch.object(server.time, "sleep"):
            result = server.gemini("system", "prompt")
        self.assertEqual(result, "ok from fallback")
        self.assertEqual(call.call_count, 3)
        urls = [item.args[0].full_url for item in call.call_args_list]
        self.assertIn("/gemini-primary-test:generateContent", urls[0])
        self.assertIn("/gemini-primary-test:generateContent", urls[1])
        self.assertIn("/gemini-fallback-test:generateContent", urls[2])
        self.assertIsNone(server.gemini_failure_reason())
        self.assertEqual(server._GEMINI_LOCAL.model_used, "gemini-fallback-test")

    def test_does_not_retry_invalid_api_key(self):
        failure = server.urllib.error.HTTPError(
            "https://example.invalid", 401, "Unauthorized", {}, io.BytesIO(b'{"error":"bad key"}')
        )
        with patch.multiple(
            server,
            GEMINI_API_KEY="test-key",
            GEMINI_MODEL="gemini-primary-test",
            GEMINI_FALLBACK_MODEL="gemini-fallback-test",
        ), patch.object(server.urllib.request, "urlopen", side_effect=failure) as call, patch.object(server.time, "sleep"):
            result = server.gemini("system", "prompt")
        self.assertIsNone(result)
        self.assertEqual(call.call_count, 1)
        self.assertEqual(server.gemini_failure_code(), 401)
        self.assertIn("API Key", server.gemini_failure_reason())


class OpenRouterFreeTests(unittest.TestCase):
    def test_openrouter_free_sends_openai_compatible_text_request(self):
        response = io.BytesIO(json.dumps({
            "id": "req-test",
            "model": "nvidia/example-free-model",
            "choices": [{"message": {"content": "Phân tích mẫu"}}],
        }).encode("utf-8"))
        with patch.multiple(
            server,
            AI_PROVIDER="openrouter",
            OPENROUTER_API_KEY="or-test-key",
        ), patch.object(server.urllib.request, "urlopen", return_value=response) as call:
            result = server.ai_generate("SYSTEM", "Nội dung cần kiểm tra", max_tokens=400)
        self.assertEqual(result, "Phân tích mẫu")
        self.assertEqual(call.call_count, 1)
        req = call.call_args.args[0]
        self.assertEqual(req.full_url, "https://openrouter.ai/api/v1/chat/completions")
        self.assertEqual(req.get_header("Authorization"), "Bearer or-test-key")
        payload = json.loads(req.data.decode("utf-8"))
        self.assertEqual(payload["model"], "openrouter/free")
        self.assertEqual(payload["messages"][0]["role"], "system")
        self.assertEqual(server.ai_provider_used(), "openrouter")
        self.assertEqual(server.ai_model_used(), "nvidia/example-free-model")

    def test_openrouter_free_converts_base64_image_to_data_url(self):
        response = io.BytesIO(json.dumps({
            "model": "nvidia/example-vision-free",
            "choices": [{"message": {"content": "Ảnh có một hóa đơn"}}],
        }).encode("utf-8"))
        with patch.multiple(
            server,
            AI_PROVIDER="openrouter",
            OPENROUTER_API_KEY="or-test-key",
        ), patch.object(server.urllib.request, "urlopen", return_value=response) as call:
            result = server.ai_generate("SYSTEM", [
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "aGVsbG8="}},
                {"type": "text", "text": "Đánh giá ảnh"},
            ])
        self.assertEqual(result, "Ảnh có một hóa đơn")
        payload = json.loads(call.call_args.args[0].data.decode("utf-8"))
        self.assertEqual(payload["model"], "openrouter/free")
        content = payload["messages"][1]["content"]
        self.assertTrue(any(
            part.get("type") == "image_url"
            and part["image_url"]["url"].startswith("data:image/png;base64,")
            for part in content
        ))

    def test_openrouter_429_is_reported_without_retries(self):
        failure = server.urllib.error.HTTPError(
            "https://openrouter.ai/api/v1/chat/completions",
            429, "Rate limited", {},
            io.BytesIO(b'{"error":{"message":"free daily limit reached","code":429}}')
        )
        with patch.multiple(
            server,
            AI_PROVIDER="openrouter",
            OPENROUTER_API_KEY="or-test-key",
        ), patch.object(server.urllib.request, "urlopen", side_effect=failure) as call:
            result = server.ai_generate("SYSTEM", "test")
        self.assertIsNone(result)
        self.assertEqual(call.call_count, 1)
        self.assertEqual(server.gemini_failure_code(), 429)
        self.assertIn("lượt/ngày", server.gemini_failure_reason())

    def test_missing_openrouter_key_never_falls_back_to_legacy_gemini(self):
        with patch.multiple(
            server,
            AI_PROVIDER="openrouter",
            AI_FALLBACK_PROVIDER="auto",
            OPENROUTER_API_KEY="",
            GEMINI_API_KEY="legacy-gemini-key",
        ), patch.object(server.urllib.request, "urlopen") as call:
            result = server.ai_generate("SYSTEM", "test")
        self.assertIsNone(result)
        call.assert_not_called()
        self.assertEqual(server.configured_ai_provider(), "rules")
        self.assertIn("OPENROUTER_API_KEY", server.gemini_failure_reason())


class ConversationMonitorNormalizationTests(unittest.TestCase):
    def test_normalizes_valid_gemini_json(self):
        raw = json.dumps({
            "risk_score": 86.6,
            "summary": "Có dấu hiệu thúc ép chuyển tiền",
            "evidence": ["Yêu cầu nạp tiền", "Hứa hoa hồng cao"],
            "recommended_action": "Dừng giao dịch và xác minh",
            "confidence": "HIGH",
            "intent": "ACTIVE_REQUEST",
            "temporal_context": "PRESENT",
            "actor": "OTHER",
            "target": "USER",
            "requested_action": "Nạp tiền để kích hoạt",
        }, ensure_ascii=False)
        result = server.normalize_conversation_analysis(raw)
        self.assertIsNotNone(result)
        self.assertEqual(result["risk_score"], 87)
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertEqual(len(result["evidence"]), 2)
        self.assertEqual(result["intent"], "ACTIVE_REQUEST")
        self.assertEqual(result["temporal_context"], "PRESENT")
        self.assertEqual(result["actor"], "OTHER")
        self.assertEqual(result["target"], "USER")
        self.assertEqual(result["requested_action"], "Nạp tiền để kích hoạt")

    def test_clamps_score_and_bounds_evidence(self):
        raw = json.dumps({
            "risk_score": 180,
            "summary": "x" * 900,
            "evidence": ["a", "b", "c", "d", "e", "f"],
            "confidence": "unknown",
        })
        result = server.normalize_conversation_analysis(raw)
        self.assertIsNotNone(result)
        self.assertEqual(result["risk_score"], 100)
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertEqual(len(result["evidence"]), 5)
        self.assertEqual(result["confidence"], "LOW")
        self.assertLessEqual(len(result["summary"]), 600)

    def test_normalizes_and_bounds_conversation_memory(self):
        result = server.normalize_conversation_analysis(json.dumps({
            "risk_score": 44,
            "conversation_memory": {
                "summary": "x" * 1600,
                "key_facts": [f"fact {index}" for index in range(12)],
                "behavior_patterns": ["pattern"],
                "open_questions": ["question"],
            },
        }))
        self.assertEqual(len(result["conversation_memory"]["summary"]), 1200)
        self.assertEqual(len(result["conversation_memory"]["key_facts"]), 8)
        self.assertEqual(result["conversation_memory"]["behavior_patterns"], ["pattern"])

    def test_rejects_invalid_or_missing_risk_score(self):
        self.assertIsNone(server.normalize_conversation_analysis("not json"))
        self.assertIsNone(server.normalize_conversation_analysis('{"risk_score":"high"}'))

    def test_maps_scores_to_risk_levels(self):
        low = server.normalize_conversation_analysis('{"risk_score": 20}')
        medium = server.normalize_conversation_analysis('{"risk_score": 50}')
        high = server.normalize_conversation_analysis('{"risk_score": 90}')
        self.assertEqual(low["risk_level"], "LOW")
        self.assertEqual(medium["risk_level"], "MEDIUM")
        self.assertEqual(high["risk_level"], "HIGH")
        self.assertEqual(low["intent"], "UNCERTAIN")
        self.assertEqual(low["temporal_context"], "UNKNOWN")
        self.assertEqual(low["actor"], "UNKNOWN")
        self.assertEqual(low["target"], "UNKNOWN")


class ConversationMonitorApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server.app.config.update(TESTING=True)
        cls.client = server.app.test_client()

    def setUp(self):
        server._hits.clear()

    def register(self, enable_monitor=True):
        email = f"monitor-{uuid.uuid4().hex[:8]}@example.test"
        response = self.client.post(
            "/api/register",
            json={"email": email, "password": "test-password-123", "username": "Monitor"},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        headers = {"Authorization": "Bearer " + response.get_json()["token"]}
        if enable_monitor:
            consent = self.client.post(
                "/api/monitor/consent", json={"enabled": True}, headers=headers
            )
            self.assertEqual(consent.status_code, 200, consent.get_json())
            self.assertTrue(consent.get_json()["enabled"])
        return headers

    def test_requires_authentication(self):
        response = self.client.post(
            "/api/monitor/conversation",
            json={"messages": [{"sender": "A", "text": "Xin chào", "timestamp": 1000}]},
        )
        self.assertIn(response.status_code, (401, 403))

    def test_consent_endpoint_requires_authentication(self):
        response = self.client.post("/api/monitor/consent", json={"enabled": True})
        self.assertEqual(response.status_code, 401)

    def test_monitoring_requires_opt_in_and_revocation_blocks_analysis(self):
        headers = self.register(enable_monitor=False)
        payload = {"messages": [{"sender": "A", "text": "Xin chào", "timestamp": 1000}]}
        with patch.object(server, "ai_generate") as ai_call:
            blocked = self.client.post("/api/monitor/conversation", json=payload, headers=headers)
        self.assertEqual(blocked.status_code, 403)
        ai_call.assert_not_called()

        enabled = self.client.post(
            "/api/monitor/consent", json={"enabled": True}, headers=headers
        )
        self.assertEqual(enabled.status_code, 200)
        self.assertTrue(enabled.get_json()["enabled"])
        disabled = self.client.post(
            "/api/monitor/consent", json={"enabled": False}, headers=headers
        )
        self.assertEqual(disabled.status_code, 200)
        self.assertFalse(disabled.get_json()["enabled"])
        with patch.object(server, "ai_generate") as ai_call:
            blocked_again = self.client.post(
                "/api/monitor/conversation", json=payload, headers=headers
            )
        self.assertEqual(blocked_again.status_code, 403)
        ai_call.assert_not_called()

    def test_consent_endpoint_rejects_non_boolean_enabled(self):
        headers = self.register(enable_monitor=False)
        response = self.client.post(
            "/api/monitor/consent", json={"enabled": "true"}, headers=headers
        )
        self.assertEqual(response.status_code, 400)

    def test_endpoint_calls_gemini_and_returns_bounded_result(self):
        headers = self.register()
        raw = json.dumps({
            "risk_score": 82,
            "summary": "Cuộc trò chuyện chuyển sang yêu cầu nạp tiền.",
            "evidence": ["Yêu cầu nạp tiền trước", "Hứa hoa hồng cao"],
            "recommended_action": "Dừng giao dịch và xác minh độc lập.",
            "confidence": "HIGH",
            "intent": "ACTIVE_REQUEST",
            "temporal_context": "PRESENT",
            "actor": "OTHER",
            "target": "USER",
            "requested_action": "Nạp tiền để kích hoạt",
        }, ensure_ascii=False)
        with patch.object(server, "AI_PROVIDER", "gemini"), \
             patch.object(server, "GEMINI_API_KEY", "test-gemini-key"), \
             patch.object(server, "gemini", return_value=raw) as gemini_call:
            response = self.client.post(
                "/api/monitor/conversation",
                json={"messages": [
                    {"sender": "Bạn", "text": "Mình đang tìm hiểu việc online", "sender_role": "SELF", "sender_confidence": 0.91, "source": "screen", "timestamp": None, "observed_at": 1000},
                    {"sender": "Người trò chuyện", "text": "Nạp tiền để kích hoạt", "sender_role": "OTHER", "sender_confidence": 0.88, "source": "social", "timestamp": None, "observed_at": 2000},
                ]},
                headers=headers,
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        payload = response.get_json()
        self.assertEqual(payload["risk_level"], "HIGH")
        self.assertEqual(payload["risk_score"], 82)
        self.assertEqual(payload["message_count"], 2)
        self.assertEqual(payload["last_message_timestamp"], 2000)
        self.assertEqual(payload["intent"], "ACTIVE_REQUEST")
        self.assertEqual(payload["actor"], "OTHER")
        self.assertEqual(payload["target"], "USER")
        self.assertTrue(payload["ai"])
        prompt = gemini_call.call_args.args[1]
        self.assertIn('"sender_role": "SELF"', prompt)
        self.assertIn('"sender_role": "OTHER"', prompt)
        self.assertIn('"message_timestamp": null', prompt)
        self.assertIn('"observed_at": 2000', prompt)
        self.assertIn('"source": "accessibility"', prompt)
        self.assertIn('"source": "notification"', prompt)
        gemini_call.assert_called_once()

    def test_endpoint_receives_previous_memory_and_returns_updated_memory(self):
        headers = self.register()
        raw = json.dumps({
            "risk_score": 75,
            "summary": "Cuộc trò chuyện có chuyển biến đáng ngờ.",
            "evidence": ["Sau khi tạo lòng tin, đối phương yêu cầu phí trước."],
            "recommended_action": "Không chuyển tiền; xác minh qua kênh chính thức.",
            "confidence": "HIGH",
            "conversation_memory": {
                "summary": "Ban đầu tạo lòng tin, sau đó yêu cầu khoản phí.",
                "key_facts": ["Đối phương tự nhận hỗ trợ hồ sơ."],
                "behavior_patterns": ["Chuyển từ thân thiện sang thúc ép."],
                "open_questions": ["Chưa xác minh được danh tính."],
            },
        }, ensure_ascii=False)
        previous = {
            "summary": "Đối phương ban đầu trò chuyện thân thiện.",
            "key_facts": ["Chưa yêu cầu tiền ở giai đoạn đầu."],
            "behavior_patterns": ["Tạo lòng tin."],
            "open_questions": [],
        }
        with patch.object(server, "AI_PROVIDER", "gemini"), \
             patch.object(server, "GEMINI_API_KEY", "test-gemini-key"), \
             patch.object(server, "gemini", return_value=raw) as gemini_call:
            response = self.client.post(
                "/api/monitor/conversation",
                json={
                    "memory": previous,
                    "messages": [
                        {"sender": "Người lạ", "text": "Mình sẽ hỗ trợ bạn.", "timestamp": 1000},
                        {"sender": "Người lạ", "text": "Bạn cần đóng phí xác minh.", "timestamp": 2000},
                    ],
                },
                headers=headers,
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        prompt = gemini_call.call_args.args[1]
        self.assertIn("Đối phương ban đầu trò chuyện thân thiện", prompt)
        self.assertEqual(
            response.get_json()["conversation_memory"]["behavior_patterns"],
            ["Chuyển từ thân thiện sang thúc ép."],
        )
        # Older app payloads remain accepted, but the server does not guess who spoke.
        prompt = gemini_call.call_args.args[1]
        self.assertIn('"sender_role": "UNKNOWN"', prompt)
        self.assertIn('"sender_confidence": 0.0', prompt)
        self.assertIn('"source": "legacy"', prompt)

    def test_endpoint_rejects_more_than_twelve_messages(self):
        headers = self.register()
        with patch.object(server, "AI_PROVIDER", "gemini"), \
             patch.object(server, "GEMINI_API_KEY", "test-gemini-key"):
            response = self.client.post(
                "/api/monitor/conversation",
                json={"messages": [
                    {"sender": "A", "text": "Xin chào", "timestamp": i}
                    for i in range(13)
                ]},
                headers=headers,
            )
        self.assertEqual(response.status_code, 400)

    def test_android_chatbot_text_analysis_updates_admin_chat_metrics(self):
        headers = self.register()
        raw = json.dumps({
            "risk": 72,
            "reasons": ["Yêu cầu chuyển khoản"],
            "advice": "Không chuyển tiền; hãy xác minh qua kênh chính thức.",
        }, ensure_ascii=False)
        with patch.object(server, "text_ai", return_value=raw), \
             patch.object(server, "record_ai_status") as record:
            response = self.client.post(
                "/api/analyze/text",
                json={"text": "Tin nhắn yêu cầu chuyển khoản để xác minh tài khoản."},
                headers=headers,
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        record.assert_called_once()
        self.assertEqual(record.call_args.args[0], "chat")
        self.assertEqual(record.call_args.args[1], "success")

    def test_android_chatbot_gemini_503_fallback_updates_failure_metric(self):
        headers = self.register()
        with patch.object(server, "text_ai", return_value=None), \
             patch.object(server, "record_ai_status") as record:
            response = self.client.post(
                "/api/analyze/text",
                json={"text": "Tin nhắn yêu cầu chuyển khoản để xác minh tài khoản."},
                headers=headers,
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        record.assert_called_once()
        self.assertEqual(record.call_args.args[0], "chat")
        self.assertEqual(record.call_args.args[1], "failure")

    def test_endpoint_rejects_oversized_transcript(self):
        headers = self.register()
        with patch.object(server, "AI_PROVIDER", "gemini"), \
             patch.object(server, "GEMINI_API_KEY", "test-gemini-key"):
            response = self.client.post(
                "/api/monitor/conversation",
                json={"messages": [
                    {"sender": "A", "text": "x" * 800, "timestamp": i}
                    for i in range(8)
                ]},
                headers=headers,
            )
        self.assertEqual(response.status_code, 400)


class PhoBERTHealthTests(unittest.TestCase):
    def test_health_distinguishes_configured_service_from_loaded_model(self):
        server.app.config.update(TESTING=True)
        client = server.app.test_client()
        payload = {"ok": True, "model": "NEW_1307_V5_FP32", "loaded": True}
        import io
        with patch.multiple(
            server,
            PHOBERT_URL="https://phobert-test.example",
            PHOBERT_API_KEY="x" * 40,
            PHOBERT_TIMEOUT_SEC=5,
        ), patch.object(
            server.urllib.request,
            "urlopen",
            return_value=io.BytesIO(json.dumps(payload).encode("utf-8")),
        ):
            response = client.get("/health")
        self.assertEqual(response.status_code, 200)
        status = response.get_json()["phobert_ai"]
        self.assertTrue(status["configured"])
        self.assertTrue(status["available"])
        self.assertTrue(status["loaded"])
        self.assertEqual(status["mode"], "remote_auxiliary")

    def test_health_reports_unavailable_when_service_is_not_reachable(self):
        server.app.config.update(TESTING=True)
        client = server.app.test_client()
        with patch.multiple(
            server,
            PHOBERT_URL="https://phobert-test.example",
            PHOBERT_API_KEY="x" * 40,
            PHOBERT_TIMEOUT_SEC=5,
        ), patch.object(
            server.urllib.request, "urlopen", side_effect=server.urllib.error.URLError("offline")
        ):
            response = client.get("/health")
        status = response.get_json()["phobert_ai"]
        self.assertTrue(status["configured"])
        self.assertFalse(status["available"])
        self.assertEqual(status["mode"], "unavailable")

    def test_health_marks_phobert_disabled_without_configuration(self):
        server.app.config.update(TESTING=True)
        client = server.app.test_client()
        with patch.multiple(server, PHOBERT_URL="", PHOBERT_API_KEY=""):
            response = client.get("/health")
        status = response.get_json()["phobert_ai"]
        self.assertFalse(status["configured"])
        self.assertFalse(status["available"])
        self.assertEqual(status["mode"], "disabled")


class AiActivityHistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server.app.config.update(TESTING=True)
        cls.client = server.app.test_client()

    def setUp(self):
        with server.sqlite3.connect(server.DB_PATH) as conn:
            conn.execute("DELETE FROM ai_activity")

    def test_preview_redacts_credentials_phone_email_and_url_parameters(self):
        preview = server.sanitize_ai_preview(
            "OTP: 123456, mật khẩu: MySecret, gọi 0912345678, mail a@b.com "
            "và https://example.vn/check?token=private"
        )
        for secret in ("123456", "MySecret", "0912345678", "a@b.com", "token=private"):
            self.assertNotIn(secret, preview)
        self.assertIn("[đã ẩn]", preview)
        self.assertIn("https://example.vn/check", preview)

    def test_activity_endpoint_shows_sanitized_request_and_failure_reason(self):
        server.record_ai_status(
            "chat", "failure", server.time.perf_counter() - 0.02,
            "Kiểm tra tin nhắn OTP: 123456 từ 0912345678",
            "Gemini tạm thời quá tải (HTTP 503 / UNAVAILABLE). Thử lại sau.", 503,
        )
        with patch.object(server, "ADMIN_KEY", "test-admin-key"):
            response = self.client.get(
                "/admin/ai-activity?feature=chat",
                headers={"X-Admin-Key": "test-admin-key"},
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        payload = response.get_json()
        self.assertEqual(payload["total"], 1)
        item = payload["items"][0]
        self.assertEqual(item["feature_label"], "Chatbot thông thường")
        self.assertEqual(item["status_label"], "Thất bại")
        self.assertEqual(item["provider_code"], 503)
        self.assertIn("503", item["failure_reason"])
        self.assertNotIn("123456", item["request_preview"])
        self.assertNotIn("0912345678", item["request_preview"])

    def test_monitor_without_gemini_key_is_recorded_with_reason(self):
        email = f"activity-{uuid.uuid4().hex[:8]}@example.test"
        registered = self.client.post(
            "/api/register",
            json={"email": email, "password": "test-password-123", "username": "Activity"},
        )
        self.assertEqual(registered.status_code, 200, registered.get_json())
        headers = {"Authorization": "Bearer " + registered.get_json()["token"]}
        consent = self.client.post(
            "/api/monitor/consent", json={"enabled": True}, headers=headers
        )
        self.assertEqual(consent.status_code, 200, consent.get_json())
        with patch.object(server, "AI_PROVIDER", "gemini"), \
             patch.object(server, "GEMINI_API_KEY", ""):
            response = self.client.post(
                "/api/monitor/conversation",
                json={"messages": [{"sender": "Người gửi", "text": "Nội dung thử", "timestamp": 1000}]},
                headers=headers,
            )
        self.assertEqual(response.status_code, 503)
        with server.sqlite3.connect(server.DB_PATH) as conn:
            row = conn.execute(
                "SELECT status, request_preview, failure_reason FROM ai_activity "
                "WHERE feature='monitor' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        self.assertEqual(row[0], "failure")
        self.assertIn("chưa cấu hình nhà cung cấp AI", row[1])
        self.assertIn("GEMINI_API_KEY", row[2])


    def test_activity_history_persists_provider_and_resolved_model(self):
        server._GEMINI_LOCAL.provider_used = "openrouter"
        server._GEMINI_LOCAL.model_used = "nvidia/example-free-model"
        server.record_ai_status(
            "chat", "success", server.time.perf_counter() - 0.01,
            "Kiểm tra nội dung mẫu",
        )
        with server.sqlite3.connect(server.DB_PATH) as conn:
            row = conn.execute(
                "SELECT provider, model FROM ai_activity ORDER BY id DESC LIMIT 1"
            ).fetchone()
        self.assertEqual(row[0], "openrouter")
        self.assertEqual(row[1], "nvidia/example-free-model")


    def test_activity_endpoint_requires_admin_key(self):
        response = self.client.get("/admin/ai-activity")
        self.assertIn(response.status_code, (403, 404))

    def test_clear_activity_endpoint_deletes_rows(self):
        server.record_ai_status("monitor", "failure", request_preview="Phân tích hội thoại (2 tin nhắn).",
                                failure_reason="Gemini HTTP 503", provider_code=503)
        with patch.object(server, "ADMIN_KEY", "test-admin-key"):
            response = self.client.delete(
                "/admin/ai-activity",
                headers={"X-Admin-Key": "test-admin-key"},
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["deleted"], 1)


class AdminAiStatusTests(unittest.TestCase):
    def test_ai_status_includes_server_clock_and_monitor_usage(self):
        server.app.config.update(TESTING=True)
        client = server.app.test_client()
        server._GEMINI_LOCAL.provider_used = "gemini"
        server._GEMINI_LOCAL.model_used = "gemini-test"
        server.record_ai_status("monitor", "success", server.time.perf_counter() - 0.01)
        with patch.multiple(server, ADMIN_KEY="test-admin-key", AI_PROVIDER="gemini",
                            GEMINI_API_KEY="not-a-real-key", GEMINI_MODEL="gemini-test"):
            response = client.get("/admin/ai-status", headers={"X-Admin-Key": "test-admin-key"})
        self.assertEqual(response.status_code, 200, response.get_json())
        data = response.get_json()
        self.assertTrue(data["server"]["ok"])
        self.assertGreater(data["server"]["started_at"], 0)
        self.assertTrue(data["gemini"]["configured"])
        self.assertEqual(data["gemini"]["provider"], "gemini")
        self.assertGreaterEqual(data["monitor_chat"]["success"], 1)
        self.assertIsNotNone(data["monitor_chat"]["last_at"])
        self.assertEqual(data["gemini"]["last_call_from"], "Theo dõi chat")
        self.assertNotIn("api_key", data["gemini"])


if __name__ == "__main__":
    unittest.main()