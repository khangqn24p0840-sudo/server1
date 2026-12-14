import json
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
os.environ.setdefault("ALLOW_REGISTRATION", "true")

import server


def monitor_result(**overrides):
    result = {
        "risk_score": 82,
        "summary": "Cuộc trò chuyện chuyển sang yêu cầu nạp tiền.",
        "evidence": ["Tin nhắn 2 yêu cầu nạp tiền trước."],
        "recommended_action": "Dừng giao dịch và xác minh độc lập.",
        "confidence": "HIGH",
        "intent": "ACTIVE_REQUEST",
        "temporal_context": "PRESENT",
        "actor": "OTHER",
        "target": "USER",
        "requested_action": "Nạp tiền để kích hoạt",
        "conversation_memory": {
            "summary": "Đối phương bắt đầu yêu cầu phí.",
            "key_facts": ["Yêu cầu phí trước."],
            "behavior_patterns": ["Tạo áp lực."],
            "open_questions": [],
        },
    }
    result.update(overrides)
    return json.dumps(result, ensure_ascii=False)


class ConversationMonitorNormalizationTests(unittest.TestCase):
    def test_normalizes_valid_conversation_json(self):
        normalized = server.normalize_conversation_analysis(monitor_result())
        self.assertIsNotNone(normalized)
        self.assertEqual(normalized["risk_level"], "HIGH")
        self.assertEqual(normalized["risk_score"], 82)
        self.assertEqual(normalized["intent"], "ACTIVE_REQUEST")
        self.assertEqual(normalized["actor"], "OTHER")
        self.assertEqual(normalized["target"], "USER")
        self.assertEqual(normalized["conversation_memory"]["summary"], "Đối phương bắt đầu yêu cầu phí.")

    def test_rejects_missing_or_invalid_risk_score(self):
        self.assertIsNone(server.normalize_conversation_analysis('{"risk_score":"high"}'))
        self.assertIsNone(server.normalize_conversation_analysis("not-json"))

    def test_clamps_risk_score_and_bounds_evidence(self):
        normalized = server.normalize_conversation_analysis(json.dumps({
            "risk_score": 140,
            "evidence": [f"bằng chứng {i}" for i in range(12)],
            "confidence": "UNKNOWN",
        }, ensure_ascii=False))
        self.assertEqual(normalized["risk_score"], 100)
        self.assertLessEqual(len(normalized["evidence"]), 5)
        self.assertEqual(normalized["confidence"], "LOW")

    def test_maps_scores_to_risk_levels(self):
        self.assertEqual(server.normalize_conversation_analysis('{"risk_score":20}')["risk_level"], "LOW")
        self.assertEqual(server.normalize_conversation_analysis('{"risk_score":50}')["risk_level"], "MEDIUM")
        self.assertEqual(server.normalize_conversation_analysis('{"risk_score":90}')["risk_level"], "HIGH")


class ConversationMonitorApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server.app.config.update(TESTING=True)
        cls.client = server.app.test_client()

    def setUp(self):
        server._hits.clear()
        server.set_gemini_failure(None, None)
        server._GEMINI_LOCAL.provider_used = "openai"
        server._GEMINI_LOCAL.model_used = "gpt-4.1-mini"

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
        return headers

    def test_monitor_requires_authentication(self):
        response = self.client.post(
            "/api/monitor/conversation",
            json={"messages": [{"sender": "A", "text": "Xin chào"}]},
        )
        self.assertEqual(response.status_code, 401)

    def test_monitor_requires_opt_in_and_revocation_blocks_analysis(self):
        headers = self.register(enable_monitor=False)
        body = {"messages": [{"sender": "A", "text": "Xin chào"}]}
        with patch.object(server, "ai_generate") as ai_call:
            blocked = self.client.post("/api/monitor/conversation", json=body, headers=headers)
        self.assertEqual(blocked.status_code, 403)
        ai_call.assert_not_called()

        enabled = self.client.post("/api/monitor/consent", json={"enabled": True}, headers=headers)
        self.assertEqual(enabled.status_code, 200)
        disabled = self.client.post("/api/monitor/consent", json={"enabled": False}, headers=headers)
        self.assertEqual(disabled.status_code, 200)
        with patch.object(server, "ai_generate") as ai_call:
            blocked_again = self.client.post("/api/monitor/conversation", json=body, headers=headers)
        self.assertEqual(blocked_again.status_code, 403)
        ai_call.assert_not_called()

    def test_consent_requires_boolean(self):
        headers = self.register(enable_monitor=False)
        response = self.client.post(
            "/api/monitor/consent", json={"enabled": "true"}, headers=headers
        )
        self.assertEqual(response.status_code, 400)

    def test_manual_consent_allows_one_request_without_enabling_auto_monitor(self):
        headers = self.register(enable_monitor=False)
        body = {
            "manual_consent": True,
            "messages": [{"sender": "Người gửi", "text": "Nội dung cần kiểm tra", "timestamp": 1000}],
        }
        with patch.multiple(server, OPENAI_API_KEY="openai-test-key"), \
             patch.object(server, "ai_generate", return_value=monitor_result()) as ai_call:
            manual = self.client.post("/api/monitor/conversation", json=body, headers=headers)
        self.assertEqual(manual.status_code, 200, manual.get_json())
        ai_call.assert_called_once()

        # One-time consent must not silently enable subsequent background requests.
        with patch.object(server, "ai_generate") as ai_call:
            automatic = self.client.post(
                "/api/monitor/conversation",
                json={"messages": body["messages"]},
                headers=headers,
            )
        self.assertEqual(automatic.status_code, 403)
        ai_call.assert_not_called()

        # The manual chat consent flag must never bypass the separate call-consent gate.
        with patch.object(server, "ai_generate") as ai_call:
            call = self.client.post(
                "/api/monitor/call-conversation",
                json={
                    "manual_consent": True,
                    "messages": [{"sender": "Lời thoại", "text": "Xin chào", "source": "call"}],
                },
                headers=headers,
            )
        self.assertEqual(call.status_code, 403)
        ai_call.assert_not_called()

    def test_call_monitor_requires_authentication(self):
        response = self.client.post(
            "/api/monitor/call-conversation",
            json={"messages": [{"sender": "Lời thoại", "text": "Xin chào", "source": "call"}]},
        )
        self.assertEqual(response.status_code, 401)

    def test_call_consent_is_separate_from_chat_consent_and_can_be_revoked(self):
        headers = self.register(enable_monitor=True)
        body = {"messages": [{"sender": "Lời thoại", "text": "Xin chào", "source": "call"}]}
        with patch.object(server, "ai_generate") as ai_call:
            denied = self.client.post("/api/monitor/call-conversation", json=body, headers=headers)
        self.assertEqual(denied.status_code, 403)
        ai_call.assert_not_called()

        enabled = self.client.post(
            "/api/monitor/call-consent", json={"enabled": True}, headers=headers
        )
        self.assertEqual(enabled.status_code, 200, enabled.get_json())

        # Turning off chat monitoring must not revoke the independent call consent.
        disabled_chat = self.client.post(
            "/api/monitor/consent", json={"enabled": False}, headers=headers
        )
        self.assertEqual(disabled_chat.status_code, 200)

        with patch.multiple(server, OPENAI_API_KEY="openai-test-key"), \
             patch.object(server, "ai_generate", return_value=monitor_result()):
            allowed = self.client.post(
                "/api/monitor/call-conversation", json=body, headers=headers
            )
        self.assertEqual(allowed.status_code, 200, allowed.get_json())

        revoked = self.client.post(
            "/api/monitor/call-consent", json={"enabled": False}, headers=headers
        )
        self.assertEqual(revoked.status_code, 200)
        with patch.object(server, "ai_generate") as ai_call:
            blocked = self.client.post("/api/monitor/call-conversation", json=body, headers=headers)
        self.assertEqual(blocked.status_code, 403)
        ai_call.assert_not_called()

    def test_call_transcript_uses_call_prompt_skips_phobert_and_hides_speaker_identity(self):
        headers = self.register(enable_monitor=False)
        consent = self.client.post(
            "/api/monitor/call-consent", json={"enabled": True}, headers=headers
        )
        self.assertEqual(consent.status_code, 200)
        secret_text = "Đọc mã xác thực 123456 rồi chuyển tiền ngay CALL_TRANSCRIPT_PRIVATE"
        payload = {
            "messages": [{
                "sender": "Lời thoại thu qua micro",
                "sender_role": "UNKNOWN",
                "sender_confidence": 0.0,
                "source": "call",
                "text": secret_text,
                "timestamp": None,
                "observed_at": 123456,
            }]
        }
        with patch.multiple(
            server, OPENAI_API_KEY="openai-test-key", PHOBERT_URL="https://phobert.invalid"
        ), patch.object(server, "call_phobert_assist") as phobert_call, \
             patch.object(server, "ai_generate", return_value=monitor_result()) as ai_call:
            response = self.client.post(
                "/api/monitor/call-conversation", json=payload, headers=headers
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        result = response.get_json()
        self.assertEqual(result["actor"], "UNKNOWN")
        self.assertEqual(result["target"], "UNKNOWN")
        self.assertEqual(result["confidence"], "MEDIUM")
        self.assertEqual(result["phobert_status"], "not_applicable")
        phobert_call.assert_not_called()
        prompt = ai_call.call_args.args[1]
        self.assertIn("transcript cuộc gọi", prompt)
        self.assertIn('"source": "call"', prompt)
        self.assertIn('"sender_role": "UNKNOWN"', prompt)

        with server.sqlite3.connect(server.DB_PATH) as conn:
            rows = conn.execute(
                "SELECT request_preview, failure_reason FROM ai_activity WHERE feature='monitor'"
            ).fetchall()
        self.assertTrue(rows)
        self.assertNotIn(secret_text, repr(rows))

    def test_monitor_sends_context_to_the_configured_ai_and_returns_bounded_result(self):
        headers = self.register()
        raw = monitor_result()
        messages = [
            {"sender": "Bạn", "text": "Mình đang tìm hiểu việc online",
             "sender_role": "SELF", "sender_confidence": 0.91, "source": "screen",
             "timestamp": None, "observed_at": 1000},
            {"sender": "Người trò chuyện", "text": "Nạp tiền để kích hoạt",
             "sender_role": "OTHER", "sender_confidence": 0.88, "source": "social",
             "timestamp": None, "observed_at": 2000},
        ]
        with patch.multiple(server, OPENAI_API_KEY="openai-test-key"), \
             patch.object(server, "ai_generate", return_value=raw) as ai_call:
            response = self.client.post(
                "/api/monitor/conversation", json={"messages": messages}, headers=headers
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        result = response.get_json()
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertEqual(result["risk_score"], 82)
        self.assertEqual(result["message_count"], 2)
        self.assertEqual(result["last_message_timestamp"], 2000)
        self.assertEqual(result["intent"], "ACTIVE_REQUEST")
        self.assertEqual(result["actor"], "OTHER")
        self.assertEqual(result["target"], "USER")
        self.assertTrue(result["ai"])
        self.assertEqual(result["ai_provider"], "openai")
        prompt = ai_call.call_args.args[1]
        self.assertIn('"sender_role": "SELF"', prompt)
        self.assertIn('"sender_role": "OTHER"', prompt)
        self.assertIn('"message_timestamp": null', prompt)
        self.assertIn('"observed_at": 2000', prompt)
        self.assertIn('"source": "accessibility"', prompt)
        self.assertIn('"source": "notification"', prompt)
        self.assertNotIn("<phobert_auxiliary_signals>", prompt)

    def test_monitor_receives_previous_memory(self):
        headers = self.register()
        previous = {
            "summary": "Đối phương ban đầu trò chuyện thân thiện.",
            "key_facts": ["Chưa yêu cầu tiền ở giai đoạn đầu."],
            "behavior_patterns": ["Tạo lòng tin."],
            "open_questions": [],
        }
        raw = monitor_result(conversation_memory={
            "summary": "Sau đó xuất hiện yêu cầu phí.",
            "key_facts": ["Đối phương yêu cầu phí xác minh."],
            "behavior_patterns": ["Chuyển từ thân thiện sang thúc ép."],
            "open_questions": [],
        })
        with patch.multiple(server, OPENAI_API_KEY="openai-test-key"), \
             patch.object(server, "ai_generate", return_value=raw) as ai_call:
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
        self.assertIn("Đối phương ban đầu trò chuyện thân thiện", ai_call.call_args.args[1])
        self.assertEqual(
            response.get_json()["conversation_memory"]["behavior_patterns"],
            ["Chuyển từ thân thiện sang thúc ép."],
        )
        self.assertIn('"sender_role": "UNKNOWN"', ai_call.call_args.args[1])
        self.assertIn('"source": "legacy"', ai_call.call_args.args[1])

    def test_monitor_rejects_more_than_twelve_messages(self):
        headers = self.register()
        with patch.multiple(server, OPENAI_API_KEY="openai-test-key"):
            response = self.client.post(
                "/api/monitor/conversation",
                json={"messages": [{"sender": "A", "text": "Xin chào", "timestamp": i} for i in range(13)]},
                headers=headers,
            )
        self.assertEqual(response.status_code, 400)

    def test_monitor_returns_error_when_openai_key_is_missing(self):
        headers = self.register()
        with patch.multiple(server, OPENAI_API_KEY=""):
            response = self.client.post(
                "/api/monitor/conversation",
                json={"messages": [{"sender": "Người gửi", "text": "Nội dung thử", "timestamp": 1000}]},
                headers=headers,
            )
        self.assertEqual(response.status_code, 503)
        self.assertIn("OPENAI_API_KEY", response.get_json()["error"])

    def test_monitor_does_not_store_transcript_text_in_ai_activity(self):
        headers = self.register()
        secret_text = "Nội dung thử KHONG_LUU_TRANSCRIPT_89321"
        with patch.multiple(server, OPENAI_API_KEY="openai-test-key"), \
             patch.object(server, "ai_generate", return_value=monitor_result()):
            response = self.client.post(
                "/api/monitor/conversation",
                json={"messages": [{"sender": "Người gửi", "text": secret_text, "timestamp": 1000}]},
                headers=headers,
            )
        self.assertEqual(response.status_code, 200)
        with server.sqlite3.connect(server.DB_PATH) as conn:
            rows = conn.execute(
                "SELECT request_preview, failure_reason FROM ai_activity WHERE feature='monitor'"
            ).fetchall()
        self.assertTrue(rows)
        self.assertNotIn(secret_text, repr(rows))


class TextAnalysisApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server.app.config.update(TESTING=True)
        cls.client = server.app.test_client()

    def register(self):
        email = f"text-{uuid.uuid4().hex[:8]}@example.test"
        response = self.client.post(
            "/api/register",
            json={"email": email, "password": "test-password-123", "username": "Text"},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        return {"Authorization": "Bearer " + response.get_json()["token"]}

    def test_text_analysis_uses_ai_result_without_keyword_blending(self):
        headers = self.register()
        raw = json.dumps({
            "risk": 14, "reasons": ["Chưa có yêu cầu rủi ro rõ ràng."],
            "advice": "Tiếp tục xác minh nếu có yêu cầu nhạy cảm.",
        }, ensure_ascii=False)
        with patch.object(server, "record_ai_status") as record, \
             patch.object(server, "ai_generate", return_value=raw):
            response = self.client.post(
                "/api/analyze/text",
                json={"text": "Mình gửi link Google Drive để học nhóm."},
                headers=headers,
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["risk"], 14)
        self.assertEqual(response.get_json()["label"], "safe")
        self.assertTrue(response.get_json()["ai"])
        record.assert_called_once()
        self.assertEqual(record.call_args.args[1], "success")

    def test_text_analysis_does_not_use_local_rules_when_both_ai_fail(self):
        headers = self.register()
        with patch.object(server, "record_ai_status") as record, \
             patch.object(server, "ai_generate", return_value=None):
            response = self.client.post(
                "/api/analyze/text",
                json={"text": "Tin nhắn yêu cầu chuyển tiền."},
                headers=headers,
            )
        self.assertEqual(response.status_code, 502)
        record.assert_called_once()
        self.assertEqual(record.call_args.args[1], "failure")


class AdminAiStatusTests(unittest.TestCase):
    def test_health_and_admin_status_report_openai_as_only_provider(self):
        health = server.app.test_client().get("/health").get_json()
        self.assertEqual(health["ai_primary_provider"], "openai")
        self.assertEqual(health["ai_fallback_provider"], None)
        self.assertEqual(health["phobert_ai"]["mode"], "disabled")

        server.app.config.update(TESTING=True)
        client = server.app.test_client()
        server._GEMINI_LOCAL.provider_used = "openai"
        server._GEMINI_LOCAL.model_used = "gpt-4.1-mini"
        server.record_ai_status("monitor", "success", server.time.perf_counter() - 0.01)
        with patch.multiple(
            server, ADMIN_KEY="test-admin-key",
            OPENAI_API_KEY="openai-test-key",
        ):
            response = client.get("/admin/ai-status", headers={"X-Admin-Key": "test-admin-key"})
        self.assertEqual(response.status_code, 200, response.get_json())
        data = response.get_json()
        self.assertTrue(data["server"]["ok"])
        self.assertTrue(data["ai_service"]["configured"])
        self.assertEqual(data["ai_service"]["primary_provider"], "openai")
        self.assertEqual(data["ai_service"]["fallback_provider"], None)
        self.assertTrue(data["openai_ai"]["configured"])


if __name__ == "__main__":
    unittest.main()
