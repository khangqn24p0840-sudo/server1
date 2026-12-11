import io
import json
import unittest
import uuid
from unittest.mock import patch
import urllib.error

import server


def response_bytes(payload):
    return io.BytesIO(json.dumps(payload, ensure_ascii=False).encode("utf-8"))


class VirusTotalUrlScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server.app.config.update(TESTING=True)
        cls.client = server.app.test_client()

    def setUp(self):
        server._hits.clear()
        with server._VT_PENDING_LOCK:
            server._VT_PENDING_SCANS.clear()

    def register(self):
        email = f"vt-{uuid.uuid4().hex[:10]}@example.test"
        response = self.client.post(
            "/api/register",
            json={"email": email, "password": "test-password-123", "username": "VT test"},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        return {"Authorization": "Bearer " + response.get_json()["token"]}

    def test_endpoint_requires_authentication(self):
        with patch.object(server, "VIRUSTOTAL_API_KEY", "test-vt-key"):
            response = self.client.post("/api/scan/url", json={"url": "https://example.com"})
        self.assertEqual(response.status_code, 401)

    def test_endpoint_requires_server_api_key(self):
        headers = self.register()
        with patch.object(server, "VIRUSTOTAL_API_KEY", ""):
            response = self.client.post(
                "/api/scan/url", json={"url": "https://example.com"}, headers=headers
            )
        self.assertEqual(response.status_code, 503)
        self.assertIn("VIRUSTOTAL_API_KEY", response.get_json()["error"])

    def test_explicit_opt_out_blocks_submission(self):
        headers = self.register()
        with patch.object(server, "VIRUSTOTAL_API_KEY", "test-vt-key"), patch.object(
            server.urllib.request, "urlopen"
        ) as call:
            response = self.client.post(
                "/api/scan/url",
                json={"url": "https://example.com", "consent": False},
                headers=headers,
            )
        self.assertEqual(response.status_code, 403)
        call.assert_not_called()

    def test_rejects_non_http_and_private_urls(self):
        headers = self.register()
        with patch.object(server, "VIRUSTOTAL_API_KEY", "test-vt-key"), patch.object(
            server.urllib.request, "urlopen"
        ) as call:
            invalid = self.client.post(
                "/api/scan/url", json={"url": "file:///etc/passwd"}, headers=headers
            )
            private = self.client.post(
                "/api/scan/url", json={"url": "http://127.0.0.1/admin"}, headers=headers
            )
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(private.status_code, 400)
        call.assert_not_called()

    def test_existing_url_report_returns_malicious_verdict(self):
        headers = self.register()
        report = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 3, "suspicious": 1, "harmless": 20,
                        "undetected": 30, "timeout": 0,
                    }
                }
            }
        }
        with patch.object(server, "VIRUSTOTAL_API_KEY", "test-vt-key"), patch.object(
            server.urllib.request, "urlopen", return_value=response_bytes(report)
        ) as call:
            response = self.client.post(
                "/api/scan/url", json={"url": "https://example.com/path"}, headers=headers
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["verdict"], "malicious")
        self.assertEqual(response.get_json()["malicious"], 3)
        self.assertEqual(call.call_count, 1)
        self.assertIn("/api/v3/urls/", call.call_args.args[0].full_url)

    def test_new_url_submission_is_pending_then_retry_reads_analysis(self):
        headers = self.register()
        missing = urllib.error.HTTPError(
            "https://www.virustotal.com/api/v3/urls/example", 404, "Not Found", {}, io.BytesIO(b"")
        )
        submitted = {"data": {"id": "analysis-id-test-123", "type": "analysis"}}
        with patch.object(server, "VIRUSTOTAL_API_KEY", "test-vt-key"), patch.object(
            server.urllib.request, "urlopen", side_effect=[missing, response_bytes(submitted)]
        ) as call:
            first = self.client.post(
                "/api/scan/url", json={"url": "https://example.com/new"}, headers=headers
            )
        self.assertEqual(first.status_code, 200, first.get_json())
        self.assertEqual(first.get_json()["verdict"], "pending")
        self.assertEqual(call.call_count, 2)
        self.assertEqual(call.call_args_list[1].args[0].get_method(), "POST")
        self.assertNotIn("example.com", repr(server._VT_PENDING_SCANS))

        completed = {
            "data": {
                "id": "analysis-id-test-123",
                "attributes": {
                    "status": "completed",
                    "stats": {
                        "malicious": 0, "suspicious": 2, "harmless": 25,
                        "undetected": 18, "timeout": 0,
                    },
                },
            }
        }
        with patch.object(server, "VIRUSTOTAL_API_KEY", "test-vt-key"), patch.object(
            server.urllib.request, "urlopen", return_value=response_bytes(completed)
        ) as call:
            second = self.client.post(
                "/api/scan/url", json={"url": "https://example.com/new"}, headers=headers
            )
        self.assertEqual(second.status_code, 200, second.get_json())
        self.assertEqual(second.get_json()["verdict"], "suspicious")
        self.assertEqual(second.get_json()["suspicious"], 2)
        self.assertIn("/api/v3/analyses/analysis-id-test-123", call.call_args.args[0].full_url)

    def test_virustotal_quota_error_is_returned_as_rate_limit(self):
        headers = self.register()
        failure = urllib.error.HTTPError(
            "https://www.virustotal.com/api/v3/urls/x", 429, "Too Many Requests", {}, io.BytesIO(b"")
        )
        with patch.object(server, "VIRUSTOTAL_API_KEY", "test-vt-key"), patch.object(
            server.urllib.request, "urlopen", side_effect=failure
        ):
            response = self.client.post(
                "/api/scan/url", json={"url": "https://example.com"}, headers=headers
            )
        self.assertEqual(response.status_code, 429)
        self.assertIn("VirusTotal", response.get_json()["error"])



class PhoBERTConnectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server.app.config.update(TESTING=True)
        cls.client = server.app.test_client()

    def setUp(self):
        server._hits.clear()
        server.set_gemini_failure(None, None)

    def register_with_monitor_consent(self):
        email = f"phobert-{uuid.uuid4().hex[:10]}@example.test"
        response = self.client.post(
            "/api/register",
            json={"email": email, "password": "test-password-123", "username": "PhoBERT test"},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        headers = {"Authorization": "Bearer " + response.get_json()["token"]}
        consent = self.client.post(
            "/api/monitor/consent", json={"enabled": True}, headers=headers
        )
        self.assertEqual(consent.status_code, 200, consent.get_json())
        return headers

    @staticmethod
    def result_payload():
        return {
            "model": "NEW_1307_V5_FP32",
            "conversation": {
                "label": {"value": "NORMAL_CONVERSATION", "confidence": 0.91},
                "risk": {"value": "BENIGN", "confidence": 0.88},
            },
            "messages": [{
                "index": 1,
                "intent": "NEUTRAL",
                "intent_confidence": 0.9,
                "target_action": "NONE",
                "target_action_confidence": 0.95,
                "flags": {
                    "contains_quote": 0.0,
                    "trust_building": 0.05,
                    "secrecy": 0.0,
                    "pressure": 0.0,
                    "blocks_verification": 0.0,
                },
            }],
        }

    def test_call_phobert_posts_consent_scoped_messages_with_bearer_key(self):
        messages = [{
            "sender_role": "OTHER",
            "message_timestamp": 1794900000000,
            "text": "Xin chào",
        }]
        with patch.multiple(
            server,
            PHOBERT_URL="https://phobert.example",
            PHOBERT_API_KEY="p" * 40,
            PHOBERT_TIMEOUT_SEC=7,
        ), patch.object(
            server.urllib.request, "urlopen", return_value=response_bytes(self.result_payload())
        ) as call:
            result = server.call_phobert_assist(messages)

        self.assertEqual(result["model"], "NEW_1307_V5_FP32")
        self.assertEqual(result["conversation"]["risk"], "BENIGN")
        req = call.call_args.args[0]
        self.assertEqual(req.full_url, "https://phobert.example/predict")
        self.assertEqual(req.get_header("Authorization"), "Bearer " + "p" * 40)
        sent = json.loads(req.data.decode("utf-8"))
        self.assertEqual(sent["messages"][0]["text"], "Xin chào")
        self.assertEqual(sent["messages"][0]["sender_role"], "OTHER")

    def test_monitor_route_uses_phobert_only_as_auxiliary_llm_context(self):
        headers = self.register_with_monitor_consent()
        phobert = {
            "model": "NEW_1307_V5_FP32",
            "conversation": {
                "label": "SINGLE_DIRECT_REQUEST",
                "label_confidence": 0.9,
                "risk": "SCAM_LIKELY",
                "risk_confidence": 0.86,
            },
            "messages": [{
                "index": 1,
                "intent": "DIRECT_REQUEST",
                "target_action": "OTP",
                "flags": {"pressure": 0.9, "blocks_verification": 0.8},
            }],
        }
        llm_result = json.dumps({
            "risk_score": 61,
            "intent": "ACTIVE_REQUEST",
            "temporal_context": "PRESENT",
            "actor": "OTHER",
            "target": "USER",
            "requested_action": "OTP",
            "summary": "Có yêu cầu cung cấp thông tin nhạy cảm.",
            "evidence": ["Tin nhắn 1 yêu cầu OTP."],
            "recommended_action": "Không cung cấp OTP.",
            "confidence": "MEDIUM",
            "conversation_memory": {},
        }, ensure_ascii=False)

        with patch.object(server, "PHOBERT_URL", "https://phobert.example"), patch.object(
            server, "provider_is_configured", return_value=True
        ), patch.object(
            server, "call_phobert_assist", return_value=phobert
        ), patch.object(server, "ai_generate", return_value=llm_result) as llm_call:
            response = self.client.post(
                "/api/monitor/conversation",
                json={"messages": [{
                    "sender": "Đối phương", "sender_role": "OTHER",
                    "sender_confidence": 0.9, "source": "accessibility",
                    "text": "Gửi mã OTP để xác minh", "timestamp": 1794900000000,
                    "observed_at": 1794900000000,
                }]},
                headers=headers,
            )

        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["phobert_status"], "available")
        self.assertIn("<phobert_auxiliary_signals>", llm_call.call_args.args[1])
        self.assertIn("NEW_1307_V5_FP32", llm_call.call_args.args[1])
        self.assertEqual(response.get_json()["risk_score"], 61)
        self.assertEqual(response.get_json()["phobert_decision"]["status"], "insufficient_confidence")
        self.assertFalse(response.get_json()["phobert_decision"]["contributed_to_warning"])
        self.assertTrue(response.get_json()["ai"])

    def test_strong_phobert_and_llm_agreement_promotes_to_caution_warning(self):
        headers = self.register_with_monitor_consent()
        phobert = {
            "model": "NEW_1307_V5_FP32",
            "conversation": {
                "label": "SINGLE_DIRECT_REQUEST",
                "label_confidence": 0.96,
                "risk": "SCAM_LIKELY",
                "risk_confidence": 0.97,
            },
            "messages": [{
                "index": 1,
                "intent": "DIRECT_REQUEST",
                "target_action": "OTP",
                "flags": {"pressure": 0.94, "secrecy": 0.88, "blocks_verification": 0.91},
            }],
        }
        llm_result = json.dumps({
            "risk_score": 18,
            "intent": "ACTIVE_REQUEST",
            "temporal_context": "PRESENT",
            "actor": "OTHER",
            "target": "USER",
            "requested_action": "Cung cấp mã OTP",
            "summary": "Có yêu cầu cung cấp mã xác thực.",
            "evidence": ["Tin nhắn 1 đề nghị cung cấp mã xác thực."],
            "recommended_action": "Cần xác minh thêm.",
            "confidence": "LOW",
            "conversation_memory": {},
        }, ensure_ascii=False)

        with patch.object(server, "PHOBERT_URL", "https://phobert.example"), patch.object(
            server, "provider_is_configured", return_value=True
        ), patch.object(
            server, "call_phobert_assist", return_value=phobert
        ), patch.object(server, "ai_generate", return_value=llm_result):
            response = self.client.post(
                "/api/monitor/conversation",
                json={"messages": [{
                    "sender": "Đối phương", "sender_role": "OTHER",
                    "sender_confidence": 0.95, "source": "accessibility",
                    "text": "Có yêu cầu cung cấp mã xác thực.", "timestamp": 1794900000000,
                    "observed_at": 1794900000000,
                }]},
                headers=headers,
            )

        data = response.get_json()
        self.assertEqual(response.status_code, 200, data)
        self.assertEqual(data["risk_score"], 45)
        self.assertEqual(data["risk_level"], "MEDIUM")
        self.assertEqual(data["phobert_decision"]["status"], "promoted_to_caution")
        self.assertTrue(data["phobert_decision"]["contributed_to_warning"])
        self.assertTrue(any("PhoBERT NEW_1307 V5" in item for item in data["evidence"]))
        self.assertIn("PhoBERT và AI phân tích ngữ cảnh", data["summary"])

    def test_phobert_does_not_promote_a_normal_drive_link_request(self):
        analysis = {
            "risk_score": 12,
            "risk_level": "LOW",
            "summary": "Chia sẻ liên kết tài liệu để học nhóm.",
            "evidence": [],
            "recommended_action": "Mở tài liệu nếu bạn tin tưởng người gửi.",
            "confidence": "LOW",
            "intent": "ACTIVE_REQUEST",
            "temporal_context": "PRESENT",
            "actor": "OTHER",
            "target": "USER",
            "requested_action": "Chia sẻ liên kết Google Drive để học nhóm",
        }
        phobert = {
            "model": "NEW_1307_V5_FP32",
            "conversation": {
                "label": "SINGLE_DIRECT_REQUEST",
                "label_confidence": 0.99,
                "risk": "SCAM_LIKELY",
                "risk_confidence": 0.99,
            },
            "messages": [{
                "index": 1,
                "intent": "DIRECT_REQUEST",
                "target_action": "CLICK_LINK",
                "flags": {"pressure": 0.05, "secrecy": 0.02, "blocks_verification": 0.01},
            }],
        }

        result, decision = server.apply_phobert_warning_fusion(
            analysis, phobert, [{"sender_role": "OTHER"}]
        )
        self.assertEqual(result["risk_score"], 12)
        self.assertFalse(decision["contributed_to_warning"])
        self.assertEqual(decision["status"], "signal_only")

    def test_phobert_does_not_promote_a_retrospective_story(self):
        analysis = {
            "risk_score": 8,
            "risk_level": "LOW",
            "summary": "Người dùng kể lại sự việc đã xảy ra.",
            "evidence": [],
            "recommended_action": "Tiếp tục xác minh thông tin.",
            "confidence": "LOW",
            "intent": "RETROSPECTIVE",
            "temporal_context": "PAST",
            "actor": "OTHER",
            "target": "USER",
            "requested_action": "Cung cấp mã OTP",
        }
        phobert = {
            "model": "NEW_1307_V5_FP32",
            "conversation": {
                "label": "SINGLE_DIRECT_REQUEST",
                "label_confidence": 0.99,
                "risk": "SCAM_LIKELY",
                "risk_confidence": 0.99,
            },
            "messages": [{
                "index": 1,
                "intent": "DIRECT_REQUEST",
                "target_action": "OTP",
                "flags": {"pressure": 0.99, "secrecy": 0.98, "blocks_verification": 0.96},
            }],
        }
        result, decision = server.apply_phobert_warning_fusion(
            analysis, phobert, [{"sender_role": "OTHER"}]
        )
        self.assertEqual(result["risk_score"], 8)
        self.assertFalse(decision["contributed_to_warning"])

    def test_phobert_failure_does_not_short_circuit_llm_analysis(self):
        headers = self.register_with_monitor_consent()
        llm_result = json.dumps({
            "risk_score": 10,
            "intent": "INFORMATIONAL",
            "temporal_context": "PRESENT",
            "actor": "USER",
            "target": "NONE",
            "requested_action": "NONE",
            "summary": "Không thấy yêu cầu nhạy cảm rõ ràng.",
            "evidence": [],
            "recommended_action": "Tiếp tục xác minh qua kênh đáng tin cậy.",
            "confidence": "LOW",
            "conversation_memory": {},
        }, ensure_ascii=False)

        with patch.object(server, "PHOBERT_URL", "https://phobert.example"), patch.object(
            server, "provider_is_configured", return_value=True
        ), patch.object(
            server, "call_phobert_assist", side_effect=TimeoutError("test timeout")
        ), patch.object(server, "ai_generate", return_value=llm_result) as llm_call:
            response = self.client.post(
                "/api/monitor/conversation",
                json={"messages": [{
                    "sender": "Bạn", "sender_role": "SELF", "sender_confidence": 0.95,
                    "source": "accessibility", "text": "Mình đang tìm hiểu thông tin.",
                    "timestamp": None, "observed_at": 1794900000000,
                }]},
                headers=headers,
            )

        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["phobert_status"], "unavailable")
        self.assertTrue(response.get_json()["ai"])
        llm_call.assert_called_once()

    def test_health_requires_loaded_expected_model(self):
        health_payload = {
            "ok": True, "loaded": True, "model": "NEW_1307_V5_FP32"
        }
        with patch.multiple(
            server, PHOBERT_URL="https://phobert.example", PHOBERT_API_KEY="p" * 40
        ), patch.object(
            server.urllib.request, "urlopen", return_value=response_bytes(health_payload)
        ):
            response = self.client.get("/health")
        self.assertTrue(response.get_json()["phobert_ai"]["available"])
        self.assertTrue(response.get_json()["phobert_ai"]["loaded"])


if __name__ == "__main__":
    unittest.main()
