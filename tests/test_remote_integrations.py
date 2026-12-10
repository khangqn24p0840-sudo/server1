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

    def test_call_phobert_assist_posts_to_remote_service_with_bearer_key(self):
        payload = {
            "model": "NEW_1307_V5_FP32",
            "conversation": {
                "label": {"value": "NORMAL_CONVERSATION", "confidence": 0.91},
                "risk": {"value": "BENIGN", "confidence": 0.88},
            },
            "messages": [{
                "index": 1,
                "intent": "NEUTRAL",
                "target_action": "NONE",
                "flags": {
                    "contains_quote": 0.0, "trust_building": 0.05, "secrecy": 0.0,
                    "pressure": 0.0, "blocks_verification": 0.0,
                },
            }],
        }
        messages = [{"sender_role": "SELF", "message_timestamp": 1000, "text": "Xin chào"}]
        with patch.multiple(
            server,
            PHOBERT_URL="https://phobert.example",
            PHOBERT_API_KEY="p" * 40,
            PHOBERT_TIMEOUT_SEC=7,
        ), patch.object(
            server.urllib.request, "urlopen", return_value=response_bytes(payload)
        ) as call:
            result = server.call_phobert_assist(messages)
        self.assertEqual(result["model"], "NEW_1307_V5_FP32")
        req = call.call_args.args[0]
        self.assertEqual(req.full_url, "https://phobert.example/predict")
        self.assertEqual(req.get_header("Authorization"), "Bearer " + "p" * 40)
        sent = json.loads(req.data.decode("utf-8"))
        self.assertEqual(sent["messages"][0]["text"], "Xin chào")

    def test_monitor_endpoint_supplies_phobert_as_auxiliary_signal_to_llm(self):
        headers = self.register_with_monitor_consent()
        phobert = {
            "model": "NEW_1307_V5_FP32",
            "conversation": {"risk": "SCAM_LIKELY", "label": "SINGLE_DIRECT_REQUEST"},
            "messages": [{
                "index": 1, "intent": "DIRECT_REQUEST", "target_action": "OTP",
                "flags": {"pressure": 0.9},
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
                    "sender": "Người lạ", "sender_role": "OTHER",
                    "sender_confidence": 0.9, "source": "screen",
                    "text": "Gửi mã OTP để xác minh", "timestamp": 1000,
                }]},
                headers=headers,
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["phobert_status"], "available")
        self.assertIn("<phobert_auxiliary_signals>", llm_call.call_args.args[1])
        self.assertIn("NEW_1307_V5_FP32", llm_call.call_args.args[1])
        self.assertTrue(response.get_json()["ai"])


if __name__ == "__main__":
    unittest.main()
