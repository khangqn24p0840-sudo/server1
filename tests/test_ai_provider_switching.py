import io
import json
import unittest
import urllib.error
from unittest.mock import patch

import server


def as_response(payload):
    return io.BytesIO(json.dumps(payload, ensure_ascii=False).encode("utf-8"))


class OpenAIOnlyProviderTests(unittest.TestCase):
    def setUp(self):
        server.set_gemini_failure(None, None)
        server._GEMINI_LOCAL.provider_used = None
        server._GEMINI_LOCAL.model_used = None
        server._GEMINI_LOCAL.failover_from = None
        server._GEMINI_LOCAL.failover_reason = None

    def test_openai_gpt_4_1_mini_is_the_only_provider(self):
        self.assertEqual(server.AI_PROVIDER, "openai")
        self.assertIsNone(server.AI_FALLBACK_PROVIDER)
        self.assertEqual(server.AI_PROVIDER_NAMES, {"openai"})
        self.assertTrue(callable(server.openai_generate))
        self.assertFalse(hasattr(server, "groq_generate"))
        self.assertFalse(hasattr(server, "gemini"))
        self.assertFalse(hasattr(server, "heuristic_text"))
        self.assertEqual(server.OPENAI_MODEL, "gpt-4.1-mini")
        self.assertTrue(callable(server.call_phobert_assist))
        self.assertEqual(server.PHOBERT_MODEL_NAME, "NEW_1307_V5_FP32")

    def test_openai_uses_chat_completions_and_json_mode(self):
        payload = {
            "model": "gpt-4.1-mini",
            "choices": [{
                "message": {
                    "content": '{"risk":12,"reasons":[],"advice":"OK"}',
                    "refusal": None,
                }
            }],
        }
        with patch.multiple(
            server,
            OPENAI_API_KEY="openai-test-key",
            OPENAI_MODEL="gpt-4.1-mini",
            AI_TIMEOUT_SEC=9,
        ), patch.object(
            server.urllib.request, "urlopen", return_value=as_response(payload)
        ) as call:
            answer = server.ai_generate("Chỉ trả về JSON hợp lệ.", "Kiểm tra mẫu")

        self.assertIn('"risk":12', answer)
        self.assertEqual(call.call_count, 1)
        req = call.call_args.args[0]
        self.assertEqual(req.full_url, "https://api.openai.com/v1/chat/completions")
        self.assertEqual(req.get_header("Authorization"), "Bearer openai-test-key")
        request_body = json.loads(req.data.decode("utf-8"))
        self.assertEqual(request_body["model"], "gpt-4.1-mini")
        self.assertEqual(request_body["max_completion_tokens"], 700)
        self.assertEqual(request_body["response_format"], {"type": "json_object"})
        self.assertFalse(request_body["store"])
        self.assertEqual(server.ai_provider_used(), "openai")
        self.assertEqual(server.ai_model_used(), "gpt-4.1-mini")

    def test_openai_converts_base64_image_to_chat_completions_image_url(self):
        payload = {
            "model": "gpt-4.1-mini",
            "choices": [{
                "message": {
                    "content": '{"fake_probability":0.12,"note":"Không rõ dấu hiệu."}'
                }
            }],
        }
        with patch.multiple(
            server,
            OPENAI_API_KEY="openai-test-key",
            OPENAI_MODEL="gpt-4.1-mini",
        ), patch.object(
            server.urllib.request, "urlopen", return_value=as_response(payload)
        ) as call:
            answer = server.ai_generate("Đánh giá ảnh.", [
                {"type": "image", "source": {
                    "type": "base64", "media_type": "image/jpeg", "data": "aGVsbG8="
                }},
                {"type": "text", "text": "Đánh giá ảnh này."},
            ])

        self.assertIn('"fake_probability":0.12', answer)
        body = json.loads(call.call_args.args[0].data.decode("utf-8"))
        image_part = body["messages"][1]["content"][0]
        self.assertEqual(image_part["type"], "image_url")
        self.assertEqual(image_part["image_url"]["url"], "data:image/jpeg;base64,aGVsbG8=")

    def test_openai_quota_failure_is_reported_without_provider_fallback(self):
        failure = urllib.error.HTTPError(
            "https://api.openai.com/v1/chat/completions",
            429,
            "Too Many Requests",
            {"x-request-id": "req-openai-429"},
            io.BytesIO(b'{"error":{"message":"project quota exceeded","type":"insufficient_quota","code":"insufficient_quota"}}'),
        )
        with patch.multiple(
            server,
            OPENAI_API_KEY="openai-test-key",
            OPENAI_MODEL="gpt-4.1-mini",
        ), patch.object(
            server.urllib.request, "urlopen", side_effect=failure
        ) as call:
            answer = server.ai_generate("SYSTEM", "test")

        self.assertIsNone(answer)
        self.assertEqual(call.call_count, 1)
        self.assertEqual(server.gemini_failure_code(), 429)
        self.assertIn("quota exceeded", server.gemini_failure_reason())
        self.assertIsNone(server._GEMINI_LOCAL.failover_from)
        self.assertEqual(server.ai_provider_used(), "openai")

    def test_invalid_json_is_rejected_without_retry(self):
        payload = {
            "model": "gpt-4.1-mini",
            "choices": [{"message": {"content": "Không phải JSON"}}],
        }
        with patch.multiple(
            server,
            OPENAI_API_KEY="openai-test-key",
            OPENAI_MODEL="gpt-4.1-mini",
        ), patch.object(
            server.urllib.request, "urlopen", return_value=as_response(payload)
        ) as call:
            answer = server.ai_generate("Chỉ trả về JSON hợp lệ.", "test")

        self.assertIsNone(answer)
        self.assertEqual(call.call_count, 1)
        self.assertIn("không đúng JSON", server.gemini_failure_reason())

    def test_missing_openai_key_fails_without_network_call(self):
        with patch.object(server, "OPENAI_API_KEY", ""), patch.object(
            server.urllib.request, "urlopen"
        ) as call:
            answer = server.ai_generate("SYSTEM", "test")

        self.assertIsNone(answer)
        call.assert_not_called()
        self.assertIn("OPENAI_API_KEY", server.gemini_failure_reason())

    def test_health_reports_openai_without_fallback(self):
        with patch.object(server, "OPENAI_API_KEY", "openai-test-key"):
            health = server.app.test_client().get("/health").get_json()

        self.assertTrue(health["ai"])
        self.assertEqual(health["ai_provider"], "openai")
        self.assertEqual(health["ai_model"], "gpt-4.1-mini")
        self.assertEqual(health["ai_primary_provider"], "openai")
        self.assertIsNone(health["ai_fallback_provider"])


if __name__ == "__main__":
    unittest.main()
