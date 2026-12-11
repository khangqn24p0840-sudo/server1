import io
import json
import unittest
import urllib.error
from unittest.mock import patch

import server


def as_response(payload):
    return io.BytesIO(json.dumps(payload, ensure_ascii=False).encode("utf-8"))


class GroqGeminiOnlyTests(unittest.TestCase):
    def setUp(self):
        server.set_gemini_failure(None, None)
        server._GEMINI_LOCAL.provider_used = None
        server._GEMINI_LOCAL.model_used = None

    def test_only_groq_primary_and_gemini_fallback_are_registered(self):
        self.assertEqual(server.AI_PROVIDER, "groq")
        self.assertEqual(server.AI_FALLBACK_PROVIDER, "gemini")
        self.assertEqual(server.AI_PROVIDER_NAMES, {"groq", "gemini"})
        self.assertFalse(hasattr(server, "openai_generate"))
        self.assertFalse(hasattr(server, "claude_generate"))
        self.assertFalse(hasattr(server, "openrouter_generate"))
        self.assertTrue(callable(server.call_phobert_assist))
        self.assertEqual(server.PHOBERT_MODEL_NAME, "NEW_1307_V5_FP32")
        self.assertFalse(hasattr(server, "heuristic_text"))

    def test_groq_uses_qwen_text_json_request(self):
        payload = {
            "model": "qwen/qwen3.8-27b",
            "choices": [{"message": {"content": '{"risk":12,"reasons":[],"advice":"OK"}'}}],
        }
        with patch.multiple(
            server,
            GROQ_API_KEY="groq-test-key",
            GROQ_MODEL="qwen/qwen3.8-27b",
            AI_TIMEOUT_SEC=9,
        ), patch.object(
            server.urllib.request, "urlopen", return_value=as_response(payload)
        ) as call:
            answer = server.ai_generate("Chỉ trả về JSON hợp lệ.", "Kiểm tra mẫu")

        self.assertIn('"risk":12', answer)
        self.assertEqual(call.call_count, 1)
        req = call.call_args.args[0]
        self.assertEqual(req.full_url, "https://api.groq.com/openai/v1/chat/completions")
        self.assertEqual(req.get_header("Authorization"), "Bearer groq-test-key")
        request_body = json.loads(req.data.decode("utf-8"))
        self.assertEqual(request_body["model"], "qwen/qwen3.8-27b")
        self.assertEqual(request_body["response_format"], {"type": "json_object"})
        self.assertEqual(server.ai_provider_used(), "groq")
        self.assertEqual(server.ai_model_used(), "qwen/qwen3.8-27b")

    def test_groq_converts_base64_image_to_openai_compatible_image_url(self):
        payload = {
            "model": "qwen/qwen3.8-27b",
            "choices": [{"message": {"content": '{"fake_probability":0.12,"note":"Không rõ dấu hiệu."}'}}],
        }
        with patch.multiple(
            server,
            GROQ_API_KEY="groq-test-key",
            GROQ_MODEL="qwen/qwen3.8-27b",
            GEMINI_API_KEY="gemini-test-key",
        ), patch.object(
            server.urllib.request, "urlopen", return_value=as_response(payload)
        ) as call:
            answer = server.ai_generate("Chỉ trả về JSON hợp lệ.", [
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

    def test_groq_403_logs_detail_and_falls_back_to_gemini(self):
        primary_failure = urllib.error.HTTPError(
            "https://api.groq.com/openai/v1/chat/completions",
            403, "Forbidden", {"x-request-id": "req-groq-403"},
            io.BytesIO(b'{"error":{"message":"model access denied for this project","type":"invalid_request_error","code":"model_not_available"}}')
        )
        gemini_response = {
            "candidates": [{"content": {"parts": [{"text": '{"risk_score":14,"summary":"Bình thường"}'}]}}]
        }
        with patch.multiple(
            server,
            GROQ_API_KEY="groq-test-key",
            GROQ_MODEL="qwen/qwen3.8-27b",
            GEMINI_API_KEY="gemini-test-key",
            GEMINI_MODEL="gemini-3.6-flash",
            GEMINI_FALLBACK_MODEL="gemini-3.8-flash",
        ), patch.object(
            server.urllib.request, "urlopen",
            side_effect=[primary_failure, as_response(gemini_response)],
        ) as call:
            answer = server.ai_generate("Chỉ trả về JSON hợp lệ.", "Kiểm tra mẫu")

        self.assertIn('"risk_score":14', answer)
        self.assertEqual(call.call_count, 2)
        self.assertEqual(call.call_args_list[0].args[0].full_url,
                         "https://api.groq.com/openai/v1/chat/completions")
        self.assertIn("/models/gemini-3.6-flash:generateContent",
                      call.call_args_list[1].args[0].full_url)
        self.assertEqual(server.ai_provider_used(), "gemini")
        self.assertEqual(server._GEMINI_LOCAL.failover_from, "groq")
        self.assertIn("model access denied", server._GEMINI_LOCAL.failover_reason)

    def test_gemini_switches_to_its_alternate_model_after_403(self):
        denied = lambda: urllib.error.HTTPError(
            "https://generativelanguage.googleapis.com", 403, "Forbidden", {},
            io.BytesIO(b'{"error":{"message":"model not enabled"}}')
        )
        success = {"candidates": [{"content": {"parts": [{"text": "ok"}]}}]}
        with patch.multiple(
            server,
            GEMINI_API_KEY="gemini-test-key",
            GEMINI_MODEL="gemini-primary-test",
            GEMINI_FALLBACK_MODEL="gemini-fallback-test",
        ), patch.object(
            server.urllib.request, "urlopen",
            side_effect=[denied(), denied(), as_response(success)],
        ) as call, patch.object(server.time, "sleep"):
            answer = server.gemini("system", "prompt")

        self.assertEqual(answer, "ok")
        self.assertEqual(call.call_count, 3)
        self.assertIn("/gemini-primary-test:generateContent", call.call_args_list[0].args[0].full_url)
        self.assertIn("/gemini-primary-test:generateContent", call.call_args_list[1].args[0].full_url)
        self.assertIn("/gemini-fallback-test:generateContent", call.call_args_list[2].args[0].full_url)
        self.assertEqual(server._GEMINI_LOCAL.model_used, "gemini-fallback-test")

    def test_gemini_does_not_retry_invalid_api_key(self):
        failure = urllib.error.HTTPError(
            "https://generativelanguage.googleapis.com", 401, "Unauthorized", {},
            io.BytesIO(b'{"error":{"message":"bad key"}}')
        )
        with patch.multiple(
            server,
            GEMINI_API_KEY="gemini-test-key",
            GEMINI_MODEL="gemini-primary-test",
            GEMINI_FALLBACK_MODEL="gemini-fallback-test",
        ), patch.object(server.urllib.request, "urlopen", side_effect=failure) as call:
            answer = server.gemini("system", "prompt")
        self.assertIsNone(answer)
        self.assertEqual(call.call_count, 1)
        self.assertEqual(server.gemini_failure_code(), 401)

    def test_invalid_gemini_json_does_not_inherit_groq_403_status(self):
        groq_failure = urllib.error.HTTPError(
            "https://api.groq.com/openai/v1/chat/completions", 403, "Forbidden", {},
            io.BytesIO(b'{"error":{"message":"groq model forbidden"}}')
        )
        malformed_gemini = {
            "candidates": [{"content": {"parts": [{"text": "Tôi nghĩ nội dung bình thường."}]}}]
        }
        with patch.multiple(
            server,
            GROQ_API_KEY="groq-test-key",
            GEMINI_API_KEY="gemini-test-key",
            GEMINI_MODEL="gemini-test",
            GEMINI_FALLBACK_MODEL="",
        ), patch.object(
            server.urllib.request, "urlopen",
            side_effect=[groq_failure, as_response(malformed_gemini)],
        ):
            answer = server.ai_generate("Chỉ trả về JSON hợp lệ.", "Kiểm tra hội thoại")

        self.assertIsNone(answer)
        self.assertIsNone(server.gemini_failure_code())
        reason = server.gemini_failure_reason()
        self.assertIn("AI chính (Groq)", reason)
        self.assertIn("HTTP 403", reason)
        self.assertIn("AI dự phòng (Gemini)", reason)
        self.assertIn("JSON", reason)

    def test_both_missing_keys_fails_without_calling_another_provider(self):
        with patch.multiple(server, GROQ_API_KEY="", GEMINI_API_KEY=""), patch.object(
            server.urllib.request, "urlopen"
        ) as call:
            answer = server.ai_generate("SYSTEM", "test")
        self.assertIsNone(answer)
        call.assert_not_called()
        self.assertIn("GEMINI_API_KEY", server.gemini_failure_reason())


if __name__ == "__main__":
    unittest.main()
