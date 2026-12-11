import io
import json
import unittest
import urllib.error
from unittest.mock import patch

import server


def as_response(payload):
    return io.BytesIO(json.dumps(payload, ensure_ascii=False).encode("utf-8"))


class AiProviderSwitchTests(unittest.TestCase):
    def setUp(self):
        server.set_gemini_failure(None, None)

    def test_groq_is_primary_and_uses_current_production_model_default(self):
        payload = {
            "model": "qwen/qwen3.8-27b",
            "choices": [{"message": {"content": '{"risk":12,"reasons":[],"advice":"OK"}'}}],
        }
        with patch.multiple(
            server,
            AI_PROVIDER="groq",
            AI_FALLBACK_PROVIDER="auto",
            GROQ_API_KEY="groq-test-key",
            GROQ_MODEL="qwen/qwen3.8-27b",
            ANTHROPIC_API_KEY="claude-test-key",
            AI_TIMEOUT_SEC=9,
        ), patch.object(server.urllib.request, "urlopen", return_value=as_response(payload)) as call:
            result = server.ai_generate("Chỉ trả về JSON hợp lệ.", "Kiểm tra mẫu")
        self.assertIn('"risk":12', result)
        self.assertEqual(call.call_count, 1)
        req = call.call_args.args[0]
        self.assertEqual(req.full_url, "https://api.groq.com/openai/v1/chat/completions")
        self.assertEqual(req.get_header("Authorization"), "Bearer groq-test-key")
        body = json.loads(req.data.decode("utf-8"))
        self.assertEqual(body["model"], "qwen/qwen3.8-27b")
        self.assertEqual(body["response_format"], {"type": "json_object"})
        self.assertEqual(server.ai_provider_used(), "groq")
        self.assertEqual(server.ai_model_used(), "qwen/qwen3.8-27b")

    def test_groq_qwen_38_accepts_base64_image_input(self):
        payload = {
            "model": "qwen/qwen3.8-27b",
            "choices": [{
                "message": {
                    "content": '{"fake_probability":0.12,"note":"Không thấy dấu hiệu rõ."}'
                }
            }],
        }
        with patch.multiple(
            server,
            AI_PROVIDER="groq",
            AI_FALLBACK_PROVIDER="gemini",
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
        request_body = json.loads(call.call_args.args[0].data.decode("utf-8"))
        self.assertEqual(request_body["model"], "qwen/qwen3.8-27b")
        image_part = request_body["messages"][1]["content"][0]
        self.assertEqual(image_part["type"], "image_url")
        self.assertEqual(
            image_part["image_url"]["url"],
            "data:image/jpeg;base64,aGVsbG8=",
        )

    def test_groq_failure_falls_back_to_claude(self):
        primary_failure = urllib.error.HTTPError(
            "https://api.groq.com/openai/v1/chat/completions",
            503, "Unavailable", {}, io.BytesIO(b'{"error":{"message":"busy"}}')
        )
        claude_payload = {
            "id": "msg_test",
            "model": "claude-sonnet-5",
            "content": [{"type": "text", "text": '{"risk_score":18,"summary":"Bình thường"}'}],
        }
        with patch.multiple(
            server,
            AI_PROVIDER="groq",
            AI_FALLBACK_PROVIDER="auto",
            GROQ_API_KEY="groq-test-key",
            GROQ_MODEL="qwen/qwen3.8-27b",
            ANTHROPIC_API_KEY="claude-test-key",
            CLAUDE_MODEL="claude-sonnet-5",
        ), patch.object(
            server.urllib.request, "urlopen",
            side_effect=[primary_failure, as_response(claude_payload)]
        ) as call:
            result = server.ai_generate("SYSTEM", "Nội dung hội thoại")
        self.assertIn('"risk_score":18', result)
        self.assertEqual(call.call_count, 2)
        self.assertEqual(
            call.call_args_list[0].args[0].full_url,
            "https://api.groq.com/openai/v1/chat/completions",
        )
        claude_req = call.call_args_list[1].args[0]
        self.assertEqual(claude_req.full_url, "https://api.anthropic.com/v1/messages")
        self.assertEqual(claude_req.get_header("X-api-key"), "claude-test-key")
        self.assertEqual(claude_req.get_header("Anthropic-version"), "2023-06-01")
        claude_body = json.loads(claude_req.data.decode("utf-8"))
        self.assertEqual(claude_body["model"], "claude-sonnet-5")
        self.assertEqual(server.ai_provider_used(), "claude")
        self.assertEqual(server.ai_model_used(), "claude-sonnet-5")
        self.assertEqual(server._GEMINI_LOCAL.failover_from, "groq")

    def test_claude_primary_automatically_uses_groq_as_backup(self):
        payload = {
            "model": "claude-sonnet-5",
            "content": [{"type": "text", "text": "Claude trả lời"}],
        }
        with patch.multiple(
            server,
            AI_PROVIDER="claude",
            AI_FALLBACK_PROVIDER="auto",
            ANTHROPIC_API_KEY="claude-test-key",
            GROQ_API_KEY="groq-test-key",
        ), patch.object(server.urllib.request, "urlopen", return_value=as_response(payload)) as call:
            answer = server.ai_generate("SYSTEM", "test")
            self.assertEqual(server.resolve_fallback_provider(), "groq")
        self.assertEqual(answer, "Claude trả lời")
        self.assertEqual(call.call_count, 1)
        self.assertEqual(call.call_args.args[0].full_url, "https://api.anthropic.com/v1/messages")
        self.assertEqual(server.ai_provider_used(), "claude")
    def test_claude_converts_base64_image_to_native_image_block(self):
        payload = {
            "model": "claude-sonnet-5",
            "content": [{"type": "text", "text": "Ảnh cần kiểm tra"}],
        }
        with patch.multiple(
            server,
            AI_PROVIDER="claude",
            AI_FALLBACK_PROVIDER="auto",
            ANTHROPIC_API_KEY="claude-test-key",
        ), patch.object(server.urllib.request, "urlopen", return_value=as_response(payload)) as call:
            answer = server.ai_generate("SYSTEM", [
                {"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": "aGVsbG8="}},
                {"type": "text", "text": "Đánh giá ảnh"},
            ])
        self.assertEqual(answer, "Ảnh cần kiểm tra")
        body = json.loads(call.call_args.args[0].data.decode("utf-8"))
        blocks = body["messages"][0]["content"]
        self.assertEqual(blocks[0]["type"], "image")
        self.assertEqual(blocks[0]["source"]["media_type"], "image/jpeg")
        self.assertEqual(blocks[0]["source"]["data"], "aGVsbG8=")

    def test_only_changing_ai_provider_switches_primary_and_auto_backup(self):
        groq_response = {
            "model": "qwen/qwen3.8-27b",
            "choices": [{"message": {"content": "Groq primary"}}],
        }
        with patch.multiple(
            server,
            AI_PROVIDER="groq",
            AI_FALLBACK_PROVIDER="auto",
            GROQ_API_KEY="groq-test-key",
            ANTHROPIC_API_KEY="claude-test-key",
        ), patch.object(server.urllib.request, "urlopen", return_value=as_response(groq_response)) as call:
            server.ai_generate("SYSTEM", "test")
            self.assertEqual(server.resolve_fallback_provider(), "claude")
        self.assertEqual(call.call_args.args[0].full_url, "https://api.groq.com/openai/v1/chat/completions")

        claude_response = {
            "model": "claude-sonnet-5",
            "content": [{"type": "text", "text": "Claude primary"}],
        }
        with patch.multiple(
            server,
            AI_PROVIDER="claude",
            AI_FALLBACK_PROVIDER="auto",
            GROQ_API_KEY="groq-test-key",
            ANTHROPIC_API_KEY="claude-test-key",
        ), patch.object(server.urllib.request, "urlopen", return_value=as_response(claude_response)) as call:
            server.ai_generate("SYSTEM", "test")
            self.assertEqual(server.resolve_fallback_provider(), "groq")
        self.assertEqual(call.call_args.args[0].full_url, "https://api.anthropic.com/v1/messages")


    def test_groq_403_falls_back_to_explicit_gemini_36_flash(self):
        primary_failure = urllib.error.HTTPError(
            "https://api.groq.com/openai/v1/chat/completions",
            403, "Forbidden", {}, io.BytesIO(b'{"error":{"message":"forbidden"}}')
        )
        gemini_payload = {
            "candidates": [{
                "content": {
                    "parts": [{
                        "text": '{"risk_score":14,"summary":"Chưa thấy dấu hiệu rõ."}'
                    }]
                }
            }]
        }
        with patch.multiple(
            server,
            AI_PROVIDER="groq",
            AI_FALLBACK_PROVIDER="gemini",
            GROQ_API_KEY="groq-test-key",
            GROQ_MODEL="qwen/qwen3.8-27b",
            GEMINI_API_KEY="gemini-test-key",
            GEMINI_MODEL="gemini-3.6-flash",
            GEMINI_FALLBACK_MODEL="gemini-3.8-flash",
        ), patch.object(
            server.urllib.request, "urlopen",
            side_effect=[primary_failure, as_response(gemini_payload)],
        ) as call:
            answer = server.ai_generate("Chỉ trả về JSON hợp lệ.", "Kiểm tra nội dung")

        self.assertIn('"risk_score":14', answer)
        self.assertEqual(call.call_count, 2)
        self.assertEqual(
            call.call_args_list[0].args[0].full_url,
            "https://api.groq.com/openai/v1/chat/completions",
        )
        gemini_req = call.call_args_list[1].args[0]
        self.assertEqual(
            gemini_req.full_url,
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.6-flash:generateContent",
        )
        self.assertEqual(gemini_req.get_header("X-goog-api-key"), "gemini-test-key")
        self.assertEqual(server.ai_provider_used(), "gemini")
        self.assertEqual(server.ai_model_used(), "gemini-3.6-flash")

    def test_groq_invalid_structured_output_falls_back_to_claude(self):
        groq_payload = {
            "model": "qwen/qwen3.8-27b",
            "choices": [{"message": {"content": "Tôi nghĩ nội dung này an toàn."}}],
        }
        claude_payload = {
            "model": "claude-sonnet-5",
            "content": [{"type": "text", "text": '{"risk":8,"reasons":[],"advice":"Chưa có dấu hiệu rõ."}'}],
        }
        with patch.multiple(
            server,
            AI_PROVIDER="groq",
            AI_FALLBACK_PROVIDER="auto",
            GROQ_API_KEY="groq-test-key",
            ANTHROPIC_API_KEY="claude-test-key",
        ), patch.object(
            server.urllib.request, "urlopen",
            side_effect=[as_response(groq_payload), as_response(claude_payload)],
        ) as call:
            answer = server.ai_generate("Chỉ trả về JSON hợp lệ.", "Kiểm tra mẫu")
        self.assertIn('"risk":8', answer)
        self.assertEqual(call.call_count, 2)
        self.assertEqual(server.ai_provider_used(), "claude")
        self.assertEqual(server._GEMINI_LOCAL.failover_from, "groq")


    def test_openai_responses_api_uses_instructions_structured_json_and_output_items(self):
        payload = {
            "id": "resp_test",
            "model": "gpt-6.1-sol",
            "output": [{
                "type": "message",
                "content": [{
                    "type": "output_text",
                    "text": '{"risk":9,"reasons":[],"advice":"Chưa thấy dấu hiệu rõ."}',
                }],
            }],
        }
        with patch.multiple(
            server,
            AI_PROVIDER="openai",
            AI_FALLBACK_PROVIDER="auto",
            OPENAI_API_KEY="openai-test-key",
            OPENAI_MODEL="gpt-6.1-sol",
            GROQ_API_KEY="groq-test-key",
            AI_TIMEOUT_SEC=11,
        ), patch.object(
            server.urllib.request, "urlopen", return_value=as_response(payload)
        ) as call:
            answer = server.ai_generate("Chỉ trả về JSON hợp lệ.", "Kiểm tra tin nhắn")
        self.assertIn('"risk":9', answer)
        self.assertEqual(call.call_count, 1)
        req = call.call_args.args[0]
        self.assertEqual(req.full_url, "https://api.openai.com/v1/responses")
        self.assertEqual(req.get_header("Authorization"), "Bearer openai-test-key")
        body = json.loads(req.data.decode("utf-8"))
        self.assertEqual(body["model"], "gpt-6.1-sol")
        self.assertEqual(body["instructions"], "Chỉ trả về JSON hợp lệ.")
        self.assertEqual(body["input"][0]["content"][0], {
            "type": "input_text", "text": "Kiểm tra tin nhắn"
        })
        self.assertEqual(body["text"]["format"]["type"], "json_object")
        self.assertFalse(body["store"])
        self.assertEqual(server.ai_provider_used(), "openai")
        self.assertEqual(server.ai_model_used(), "gpt-6.1-sol")

    def test_chatgpt_alias_selects_openai_and_auto_fallback_is_groq(self):
        payload = {
            "model": "gpt-6.1-sol",
            "output_text": "Phản hồi từ OpenAI",
        }
        with patch.multiple(
            server,
            AI_PROVIDER="chatgpt",
            AI_FALLBACK_PROVIDER="auto",
            OPENAI_API_KEY="openai-test-key",
            OPENAI_MODEL="gpt-6.1-sol",
            GROQ_API_KEY="groq-test-key",
        ), patch.object(
            server.urllib.request, "urlopen", return_value=as_response(payload)
        ) as call:
            self.assertEqual(server.configured_ai_provider(), "openai")
            self.assertEqual(server.resolve_fallback_provider(), "groq")
            self.assertTrue(server.provider_is_configured())
            answer = server.ai_generate("SYSTEM", "Xin chào")
        self.assertEqual(answer, "Phản hồi từ OpenAI")
        self.assertEqual(call.call_args.args[0].full_url, "https://api.openai.com/v1/responses")
        self.assertEqual(server.ai_provider_used(), "openai")

    def test_openai_converts_base64_image_to_responses_input_image(self):
        payload = {
            "model": "gpt-6.1-sol",
            "output_text": "Ảnh có một hóa đơn",
        }
        with patch.multiple(
            server,
            AI_PROVIDER="openai",
            AI_FALLBACK_PROVIDER="auto",
            OPENAI_API_KEY="openai-test-key",
            GROQ_API_KEY="groq-test-key",
        ), patch.object(
            server.urllib.request, "urlopen", return_value=as_response(payload)
        ) as call:
            answer = server.ai_generate("SYSTEM", [
                {"type": "image", "source": {
                    "type": "base64", "media_type": "image/png", "data": "aGVsbG8="
                }},
                {"type": "text", "text": "Đánh giá ảnh"},
            ])
        self.assertEqual(answer, "Ảnh có một hóa đơn")
        body = json.loads(call.call_args.args[0].data.decode("utf-8"))
        image_input = body["input"][0]["content"][0]
        self.assertEqual(image_input["type"], "input_image")
        self.assertEqual(image_input["image_url"], "data:image/png;base64,aGVsbG8=")

    def test_openai_api_failure_falls_back_to_groq(self):
        failure = urllib.error.HTTPError(
            "https://api.openai.com/v1/responses",
            503, "Unavailable", {}, io.BytesIO(b'{"error":{"message":"temporarily unavailable"}}')
        )
        groq_payload = {
            "model": "qwen/qwen3.8-27b",
            "choices": [{"message": {"content": "Groq dự phòng đã trả lời"}}],
        }
        with patch.multiple(
            server,
            AI_PROVIDER="openai",
            AI_FALLBACK_PROVIDER="auto",
            OPENAI_API_KEY="openai-test-key",
            GROQ_API_KEY="groq-test-key",
            GROQ_MODEL="qwen/qwen3.8-27b",
        ), patch.object(
            server.urllib.request, "urlopen",
            side_effect=[failure, as_response(groq_payload)],
        ) as call:
            answer = server.ai_generate("SYSTEM", "Thử failover")
        self.assertEqual(answer, "Groq dự phòng đã trả lời")
        self.assertEqual(call.call_count, 2)
        self.assertEqual(
            call.call_args_list[0].args[0].full_url,
            "https://api.openai.com/v1/responses",
        )
        self.assertEqual(
            call.call_args_list[1].args[0].full_url,
            "https://api.groq.com/openai/v1/chat/completions",
        )
        self.assertEqual(server.ai_provider_used(), "groq")
        self.assertEqual(server._GEMINI_LOCAL.failover_from, "openai")

    def test_missing_groq_key_uses_configured_claude_backup(self):
        claude_response = {
            "model": "claude-sonnet-5",
            "content": [{"type": "text", "text": "backup ready"}],
        }
        with patch.multiple(
            server,
            AI_PROVIDER="groq",
            AI_FALLBACK_PROVIDER="auto",
            GROQ_API_KEY="",
            ANTHROPIC_API_KEY="claude-test-key",
        ), patch.object(server.urllib.request, "urlopen", return_value=as_response(claude_response)) as call:
            answer = server.ai_generate("SYSTEM", "test")
        self.assertEqual(answer, "backup ready")
        self.assertEqual(call.call_count, 1)
        self.assertEqual(call.call_args.args[0].full_url, "https://api.anthropic.com/v1/messages")
        self.assertEqual(server.ai_provider_used(), "claude")


    def test_gemini_requests_json_mode_for_structured_analysis(self):
        gemini_payload = {
            "candidates": [{
                "content": {
                    "parts": [{
                        "text": '{"risk_score":12,"summary":"Bình thường"}'
                    }]
                }
            }]
        }
        with patch.multiple(
            server,
            AI_PROVIDER="gemini",
            AI_FALLBACK_PROVIDER="",
            GEMINI_API_KEY="gemini-test-key",
            GEMINI_MODEL="gemini-3.6-flash",
        ), patch.object(
            server.urllib.request, "urlopen", return_value=as_response(gemini_payload)
        ) as call:
            answer = server.ai_generate("Chỉ trả về JSON hợp lệ.", "Kiểm tra hội thoại")

        self.assertIn('"risk_score":12', answer)
        request_body = json.loads(call.call_args.args[0].data.decode("utf-8"))
        self.assertEqual(
            request_body["generationConfig"]["responseMimeType"],
            "application/json",
        )
        self.assertEqual(server.ai_provider_used(), "gemini")

    def test_malformed_gemini_fallback_does_not_inherit_groq_http_403(self):
        groq_failure = urllib.error.HTTPError(
            "https://api.groq.com/openai/v1/chat/completions",
            403, "Forbidden", {}, io.BytesIO(b'{"error":{"message":"forbidden"}}')
        )
        malformed_gemini_payload = {
            "candidates": [{
                "content": {"parts": [{"text": "Tôi nghĩ cuộc trò chuyện này bình thường."}]}
            }]
        }
        with patch.multiple(
            server,
            AI_PROVIDER="groq",
            AI_FALLBACK_PROVIDER="gemini",
            GROQ_API_KEY="groq-test-key",
            GROQ_MODEL="qwen/qwen3.8-27b",
            GEMINI_API_KEY="gemini-test-key",
            GEMINI_MODEL="gemini-3.6-flash",
        ), patch.object(
            server.urllib.request, "urlopen",
            side_effect=[groq_failure, as_response(malformed_gemini_payload)],
        ) as call:
            answer = server.ai_generate("Chỉ trả về JSON hợp lệ.", "Kiểm tra hội thoại")

        self.assertIsNone(answer)
        self.assertEqual(call.call_count, 2)
        gemini_request = json.loads(call.call_args_list[1].args[0].data.decode("utf-8"))
        self.assertEqual(
            gemini_request["generationConfig"]["responseMimeType"],
            "application/json",
        )
        # Gemini returned HTTP 200 with invalid output, not HTTP 403.
        self.assertIsNone(server.gemini_failure_code())
        reason = server.gemini_failure_reason()
        self.assertIn("AI chính (groq)", reason)
        self.assertIn("HTTP 403", reason)
        self.assertIn("AI dự phòng (gemini)", reason)
        self.assertIn("không đúng JSON", reason)


if __name__ == "__main__":
    unittest.main()
