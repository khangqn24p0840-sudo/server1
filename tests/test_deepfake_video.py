import base64
import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

_TEST_DATA = tempfile.TemporaryDirectory(prefix="scamshield-video-test-")
os.environ.setdefault("DATA_DIR", _TEST_DATA.name)
os.environ.setdefault("DB_PATH", str(Path(_TEST_DATA.name) / "video-test.db"))
os.environ.setdefault("SECRET_KEY", "video-frame-test-secret")
os.environ.setdefault("ADMIN_KEY", "")
os.environ.setdefault("NEWS_ENABLED", "false")
os.environ.setdefault("ALLOW_REGISTRATION", "true")

import server


class VideoFrameAiApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server.app.config.update(TESTING=True)
        cls.client = server.app.test_client()

    def setUp(self):
        server._hits.clear()
        server.set_gemini_failure(None, None)
        server._GEMINI_LOCAL.provider_used = "groq"
        server._GEMINI_LOCAL.model_used = "qwen/qwen3.8-27b"

    def register(self):
        email = f"video-{uuid.uuid4().hex[:8]}@example.test"
        response = self.client.post(
            "/api/register",
            json={"email": email, "password": "test-password-123", "username": "VideoTest"},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        return {"Authorization": "Bearer " + response.get_json()["token"]}

    @staticmethod
    def frames(count=8):
        result = []
        for index in range(count):
            # Minimal JPEG-signature fixture; model inference is mocked in API tests.
            raw = b"\xff\xd8\xff" + bytes([index]) + b"\xff\xd9"
            result.append({
                "timestamp_ms": index * 1000,
                "mime": "image/jpeg",
                "data": base64.b64encode(raw).decode("ascii"),
            })
        return result

    def test_requires_authentication(self):
        response = self.client.post(
            "/api/analyze/video",
            json={"duration_ms": 15000, "frames": self.frames()},
        )
        self.assertEqual(response.status_code, 401)

    def test_forwards_ordered_frames_to_groq_gemini_ai_and_returns_result(self):
        headers = self.register()
        ai_result = json.dumps({
            "verdict": "suspicious",
            "confidence": "MEDIUM",
            "fake_probability": 0.73,
            "note": "Một số chi tiết hình ảnh thay đổi không nhất quán.",
        }, ensure_ascii=False)
        with patch.object(server, "ai_generate", return_value=ai_result) as ai_call:
            response = self.client.post(
                "/api/analyze/video",
                headers=headers,
                json={"duration_ms": 15000, "frames": self.frames()},
            )

        self.assertEqual(response.status_code, 200, response.get_json())
        result = response.get_json()
        self.assertEqual(result["verdict"], "suspicious")
        self.assertEqual(result["confidence"], "MEDIUM")
        self.assertEqual(result["frames_analyzed"], 8)
        self.assertEqual(result["model_provider"], "groq")
        self.assertTrue(result["ai"])
        system, content = ai_call.call_args.args[:2]
        self.assertEqual(system, server.VIDEO_SYSTEM)
        image_items = [item for item in content if item.get("type") == "image"]
        self.assertEqual(len(image_items), 8)
        decoded = [base64.b64decode(item["source"]["data"]) for item in image_items]
        self.assertEqual(decoded[0], b"\xff\xd8\xff\x00\xff\xd9")
        self.assertEqual(decoded[-1], b"\xff\xd8\xff\x07\xff\xd9")
        self.assertIn("không phân tích âm thanh", result["note"])

    def test_returns_uncertain_when_groq_and_gemini_both_fail(self):
        headers = self.register()
        server.set_gemini_failure("AI chính (Groq): HTTP 403 | AI dự phòng (Gemini): HTTP 503", 503)
        with patch.object(server, "ai_generate", return_value=None):
            response = self.client.post(
                "/api/analyze/video",
                headers=headers,
                json={"duration_ms": 15000, "frames": self.frames()},
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        result = response.get_json()
        self.assertEqual(result["verdict"], "uncertain")
        self.assertEqual(result["model_status"], "unavailable")
        self.assertFalse(result["ai"])
        self.assertEqual(result["frames_analyzed"], 0)

    def test_rejects_too_few_frames(self):
        headers = self.register()
        response = self.client.post(
            "/api/analyze/video",
            headers=headers,
            json={"duration_ms": 7000, "frames": self.frames(7)},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("8", response.get_json()["error"])

    def test_invalid_image_signature_is_rejected(self):
        headers = self.register()
        frames = self.frames()
        frames[0]["data"] = base64.b64encode(b"not-an-image").decode("ascii")
        response = self.client.post(
            "/api/analyze/video",
            headers=headers,
            json={"duration_ms": 15000, "frames": frames},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("không khớp", response.get_json()["error"])


if __name__ == "__main__":
    unittest.main()
