import base64
import io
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
os.environ.setdefault("SECRET_KEY", "deepfake-video-test-secret")
os.environ.setdefault("ADMIN_KEY", "")
os.environ.setdefault("NEWS_ENABLED", "false")
os.environ.setdefault("AI_PROVIDER", "openrouter")
os.environ.setdefault("ALLOW_REGISTRATION", "true")

import server


class DeepfakeVideoApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server.app.config.update(TESTING=True)
        cls.client = server.app.test_client()

    def setUp(self):
        server._hits.clear()

    def register(self):
        email = f"video-{uuid.uuid4().hex[:8]}@example.test"
        response = self.client.post(
            "/api/register",
            json={"email": email, "password": "test-password-123", "username": "VideoTest"},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        return {"Authorization": "Bearer " + response.get_json()["token"]}

    @staticmethod
    def frames(count=16):
        result = []
        for index in range(count):
            # Minimal JPEG signature fixture; inference is mocked in these API tests.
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

    def test_missing_deepfakebench_returns_unverified_not_real(self):
        headers = self.register()
        with patch.object(server, "DEEPFAKEBENCH_URL", ""):
            response = self.client.post(
                "/api/analyze/video",
                headers=headers,
                json={"duration_ms": 15000, "frames": self.frames()},
            )
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["verdict"], "uncertain")
        self.assertEqual(result["model_status"], "not_configured")
        self.assertEqual(result["frames_analyzed"], 0)

    def test_forwards_ordered_frames_and_returns_detector_result(self):
        headers = self.register()
        upstream_result = {
            "verdict": "suspicious",
            "confidence": "MEDIUM",
            "frames_analyzed": 16,
            "fake_probability": 0.73,
            "model": "ftcn-test",
            "note": "Temporal pattern needs independent verification.",
        }
        with patch.multiple(
            server,
            DEEPFAKEBENCH_URL="http://127.0.0.1:9001/predict",
            DEEPFAKEBENCH_API_KEY="test-service-key",
            DEEPFAKEBENCH_MODEL="ftcn",
        ), patch.object(
            server.urllib.request,
            "urlopen",
            return_value=io.BytesIO(json.dumps(upstream_result).encode("utf-8")),
        ) as call:
            response = self.client.post(
                "/api/analyze/video",
                headers=headers,
                json={"duration_ms": 15000, "frames": self.frames()},
            )

        self.assertEqual(response.status_code, 200, response.get_json())
        result = response.get_json()
        self.assertEqual(result["verdict"], "suspicious")
        self.assertEqual(result["frames_analyzed"], 16)
        self.assertEqual(result["model"], "ftcn-test")
        request = call.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:9001/predict")
        self.assertEqual(request.get_header("X-api-key"), "test-service-key")
        payload = json.loads(request.data.decode("utf-8"))
        self.assertEqual(payload["model"], "ftcn")
        self.assertEqual(len(payload["frames"]), 16)
        self.assertEqual(
            [frame["timestamp_ms"] for frame in payload["frames"]],
            sorted(frame["timestamp_ms"] for frame in payload["frames"]),
        )

    def test_rejects_too_few_frames(self):
        headers = self.register()
        with patch.object(server, "DEEPFAKEBENCH_URL", "http://127.0.0.1:9001/predict"):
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
        with patch.object(server, "DEEPFAKEBENCH_URL", "http://127.0.0.1:9001/predict"):
            response = self.client.post(
                "/api/analyze/video",
                headers=headers,
                json={"duration_ms": 15000, "frames": frames},
            )
        self.assertEqual(response.status_code, 400)
        self.assertIn("không khớp", response.get_json()["error"])


if __name__ == "__main__":
    unittest.main()
