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


if __name__ == "__main__":
    unittest.main()
