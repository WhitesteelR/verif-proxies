import base64
import csv
import io
import json
import urllib.error
import urllib.parse
import unittest
from unittest.mock import MagicMock, patch

import app


class ProxyParserTests(unittest.TestCase):
    def test_user_password_at_host_port(self):
        self.assertEqual(
            app.parse_proxy("user;zone=eu:secret@proxy.example.com:8080"),
            ("proxy.example.com", 8080, "user;zone=eu", "secret"),
        )

    def test_host_port_user_password(self):
        self.assertEqual(
            app.parse_proxy("proxy.example.com:8080:user:secret"),
            ("proxy.example.com", 8080, "user", "secret"),
        )

    def test_host_port_at_user_password(self):
        self.assertEqual(
            app.parse_proxy("proxy.example.com:8080@user:secret"),
            ("proxy.example.com", 8080, "user", "secret"),
        )

    def test_default_port(self):
        self.assertEqual(
            app.parse_proxy("user:secret@proxy.example.com", "3128"),
            ("proxy.example.com", 3128, "user", "secret"),
        )

    def test_bracketed_ipv6_host(self):
        self.assertEqual(
            app.parse_proxy("user:secret@[2001:db8::1]:8080"),
            ("2001:db8::1", 8080, "user", "secret"),
        )

    def test_rejects_bad_port(self):
        with self.assertRaises(ValueError):
            app.parse_proxy("user:secret@proxy.example.com:99999")

    def test_rejects_https_proxy_scheme(self):
        with self.assertRaisesRegex(ValueError, "HTTPS/TLS"):
            app.parse_proxy("https://user:secret@proxy.example.com:8080")


class RawScamalyticsTests(unittest.TestCase):
    def test_api_body_is_preserved_without_interpretation(self):
        raw = '{ "status": "ok", "custom_field": false, "items": [1, 2] }'
        response = MagicMock()
        response.status = 200
        response.headers = {"Content-Type": "application/json"}
        response.read.return_value = raw.encode("utf-8")
        response.__enter__.return_value = response

        with patch("app.urllib.request.urlopen", return_value=response):
            result = app.api_raw_response("https://api12.scamalytics.com/test")

        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["content_type"], "application/json")
        self.assertEqual(result["raw_body"], raw)

    def test_http_error_body_is_preserved(self):
        raw = '{"error":"quota exceeded","status":"error"}'
        error = urllib.error.HTTPError(
            "https://api12.scamalytics.com/test",
            429,
            "Too Many Requests",
            {"Content-Type": "application/json"},
            io.BytesIO(raw.encode("utf-8")),
        )
        with patch("app.urllib.request.urlopen", side_effect=error):
            result = app.api_raw_response("https://api12.scamalytics.com/test")

        self.assertEqual(result["http_status"], 429)
        self.assertEqual(result["raw_body"], raw)

    @patch("app.api_raw_response")
    @patch("app.get_exit_ip")
    def test_one_proxy_causes_one_raw_api_query(self, mock_exit, mock_api):
        raw = '{"scamalytics":{"status":"ok","ip":"198.51.100.10","custom_flag":true}}'
        mock_exit.return_value = ("198.51.100.10", 43.2)
        mock_api.return_value = {
            "http_status": 200,
            "content_type": "application/json",
            "raw_body": raw,
        }

        result = app.diagnose(
            {
                "line": "user:proxy-secret@proxy.example.com:8080",
                "protocol": "http",
                "test_mode": True,
            },
            api_credentials={
                "username": "my-scamalytics-user",
                "api_key": "do-not-export-this-key",
                "node": "api12",
            },
        )

        self.assertEqual(result["exit_ip"], "198.51.100.10")
        self.assertEqual(result["scamalytics_http_status"], 200)
        self.assertEqual(result["scamalytics_raw_body"], raw)
        self.assertEqual(mock_exit.call_count, 1)
        self.assertEqual(mock_api.call_count, 1)
        query = urllib.parse.parse_qs(urllib.parse.urlparse(mock_api.call_args.args[0]).query)
        self.assertEqual(query["key"], ["do-not-export-this-key"])
        self.assertEqual(query["ip"], ["198.51.100.10"])
        self.assertEqual(query["test"], ["1"])
        exported = json.dumps(result)
        self.assertNotIn("proxy-secret", exported)
        self.assertNotIn("do-not-export-this-key", exported)
        self.assertNotIn("risk_signals", result)
        self.assertNotIn("diagnostic", result)

    @patch("app.api_raw_response")
    @patch("app.get_exit_ip")
    @patch("app.api_raw_response")
    @patch("app.get_exit_ip")
    def test_404_retries_other_official_node_and_preserves_raw_body(self, mock_exit, mock_api):
        mock_exit.return_value = ("198.51.100.10", 43.2)
        mock_api.side_effect = [
            {"http_status": 404, "content_type": "text/html", "raw_body": "<html>Not Found</html>"},
            {"http_status": 200, "content_type": "application/json", "raw_body": '{"scamalytics":{"status":"ok"}}'},
        ]

        result = app.diagnose(
            {
                "line": "user:proxy-secret@proxy.example.com:8080",
                "protocol": "http",
                "test_mode": True,
            },
            api_credentials={"username": "my-account", "api_key": "secret-api-key", "node": "api12"},
        )

        self.assertEqual(mock_api.call_count, 2)
        self.assertIn("api12.scamalytics.com/v3/my-account", mock_api.call_args_list[0].args[0])
        self.assertIn("api11.scamalytics.com/v3/my-account", mock_api.call_args_list[1].args[0])
        self.assertEqual(result["scamalytics_node_used"], "api11")
        self.assertEqual(result["scamalytics_node_attempts"], [
            {"node": "api12", "http_status": 404},
            {"node": "api11", "http_status": 200},
        ])
        self.assertEqual(result["scamalytics_raw_body"], '{"scamalytics":{"status":"ok"}}')

    def test_live_mode_does_not_add_test_parameter(self, mock_exit, mock_api):
        mock_exit.return_value = ("198.51.100.10", 43.2)
        mock_api.return_value = {
            "http_status": 200,
            "content_type": "application/json",
            "raw_body": '{"status":"ok"}',
        }
        app.diagnose(
            {
                "line": "user:proxy-secret@proxy.example.com:8080",
                "protocol": "http",
                "test_mode": False,
            },
            api_credentials={"username": "user", "api_key": "key", "node": "api12"},
        )
        query = urllib.parse.parse_qs(urllib.parse.urlparse(mock_api.call_args.args[0]).query)
        self.assertNotIn("test", query)

    def test_missing_api_credentials_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "username et ta clé API"):
            app.diagnose(
                {"line": "user:pass@proxy.example.com:8080", "protocol": "http"},
                api_credentials={},
            )

    def test_api_key_is_not_in_page_source(self):
        self.assertNotIn("scamApiKey.value", app.PAGE)
        self.assertNotIn("do-not-export-this-key", app.PAGE)
        self.assertIn("scamalytics_raw_body", app.PAGE)


class HTTPHandlerTests(unittest.TestCase):
    def test_health_endpoint_is_public_but_homepage_requires_auth(self):
        import threading
        import urllib.error
        import urllib.request
        from http.server import ThreadingHTTPServer

        with patch("app.APP_PASSWORD", "test-password"):
            server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"
            try:
                with urllib.request.urlopen(base + "/health", timeout=3) as response:
                    self.assertEqual(response.status, 200)
                    self.assertEqual(json.loads(response.read()), {"status": "ok"})
                with self.assertRaises(urllib.error.HTTPError) as error:
                    urllib.request.urlopen(base + "/", timeout=3)
                self.assertEqual(error.exception.code, 401)

                token = base64.b64encode(b"admin:test-password").decode("ascii")
                authenticated = urllib.request.Request(
                    base + "/?from=browser",
                    headers={"Authorization": "Basic " + token},
                )
                with urllib.request.urlopen(authenticated, timeout=3) as response:
                    self.assertEqual(response.status, 200)
                    self.assertIn("text/html", response.headers.get("Content-Type", ""))
                    self.assertIn(b"Interrogation Scamalytics", response.read())
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)

    def test_credentials_are_stored_in_server_session_and_cookie_is_opaque(self):
        import threading
        import urllib.error
        import urllib.request
        from http.server import ThreadingHTTPServer

        with patch("app.APP_PASSWORD", "test-password"), patch(
            "app.diagnose", return_value={"scamalytics_raw_body": '{"status":"ok"}'}
        ) as mock_diagnose:
            server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"
            auth = "Basic " + base64.b64encode(b"admin:test-password").decode("ascii")

            def post(path, payload, cookie=None):
                headers = {"Authorization": auth, "Content-Type": "application/json"}
                if cookie:
                    headers["Cookie"] = cookie
                request = urllib.request.Request(
                    base + path,
                    data=json.dumps(payload).encode("utf-8"),
                    headers=headers,
                    method="POST",
                )
                return urllib.request.urlopen(request, timeout=3)

            try:
                with self.assertRaises(urllib.error.HTTPError) as missing_session:
                    post("/check", {"line": "user:pass@proxy.example:8080"})
                self.assertEqual(missing_session.exception.code, 401)

                with post("/configure", {
                    "username": "my-scamalytics-user",
                    "api_key": "do-not-store-this-key",
                    "node": "api12",
                }) as response:
                    self.assertEqual(response.status, 200)
                    cookie_header = response.headers.get("Set-Cookie", "")
                    self.assertIn("HttpOnly", cookie_header)
                    self.assertIn("Secure", cookie_header)
                    self.assertNotIn("do-not-store-this-key", cookie_header)
                    cookie_value = cookie_header.split(";", 1)[0]

                with post("/check", {"line": "user:pass@proxy.example:8080"}, cookie_value) as response:
                    self.assertEqual(
                        json.loads(response.read()),
                        {"report": {"scamalytics_raw_body": '{"status":"ok"}'}},
                    )

                credentials = mock_diagnose.call_args.kwargs["api_credentials"]
                self.assertEqual(credentials["username"], "my-scamalytics-user")
                self.assertEqual(credentials["api_key"], "do-not-store-this-key")
                self.assertEqual(credentials["node"], "api12")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)


class HTTPParsingTests(unittest.TestCase):
    def test_chunked_http_body_is_decoded(self):
        self.assertEqual(app.decode_chunked(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"), b"abcde")


if __name__ == "__main__":
    unittest.main()
