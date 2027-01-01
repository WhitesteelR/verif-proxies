import base64
import csv
import io
import json
import unittest
from unittest.mock import patch

import app


def essential_response(ip="35.206.88.200"):
    return {
        "scamalytics": {
            "status": "ok",
            "mode": "test",
            "ip": ip,
            "scamalytics_score": 8,
            "scamalytics_risk": "low",
            "scamalytics_url": "https://scamalytics.com/ip/" + ip,
            "scamalytics_isp": "PREMIUM FIELD - upgrade to view",
            "scamalytics_org": "PREMIUM FIELD - upgrade to view",
            "scamalytics_isp_score": 12,
            "scamalytics_isp_risk": "low",
            "scamalytics_proxy": {
                "is_datacenter": False,
                "is_vpn": False,
                "is_apple_icloud_private_relay": False,
                "is_amazon_aws": False,
                "is_google": True,
                "is_resproxy": None,
            },
            "is_blacklisted_external": False,
            "credits": {"used": 3, "remaining": 4997, "note": "approximate"},
            "exec": "12.34 ms",
        },
        "external_datasources": {
            "dbip": {
                "isp_name": "PREMIUM FIELD - upgrade to view",
                "org_name": "PREMIUM FIELD - upgrade to view",
                "connection_type": "PREMIUM FIELD - upgrade to view",
                "history_monthly": {"05-2026": {"isp_name": "PREMIUM FIELD - upgrade to view"}},
                "datasource_name": "db-ip.com",
            },
            "ip2proxy": {"proxy_type": "PREMIUM FIELD - upgrade to view"},
            "ip2proxy_lite": {
                "asn": "43515",
                "as_name": "Example ASN",
                "proxy_type": "PUB",
                "proxy_last_seen": "1",
                "usage_type": "DCH",
                "ip_blacklisted": False,
                "ip_blacklist_type": "",
                "ip_provider": "",
                "ip_country_code": "US",
                "ip_country_name": "United States",
                "ip_city": "Council Bluffs",
                "datasource_name": "ip2proxy-lite",
                "last_updated_timestamp_utc": "2026-06-01 00:00:00",
            },
            "maxmind_geolite2": {
                "asn": "15169",
                "as_name": "Google LLC",
                "ip_country_code": "US",
                "ip_country_name": "United States",
                "ip_city": "Council Bluffs",
                "ip_geolocation": "41.2591,-95.8517",
                "ip_time_zone": "America/Chicago",
                "ip_location_accuracy_km": "20",
            },
            "ipinfo": {
                "asn": "AS43515",
                "ip_range_from": "35.206.32.0",
                "ip_range_to": "35.206.127.255",
                "ip_country_code": "US",
                "ip_continent_name": "North America",
            },
            "firehol": {
                "ip_blacklisted_30": False,
                "ip_blacklisted_1day": False,
                "is_proxy": True,
            },
            "ipsum": {"ip_blacklisted": False, "num_blacklists": 0},
            "spamhaus_drop": {"ip_blacklisted": False},
            "x4bnet": {
                "is_vpn": False,
                "is_datacenter": True,
                "is_tor": False,
                "is_blacklisted_spambot": False,
                "is_bot_operamini": False,
                "is_bot_semrush": False,
            },
            "google": {
                "is_google_general": True,
                "is_googlebot": False,
                "is_special_crawler": False,
                "is_user_triggered_fetcher": False,
                "is_google_cloud": True,
            },
            "amazon_aws": {"data": []},
            "apple_icloud_private_relay": {
                "data": {"ip_prefix": "", "country_code": "", "state_code": "", "city": "", "postcode": ""}
            },
            "residential_proxy_DBI": {
                "is_resproxy": None,
                "score": "PREMIUM FIELD - upgrade to view",
                "proxy_type": "PREMIUM FIELD - upgrade to view",
                "is_datacenter": None,
                "last_proxy_provider": "PREMIUM FIELD - upgrade to view",
                "first_seen_at": "PREMIUM FIELD - upgrade to view",
                "last_seen_at": "PREMIUM FIELD - upgrade to view",
                "num_days_seen": "PREMIUM FIELD - upgrade to view",
            },
        },
    }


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


class ScamalyticsMappingTests(unittest.TestCase):
    def test_documented_essential_response_fields(self):
        source = essential_response()
        result = app.normalize_scamalytics_response("35.206.88.200", source)

        self.assertEqual(result["score"], 8)
        self.assertEqual(result["risque"], "low")
        self.assertEqual(result["isp_score"], 12)
        self.assertEqual(result["isp"], "PREMIUM FIELD - upgrade to view")
        self.assertEqual(result["sources"]["dbip"]["isp_name"], "PREMIUM FIELD - upgrade to view")
        self.assertEqual(result["sources"]["ip2proxy"]["proxy_type"], "PREMIUM FIELD - upgrade to view")
        self.assertEqual(result["country"], "United States")
        self.assertEqual(result["sources"]["ipinfo"]["ip_range_from"], "35.206.32.0")
        # La réponse originale conserve les placeholders et toutes les métadonnées.
        self.assertEqual(
            result["raw_response"]["external_datasources"]["dbip"]["isp_name"],
            "PREMIUM FIELD - upgrade to view",
        )
        self.assertEqual(result["raw_response"]["external_datasources"]["firehol"]["is_proxy"], True)

    def test_all_documented_v32_sources_and_field_statuses_are_in_inventory(self):
        source = essential_response()
        result = app.normalize_scamalytics_response("35.206.88.200", source)

        expected_sources = set(app.SCAMALYTICS_SCHEMA["external_datasources"])
        self.assertEqual(set(result["field_inventory"]["external_datasources"]), expected_sources)
        self.assertEqual(len(expected_sources), 13)
        self.assertNotIn("license_info", app.SCAMALYTICS_SCHEMA["external_datasources"]["google"])
        self.assertNotIn("license_info", app.SCAMALYTICS_SCHEMA["external_datasources"]["amazon_aws"])
        self.assertNotIn("license_info", app.SCAMALYTICS_SCHEMA["external_datasources"]["apple_icloud_private_relay"])
        self.assertNotIn("datasource_name", app.SCAMALYTICS_SCHEMA["external_datasources"]["residential_proxy_DBI"])
        self.assertEqual(
            result["field_inventory"]["scamalytics"]["scamalytics_proxy.is_resproxy"]["tier"],
            "Documentation contradictoire",
        )

        inventory = result["field_inventory"]["external_datasources"]
        self.assertEqual(inventory["dbip"]["datasource_name"]["tier"], "Essential")
        self.assertEqual(inventory["dbip"]["license_info"]["tier"], "Essential")
        self.assertEqual(inventory["dbip"]["isp_name"]["tier"], "Premium")
        self.assertEqual(inventory["dbip"]["isp_name"]["status"], "premium_locked")
        self.assertEqual(inventory["dbip"]["history_monthly"]["status"], "premium_locked")
        self.assertEqual(inventory["ip2proxy"]["proxy_type"]["status"], "premium_locked")
        self.assertEqual(inventory["ip2proxy_lite"]["ip_blacklisted"]["status"], "returned_false")
        self.assertEqual(inventory["firehol"]["is_proxy"]["status"], "returned_true")
        self.assertEqual(inventory["amazon_aws"]["data"]["status"], "empty_array")
        self.assertEqual(inventory["apple_icloud_private_relay"]["data.city"]["status"], "empty_string")
        self.assertIn("external_datasources.dbip.isp_name", result["field_inventory_summary"]["premium_locked_fields"])
        self.assertEqual(result["sources"], source["external_datasources"])
        self.assertEqual(result["scamalytics"], source["scamalytics"])
        self.assertEqual(result["raw_response"], source)

    def test_inventory_marks_documented_fields_absent_from_response(self):
        source = essential_response()
        del source["external_datasources"]["firehol"]["ip_blacklisted_30"]
        result = app.normalize_scamalytics_response("35.206.88.200", source)
        entry = result["field_inventory"]["external_datasources"]["firehol"]["ip_blacklisted_30"]
        self.assertEqual(entry["status"], "missing_from_response")
        self.assertIn(
            "external_datasources.firehol.ip_blacklisted_30",
            result["field_inventory_summary"]["missing_fields"],
        )

    def test_blacklist_flags_are_risk_signals(self):
        result = app.normalize_scamalytics_response("35.206.88.200", essential_response())
        result["sources"]["ip2proxy_lite"]["ip_blacklisted"] = True
        assessment = app.assess_report(result)
        self.assertEqual(assessment["diagnostic"], "À examiner")
        self.assertIn("IP2Proxy Lite blacklist", assessment["risk_signals"])

    def test_infrastructure_classification_is_not_a_blacklist(self):
        result = app.normalize_scamalytics_response("35.206.88.200", essential_response())
        assessment = app.assess_report(result)
        self.assertEqual(assessment["risk_signals"], [])
        self.assertIn("Datacenter/cloud détecté", assessment["network_signals"])
        self.assertIn("Infrastructure Google/Google Cloud", assessment["network_signals"])
        self.assertEqual(assessment["diagnostic"], "Indicateurs réseau détectés")

    def test_medium_isp_risk_is_reported_for_review(self):
        result = app.normalize_scamalytics_response("35.206.88.200", essential_response())
        result["isp_risk"] = "medium"
        result["isp_score"] = 42
        assessment = app.assess_report(result)
        self.assertIn("Risque ISP moyen (42)", assessment["risk_signals"])
        self.assertEqual(assessment["diagnostic"], "À examiner")

    def test_partial_classification_is_not_reported_as_clean(self):
        source = essential_response()
        scam_proxy = source["scamalytics"]["scamalytics_proxy"]
        for field in ("is_datacenter", "is_vpn", "is_apple_icloud_private_relay", "is_amazon_aws", "is_google"):
            scam_proxy[field] = False
        scam_proxy["is_resproxy"] = None
        source["external_datasources"]["ip2proxy_lite"]["proxy_type"] = "0"
        source["external_datasources"]["firehol"]["is_proxy"] = False
        source["external_datasources"]["x4bnet"]["is_datacenter"] = False
        source["external_datasources"]["google"]["is_google_cloud"] = False
        result = app.normalize_scamalytics_response("35.206.88.200", source)
        assessment = app.assess_report(result)
        self.assertEqual(assessment["network_signals"], [])
        self.assertIn("is_resproxy indisponible", assessment["unknown_fields"])
        self.assertEqual(assessment["diagnostic"], "Données partielles")

    def test_ipsum_positive_list_count_is_a_risk_signal(self):
        result = app.normalize_scamalytics_response("35.206.88.200", essential_response())
        result["sources"]["ipsum"]["ip_blacklisted"] = False
        result["sources"]["ipsum"]["num_blacklists"] = 3
        assessment = app.assess_report(result)
        self.assertIn("IPsum : signalement sur 3 listes", assessment["risk_signals"])

    def test_score_bands_follow_documented_thresholds(self):
        for score, expected in ((19, "low"), (20, "medium"), (59, "medium"), (60, "high"), (90, "very high"), (100, "very high")):
            item = {"score": score, "risque": None, "sources": {}}
            self.assertEqual(app.assess_report(item)["risk_band"], expected)

    def test_api_error_status_is_rejected(self):
        with self.assertRaises(app.UpstreamError):
            app.normalize_scamalytics_response(
                "8.8.8.8", {"scamalytics": {"status": "error", "error": "bad key"}}
            )

    def test_response_for_different_ip_is_rejected(self):
        with self.assertRaisesRegex(app.UpstreamError, "IP différente"):
            app.normalize_scamalytics_response("8.8.8.8", essential_response())

    def test_api_key_is_not_in_page_source(self):
        self.assertNotIn('id="apikey"', app.PAGE)
        self.assertNotIn("scamalytics_key", app.PAGE)


class DiagnosticFlowTests(unittest.TestCase):
    @patch("app.api_json")
    @patch("app.get_exit_ip")
    def test_checks_each_distinct_exit_ip_and_sets_test_parameter(self, mock_exit, mock_api):
        mock_exit.side_effect = [
            ("198.51.100.10", 50.0),
            ("198.51.100.11", 55.0),
            ("198.51.100.10", 51.0),
        ]
        mock_api.side_effect = [
            essential_response("198.51.100.10"),
            essential_response("198.51.100.11"),
        ]
        result = app.diagnose({
            "line": "user:secret@proxy.example.com:8080",
            "protocol": "http",
            "attempts": 3,
            "test_mode": True,
        }, api_credentials={"username": "test-user", "api_key": "test-key", "node": "api12"})
        self.assertEqual(result["exit_ips_observed"], ["198.51.100.10", "198.51.100.11"])
        self.assertEqual(result["scamalytics_lookups"], 2)
        self.assertIn("test=1", mock_api.call_args_list[0].args[0])
        self.assertNotIn("secret", json_text(result))
        self.assertEqual(result["connection_attempts"], 3)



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
                    self.assertIn(b"Diagnostic de proxies", response.read())

                alternate_entry = urllib.request.Request(
                    base + "/index.html/",
                    headers={"Authorization": "Basic " + token},
                )
                with urllib.request.urlopen(alternate_entry, timeout=3) as response:
                    self.assertEqual(response.status, 200)
                    self.assertIn(b"Diagnostic de proxies", response.read())
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)


    def test_credentials_are_stored_in_server_session_and_cookie_is_opaque(self):
        import threading
        import urllib.error
        import urllib.request
        from http.server import ThreadingHTTPServer
        from unittest.mock import patch

        with patch("app.APP_PASSWORD", "test-password"), patch(
            "app.diagnose", return_value={"diagnostic": "test"}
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
                    self.assertEqual(json.loads(response.read()), {"report": {"diagnostic": "test"}})

                credentials = mock_diagnose.call_args.kwargs["api_credentials"]
                self.assertEqual(credentials["username"], "my-scamalytics-user")
                self.assertEqual(credentials["api_key"], "do-not-store-this-key")
                self.assertEqual(credentials["node"], "api12")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)


class ExportTests(unittest.TestCase):
    def test_chunked_http_body_is_decoded(self):
        self.assertEqual(app.decode_chunked(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"), b"abcde")

    def test_csv_quotes_nested_objects(self):
        csv_text = app.export_csv([{"ip": "198.51.100.1", "sources": {"x": "y"}}])
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        self.assertEqual(rows[0]["ip"], "198.51.100.1")
        self.assertEqual(rows[0]["sources"], '{"x": "y"}')


def json_text(value):
    import json
    return json.dumps(value, ensure_ascii=False)


if __name__ == "__main__":
    unittest.main()
