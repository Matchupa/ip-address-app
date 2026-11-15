"""
Unit tests for ip_info_app.py (quality assurance step).

The REST APIs are replaced with fake responses (unittest.mock), so the
tests run offline and do not use up the free API limits.

Run:  python3 -m unittest -v
"""
import json
import os
import tempfile
import unittest
from unittest import mock

import requests

import ip_info_app as app

IPAPI_OK = {"ip": "8.8.8.8", "city": "Mountain View", "region": "California",
            "country_name": "United States", "country_code": "US", "postal": "94043",
            "latitude": 37.42, "longitude": -122.08, "timezone": "America/Los_Angeles",
            "asn": "AS15169", "org": "GOOGLE"}
BACKUP_OK = {"status": "success", "query": "8.8.8.8", "city": "Ashburn",
             "regionName": "Virginia", "country": "United States", "countryCode": "US",
             "zip": "20149", "lat": 39.03, "lon": -77.5, "timezone": "America/New_York",
             "isp": "Google LLC", "as": "AS15169 Google LLC"}


def fake_reply(status, data):
    reply = mock.Mock()
    reply.status_code = status
    reply.json.return_value = data
    return reply


class AnalyzerTests(unittest.TestCase):
    def test_public_ipv4(self):
        r = dict(app.analyze("8.8.8.8"))
        self.assertEqual(r["Version"], "IPv4")
        self.assertEqual(r["Type"], "Public")
        self.assertEqual(r["Class"], "A")
        self.assertEqual(r["Binary"], "00001000.00001000.00001000.00001000")

    def test_private_subnet(self):
        r = dict(app.analyze("192.168.1.10/26"))
        self.assertEqual(r["Type"], "Private")
        self.assertEqual(r["Network"], "192.168.1.0/26")
        self.assertEqual(r["Subnet mask"], "255.255.255.192")
        self.assertEqual(r["Wildcard mask"], "0.0.0.63")
        self.assertEqual(r["Broadcast"], "192.168.1.63")
        self.assertEqual(r["Usable hosts"], "62")
        self.assertEqual(r["Host range"], "192.168.1.1 - 192.168.1.62")

    def test_ipv6(self):
        r = dict(app.analyze("2001:db8::1"))
        self.assertEqual(r["Version"], "IPv6")
        self.assertEqual(r["Expanded"], "2001:0db8:0000:0000:0000:0000:0000:0001")

    def test_special_types(self):
        self.assertEqual(dict(app.analyze("127.0.0.1"))["Type"], "Loopback")
        self.assertEqual(dict(app.analyze("fe80::1"))["Type"], "Link-local")
        self.assertEqual(dict(app.analyze("224.0.0.5"))["Type"], "Multicast")

    def test_invalid(self):
        with self.assertRaises(ValueError):
            app.analyze("999.1.1.1")


class ApiTests(unittest.TestCase):
    @mock.patch("ip_info_app.requests.get")
    def test_public_ipv4(self, get):
        get.return_value = fake_reply(200, {"ip": "203.0.113.5"})
        self.assertEqual(app.get_public_ip(4), "203.0.113.5")
        self.assertIn("api.ipify.org", get.call_args[0][0])

    @mock.patch("ip_info_app.requests.get", side_effect=requests.exceptions.ConnectionError)
    def test_no_ipv6(self, get):
        self.assertIsNone(app.get_public_ip(6))

    @mock.patch("ip_info_app.requests.get", side_effect=requests.exceptions.Timeout)
    def test_timeout(self, get):
        self.assertEqual(app.get_json("https://x")[0], 0)

    @mock.patch("ip_info_app.requests.get")
    def test_details_main_api(self, get):
        get.return_value = fake_reply(200, IPAPI_OK)
        details, err = app.get_ip_details("8.8.8.8")
        self.assertIsNone(err)
        self.assertEqual(details["asn"], "AS15169")
        self.assertEqual(details["source"], "ipapi.co")

    @mock.patch("ip_info_app.requests.get")
    def test_details_falls_back_when_rate_limited(self, get):
        get.side_effect = [fake_reply(429, {"error": True, "reason": "RateLimited"}),
                           fake_reply(200, BACKUP_OK)]
        details, err = app.get_ip_details("8.8.8.8")
        self.assertIsNone(err)
        self.assertEqual(details["source"], "ip-api.com")
        self.assertEqual(details["asn"], "AS15169")
        self.assertEqual(details["isp"], "Google LLC")

    @mock.patch("ip_info_app.requests.get")
    def test_details_both_fail(self, get):
        get.side_effect = [fake_reply(429, {"error": True, "reason": "RateLimited"}),
                           fake_reply(200, {"status": "fail", "message": "quota"})]
        details, err = app.get_ip_details("8.8.8.8")
        self.assertIsNone(details)
        self.assertIn("RateLimited", err)

    def test_map_link(self):
        self.assertIn("mlat=37.42", app.map_link({"latitude": 37.42, "longitude": -122.08}))
        self.assertEqual(app.map_link({}), "-")


class FlowTests(unittest.TestCase):
    def setUp(self):
        app.SETTINGS["color"] = False

    @mock.patch("builtins.print")
    @mock.patch("ip_info_app.requests.get")
    def test_my_public_ip_without_ipv6(self, get, _print):
        def fake(url, **kw):
            if "api6" in url:
                raise requests.exceptions.ConnectionError
            if "ipify" in url:
                return fake_reply(200, {"ip": "8.8.8.8"})
            return fake_reply(200, IPAPI_OK)
        get.side_effect = fake
        history = []
        record = app.my_public_ip(history)
        self.assertEqual(record["ipv4"]["country_code"], "US")
        self.assertIsNone(record["ipv6"])
        self.assertEqual(len(history), 1)

    @mock.patch("builtins.print")
    def test_lookup_private_ip_skips_api(self, _print):
        with mock.patch("ip_info_app.requests.get") as get:
            record = app.lookup([], "192.168.0.1")
            get.assert_not_called()
        self.assertEqual(record["results"][0]["type"], "Private")

    @mock.patch("builtins.print")
    @mock.patch("ip_info_app.resolve_domain", return_value=(["8.8.8.8"], []))
    @mock.patch("ip_info_app.requests.get")
    def test_lookup_domain(self, get, _resolve, _print):
        get.return_value = fake_reply(200, IPAPI_OK)
        record = app.lookup([], "dns.google")
        self.assertEqual(record["results"][0]["ip"], "8.8.8.8")

    @mock.patch("builtins.print")
    @mock.patch("ip_info_app.resolve_domain", return_value=([], []))
    def test_lookup_bad_input(self, _resolve, _print):
        self.assertIsNone(app.lookup([], "not a host!!"))

    @mock.patch("builtins.print")
    def test_export_json(self, _print):
        history = [{"type": "analyze", "time": "2026-11-14T10:00:00", "result": {"a": 1}}]
        with tempfile.TemporaryDirectory() as d:
            path = app.export_last(history, d)
            with open(path, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["result"], {"a": 1})


if __name__ == "__main__":
    unittest.main()
