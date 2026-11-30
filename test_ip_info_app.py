"""
Unit tests for ip_info_app.py (quality assurance step).

The REST APIs are replaced with fake responses (unittest.mock), so the
tests run offline and do not use up the free API limits.

Run:  python3 -m unittest -v
"""
import json
import socket
import subprocess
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


class SubnetSplitTests(unittest.TestCase):
    def setUp(self):
        app.SETTINGS["color"] = False

    def test_split_ipv4_24_into_26(self):
        subs = app.split_subnet("192.168.1.0/24", 26)
        self.assertEqual(len(subs), 4)
        self.assertEqual(subs[0]["network"], "192.168.1.0/26")
        self.assertEqual(subs[0]["netmask"], "255.255.255.192")
        self.assertEqual(subs[0]["broadcast"], "192.168.1.63")
        self.assertEqual(subs[0]["usable_hosts"], 62)
        self.assertEqual(subs[0]["host_range"], "192.168.1.1 - 192.168.1.62")
        self.assertEqual(subs[3]["network"], "192.168.1.192/26")

    def test_split_ipv6(self):
        subs = app.split_subnet("2001:db8::/64", "/66")
        self.assertEqual(len(subs), 4)
        self.assertEqual(subs[0]["network"], "2001:db8::/66")
        self.assertEqual(subs[0]["broadcast"], "-")

    def test_split_invalid_prefix(self):
        with self.assertRaises(ValueError):
            app.split_subnet("192.168.1.0/24", 24)
        with self.assertRaises(ValueError):
            app.split_subnet("192.168.1.0/24", 33)
        with self.assertRaises(ValueError):
            app.split_subnet("192.168.1.0/24", "abc")

    def test_split_exceeds_limit(self):
        with self.assertRaises(ValueError):
            app.split_subnet("10.0.0.0/8", 24)

    @mock.patch("builtins.print")
    def test_subnet_splitter_flow(self, _print):
        history = []
        record = app.subnet_splitter(history, "192.168.10.0/24", "26")
        self.assertEqual(record["type"], "subnet_split")
        self.assertEqual(len(record["subnets"]), 4)
        self.assertEqual(len(history), 1)


class PingTests(unittest.TestCase):
    def setUp(self):
        app.SETTINGS["color"] = False

    @mock.patch("ip_info_app.subprocess.run")
    def test_ping_reachable_parses_latency(self, run):
        run.return_value = mock.Mock(
            returncode=0,
            stdout="Reply from 8.8.8.8: bytes=32 time=12ms TTL=117\n"
                   "Reply from 8.8.8.8: bytes=32 time=14ms TTL=117\n",
            stderr="",
        )
        res = app.ping_host("8.8.8.8", count=2, timeout=2)
        self.assertTrue(res["reachable"])
        self.assertEqual(res["avg_ms"], 13.0)
        self.assertIsNone(res["error"])

    @mock.patch("ip_info_app.subprocess.run")
    def test_ping_unreachable(self, run):
        run.return_value = mock.Mock(returncode=1, stdout="Request timed out.", stderr="")
        res = app.ping_host("192.0.2.1")
        self.assertFalse(res["reachable"])
        self.assertIsNone(res["avg_ms"])
        self.assertIsNotNone(res["error"])

    @mock.patch("ip_info_app.subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="ping", timeout=8))
    def test_ping_timeout(self, _run):
        res = app.ping_host("8.8.8.8")
        self.assertFalse(res["reachable"])
        self.assertIn("timed out", res["error"].lower())

    @mock.patch("ip_info_app.subprocess.run", side_effect=FileNotFoundError)
    def test_ping_missing_binary(self, _run):
        res = app.ping_host("8.8.8.8")
        self.assertFalse(res["reachable"])
        self.assertIn("not available", res["error"].lower())

    def test_ping_rejects_bad_target(self):
        self.assertFalse(app.ping_host("")["reachable"])
        self.assertFalse(app.ping_host("-c 1 8.8.8.8")["reachable"])
        self.assertFalse(app.ping_host("8.8.8.8; ls")["reachable"])

    @mock.patch("ip_info_app.platform.system", return_value="Windows")
    @mock.patch("ip_info_app.subprocess.run")
    def test_ping_windows_flags_and_sub_ms(self, run, _sys):
        run.return_value = mock.Mock(
            returncode=0,
            stdout="Reply from 127.0.0.1: bytes=32 time<1ms TTL=128\n",
            stderr="",
        )
        res = app.ping_host("127.0.0.1", count=2, timeout=3)
        self.assertTrue(res["reachable"])
        self.assertEqual(res["avg_ms"], 1.0)
        self.assertEqual(run.call_args[0][0], ["ping", "-n", "2", "-w", "3000", "127.0.0.1"])

    @mock.patch("ip_info_app.platform.system", return_value="Linux")
    @mock.patch("ip_info_app.subprocess.run")
    def test_ping_linux_flags_and_decimal_ms(self, run, _sys):
        run.return_value = mock.Mock(
            returncode=0,
            stdout="64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=11.4 ms\n"
                   "64 bytes from 8.8.8.8: icmp_seq=2 ttl=117 time=12.6 ms\n",
            stderr="",
        )
        res = app.ping_host("8.8.8.8", count=2, timeout=2)
        self.assertTrue(res["reachable"])
        self.assertEqual(res["avg_ms"], 12.0)
        self.assertEqual(run.call_args[0][0], ["ping", "-c", "2", "-W", "2", "8.8.8.8"])

    @mock.patch("builtins.print")
    @mock.patch("ip_info_app.ping_host", return_value={"target": "8.8.8.8", "reachable": True, "avg_ms": 10.5, "error": None})
    def test_ping_tool_flow(self, _ping, _print):
        history = []
        record = app.ping_tool(history, "8.8.8.8")
        self.assertEqual(record["type"], "ping")
        self.assertTrue(record["result"]["reachable"])
        self.assertEqual(len(history), 1)


RDAP_OK = {
    "name": "GOGL",
    "handle": "NET-8-8-8-0-2",
    "country": "US",
    "startAddress": "8.8.8.0",
    "endAddress": "8.8.8.255",
    "status": ["active"],
    "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
}


class ReverseDnsTests(unittest.TestCase):
    def setUp(self):
        app.SETTINGS["color"] = False

    @mock.patch("ip_info_app.socket.gethostbyaddr", return_value=("dns.google", ["google-public-dns-a.google.com"], ["8.8.8.8"]))
    def test_reverse_dns_found(self, _gethost):
        res = app.reverse_dns("8.8.8.8")
        self.assertEqual(res["hostname"], "dns.google")
        self.assertEqual(res["ptr_record"], "8.8.8.8.in-addr.arpa")
        self.assertIsNone(res["error"])

    @mock.patch("ip_info_app.socket.gethostbyaddr", side_effect=socket.herror("Unknown host"))
    def test_reverse_dns_not_found(self, _gethost):
        res = app.reverse_dns("192.0.2.1")
        self.assertIsNone(res["hostname"])
        self.assertIn("No PTR record", res["error"])

    def test_reverse_dns_invalid_ip(self):
        with self.assertRaises(ValueError):
            app.reverse_dns("not-an-ip")

    @mock.patch("ip_info_app.requests.get")
    def test_whois_rdap_public(self, get):
        get.return_value = fake_reply(200, RDAP_OK)
        res = app.whois_rdap("8.8.8.8")
        self.assertIsNone(res["error"])
        self.assertEqual(res["network_name"], "GOGL")
        self.assertEqual(res["cidr"], "8.8.8.0/24")

    def test_whois_rdap_private_skips_api(self):
        with mock.patch("ip_info_app.requests.get") as get:
            res = app.whois_rdap("192.168.1.1")
            get.assert_not_called()
        self.assertIsNotNone(res["error"])

    @mock.patch("builtins.print")
    @mock.patch("ip_info_app.requests.get")
    @mock.patch("ip_info_app.socket.gethostbyaddr", return_value=("dns.google", [], ["8.8.8.8"]))
    def test_reverse_dns_flow(self, _gethost, get, _print):
        get.return_value = fake_reply(200, RDAP_OK)
        history = []
        record = app.reverse_dns_lookup(history, "8.8.8.8")
        self.assertEqual(record["type"], "reverse_dns")
        self.assertEqual(record["result"]["hostname"], "dns.google")
        self.assertEqual(record["whois"]["network_name"], "GOGL")
        self.assertEqual(len(history), 1)


if __name__ == "__main__":
    unittest.main()
