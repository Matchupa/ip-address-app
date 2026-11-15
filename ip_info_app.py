#!/usr/bin/env python3
"""
IP Address Information App
==========================

DEVASC Project Activity 3 - Option 2: New Code - IPv4/IPv6 Address Application

A prototype for network technicians that shows the computer's current public
IPv4 and IPv6 addresses, plus geolocation, ISP, ASN and country code, using
free public REST APIs (no API key needed).

REST APIs used
--------------
  ipify   https://api.ipify.org?format=json    -> public IPv4  {"ip": "..."}
          https://api6.ipify.org?format=json   -> public IPv6  (fails if the
                                                  network has no IPv6)
  ipapi   https://ipapi.co/<ip>/json/          -> location, ISP, ASN, country
  ip-api  http://ip-api.com/json/<ip>          -> backup if ipapi.co is busy
                                                  or rate-limited

Features
--------
  1. My public IP: IPv4 and IPv6 side by side with location, ISP and ASN
  2. Look up any IP address or domain name (domains are resolved to A/AAAA)
  3. IP / subnet analyzer that works offline (Python "ipaddress" module):
     type (public/private/...), IPv4 class, binary, hex, expanded IPv6,
     reverse-DNS name, and for CIDR input: network, broadcast, mask,
     wildcard, usable hosts, first/last host
  4. Local network info: hostname and local (private) IPv4/IPv6 addresses
  5. Map link (OpenStreetMap) for every geolocated address
  6. Automatic backup API when the main one fails or is rate-limited
  7. Coloured, table-formatted output (can be switched off)
  8. Session history and export of the last result to a JSON file
  9. Friendly messages for no internet, timeouts, no IPv6, bad input

Run:
    python3 ip_info_app.py
"""

import ipaddress
import json
import os
import socket
import sys
from datetime import datetime

import requests

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
IPV4_URL = "https://api.ipify.org?format=json"
IPV6_URL = "https://api6.ipify.org?format=json"
IPAPI_URL = "https://ipapi.co/{}/json/"
IPAPI_BACKUP_URL = ("http://ip-api.com/json/{}?fields=status,message,country,"
                    "countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,query")
TIMEOUT = 6                     # seconds before a request is abandoned
QUIT_WORDS = ("q", "quit", "b", "back")

SETTINGS = {"color": True}


# ---------------------------------------------------------------------------
# Colour / layout helpers (plain ANSI codes, no extra package needed)
# ---------------------------------------------------------------------------
class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    CYAN = "\033[96m"
    GREY = "\033[90m"


def paint(text, *styles):
    if not SETTINGS["color"]:
        return str(text)
    return "".join(styles) + str(text) + C.RESET


def line(char="=", width=70):
    print(paint(char * width, C.GREY))


def header(title):
    line()
    print(paint(" " + title, C.BOLD, C.CYAN))
    line()


def error(msg):
    print(paint("✖ " + msg, C.RED))


def ok(msg):
    print(paint("✔ " + msg, C.GREEN))


def print_table(rows, label_width=18):
    """Print (label, value) pairs as a two-column table."""
    for label, value in rows:
        print("  " + paint("{:<{w}}".format(label, w=label_width), C.BOLD)
              + paint(": ", C.GREY) + str(value))


def print_columns(headers, rows, label_width=14, col_width=41):
    """Print a label column plus several value columns (used for IPv4 vs IPv6)."""
    print("  " + paint("{:<{w}}".format("", w=label_width), C.BOLD)
          + "".join(paint("{:<{w}}".format(h, w=col_width), C.BOLD, C.BLUE)
                    for h in headers))
    for label, values in rows:
        cells = "".join("{:<{w}}".format(str(v)[:col_width - 1], w=col_width)
                        for v in values)
        print("  " + paint("{:<{w}}".format(label, w=label_width), C.BOLD) + cells)


# ---------------------------------------------------------------------------
# REST API layer
# ---------------------------------------------------------------------------
def get_json(url):
    """
    Send ONE GET request. Returns (status_code, data_dict).
    Network problems come back as status 0 with an "error" message, so the
    rest of the program never crashes because of the network.
    """
    try:
        reply = requests.get(url, timeout=TIMEOUT,
                             headers={"User-Agent": "devasc-ip-info-app/1.0"})
    except requests.exceptions.Timeout:
        return 0, {"error": "Request timed out."}
    except requests.exceptions.ConnectionError:
        return 0, {"error": "Could not connect (no internet, or no route for this IP version)."}
    try:
        return reply.status_code, reply.json()
    except ValueError:
        return reply.status_code, {"error": "Response was not JSON."}


def get_public_ip(version):
    """Return the public IPv4 (version=4) or IPv6 (version=6) address, or None."""
    status, data = get_json(IPV4_URL if version == 4 else IPV6_URL)
    if status == 200 and "ip" in data:
        return data["ip"]
    return None


def normalise_ipapi(data):
    """ipapi.co JSON -> our standard dict."""
    return {
        "ip": data.get("ip"),
        "city": data.get("city"),
        "region": data.get("region"),
        "country": data.get("country_name"),
        "country_code": data.get("country_code"),
        "postal": data.get("postal"),
        "latitude": data.get("latitude"),
        "longitude": data.get("longitude"),
        "timezone": data.get("timezone"),
        "isp": data.get("org"),
        "asn": data.get("asn"),
        "source": "ipapi.co",
    }


def normalise_ipapi_backup(data):
    """ip-api.com JSON -> our standard dict (same keys as above)."""
    as_field = data.get("as") or ""          # e.g. "AS9299 Philippine Long Distance..."
    return {
        "ip": data.get("query"),
        "city": data.get("city"),
        "region": data.get("regionName"),
        "country": data.get("country"),
        "country_code": data.get("countryCode"),
        "postal": data.get("zip"),
        "latitude": data.get("lat"),
        "longitude": data.get("lon"),
        "timezone": data.get("timezone"),
        "isp": data.get("isp") or data.get("org"),
        "asn": as_field.split(" ")[0] if as_field else None,
        "source": "ip-api.com",
    }


def get_ip_details(ip):
    """
    Get geolocation / ISP / ASN for an IP.
    Tries ipapi.co first and falls back to ip-api.com.
    Returns (details_dict or None, error_message or None).
    """
    status, data = get_json(IPAPI_URL.format(ip))
    if status == 200 and not data.get("error"):
        return normalise_ipapi(data), None
    first_error = data.get("reason") or data.get("error") or "HTTP {}".format(status)

    status, data = get_json(IPAPI_BACKUP_URL.format(ip))
    if status == 200 and data.get("status") == "success":
        return normalise_ipapi_backup(data), None
    second_error = data.get("message") or data.get("error") or "HTTP {}".format(status)
    return None, "ipapi.co: {} | ip-api.com: {}".format(first_error, second_error)


# ---------------------------------------------------------------------------
# Offline IP analysis (Python's built-in ipaddress module)
# ---------------------------------------------------------------------------
def ip_type(ip):
    """Describe what kind of address this is."""
    if ip.is_loopback:
        return "Loopback"
    if ip.is_link_local:
        return "Link-local"
    if ip.is_multicast:
        return "Multicast"
    if ip.is_unspecified:
        return "Unspecified"
    if ip.is_private:
        return "Private"
    if ip.is_reserved:
        return "Reserved"
    if ip.is_global:
        return "Public"
    return "Special-use"


def ipv4_class(ip):
    """Classful network class (A-E) of an IPv4 address."""
    first = int(str(ip).split(".")[0])
    if first < 128:
        return "A"
    if first < 192:
        return "B"
    if first < 224:
        return "C"
    if first < 240:
        return "D (multicast)"
    return "E (experimental)"


def analyze(text):
    """
    Analyse an address ("8.8.8.8", "2001:db8::1") or a network
    ("192.168.1.0/24", "192.168.1.10/26"). Returns a list of (label, value).
    Raises ValueError for invalid input.
    """
    text = text.strip()
    if "/" in text:
        iface = ipaddress.ip_interface(text)       # keeps host part, e.g. .10/26
        ip, net = iface.ip, iface.network
    else:
        ip, net = ipaddress.ip_address(text), None

    rows = [("Address", str(ip)),
            ("Version", "IPv{}".format(ip.version)),
            ("Type", ip_type(ip))]
    if ip.version == 4:
        rows.append(("Class", ipv4_class(ip)))
        rows.append(("Binary", ".".join("{:08b}".format(int(o)) for o in str(ip).split("."))))
    else:
        rows.append(("Expanded", ip.exploded))
        rows.append(("Compressed", ip.compressed))
    rows.append(("Hex", hex(int(ip))))
    rows.append(("Reverse DNS name", ip.reverse_pointer))

    if net is not None:
        rows.append(("Network", str(net)))
        rows.append(("Prefix length", "/{}".format(net.prefixlen)))
        rows.append(("Total addresses", "{:,}".format(net.num_addresses)))
        if net.version == 4:
            rows.append(("Subnet mask", str(net.netmask)))
            rows.append(("Wildcard mask", str(net.hostmask)))
            rows.append(("Broadcast", str(net.broadcast_address)))
            if net.prefixlen <= 30:
                usable = net.num_addresses - 2
                first, last = net.network_address + 1, net.broadcast_address - 1
            else:                                   # /31 and /32 special cases
                usable = net.num_addresses
                first, last = net.network_address, net.broadcast_address
            rows.append(("Usable hosts", "{:,}".format(usable)))
            rows.append(("Host range", "{} - {}".format(first, last)))
        else:
            rows.append(("Host range", "{} - {}".format(
                net.network_address, net.broadcast_address)))
    return rows


def map_link(details):
    """OpenStreetMap link for the location, or '-' if there are no coordinates."""
    lat, lon = details.get("latitude"), details.get("longitude")
    if lat is None or lon is None:
        return "-"
    return "https://www.openstreetmap.org/?mlat={0}&mlon={1}#map=11/{0}/{1}".format(lat, lon)


def detail_rows(details):
    """Turn a details dict into table rows."""
    def v(key):
        return details.get(key) or "-"
    place = ", ".join(p for p in (details.get("city"), details.get("region"),
                                  details.get("country")) if p) or "-"
    return [("Location", place),
            ("Country code", v("country_code")),
            ("Postal code", v("postal")),
            ("Coordinates", "{}, {}".format(v("latitude"), v("longitude"))),
            ("Time zone", v("timezone")),
            ("ISP / Org", v("isp")),
            ("ASN", v("asn")),
            ("Map", map_link(details)),
            ("Data source", v("source"))]


# ---------------------------------------------------------------------------
# Local network information (no API needed)
# ---------------------------------------------------------------------------
def local_ip(version):
    """
    Find the local address the computer would use to reach the internet.
    connect() on a UDP socket sends no packets; it only picks a route.
    """
    family = socket.AF_INET if version == 4 else socket.AF_INET6
    target = ("8.8.8.8", 80) if version == 4 else ("2001:4860:4860::8888", 80)
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.connect(target)
            return s.getsockname()[0]
    except OSError:
        return None


def resolve_domain(name):
    """Return (ipv4_list, ipv6_list) for a domain name."""
    v4, v6 = [], []
    try:
        for family, _, _, _, addr in socket.getaddrinfo(name, None):
            ip = addr[0]
            if family == socket.AF_INET and ip not in v4:
                v4.append(ip)
            elif family == socket.AF_INET6 and ip not in v6:
                v6.append(ip)
    except socket.gaierror:
        pass
    return v4, v6


# ---------------------------------------------------------------------------
# Menu actions
# ---------------------------------------------------------------------------
def my_public_ip(history):
    """Feature 1: show this computer's public IPv4 and IPv6 side by side."""
    header("My public IP addresses")
    print(paint("  Contacting ipify...", C.GREY))
    v4 = get_public_ip(4)
    v6 = get_public_ip(6)

    if not v4 and not v6:
        error("Could not get a public IP. Check your internet connection.")
        return None
    if not v6:
        print(paint("  ⚠ No public IPv6 address - your network/ISP may not support IPv6.",
                    C.YELLOW))

    results = {}
    for version, ip in ((4, v4), (6, v6)):
        if ip:
            details, err = get_ip_details(ip)
            if err:
                error("Details for {} unavailable: {}".format(ip, err))
            results[version] = dict(details or {}, ip=ip)   # always show the queried IP

    columns = [results.get(4, {}), results.get(6, {})]
    rows = [("Public IP", [c.get("ip") or "not available" for c in columns])]
    for label, _ in detail_rows({}):
        if label in ("Map", "Data source"):
            continue
        rows.append((label, [dict(detail_rows(c))[label] if c.get("ip") else "-"
                             for c in columns]))
    print_columns(["IPv4", "IPv6"], rows)
    line("-")
    for version in (4, 6):
        if version in results:
            print("  Map (IPv{}): {}".format(version, map_link(results[version])))
    line()

    record = {"type": "my_public_ip", "time": datetime.now().isoformat(timespec="seconds"),
              "ipv4": results.get(4), "ipv6": results.get(6)}
    history.append(record)
    return record


def lookup(history, query=None):
    """Feature 2: look up any IP address or domain name."""
    if query is None:
        query = input(paint("IP address or domain (b = back): ", C.YELLOW)).strip()
    if not query or query.lower() in QUIT_WORDS:
        return None

    try:
        targets = [str(ipaddress.ip_address(query))]
    except ValueError:
        v4, v6 = resolve_domain(query)
        if not v4 and not v6:
            error('"{}" is not a valid IP address or a domain that can be resolved.'.format(query))
            return None
        ok("{} resolves to: {}".format(query, ", ".join(v4 + v6)))
        targets = v4[:1] + v6[:1]          # look up the first IPv4 and first IPv6

    record = {"type": "lookup", "query": query,
              "time": datetime.now().isoformat(timespec="seconds"), "results": []}
    for ip in targets:
        header("Lookup: " + ip)
        kind = ip_type(ipaddress.ip_address(ip))
        if kind != "Public":
            print_table([("Address", ip), ("Type", kind)])
            print(paint("  A {} address has no public location or ISP.".format(kind.lower()),
                        C.YELLOW))
            record["results"].append({"ip": ip, "type": kind})
            continue
        details, err = get_ip_details(ip)
        if err:
            error(err)
            continue
        print_table([("Address", ip),
                     ("Version", "IPv{}".format(ipaddress.ip_address(ip).version))]
                    + detail_rows(details))
        record["results"].append(details)
    line()
    history.append(record)
    return record


def analyzer(history):
    """Feature 3: offline IP / subnet analyzer."""
    text = input(paint("IP or CIDR, e.g. 192.168.1.10/26 or 2001:db8::/64 (b = back): ",
                       C.YELLOW)).strip()
    if not text or text.lower() in QUIT_WORDS:
        return None
    try:
        rows = analyze(text)
    except ValueError as exc:
        error("Invalid address or network: {}".format(exc))
        return None
    header("IP analyzer: " + text)
    print_table(rows)
    line()
    record = {"type": "analyze", "input": text,
              "time": datetime.now().isoformat(timespec="seconds"), "result": dict(rows)}
    history.append(record)
    return record


def local_info(history):
    """Feature 4: hostname and local addresses."""
    header("Local network information")
    rows = [("Hostname", socket.gethostname()),
            ("Local IPv4", local_ip(4) or "not available"),
            ("Local IPv6", local_ip(6) or "not available")]
    print_table(rows)
    line()
    record = {"type": "local", "time": datetime.now().isoformat(timespec="seconds"),
              "result": dict(rows)}
    history.append(record)
    return record


def show_history(history):
    header("History (this session)")
    if not history:
        print("  Nothing yet.")
        return
    for i, r in enumerate(history, 1):
        summary = r.get("query") or r.get("input") or ""
        print("  [{}] {}  {:<13} {}".format(i, r["time"][11:], r["type"], summary))


def export_last(history, folder="."):
    """Save the latest result as a JSON file and return the file path."""
    if not history:
        error("Nothing to export yet.")
        return None
    name = "ip_report_{}.json".format(datetime.now().strftime("%Y%m%d_%H%M%S"))
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(history[-1], f, indent=2, ensure_ascii=False)
    ok("Saved to " + path)
    return path


# ---------------------------------------------------------------------------
# Main program
# ---------------------------------------------------------------------------
def main():
    SETTINGS["color"] = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    history = []
    actions = {
        "1": lambda: my_public_ip(history),
        "2": lambda: lookup(history),
        "3": lambda: analyzer(history),
        "4": lambda: local_info(history),
        "5": lambda: show_history(history),
        "6": lambda: export_last(history),
    }
    while True:
        header("IP Address Information App")
        print("  [1] My public IPv4 / IPv6")
        print("  [2] Look up an IP address or domain")
        print("  [3] IP / subnet analyzer (offline)")
        print("  [4] Local network info")
        print("  [5] History")
        print("  [6] Export last result to JSON")
        print("  [c] Colours on/off")
        print("  [q] Quit")
        choice = input(paint("Choose: ", C.YELLOW)).strip().lower()
        if choice in actions:
            actions[choice]()
        elif choice == "c":
            SETTINGS["color"] = not SETTINGS["color"]
        elif choice in ("q", "quit"):
            print("Goodbye!")
            break
        else:
            error("Please choose 1-6, c or q.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nGoodbye!")
