import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
from datetime import datetime

import requests

IPV4_URL = "https://api.ipify.org?format=json"
IPV6_URL = "https://api6.ipify.org?format=json"
IPAPI_URL = "https://ipapi.co/{}/json/"
IPAPI_BACKUP_URL = ("http://ip-api.com/json/{}?fields=status,message,country,"
                    "countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,query")
RDAP_URL = "https://rdap.org/ip/{}"
TIMEOUT = 6
QUIT_WORDS = ("q", "quit", "b", "back")

SETTINGS = {"color": True}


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
    for label, value in rows:
        print("  " + paint("{:<{w}}".format(label, w=label_width), C.BOLD)
              + paint(": ", C.GREY) + str(value))


def print_columns(headers, rows, label_width=14, col_width=41):
    print("  " + paint("{:<{w}}".format("", w=label_width), C.BOLD)
          + "".join(paint("{:<{w}}".format(h, w=col_width), C.BOLD, C.BLUE)
                    for h in headers))
    for label, values in rows:
        cells = "".join("{:<{w}}".format(str(v)[:col_width - 1], w=col_width)
                        for v in values)
        print("  " + paint("{:<{w}}".format(label, w=label_width), C.BOLD) + cells)


def get_json(url):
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
    status, data = get_json(IPV4_URL if version == 4 else IPV6_URL)
    if status == 200 and "ip" in data:
        return data["ip"]
    return None


def normalise_ipapi(data):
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
    as_field = data.get("as") or ""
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
    status, data = get_json(IPAPI_URL.format(ip))
    if status == 200 and not data.get("error"):
        return normalise_ipapi(data), None
    first_error = data.get("reason") or data.get("error") or "HTTP {}".format(status)

    status, data = get_json(IPAPI_BACKUP_URL.format(ip))
    if status == 200 and data.get("status") == "success":
        return normalise_ipapi_backup(data), None
    second_error = data.get("message") or data.get("error") or "HTTP {}".format(status)
    return None, "ipapi.co: {} | ip-api.com: {}".format(first_error, second_error)


def ip_type(ip):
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
    text = text.strip()
    if "/" in text:
        iface = ipaddress.ip_interface(text)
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
            else:
                usable = net.num_addresses
                first, last = net.network_address, net.broadcast_address
            rows.append(("Usable hosts", "{:,}".format(usable)))
            rows.append(("Host range", "{} - {}".format(first, last)))
        else:
            rows.append(("Host range", "{} - {}".format(
                net.network_address, net.broadcast_address)))
    return rows


MAX_SUBNET_SPLITS = 256


def split_subnet(cidr, new_prefix):
    """Split an IPv4 or IPv6 CIDR network into smaller subnets of new_prefix."""
    net = ipaddress.ip_network(cidr.strip(), strict=False)
    try:
        prefix = int(str(new_prefix).lstrip("/"))
    except ValueError as exc:
        raise ValueError("New prefix must be an integer (e.g. 26).") from exc

    if prefix <= net.prefixlen or prefix > net.max_prefixlen:
        raise ValueError(
            "New prefix /{} must be between /{} and /{}.".format(
                prefix, net.prefixlen + 1, net.max_prefixlen
            )
        )

    count = 1 << (prefix - net.prefixlen)
    if count > MAX_SUBNET_SPLITS:
        raise ValueError(
            "Split produces {:,} subnets (limit is {}). Choose a smaller prefix jump.".format(
                count, MAX_SUBNET_SPLITS
            )
        )

    subnets = []
    for sub in net.subnets(new_prefix=prefix):
        if sub.version == 4:
            if sub.prefixlen <= 30:
                usable = sub.num_addresses - 2
                first, last = sub.network_address + 1, sub.broadcast_address - 1
            else:
                usable = sub.num_addresses
                first, last = sub.network_address, sub.broadcast_address
            subnets.append({
                "network": str(sub),
                "netmask": str(sub.netmask),
                "broadcast": str(sub.broadcast_address),
                "usable_hosts": usable,
                "host_range": "{} - {}".format(first, last),
            })
        else:
            subnets.append({
                "network": str(sub),
                "netmask": "/{}".format(sub.prefixlen),
                "broadcast": "-",
                "usable_hosts": sub.num_addresses,
                "host_range": "{} - {}".format(sub.network_address, sub.broadcast_address),
            })
    return subnets


def reverse_dns(ip_text):
    """Resolve an IP address to its reverse DNS (PTR) hostname."""
    ip = ipaddress.ip_address(ip_text.strip())
    result = {
        "ip": str(ip),
        "ptr_record": ip.reverse_pointer,
        "hostname": None,
        "aliases": [],
        "error": None,
    }
    try:
        hostname, aliases, _ = socket.gethostbyaddr(str(ip))
        result["hostname"] = hostname
        result["aliases"] = list(aliases)
    except (socket.herror, socket.gaierror, OSError):
        result["error"] = "No PTR record found for {}.".format(ip)
    return result


def whois_rdap(ip_text):
    """Query public RDAP (WHOIS replacement) for IP ownership metadata."""
    ip = ipaddress.ip_address(ip_text.strip())
    if ip_type(ip) != "Public":
        return {"ip": str(ip), "error": "Private or special-use IPs have no public WHOIS record."}

    status, data = get_json(RDAP_URL.format(ip))
    if status != 200 or data.get("error"):
        reason = data.get("error") or data.get("title") or "HTTP {}".format(status)
        return {"ip": str(ip), "error": "RDAP/WHOIS unavailable ({}).".format(reason)}

    cidrs = [
        "{}/{}".format(c.get("v4prefix") or c.get("v6prefix"), c.get("length"))
        for c in (data.get("cidr0_cidrs") or [])
        if (c.get("v4prefix") or c.get("v6prefix")) and c.get("length") is not None
    ]
    return {
        "ip": str(ip),
        "network_name": data.get("name") or "-",
        "handle": data.get("handle") or "-",
        "cidr": ", ".join(cidrs) or "-",
        "country": data.get("country") or "-",
        "ip_range": "{} - {}".format(
            data.get("startAddress") or "-", data.get("endAddress") or "-"
        ),
        "status": ", ".join(data.get("status") or []) or "-",
        "error": None,
    }


def ping_host(target, count=2, timeout=2):
    """Run a cross-platform ICMP ping reachability check against an IP or domain."""
    target = target.strip()
    if not target or any(ch.isspace() for ch in target) or target.startswith("-"):
        return {
            "target": target,
            "reachable": False,
            "avg_ms": None,
            "error": "Invalid host or IP address.",
        }

    is_windows = platform.system().lower() == "windows"
    if is_windows:
        cmd = ["ping", "-n", str(count), "-w", str(timeout * 1000), target]
    else:
        cmd = ["ping", "-c", str(count), "-W", str(timeout), target]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=count * timeout + 4,
            check=False,
        )
    except FileNotFoundError:
        return {
            "target": target,
            "reachable": False,
            "avg_ms": None,
            "error": "Ping command is not available on this system.",
        }
    except subprocess.TimeoutExpired:
        return {
            "target": target,
            "reachable": False,
            "avg_ms": None,
            "error": "Ping timed out.",
        }

    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    times = [float(m) for m in re.findall(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", output, re.I)]
    avg_ms = round(sum(times) / len(times), 2) if times else None
    reachable = proc.returncode == 0
    return {
        "target": target,
        "reachable": reachable,
        "avg_ms": avg_ms,
        "error": None if reachable else "Host unreachable or did not reply to ping.",
    }


def map_link(details):
    lat, lon = details.get("latitude"), details.get("longitude")
    if lat is None or lon is None:
        return "-"
    return "https://www.openstreetmap.org/?mlat={0}&mlon={1}#map=11/{0}/{1}".format(lat, lon)


def detail_rows(details):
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


def local_ip(version):
    family = socket.AF_INET if version == 4 else socket.AF_INET6
    target = ("8.8.8.8", 80) if version == 4 else ("2001:4860:4860::8888", 80)
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.connect(target)
            return s.getsockname()[0]
    except OSError:
        return None


def resolve_domain(name):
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


def my_public_ip(history):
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
            results[version] = dict(details or {}, ip=ip)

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
        targets = v4[:1] + v6[:1]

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
    if not history:
        error("Nothing to export yet.")
        return None
    name = "ip_report_{}.json".format(datetime.now().strftime("%Y%m%d_%H%M%S"))
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(history[-1], f, indent=2, ensure_ascii=False)
    ok("Saved to " + path)
    return path


def subnet_splitter(history, cidr=None, new_prefix=None):
    """Interactive menu action for splitting a CIDR network into smaller subnets (B-03)."""
    if cidr is None:
        cidr = input(paint("Network CIDR, e.g. 192.168.1.0/24 (b = back): ", C.YELLOW)).strip()
    if not cidr or cidr.lower() in QUIT_WORDS:
        return None
    if new_prefix is None:
        new_prefix = input(paint("New prefix length, e.g. 26 (b = back): ", C.YELLOW)).strip()
    if not new_prefix or str(new_prefix).lower() in QUIT_WORDS:
        return None

    try:
        subnets = split_subnet(cidr, new_prefix)
    except ValueError as exc:
        error("Could not split network: {}".format(exc))
        return None

    header("Subnet splitter: {} -> /{}".format(cidr, str(new_prefix).lstrip("/")))
    for idx, sub in enumerate(subnets, 1):
        print_table([
            ("Subnet #{}".format(idx), sub["network"]),
            ("Subnet mask", sub["netmask"]),
            ("Broadcast", sub["broadcast"]),
            ("Usable hosts", "{:,}".format(sub["usable_hosts"])),
            ("Host range", sub["host_range"]),
        ])
        if idx < len(subnets):
            line("-")
    line()
    record = {
        "type": "subnet_split",
        "input": "{} -> /{}".format(cidr, str(new_prefix).lstrip("/")),
        "time": datetime.now().isoformat(timespec="seconds"),
        "subnets": subnets,
    }
    history.append(record)
    return record


def ping_tool(history, target=None):
    """Interactive menu action for checking host reachability via ping (B-01)."""
    if target is None:
        target = input(paint("IP address or domain to ping (b = back): ", C.YELLOW)).strip()
    if not target or target.lower() in QUIT_WORDS:
        return None

    header("Ping / reachability: " + target)
    print(paint("  Sending ICMP echo requests...", C.GREY))
    result = ping_host(target)
    status_text = paint("Reachable", C.GREEN) if result["reachable"] else paint("Unreachable", C.RED)
    rows = [("Target", result["target"]), ("Status", status_text)]
    if result["avg_ms"] is not None:
        rows.append(("Average latency", "{} ms".format(result["avg_ms"])))
    if result["error"]:
        rows.append(("Details", result["error"]))
    print_table(rows)
    line()
    record = {
        "type": "ping",
        "query": target,
        "time": datetime.now().isoformat(timespec="seconds"),
        "result": result,
    }
    history.append(record)
    return record


def reverse_dns_lookup(history, ip_text=None):
    """Interactive menu action for reverse DNS (PTR) and RDAP/WHOIS lookup (B-02)."""
    if ip_text is None:
        ip_text = input(paint("IP address for reverse DNS / WHOIS lookup (b = back): ", C.YELLOW)).strip()
    if not ip_text or ip_text.lower() in QUIT_WORDS:
        return None

    try:
        ptr = reverse_dns(ip_text)
        whois = whois_rdap(ip_text)
    except ValueError as exc:
        error("Invalid IP address: {}".format(exc))
        return None

    header("Reverse DNS (PTR) & WHOIS: " + ptr["ip"])
    rows = [
        ("IP address", ptr["ip"]),
        ("PTR record", ptr["ptr_record"]),
        ("Hostname", ptr["hostname"] or "not found"),
    ]
    if ptr["aliases"]:
        rows.append(("Aliases", ", ".join(ptr["aliases"])))
    if ptr["error"]:
        rows.append(("PTR note", ptr["error"]))
    if whois.get("error"):
        rows.append(("WHOIS / RDAP", whois["error"]))
    else:
        rows.extend([
            ("Network name", whois["network_name"]),
            ("WHOIS handle", whois["handle"]),
            ("CIDR block", whois["cidr"]),
            ("IP range", whois["ip_range"]),
            ("Country", whois["country"]),
            ("Status", whois["status"]),
        ])
    print_table(rows)
    line()
    record = {
        "type": "reverse_dns",
        "query": ptr["ip"],
        "time": datetime.now().isoformat(timespec="seconds"),
        "result": ptr,
        "whois": whois,
    }
    history.append(record)
    return record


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
        "7": lambda: subnet_splitter(history),
        "8": lambda: ping_tool(history),
        "9": lambda: reverse_dns_lookup(history),
    }
    while True:
        header("IP Address Information App")
        print("  [1] My public IPv4 / IPv6")
        print("  [2] Look up an IP address or domain")
        print("  [3] IP / subnet analyzer (offline)")
        print("  [4] Local network info")
        print("  [5] History")
        print("  [6] Export last result to JSON")
        print("  [7] Split a network into subnets (offline)")
        print("  [8] Ping / reachability test")
        print("  [9] Reverse DNS (PTR) & WHOIS lookup")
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
            error("Please choose 1-9, c or q.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nGoodbye!")
