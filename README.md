# IP Address Information App

**DEVASC Project Activity 3: Social Coding, Option 2 (New Code: IPv4/IPv6 Address Application)**

A Python prototype for network technicians. It shows the computer's current public **IPv4 and IPv6** addresses with **geolocation, ISP, ASN and country code**. It can also look up any IP or domain, analyse IP addresses and subnets offline, and save results to JSON.

No API key is needed. All the REST APIs used are free and public.

## REST APIs used

| API | Endpoint | What we use it for |
|-----|----------|--------------------|
| ipify | `GET https://api.ipify.org?format=json` | Public IPv4 address |
| ipify | `GET https://api6.ipify.org?format=json` | Public IPv6 address (works only if the network has IPv6) |
| ipapi.co | `GET https://ipapi.co/<ip>/json/` | City, region, country, country code, coordinates, time zone, ISP/org, ASN |
| ip-api.com | `GET http://ip-api.com/json/<ip>` | Backup source when ipapi.co is down or rate-limited |

Example response from ipapi.co (shortened):
```json
{ "ip": "8.8.8.8", "city": "Mountain View", "country_code": "US",
  "latitude": 37.42, "longitude": -122.08, "asn": "AS15169", "org": "GOOGLE" }
```

## Features

1. **My public IPv4 / IPv6**: both addresses side by side, each with location, ISP and ASN.
2. **Lookup**: any IP address or domain name. Domains are resolved to IPv4/IPv6 first. Private, loopback and similar addresses are detected and not sent to the API.
3. **IP / subnet analyzer (offline)**: address type (public, private, loopback, link-local, multicast), IPv4 class, binary, hex, expanded/compressed IPv6 and reverse-DNS name. For CIDR input it also shows the network, subnet mask, wildcard mask, broadcast, usable hosts and host range.
4. **Local network info**: hostname and the local IPv4/IPv6 address in use.
5. **Map link** (OpenStreetMap) for every geolocated address.
6. **Automatic backup API** if the main one fails.
7. **Coloured, table-formatted output**, which can be switched off.
8. **History** of the session and **export** of the last result to a JSON file.
9. **Friendly errors** for no internet, timeouts, no IPv6 and invalid input. The app never crashes with a traceback.
10. **Subnet splitter (offline)** *(Activity 4, B-03)*: split any IPv4 or IPv6 CIDR network into smaller subnets (e.g., `/24` into four `/26`s) with masks, broadcast addresses, usable host counts, and host ranges.
11. **Ping / reachability test** *(Activity 4, B-01)*: cross-platform ICMP ping check with average latency parsing.
12. **Reverse DNS (PTR) & WHOIS (RDAP) lookup** *(Activity 4, B-02)*: resolve an IP address back to its hostname, PTR record, and public RDAP network ownership details.
13. **Automated CI/CD Pipeline** *(Activity 4, B-12)*: GitHub Actions workflow (`.github/workflows/ci.yml`) automatically runs `ruff` linting, syntax checks, and all 36 unit tests on Python 3.10, 3.11, and 3.12 for every push and pull request to `main`, and packages a release `.zip` artifact on `main` only after all tests pass.

## Project structure

```
ip-address-app/
├── .github/
│   └── workflows/
│       └── ci.yml        # GitHub Actions CI/CD (lint, test, package)
├── ip_info_app.py        # the application
├── test_ip_info_app.py   # 36 unit tests (offline, mocked APIs)
├── BACKLOG.md            # future enhancements & Activity 4 status
├── CONTRIBUTING.md       # our GitHub branch / pull request workflow
├── requirements.txt
└── .gitignore
```

## Setup (DEVASC VM or any computer with Python 3.8+)

```bash
pip3 install -r requirements.txt
python3 ip_info_app.py
```

## Example session

```
======================================================================
 IP Address Information App
======================================================================
  [1] My public IPv4 / IPv6
  [2] Look up an IP address or domain
  [3] IP / subnet analyzer (offline)
  [4] Local network info
  [5] History
  [6] Export last result to JSON
  [7] Split a network into subnets (offline)
  [8] Ping / reachability test
  [9] Reverse DNS (PTR) & WHOIS lookup
  [c] Colours on/off
  [q] Quit
Choose: 3
IP or CIDR, e.g. 192.168.1.10/26 or 2001:db8::/64 (b = back): 192.168.1.10/26
======================================================================
 IP analyzer: 192.168.1.10/26
======================================================================
  Address           : 192.168.1.10
  Type              : Private
  Class             : C
  Binary            : 11000000.10101000.00000001.00001010
  Network           : 192.168.1.0/26
  Subnet mask       : 255.255.255.192
  Wildcard mask     : 0.0.0.63
  Broadcast         : 192.168.1.63
  Usable hosts      : 62
  Host range        : 192.168.1.1 - 192.168.1.62
```

> **Note on IPv6:** If your home, school or VM network has no IPv6, option 1 shows "not available" for IPv6. This is expected. You can still look up and analyse IPv6 addresses with options 2 and 3, for example `2001:4860:4860::8888`.

## Running the tests

```bash
python3 -m unittest -v
```
The REST APIs are replaced with fake responses (`unittest.mock`), so the tests run offline and use none of the free API limits. They cover the analyzer, both APIs, the backup API, no IPv6, timeouts, domain lookups, bad input and export.

## How the code is organised (for the next team)

- **Constants** (API URLs, timeout) are at the top. To change provider, edit these and the matching `normalise_*` function.
- **API layer:** `get_json()` sends one request and turns network errors into a message. `get_public_ip()` uses ipify. `get_ip_details()` tries ipapi.co, then ip-api.com. Both responses are converted into the same dictionary keys by `normalise_ipapi()` and `normalise_ipapi_backup()`, so the rest of the app does not care which API answered.
- **Offline analysis:** `analyze()`, `ip_type()` and `ipv4_class()` use Python's built-in `ipaddress` module.
- **Output helpers:** `print_table()`, `print_columns()`, `header()` and `paint()` for colours.
- **Menu actions:** `my_public_ip`, `lookup`, `analyzer`, `local_info`, `show_history` and `export_last`, wired together in `main()`.

To add a feature, create a branch, write a function, add it to the `actions` dict in `main()`, add a unit test and open a pull request (see `CONTRIBUTING.md`).
