# Product Backlog: Future Enhancements (Project Activity 4)

Priority: **H** = high, **M** = medium, **L** = low. Size uses story points (1 = a few hours, 5 = about a full sprint).

| ID | User story | Priority | Size | Status |
|----|-----------|:--------:|:----:|:------:|
| B-01 | As a technician, I want a **ping / reachability test** for the looked-up IP so I can check that the host is up. | H | 2 | Done (Activity 4) |
| B-02 | As a technician, I want **reverse DNS (PTR)** and **WHOIS (RDAP)** results for an IP so I know who owns it. | H | 3 | Done (Activity 4) |
| B-03 | As a technician, I want to **split a network into subnets** (e.g. a /24 into four /26) in the analyzer. | H | 3 | Done (Activity 4) |
| B-04 | As a technician, I want to **look up a list of IPs from a file** (CSV in, CSV out) to save time. | M | 3 | Backlog |
| B-05 | As a technician, I want a **VPN / proxy / Tor detection** flag so I can spot hidden connections. | M | 2 | Backlog |
| B-06 | As a user, I want the location shown on an **HTML map** (folium/Leaflet) instead of only a link. | M | 3 | Backlog |
| B-07 | As a user, I want **history saved between sessions** (SQLite or JSON file). | M | 2 | Backlog |
| B-08 | As a technician, I want **IP change monitoring** that alerts me when the public IP changes (useful for dynamic IPs). | M | 3 | Backlog |
| B-09 | As a user, I want a **web or GUI version** (Flask or Tkinter) so I don't need the terminal. | M | 5 | Backlog |
| B-10 | As a user, I want to **export to CSV and PDF** besides JSON. | L | 2 | Backlog |
| B-11 | As a technician, I want **command-line arguments** (`ip_info_app.py --lookup 8.8.8.8 --json`) so it can be used in scripts. | L | 2 | Backlog |
| B-12 | As a developer, I want **GitHub Actions** to run the unit tests on every pull request. | H | 2 | Done (Activity 4) |
| B-13 | As a developer, I want to **cache API results** for a few minutes to stay under the free rate limits. | M | 2 | Backlog |
