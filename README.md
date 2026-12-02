# Home Network Security Scanner

A home-network scanner written in **pure Python standard library — zero dependencies**. It discovers the devices on your LAN, checks which services each one exposes, and converts the raw results into a plain-language security report with severity-rated findings and concrete advice.

> ⚠️ **Only scan networks you own or are explicitly authorised to test.** Port scanning other people's networks can be illegal and is definitely unfriendly. This tool is for auditing *your own* home network.

## Why this exists

Most home networks accumulate devices — routers, cameras, smart TVs, IoT gadgets, old PCs — and nobody keeps track of what each one exposes. A camera with its stream port open and a default password, a router still on plain HTTP, a forgotten file-sharing service: these are the doors home networks actually get broken into through. This tool is a flashlight: it shows you what's on your network and which of those doors deserve attention.

## How it works

1. **Discovery** — a threaded ICMP ping sweep of the subnet, cross-checked against the system ARP cache, so hosts that ignore ping still show up.
2. **Port scan** — TCP connect scan of a curated port list chosen for home-network security: Telnet, FTP, SMB, RDP, RTSP/ONVIF (cameras), MQTT (IoT), DVR services, UPnP, router/NAS web panels, and more.
3. **Fingerprinting** — reverse-DNS hostname, hardware vendor from the MAC OUI prefix, and a lightweight banner grab (HTTP `Server` header, RTSP, greeting banners).
4. **Findings** — a rule engine turns open ports into findings: severity (high → info), what it means, and what to do about it.

## Example: a real scan of my own network

```
=== Home network scan — 192.168.18.0/24 — 2026-12-03 02:54:05 ===
Scanned from 192.168.18.12 | 6 device(s) found

  192.168.18.1     Huawei              [53/DNS, 80/HTTP]
  192.168.18.12    JethroPC            [22/SSH, 445/SMB]
  192.168.18.27    DESKTOP-C38P9MN     [22/SSH, 445/SMB, 3389/RDP]
  192.168.18.99    unknown device      [none of the checked ports]
  192.168.18.109   unknown device      [none of the checked ports]
  192.168.18.145   unknown device      [49152/UPnP]

--- Findings (most severe first) ---
  [MEDIUM] 192.168.18.12:445    SMB file sharing is open
  [MEDIUM] 192.168.18.27:445    SMB file sharing is open
  [MEDIUM] 192.168.18.27:3389   Remote Desktop (RDP) is open
  [LOW   ] 192.168.18.1:80      Unencrypted HTTP interface
  [LOW   ] 192.168.18.145:49152 UPnP is present
  [INFO  ] 192.168.18.1:53      DNS service
  [INFO  ] 192.168.18.12:22     SSH is open
  [INFO  ] 192.168.18.27:22     SSH is open
```

The full Markdown report from this run is in [examples/example_report.md](examples/example_report.md). Reading it afterwards: `.109` is an IP camera with ONVIF/RTSP disabled — the scan confirms nothing on it is listening. `.145` is a smart device announcing UPnP. `.27` is a second Windows desktop with Remote Desktop enabled — fine on a LAN, worth knowing about.

## Usage

Requires Python 3.9+. No packages to install.

```bash
# Scan the /24 around your own machine's LAN address
python netscan.py

# Scan a specific subnet, custom output folder
python netscan.py --subnet 192.168.1.0/24 --outdir reports

# Faster/slower connect timeout, or skip ping (ARP cache only)
python netscan.py --timeout 0.4
python netscan.py --no-ping
```

Outputs in the output directory: `scan_report_<timestamp>.md` (human-readable) and `scan_report_<timestamp>.json` (machine-readable, for diffing scans over time or feeding other tools).

## Design notes

- **Zero dependencies is a feature.** Everything — ping sweep, ARP parsing, connect scan, banner grab, vendor lookup, report generation — is built on `socket`, `subprocess`, `ipaddress`, and `concurrent.futures`. It runs anywhere Python does, including a fresh Windows install.
- **Connect scan, not SYN scan.** A raw-packet scanner (like nmap's default) needs admin rights and packet-capture drivers on Windows. A connect scan works unprivileged everywhere, at the cost of being more visible in logs — acceptable when the network is yours.
- **Heuristics are labelled as heuristics.** Role guesses ("IP camera, likely") come from port signatures and say "likely" for a reason; MAC-vendor lookup uses a small built-in OUI table covering common home gear.

## Limitations

- TCP only, curated port list only — UDP services (mDNS, SSDP discovery, SNMP) are out of scope for now.
- A device that ignores ping, has no listed port open, and ages out of the ARP cache can be missed.
- Banner grabs are best-effort; TLS services are identified by port, not by handshake.

## Roadmap ideas

- Diff two JSON reports to highlight *what changed* since the last scan
- Optional UDP probes for mDNS/SSDP device identification
- Default-credential *self-check* for your own camera (opt-in, explicit)

## Author

**Jethro Bharata** — [@jethrobrt](https://github.com/jethrobrt)

## License

MIT — see [LICENSE](LICENSE).
