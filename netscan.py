#!/usr/bin/env python3
"""Home network security scanner — pure Python standard library, zero dependencies.

Discovers the devices on your own home LAN, checks which TCP ports each one
exposes, grabs service banners where possible, and turns the result into a
plain-language security report (console + Markdown + JSON).

How it works:
  1. Host discovery  — threaded ICMP ping sweep, cross-checked against the
                       ARP cache (catches hosts that ignore ping).
  2. Port scan       — TCP connect scan of a curated list of ports that
                       matter for home-network security (Telnet, RTSP,
                       SMB, RDP, MQTT, router/IoT web panels, ...).
  3. Fingerprinting  — reverse-DNS hostname, MAC vendor (OUI), banner grab
                       for HTTP/RTSP and greeting-banner services.
  4. Findings        — rule engine that converts open ports into severity-
                       rated findings with concrete advice.

Only scan networks you own or are explicitly authorised to test.

Usage:
    python netscan.py [--subnet 192.168.1.0/24] [--outdir output]
                      [--timeout 0.7] [--no-ping]
"""

import argparse
import concurrent.futures
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import uuid
from datetime import datetime

# --------------------------------------------------------------------------
# Curated port list: port -> (service, why it matters)
# --------------------------------------------------------------------------
PORTS = {
    21: ("FTP", "file transfer, credentials in cleartext"),
    22: ("SSH", "secure remote shell"),
    23: ("Telnet", "remote shell, everything in cleartext"),
    53: ("DNS", "name resolution (expected on a router)"),
    80: ("HTTP", "web interface, unencrypted"),
    443: ("HTTPS", "web interface, encrypted"),
    445: ("SMB", "Windows file sharing"),
    554: ("RTSP", "camera/media streaming"),
    1883: ("MQTT", "IoT message broker, often unauthenticated"),
    3306: ("MySQL", "database"),
    3389: ("RDP", "Windows remote desktop"),
    5000: ("HTTP-alt", "often NAS / dev servers / AirPlay"),
    8000: ("HTTP-alt", "often IP-camera or dev web panels"),
    8080: ("HTTP-alt", "often router/IoT web panels"),
    8443: ("HTTPS-alt", "alternate HTTPS panels"),
    8554: ("RTSP-alt", "alternate camera streaming port"),
    8899: ("ONVIF", "IP-camera ONVIF device service"),
    9000: ("HTTP-alt", "often NAS / IoT panels"),
    9090: ("HTTP-alt", "often NAS / media panels"),
    34567: ("DVR", "DVR/NVR service with a history of default credentials"),
    37777: ("DVR", "Dahua-style DVR/NVR service"),
    49152: ("UPnP", "UPnP can silently open ports to the internet"),
}

# Small built-in OUI (MAC prefix) table — enough for typical home gear.
OUI_VENDORS = {
    "88:E0:56": "Huawei", "00:E0:FC": "Huawei", "48:DB:50": "Huawei",
    "8C:34:FD": "Huawei", "C4:07:2F": "Huawei",
    "F4:F5:E8": "Google", "94:EB:2C": "Google", "3C:28:6D": "Google",
    "00:1B:63": "Apple", "3C:15:C2": "Apple", "A4:83:E7": "Apple",
    "F0:DB:E2": "Apple", "8C:85:90": "Apple", "AC:BC:32": "Apple",
    "00:16:CB": "Apple", "D0:81:7A": "Apple",
    "8C:3B:AD": "Samsung", "00:1A:8A": "Samsung", "5C:3C:27": "Samsung",
    "78:25:AD": "Samsung", "E8:50:8B": "Samsung",
    "64:09:80": "Xiaomi", "78:11:DC": "Xiaomi", "F8:A4:5F": "Xiaomi",
    "50:8F:4C": "Xiaomi", "04:CF:8C": "Xiaomi",
    "B0:95:8E": "TP-Link", "50:3E:AA": "TP-Link", "1C:61:B4": "TP-Link",
    "98:DA:C4": "TP-Link", "E8:48:B8": "TP-Link",
    "74:56:3C": "Giga-Byte (PC motherboard)", "18:C0:4D": "Giga-Byte",
    "00:0C:29": "VMware", "00:50:56": "VMware",
    "52:54:00": "QEMU/KVM virtual",
    "DC:A6:32": "Raspberry Pi", "B8:27:EB": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "D8:A0:1D": "Espressif (ESP32/ESP8266 IoT)", "24:6F:28": "Espressif",
    "7C:DF:A1": "Espressif", "8C:AA:B5": "Espressif",
    "D8:BF:C0": "Espressif",
    "10:52:1C": "Tuya Smart (IoT)", "44:44:5F": "Tuya Smart (IoT)",
    "84:F3:EB": "Espressif/Tuya (IoT)",
    "00:17:88": "Philips Hue", "EC:B5:FA": "Philips Hue",
    "04:D4:C4": "Asus", "2C:4D:54": "Asus", "04:92:26": "Asus",
    "C8:D3:A3": "D-Link", "1C:7E:E5": "D-Link",
    "E0:63:DA": "Ubiquiti", "24:A4:3C": "Ubiquiti",
    "00:24:E4": "Withings", "70:EE:50": "Netgear", "A0:63:91": "Netgear",
    "C0:FF:D4": "Netgear",
    "74:D4:35": "Giga-Byte", "1C:1B:0D": "Giga-Byte",
    "00:E0:4C": "Realtek", "52:54:00:12": "virtual",
}

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

# --------------------------------------------------------------------------
# Findings rules: port -> (severity, title, advice)
# --------------------------------------------------------------------------
PORT_FINDINGS = {
    23: ("high", "Telnet is open",
         "Telnet sends passwords in cleartext and is a classic botnet entry "
         "point. Disable it on this device; use SSH instead."),
    21: ("medium", "FTP is open",
         "FTP sends credentials in cleartext. Prefer SFTP/FTPS, and never "
         "expose FTP to the internet."),
    554: ("medium", "RTSP camera stream port is open",
          "Anyone on the LAN who can guess or bypass the camera password can "
          "watch the stream. Set a strong, unique camera password, disable "
          "RTSP/ONVIF if you don't use them, and never port-forward this."),
    8554: ("medium", "RTSP camera stream port (alt) is open",
           "Same risk as RTSP on 554: strong password, disable if unused, "
           "never expose to the internet."),
    445: ("medium", "SMB file sharing is open",
          "Make sure sharing requires authentication (no guest access), SMBv1 "
          "is disabled, and shared folders contain nothing sensitive."),
    3389: ("medium", "Remote Desktop (RDP) is open",
           "Fine inside a LAN with a strong password and Network Level "
           "Authentication — dangerous if ever forwarded to the internet."),
    1883: ("medium", "MQTT broker is open",
           "MQTT is frequently left unauthenticated. Require a username and "
           "password, or bind it to localhost only."),
    34567: ("medium", "DVR/NVR service port is open",
            "This DVR protocol family has a long history of default and "
            "hardcoded credentials. Change the password and keep the "
            "firmware updated."),
    37777: ("medium", "DVR/NVR service port is open",
            "This DVR protocol family has a long history of default and "
            "hardcoded credentials. Change the password and keep the "
            "firmware updated."),
    8899: ("low", "ONVIF camera service is open",
           "ONVIF lets apps control the camera. If you enabled it on purpose, "
           "protect it with a strong password; if not, turn it off."),
    80: ("low", "Unencrypted HTTP interface",
         "This device serves a web interface over plain HTTP — logins can be "
         "sniffed on the LAN. Prefer HTTPS where offered."),
    8000: ("low", "Unencrypted HTTP interface (alt port)",
           "Web panel on an alternate port over plain HTTP. Check what it "
           "administers and whether it needs a password."),
    8080: ("low", "Unencrypted HTTP interface (alt port)",
           "Web panel on an alternate port over plain HTTP. Check what it "
           "administers and whether it needs a password."),
    5000: ("low", "Service on port 5000",
           "Commonly a NAS or development web panel. Verify what it is and "
           "that it requires a login."),
    49152: ("low", "UPnP is present",
            "UPnP lets devices open internet-facing ports by themselves. "
            "Consider disabling UPnP on the router unless you need it."),
    3306: ("medium", "MySQL database port is open",
           "A database should rarely listen on the LAN. Bind it to localhost "
           "or restrict it by firewall if it isn't needed remotely."),
    22: ("info", "SSH is open",
         "Normal for managed devices. Prefer key authentication and disable "
         "password login if the device allows it."),
    443: ("info", "HTTPS interface",
          "Encrypted web interface — the preferred way to administer a device."),
    53: ("info", "DNS service",
         "Expected on a home router. (A DNS server open to the *internet* "
         "would be a problem; on the LAN it is normal.)"),
}


# --------------------------------------------------------------------------
# Network helpers
# --------------------------------------------------------------------------
def local_ip() -> str:
    """Best-effort primary LAN IP of this machine."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return socket.gethostbyname(socket.gethostname())
    finally:
        s.close()


def own_mac() -> str:
    mac = uuid.getnode()
    return ":".join(f"{(mac >> shift) & 0xFF:02X}" for shift in range(40, -1, -8))


def ping(ip: str, timeout_ms: int = 600) -> bool:
    if platform.system().lower().startswith("win"):
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout_ms / 1000 + 3)
        return r.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def arp_table() -> dict:
    """Parse the system ARP cache into {ip: mac}."""
    table = {}
    outputs = []
    try:
        outputs.append(subprocess.run(["arp", "-a"], capture_output=True,
                                      text=True, timeout=15).stdout)
    except OSError:
        pass
    if not platform.system().lower().startswith("win"):
        try:
            outputs.append(subprocess.run(["ip", "neigh"], capture_output=True,
                                          text=True, timeout=15).stdout)
        except OSError:
            pass
    ip_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
    mac_re = re.compile(r"([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})")
    for out in outputs:
        for line in out.splitlines():
            ipm, macm = ip_re.search(line), mac_re.search(line)
            if ipm and macm:
                mac = macm.group(1).replace("-", ":").upper()
                if mac != "FF:FF:FF:FF:FF:FF":
                    table[ipm.group(1)] = mac
    return table


def hostname_of(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def vendor_of(mac: str) -> str:
    if not mac:
        return ""
    return OUI_VENDORS.get(mac[:8].upper(), "")


# --------------------------------------------------------------------------
# Scanning
# --------------------------------------------------------------------------
def discover_hosts(network: ipaddress.IPv4Network, do_ping: bool = True) -> list:
    candidates = [str(h) for h in network.hosts()]
    alive = set()
    if do_ping:
        with concurrent.futures.ThreadPoolExecutor(max_workers=100) as ex:
            for ip, ok in zip(candidates, ex.map(ping, candidates)):
                if ok:
                    alive.add(ip)
    # ARP cache catches hosts that ignore ping but answered ARP.
    arp = arp_table()
    for ip in candidates:
        if ip in arp:
            alive.add(ip)
    me = local_ip()
    if me in candidates:
        alive.add(me)
    return sorted(alive, key=lambda s: ipaddress.IPv4Address(s))


def tcp_connect(ip: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def grab_banner(ip: str, port: int) -> str:
    """Lightweight banner grab: greeting banners, HTTP Server header, RTSP."""
    try:
        with socket.create_connection((ip, port), timeout=1.5) as s:
            s.settimeout(1.5)
            if port in (80, 8000, 8080, 5000, 9000, 9090, 49152):
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            elif port in (554, 8554):
                s.sendall(b"OPTIONS rtsp://x/ RTSP/1.0\r\nCSeq: 1\r\n\r\n")
            data = s.recv(512).decode("utf-8", "replace")
    except OSError:
        return ""
    for line in data.splitlines():
        if line.lower().startswith(("server:", "http/", "rtsp/", "ssh-", "220")):
            return line.strip()[:110]
    first = data.strip().splitlines()
    return first[0].strip()[:110] if first else ""


def scan_host(ip: str, timeout: float, arp: dict, my_ip: str) -> dict:
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
        results = list(ex.map(lambda p: (p, tcp_connect(ip, p, timeout)), PORTS))
    open_ports = []
    for port, is_open in results:
        if is_open:
            service, note = PORTS[port]
            open_ports.append({"port": port, "service": service, "note": note,
                               "banner": grab_banner(ip, port)})
    mac = own_mac() if ip == my_ip else arp.get(ip, "")
    return {
        "ip": ip,
        "hostname": hostname_of(ip),
        "mac": mac,
        "vendor": vendor_of(mac),
        "is_this_machine": ip == my_ip,
        "open_ports": sorted(open_ports, key=lambda d: d["port"]),
    }


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------
def build_findings(hosts: list, network: ipaddress.IPv4Network) -> list:
    findings = []
    gateway = str(network.network_address + 1)
    for host in hosts:
        for p in host["open_ports"]:
            rule = PORT_FINDINGS.get(p["port"])
            if rule:
                sev, title, advice = rule
                findings.append({
                    "severity": sev, "host": host["ip"], "port": p["port"],
                    "title": title, "advice": advice,
                })
            else:
                findings.append({
                    "severity": "info", "host": host["ip"], "port": p["port"],
                    "title": f"Open port {p['port']} ({p['service']})",
                    "advice": f"Service note: {p['note']}. Verify it is "
                              f"something you installed and want running.",
                })
        if host["ip"] == gateway and len(host["open_ports"]) >= 6:
            findings.append({
                "severity": "low", "host": host["ip"], "port": None,
                "title": "Router exposes many services",
                "advice": "This looks like the router/gateway and it answers on "
                          "several ports. Keep its firmware updated, change the "
                          "default admin password, and disable remote (WAN) "
                          "administration.",
            })
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]],
                                 ipaddress.IPv4Address(f["host"])))
    return findings


def guess_role(host: dict, network: ipaddress.IPv4Network) -> str:
    ports = {p["port"] for p in host["open_ports"]}
    if host["ip"] == str(network.network_address + 1):
        return "router / gateway (likely)"
    if ports & {554, 8554, 8899, 34567, 37777}:
        return "IP camera / DVR (likely)"
    if host["is_this_machine"]:
        return "this computer"
    if 445 in ports or 3389 in ports:
        return "Windows PC (likely)"
    if 1883 in ports:
        return "IoT hub / smart-home device (likely)"
    return ""


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------
def print_report(meta: dict, hosts: list, findings: list) -> None:
    print(f"\n=== Home network scan — {meta['subnet']} — {meta['when']} ===")
    print(f"Scanned from {meta['scanner_ip']} | {len(hosts)} device(s) found\n")
    for h in hosts:
        label = h["hostname"] or h["vendor"] or "unknown device"
        ports = ", ".join(f"{p['port']}/{p['service']}" for p in h["open_ports"]) or "none of the checked ports"
        print(f"  {h['ip']:<16} {label:<38} [{ports}]")
    print("\n--- Findings (most severe first) ---")
    if not findings:
        print("  Nothing flagged. (This scan only covers the listed TCP ports.)")
    for f in findings:
        where = f"{f['host']}:{f['port']}" if f["port"] else f["host"]
        print(f"  [{f['severity'].upper():<6}] {where:<22} {f['title']}")
    print()


def markdown_report(meta: dict, hosts: list, findings: list,
                      network: ipaddress.IPv4Network) -> str:
    lines = [
        "# Home Network Scan Report",
        "",
        f"- **Date:** {meta['when']}",
        f"- **Subnet scanned:** {meta['subnet']}",
        f"- **Scanner host:** {meta['scanner_ip']}",
        f"- **Devices found:** {len(hosts)}",
        "",
        "## Devices",
        "",
        "| IP | Hostname | Vendor | Role (guess) | Open ports |",
        "|---|---|---|---|---|",
    ]
    for h in hosts:
        ports = ", ".join(f"{p['port']} ({p['service']})" for p in h["open_ports"]) or "—"
        lines.append(f"| {h['ip']} | {h['hostname'] or '—'} | {h['vendor'] or '—'} | "
                     f"{guess_role(h, network) or '—'} | {ports} |")
    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("No findings from the rule set for the scanned ports.")
    for f in findings:
        where = f"{f['host']}:{f['port']}" if f["port"] else f["host"]
        lines += [f"### [{f['severity'].upper()}] {f['title']} — `{where}`", "",
                  f["advice"], ""]
    lines += [
        "## Notes",
        "",
        "- Only the curated TCP port list in `netscan.py` is checked; UDP "
        "services and unlisted ports are out of scope.",
        "- A device that ignores ping and has no listed port open may not "
        "appear. Role labels are heuristics, not identification.",
        "- Scan only networks you own or are authorised to test.",
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="Scan your own home network and "
                                                 "report security findings.")
    ap.add_argument("--subnet", help="CIDR to scan (default: /24 of this "
                                     "machine's LAN IP)")
    ap.add_argument("--outdir", default="output", help="report directory "
                                                       "(default: output)")
    ap.add_argument("--timeout", type=float, default=0.7,
                    help="TCP connect timeout in seconds (default: 0.7)")
    ap.add_argument("--no-ping", action="store_true",
                    help="skip the ping sweep (rely on ARP cache + port probes)")
    args = ap.parse_args()

    my_ip = local_ip()
    network = ipaddress.ip_network(args.subnet or f"{my_ip}/24", strict=False)
    if network.num_addresses > 1024:
        print("error: subnet too large for a home scan (max /22)", file=sys.stderr)
        return 1

    print(f"Discovering hosts on {network} ...")
    hosts_ips = discover_hosts(network, do_ping=not args.no_ping)
    arp = arp_table()
    print(f"{len(hosts_ips)} host(s) alive. Scanning ports ...")

    hosts = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        hosts = list(ex.map(lambda ip: scan_host(ip, args.timeout, arp, my_ip),
                            hosts_ips))
    hosts.sort(key=lambda h: ipaddress.IPv4Address(h["ip"]))

    findings = build_findings(hosts, network)
    meta = {"when": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "subnet": str(network), "scanner_ip": my_ip}

    print_report(meta, hosts, findings)

    os.makedirs(args.outdir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    md_path = os.path.join(args.outdir, f"scan_report_{stamp}.md")
    json_path = os.path.join(args.outdir, f"scan_report_{stamp}.json")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(markdown_report(meta, hosts, findings, network))
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "hosts": hosts, "findings": findings},
                  f, indent=2, default=str)
    print(f"Reports written: {md_path} , {json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
