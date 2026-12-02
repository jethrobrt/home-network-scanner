# Home Network Scan Report

- **Date:** 2026-12-03 02:54:05
- **Subnet scanned:** 192.168.18.0/24
- **Scanner host:** 192.168.18.12
- **Devices found:** 6

## Devices

| IP | Hostname | Vendor | Role (guess) | Open ports |
|---|---|---|---|---|
| 192.168.18.1 | — | Huawei | router / gateway (likely) | 53 (DNS), 80 (HTTP) |
| 192.168.18.12 | JethroPC | Giga-Byte (PC motherboard) | this computer | 22 (SSH), 445 (SMB) |
| 192.168.18.27 | DESKTOP-C38P9MN | Giga-Byte (PC motherboard) | Windows PC (likely) | 22 (SSH), 445 (SMB), 3389 (RDP) |
| 192.168.18.99 | — | — | — | — |
| 192.168.18.109 | — | — | — | — |
| 192.168.18.145 | — | — | — | 49152 (UPnP) |

## Findings

### [MEDIUM] SMB file sharing is open — `192.168.18.12:445`

Make sure sharing requires authentication (no guest access), SMBv1 is disabled, and shared folders contain nothing sensitive.

### [MEDIUM] SMB file sharing is open — `192.168.18.27:445`

Make sure sharing requires authentication (no guest access), SMBv1 is disabled, and shared folders contain nothing sensitive.

### [MEDIUM] Remote Desktop (RDP) is open — `192.168.18.27:3389`

Fine inside a LAN with a strong password and Network Level Authentication — dangerous if ever forwarded to the internet.

### [LOW] Unencrypted HTTP interface — `192.168.18.1:80`

This device serves a web interface over plain HTTP — logins can be sniffed on the LAN. Prefer HTTPS where offered.

### [LOW] UPnP is present — `192.168.18.145:49152`

UPnP lets devices open internet-facing ports by themselves. Consider disabling UPnP on the router unless you need it.

### [INFO] DNS service — `192.168.18.1:53`

Expected on a home router. (A DNS server open to the *internet* would be a problem; on the LAN it is normal.)

### [INFO] SSH is open — `192.168.18.12:22`

Normal for managed devices. Prefer key authentication and disable password login if the device allows it.

### [INFO] SSH is open — `192.168.18.27:22`

Normal for managed devices. Prefer key authentication and disable password login if the device allows it.

## Notes

- Only the curated TCP port list in `netscan.py` is checked; UDP services and unlisted ports are out of scope.
- A device that ignores ping and has no listed port open may not appear. Role labels are heuristics, not identification.
- Scan only networks you own or are authorised to test.
