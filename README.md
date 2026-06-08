# NetSniffer 🔬
### Premium Packet Analyzer — Flask · SocketIO · Scapy

A real-time network packet analysis dashboard with deep packet inspection,
encryption detection, protocol analytics, and PCAP export.

---

## Quick Start

### 1. Install dependencies
```bash
pip install flask flask-socketio scapy eventlet
```

### 2. Run (requires sudo for raw sockets)
```bash
sudo python3 app.py
```

### 3. Open browser
```
http://localhost:5000
```

---

## Features

| Feature | Details |
|---|---|
| **Live capture** | Real-time WebSocket streaming via Flask-SocketIO |
| **Protocol decode** | TCP · UDP · DNS · HTTP · HTTPS · ICMP · ARP |
| **Deep inspection** | Click any packet → layer-by-layer breakdown + hex dump |
| **Encryption detection** | TLS port heuristics + TLS record fingerprinting |
| **Traffic analytics** | Packets/sec sparkline, protocol distribution, top talkers |
| **BPF filters** | Standard Wireshark/tcpdump filter syntax |
| **PCAP export** | Download current capture for Wireshark analysis |
| **Pause scroll** | Freeze the live feed while inspecting packets |

---

## Usage

### BPF filter examples
```
tcp                          # TCP only
udp port 53                  # DNS only
host 8.8.8.8                 # Traffic to/from Google DNS
tcp port 80 or tcp port 443  # HTTP + HTTPS
icmp                         # Ping traffic
not port 22                  # Exclude SSH
src net 192.168.1.0/24       # Local subnet only
```

### Interface selection
- **Auto** — Scapy picks the default interface
- Select a specific interface (eth0, wlan0, en0) from the dropdown

### PCAP export → Wireshark
1. Click the **PCAP** button to download `capture.pcap`
2. Open in Wireshark for full analysis

---

## Project structure
```
netsniffer/
├── app.py              ← Flask-SocketIO backend + Scapy capture engine
├── templates/
│   └── index.html      ← Dashboard frontend (vanilla JS + Chart.js)
└── README.md
```

---

## Learning outcomes

Running this teaches you:
- **TCP flags** — watch SYN, SYN-ACK, ACK handshakes in real time
- **DNS exposure** — every domain your computer queries appears in plaintext
- **TLS fingerprinting** — how tools detect encryption without decrypting
- **Why HTTPS matters** — compare HTTP vs HTTPS rows side by side
- **BPF syntax** — the same filter language used by Wireshark/tcpdump

---

## Ethical notice

Only capture traffic on networks you own or have explicit permission to monitor.
Unauthorized packet capture is illegal in most jurisdictions.
