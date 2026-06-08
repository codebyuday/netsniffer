#!/usr/bin/env python3
"""
NetSniffer — Flask-SocketIO backend
Run: sudo python3 app.py
"""

import threading
import time
import json
import binascii
import struct
import os
from datetime import datetime
from collections import defaultdict, deque

from flask import Flask, render_template, jsonify, request, send_file
from flask_socketio import SocketIO, emit

from scapy.all import (
    sniff, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR, DNSRR,
    Raw, Ether, ARP, wrpcap, get_if_list
)
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse

app = Flask(__name__)
app.config["SECRET_KEY"] = "netsniffer-secret"
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# ── Global state ─────────────────────────────────────────────────────────────
capture_thread = None
capture_active = False
capture_lock   = threading.Lock()

packets_store  = []           # raw packet objects for PCAP export
packets_meta   = []           # serialisable metadata
MAX_STORE      = 500

stats = {
    "total": 0, "tcp": 0, "udp": 0, "icmp": 0,
    "dns": 0, "http": 0, "https": 0, "arp": 0, "other": 0,
    "encrypted": 0, "plaintext": 0, "bytes": 0,
}
talkers   = defaultdict(int)          # src_ip → packet count
pps_ring  = deque(maxlen=60)          # packets/sec ring buffer
pps_count = 0
pps_lock  = threading.Lock()

# ── Encryption heuristics ─────────────────────────────────────────────────────
TLS_PORTS  = {443, 8443, 993, 995, 465, 587, 853, 5223}
PLAIN_PORTS = {80, 8080, 21, 23, 25, 110, 143, 389}

def detect_encryption(pkt):
    """Returns 'encrypted', 'plaintext', or 'unknown'."""
    if pkt.haslayer(TCP):
        dport = pkt[TCP].dport
        sport = pkt[TCP].sport
        if dport in TLS_PORTS or sport in TLS_PORTS:
            return "encrypted"
        # TLS record layer fingerprint: starts with 0x16 0x03
        if pkt.haslayer(Raw):
            raw = bytes(pkt[Raw].load)
            if len(raw) >= 3 and raw[0] == 0x16 and raw[1] == 0x03:
                return "encrypted"
        if dport in PLAIN_PORTS or sport in PLAIN_PORTS:
            return "plaintext"
    if pkt.haslayer(UDP):
        dport = pkt[UDP].dport
        sport = pkt[UDP].sport
        if dport == 853 or sport == 853:   # DNS-over-TLS
            return "encrypted"
        if dport == 53 or sport == 53:
            return "plaintext"
    return "unknown"

# ── Hex dump helper ───────────────────────────────────────────────────────────
def hex_dump(data: bytes, width=16) -> list[dict]:
    rows = []
    for i in range(0, len(data), width):
        chunk = data[i:i+width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        rows.append({"offset": f"{i:04x}", "hex": hex_part, "ascii": asc_part})
    return rows

# ── Layer breakdown ───────────────────────────────────────────────────────────
def layer_breakdown(pkt) -> list[dict]:
    layers = []
    layer = pkt
    while layer:
        name = layer.__class__.__name__
        fields = {}
        try:
            for fname, fval in layer.fields.items():
                if isinstance(fval, bytes):
                    fields[fname] = fval.hex()
                else:
                    try:
                        fields[fname] = str(fval)
                    except Exception:
                        fields[fname] = "?"
        except Exception:
            pass
        layers.append({"layer": name, "fields": fields})
        layer = layer.payload if layer.payload and layer.payload.__class__.__name__ != "NoPayload" else None
    return layers

# ── Packet serialiser ─────────────────────────────────────────────────────────
def serialise(pkt, idx: int) -> dict:
    ts    = datetime.now().isoformat(timespec="milliseconds")
    size  = len(pkt)
    proto = "OTHER"
    src   = dst = sport = dport = info = ""
    flags_str = ""
    encryption = detect_encryption(pkt)

    # Layer 2 — ARP
    if pkt.haslayer(ARP):
        proto = "ARP"
        a = pkt[ARP]
        src, dst = a.psrc, a.pdst
        info = f"Who has {a.pdst}? Tell {a.psrc}" if a.op == 1 else f"{a.psrc} is at {a.hwsrc}"

    # Layer 3 — IP
    elif pkt.haslayer(IP):
        ip  = pkt[IP]
        src = ip.src
        dst = ip.dst

        if pkt.haslayer(TCP):
            tcp   = pkt[TCP]
            sport = str(tcp.sport)
            dport = str(tcp.dport)
            flags = tcp.sprintf("%flags%")
            flags_str = flags

            if tcp.dport == 443 or tcp.sport == 443:
                proto = "HTTPS"
            elif tcp.dport == 80 or tcp.sport == 80:
                proto = "HTTP"
                if pkt.haslayer(Raw):
                    try:
                        raw = pkt[Raw].load.decode("utf-8", errors="replace")
                        first_line = raw.split("\r\n")[0][:80]
                        info = first_line
                    except Exception:
                        pass
            else:
                proto = "TCP"
            if not info:
                info = f"{sport} → {dport}  [{flags}]"

        elif pkt.haslayer(UDP):
            udp   = pkt[UDP]
            sport = str(udp.sport)
            dport = str(udp.dport)

            if pkt.haslayer(DNS):
                proto = "DNS"
                dns = pkt[DNS]
                if pkt.haslayer(DNSQR):
                    try:
                        qname = pkt[DNSQR].qname.decode(errors="replace").rstrip(".")
                        qtype = pkt[DNSQR].sprintf("%qtype%")
                        info  = f"Q {qtype} {qname}"
                    except Exception:
                        info = "DNS query"
                elif dns.an:
                    try:
                        info = f"R {dns.an.rdata}"
                    except Exception:
                        info = "DNS response"
            else:
                proto = "UDP"
                info  = f"{sport} → {dport}"

        elif pkt.haslayer(ICMP):
            proto = "ICMP"
            icmp  = pkt[ICMP]
            type_map = {0: "Echo Reply", 8: "Echo Request",
                        3: "Dest Unreachable", 11: "Time Exceeded"}
            info = type_map.get(icmp.type, f"Type {icmp.type}")

    raw_bytes = bytes(pkt)
    return {
        "id":         idx,
        "ts":         ts,
        "proto":      proto,
        "src":        src,
        "dst":        dst,
        "sport":      sport,
        "dport":      dport,
        "size":       size,
        "info":       info,
        "flags":      flags_str,
        "encryption": encryption,
        "layers":     layer_breakdown(pkt),
        "hex":        hex_dump(raw_bytes[:256]),
        "raw_len":    len(raw_bytes),
    }

# ── Packet handler ────────────────────────────────────────────────────────────
def on_packet(pkt):
    global pps_count

    with capture_lock:
        if not capture_active:
            return

        idx = stats["total"]
        meta = serialise(pkt, idx)

        # Update stats
        stats["total"] += 1
        stats["bytes"] += meta["size"]
        p = meta["proto"].lower()
        if p in stats:
            stats[p] += 1
        else:
            stats["other"] += 1

        enc = meta["encryption"]
        if enc == "encrypted":
            stats["encrypted"] += 1
        elif enc == "plaintext":
            stats["plaintext"] += 1

        if meta["src"]:
            talkers[meta["src"]] += 1

        packets_store.append(pkt)
        packets_meta.append(meta)
        if len(packets_store) > MAX_STORE:
            packets_store.pop(0)
            packets_meta.pop(0)

        with pps_lock:
            pps_count += 1

    # Emit to all connected clients (thread-safe)
    socketio.emit("packet", meta)

# ── PPS ticker (1-second) ─────────────────────────────────────────────────────
def pps_ticker():
    global pps_count
    while True:
        time.sleep(1)
        with pps_lock:
            pps_ring.append(pps_count)
            pps_count = 0
        top = sorted(talkers.items(), key=lambda x: x[1], reverse=True)[:8]
        socketio.emit("stats", {
            "stats":   stats,
            "pps":     list(pps_ring),
            "talkers": [{"ip": ip, "count": c} for ip, c in top],
        })

threading.Thread(target=pps_ticker, daemon=True).start()

# ── Flask routes ──────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/interfaces")
def interfaces():
    try:
        ifaces = get_if_list()
    except Exception:
        ifaces = ["eth0", "lo"]
    return jsonify(ifaces)

@app.route("/api/export/pcap")
def export_pcap():
    path = "/tmp/capture.pcap"
    with capture_lock:
        if not packets_store:
            return jsonify({"error": "No packets captured"}), 400
        wrpcap(path, list(packets_store))
    return send_file(path, as_attachment=True, download_name="capture.pcap")

@app.route("/api/clear", methods=["POST"])
def clear_packets():
    with capture_lock:
        packets_store.clear()
        packets_meta.clear()
        talkers.clear()
        pps_ring.clear()
        for k in list(stats.keys()):
            stats[k] = 0
    return jsonify({"ok": True})

# ── SocketIO events ───────────────────────────────────────────────────────────
@socketio.on("start_capture")
def start_capture(data):
    global capture_thread, capture_active

    with capture_lock:
        if capture_active:
            emit("status", {"running": True, "msg": "Already running"})
            return
        capture_active = True

    iface  = data.get("iface") or None
    bpf    = data.get("filter", "")
    count  = int(data.get("count", 0))

    def run():
        try:
            sniff(
                iface=iface,
                filter=bpf,
                count=count or 0,
                prn=on_packet,
                store=False,
                stop_filter=lambda _: not capture_active,
            )
        except Exception as e:
            socketio.emit("error", {"msg": str(e)})
        finally:
            with capture_lock:
                pass  # capture_active already set by stop event

    capture_thread = threading.Thread(target=run, daemon=True)
    capture_thread.start()
    emit("status", {"running": True, "msg": f"Capturing — iface={iface or 'auto'}, filter='{bpf}'"})


@socketio.on("stop_capture")
def stop_capture():
    global capture_active
    with capture_lock:
        capture_active = False
    emit("status", {"running": False, "msg": "Capture stopped"})


@socketio.on("connect")
def on_connect():
    top = sorted(talkers.items(), key=lambda x: x[1], reverse=True)[:8]
    emit("status", {"running": capture_active, "msg": "Connected"})
    emit("stats", {
        "stats":   stats,
        "pps":     list(pps_ring),
        "talkers": [{"ip": ip, "count": c} for ip, c in top],
    })
    # Send last 100 packets to newly connected client
    with capture_lock:
        recent = packets_meta[-100:]
    for p in recent:
        emit("packet", p)


if __name__ == "__main__":
    print("\n  NetSniffer — starting on http://localhost:5000")
    print("  Run with sudo for packet capture\n")
    socketio.run(app, host="0.0.0.0", port=5000, debug=False)
