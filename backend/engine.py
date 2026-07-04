"""
PacketScope — Packet Engine.
Two modes:
  1. PCAP mode  — reads a .pcap file using Scapy
  2. Live mode  — generates realistic simulated traffic (no Npcap needed on Windows)

Each processed packet is pushed into an asyncio Queue so the
FastAPI WebSocket broadcaster picks it up instantly.
"""

import asyncio
import random
import time
import ipaddress
from typing import Optional

from db import insert_packet
from rules import check_packet

# ── App signature table ───────────────────────────────────────────────────────
# (app_name, domains, dst_ports)
APP_SIGNATURES = [
    ("YouTube",    ["youtube.com", "googlevideo.com", "ytimg.com"],          [443, 80]),
    ("Netflix",    ["netflix.com", "nflxvideo.net", "nflximg.net"],          [443]),
    ("Facebook",   ["facebook.com", "fbcdn.net", "graph.facebook.com"],      [443, 80]),
    ("Instagram",  ["instagram.com", "cdninstagram.com"],                    [443]),
    ("TikTok",     ["tiktok.com", "tiktokcdn.com", "musical.ly"],            [443]),
    ("Twitter",    ["twitter.com", "t.co", "twimg.com"],                     [443]),
    ("WhatsApp",   ["whatsapp.com", "whatsapp.net"],                         [443, 5222]),
    ("Spotify",    ["spotify.com", "scdn.co", "spotifycdn.com"],             [443, 4070]),
    ("Discord",    ["discord.com", "discordapp.com", "discord.gg"],          [443, 443]),
    ("Zoom",       ["zoom.us", "zoomgov.com"],                               [443, 8801]),
    ("Google",     ["google.com", "googleapis.com", "gstatic.com"],          [443, 80]),
    ("Amazon",     ["amazon.com", "amazonaws.com", "cloudfront.net"],        [443, 80]),
    ("GitHub",     ["github.com", "githubusercontent.com"],                   [443, 22]),
    ("Telegram",   ["telegram.org", "t.me"],                                 [443]),
    ("Reddit",     ["reddit.com", "redd.it", "redditmedia.com"],             [443]),
    ("DNS",        [],                                                         [53]),
    ("HTTP",       [],                                                         [80]),
    ("SSH",        [],                                                         [22]),
    ("Unknown",    [],                                                         []),
]

# Internal subnet IPs (simulate local network)
LOCAL_IPS = [f"192.168.1.{i}" for i in range(2, 40)] + \
            [f"10.0.0.{i}"    for i in range(2, 20)]

# Suspicious / malicious IPs that will trigger rules
SUSPICIOUS_IPS = [
    "185.220.101.4",
    "198.199.77.121",
    "45.33.32.156",
    "198.20.69.74",
]

# Destination IPs (CDN / cloud ranges)
CDN_IPS = [
    "142.250.80.46", "172.217.14.110",   # Google
    "157.240.22.35", "31.13.92.36",      # Facebook
    "54.230.129.25", "13.225.103.12",    # AWS CloudFront
    "35.186.224.47", "35.244.181.201",   # GCP
    "104.244.42.1",  "104.244.42.193",   # Twitter
    "151.101.1.140", "151.101.65.140",   # Fastly
]


def _classify_by_port(dst_port: int, src_port: int) -> tuple[str, str]:
    """Returns (app, domain) based on well-known ports."""
    for app_name, domains, ports in APP_SIGNATURES:
        if dst_port in ports or src_port in ports:
            domain = random.choice(domains) if domains else ""
            return app_name, domain
    return "Unknown", ""


def _classify_by_domain(domain: str) -> str:
    for app_name, domains, _ in APP_SIGNATURES:
        for d in domains:
            if d in domain:
                return app_name
    return "Unknown"


def _random_packet(suspicious_chance: float = 0.05) -> dict:
    """Generate one realistic simulated packet."""
    now = time.time()

    # Occasionally inject suspicious traffic
    is_suspicious = random.random() < suspicious_chance
    if is_suspicious:
        src_ip = random.choice(LOCAL_IPS)
        dst_ip = random.choice(SUSPICIOUS_IPS)
        protocol = random.choice(["TCP", "UDP"])
        dst_port = random.choice([4444, 6667, 1337, 31337, 80])
        src_port = random.randint(49152, 65535)
        app, domain = _classify_by_port(dst_port, src_port)
    else:
        src_ip   = random.choice(LOCAL_IPS)
        dst_ip   = random.choice(CDN_IPS)
        protocol = random.choices(["TCP", "UDP"], weights=[75, 25])[0]

        # Pick a random app
        # app_entry = random.choices(
        #     APP_SIGNATURES[:-3],   # exclude Unknown/HTTP/SSH in main flow
        #     weights=[20, 15, 12, 10, 10, 8, 8, 7, 6, 5, 5, 4, 3, 3, 2]
        # )[0]

        app_entry = random.choices(
            APP_SIGNATURES[:-3],   # exclude Unknown/HTTP/SSH in main flow
            weights=[20, 15, 12, 10, 10, 8, 8, 7, 6, 5, 5, 4, 3, 3, 2, 1]
        )[0]




        app_name, domains, ports = app_entry
        domain   = random.choice(domains) if domains else ""
        dst_port = random.choice(ports) if ports else 443
        src_port = random.randint(49152, 65535)
        app      = app_name

    pkt = {
        "ts":       now,
        "source":   "synthetic",   # ADD HERE
        "src_ip":   src_ip,
        "dst_ip":   dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "app":      app,
        "domain":   domain,
        "bytes":    random.randint(64, 8192),
        "flags":    random.choice(["SYN", "ACK", "PSH+ACK", "FIN+ACK", ""]) if protocol == "TCP" else "",
    }

    pkt["action"] = check_packet(pkt)
    return pkt


# ── PCAP reader ───────────────────────────────────────────────────────────────

def _read_pcap(filepath: str) -> list[dict]:
    """Parse a PCAP file with Scapy and return list of packet dicts."""
    try:
        from scapy.all import rdpcap, IP, TCP, UDP, DNS, DNSQR, Raw
        packets = rdpcap(filepath)
        result = []
        for raw in packets:
            if not raw.haslayer(IP):
                continue
            ip = raw[IP]
            protocol = "TCP" if raw.haslayer(TCP) else "UDP" if raw.haslayer(UDP) else "OTHER"
            layer4   = raw[TCP] if raw.haslayer(TCP) else raw[UDP] if raw.haslayer(UDP) else None
            src_port = layer4.sport if layer4 else 0
            dst_port = layer4.dport if layer4 else 0

            domain = ""
            # Try DNS query name
            if raw.haslayer(DNS) and raw.haslayer(DNSQR):
                try:
                    domain = raw[DNSQR].qname.decode().rstrip(".")
                except Exception:
                    pass

            # Try TLS SNI (ClientHello)
            if not domain and raw.haslayer(Raw):
                try:
                    payload = bytes(raw[Raw])
                    if payload[0] == 0x16 and payload[5] == 0x01:  # TLS handshake
                        idx = 43
                        idx += payload[idx] + 1     # skip session id
                        idx += int.from_bytes(payload[idx:idx+2], 'big') + 2  # cipher suites
                        idx += payload[idx] + 1     # compression
                        idx += 2                    # extensions length
                        end = len(payload)
                        while idx < end - 4:
                            ext_type = int.from_bytes(payload[idx:idx+2], 'big')
                            ext_len  = int.from_bytes(payload[idx+2:idx+4], 'big')
                            if ext_type == 0:        # SNI extension
                                sni_len = int.from_bytes(payload[idx+7:idx+9], 'big')
                                domain  = payload[idx+9:idx+9+sni_len].decode(errors="ignore")
                                break
                            idx += 4 + ext_len
                except Exception:
                    pass

            app = _classify_by_domain(domain) if domain else _classify_by_port(dst_port, src_port)[0]

            pkt = {
                "ts":       float(raw.time),
                "source":   "pcap",   # ADD HERE
                "src_ip":   str(ip.src),
                "dst_ip":   str(ip.dst),
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "app":      app,
                "domain":   domain,
                "bytes":    len(raw),
                "flags":    str(layer4.flags) if protocol == "TCP" and layer4 else "",
            }
            pkt["action"] = check_packet(pkt)
            result.append(pkt)
        return result
    except Exception as e:
        print(f"[Engine] PCAP read error: {e}")
        return []


# ── Main engine runner ────────────────────────────────────────────────────────

class PacketEngine:
    def __init__(self, queue: asyncio.Queue):
        self.queue   = queue
        self.running = False
        self._task: Optional[asyncio.Task] = None

    async def start_simulation(self, pps: int = 8):
        """Continuously generate simulated packets at ~pps packets/second."""
        self.running = True
        print(f"[Engine] Simulation started at ~{pps} pps")
        interval = 1.0 / pps
        while self.running:
            # Burst: generate 1-3 packets per tick for realism
            burst = random.randint(1, 3)
            for _ in range(burst):
                pkt = _random_packet(suspicious_chance=0.06)
                insert_packet(pkt)
                await self.queue.put(pkt)
            await asyncio.sleep(interval * burst)

    async def load_pcap(self, filepath: str):
        """Read a PCAP file, save all packets, stream to queue."""
        print(f"[Engine] Loading PCAP: {filepath}")
        loop = asyncio.get_event_loop()
        packets = await loop.run_in_executor(None, _read_pcap, filepath)
        print(f"[Engine] Loaded {len(packets)} packets from PCAP")
        for pkt in packets:
            insert_packet(pkt)
            await self.queue.put(pkt)
            await asyncio.sleep(0.01)   # small delay so WS clients don't get flooded
        print("[Engine] PCAP replay complete")

    def stop(self):
        self.running = False
        if self._task:
            self._task.cancel()