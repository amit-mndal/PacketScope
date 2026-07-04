"""
PacketScope — Rules Engine.
Checks every packet against active rules and returns the action.
"""

import time
from db import get_rules, insert_alert


# Cache rules in memory, refresh every 10 seconds
_rules_cache = []
_cache_ts = 0
CACHE_TTL = 10


def _load_rules():
    global _rules_cache, _cache_ts
    if time.time() - _cache_ts > CACHE_TTL:
        _rules_cache = [r for r in get_rules() if r["enabled"]]
        _cache_ts = time.time()
    return _rules_cache


def check_packet(pkt: dict) -> str:
    """
    Returns 'allow', 'block', or 'log'.
    Checks rules in priority order (highest first).
    """
    rules = _load_rules()

    src_ip   = pkt.get("src_ip", "")
    dst_ip   = pkt.get("dst_ip", "")
    domain   = (pkt.get("domain") or "").lower()
    app      = (pkt.get("app")    or "").lower()
    dst_port = str(pkt.get("dst_port", ""))
    src_port = str(pkt.get("src_port", ""))

    for rule in rules:
        rtype  = rule["type"]
        rvalue = rule["value"].lower()
        action = rule["action"]

        matched = False

        if rtype == "ip":
            matched = (src_ip == rvalue or dst_ip == rvalue)

        elif rtype == "domain":
            matched = (rvalue in domain)

        elif rtype == "app":
            matched = (rvalue == app)

        elif rtype == "port":
            matched = (dst_port == rvalue or src_port == rvalue)

        elif rtype == "protocol":
            matched = (pkt.get("protocol", "").lower() == rvalue)

        if matched:
            if action == "block":
                insert_alert(
                    severity="warning",
                    title=f"Blocked: {rtype} rule matched",
                    detail=f"Rule '{rule['description'] or rvalue}' blocked packet "
                           f"from {src_ip} to {dst_ip} (domain: {domain or 'N/A'})",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                )
            return action

    return "allow"


def invalidate_cache():
    """Call this after adding/deleting/toggling a rule."""
    global _cache_ts
    _cache_ts = 0