"""
PacketScope — SQLite database layer.
Stores packets, rules, and alerts.
All operations are synchronous (SQLite is fast enough for this).
"""

import sqlite3
import json
import time
from pathlib import Path

DB_PATH = Path(__file__).parent / "packetscope.db"


def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create all tables if they don't exist."""
    conn = get_conn()
    cur = conn.cursor()

    cur.executescript("""
        CREATE TABLE IF NOT EXISTS packets (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ts          REAL    NOT NULL,
            src_ip      TEXT    NOT NULL,
            dst_ip      TEXT    NOT NULL,
            src_port    INTEGER NOT NULL,
            dst_port    INTEGER NOT NULL,
            protocol    TEXT    NOT NULL,
            app         TEXT,
            domain      TEXT,
            action      TEXT    NOT NULL DEFAULT 'allow',
            bytes       INTEGER NOT NULL DEFAULT 0,
            flags       TEXT,
            payload_hex TEXT
        );

        CREATE TABLE IF NOT EXISTS rules (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            type        TEXT    NOT NULL,
            value       TEXT    NOT NULL,
            action      TEXT    NOT NULL DEFAULT 'block',
            priority    INTEGER NOT NULL DEFAULT 0,
            enabled     INTEGER NOT NULL DEFAULT 1,
            description TEXT,
            created_at  REAL    NOT NULL
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ts          REAL    NOT NULL,
            severity    TEXT    NOT NULL,
            title       TEXT    NOT NULL,
            detail      TEXT    NOT NULL,
            src_ip      TEXT,
            dst_ip      TEXT,
            seen        INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS stats_history (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ts          REAL    NOT NULL,
            pps         INTEGER NOT NULL DEFAULT 0,
            bps         INTEGER NOT NULL DEFAULT 0,
            total       INTEGER NOT NULL DEFAULT 0,
            blocked     INTEGER NOT NULL DEFAULT 0
        );

        CREATE INDEX IF NOT EXISTS idx_packets_ts  ON packets(ts);
        CREATE INDEX IF NOT EXISTS idx_alerts_ts   ON alerts(ts);
        CREATE INDEX IF NOT EXISTS idx_rules_type  ON rules(type);
    """)

    # Seed default rules if empty
    cur.execute("SELECT COUNT(*) FROM rules")
    if cur.fetchone()[0] == 0:
        now = time.time()
        default_rules = [
            ("ip",     "185.220.101.4",  "block", 10, 1, "Known Tor exit node",          now),
            ("ip",     "198.199.77.121", "block", 10, 1, "Malicious scanner",            now),
            ("domain", "malware.com",    "block", 9,  1, "Known malware domain",         now),
            ("domain", "phishing.net",   "block", 9,  1, "Phishing domain",              now),
            ("port",   "4444",           "block", 8,  1, "Common reverse shell port",    now),
            ("port",   "6667",           "block", 8,  1, "IRC (often C2 traffic)",       now),
            ("app",    "TikTok",         "log",   5,  1, "Log TikTok traffic",           now),
        ]
        cur.executemany(
            "INSERT INTO rules (type,value,action,priority,enabled,description,created_at) VALUES (?,?,?,?,?,?,?)",
            default_rules
        )

    conn.commit()
    conn.close()


# ── Packet operations ──────────────────────────────────────────────────────────

def insert_packet(pkt: dict) -> int:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO packets (ts,src_ip,dst_ip,src_port,dst_port,protocol,app,domain,action,bytes,flags)
        VALUES (:ts,:src_ip,:dst_ip,:src_port,:dst_port,:protocol,:app,:domain,:action,:bytes,:flags)
    """, pkt)
    conn.commit()
    pkt_id = cur.lastrowid
    conn.close()
    return pkt_id


def get_packets(limit=200, offset=0, filters: dict = None):
    conn = get_conn()
    cur = conn.cursor()
    where = ["1=1"]
    params = []
    if filters:
        if filters.get("src_ip"):
            where.append("src_ip LIKE ?")
            params.append(f"%{filters['src_ip']}%")
        if filters.get("dst_ip"):
            where.append("dst_ip LIKE ?")
            params.append(f"%{filters['dst_ip']}%")
        if filters.get("protocol"):
            where.append("protocol = ?")
            params.append(filters["protocol"].upper())
        if filters.get("action"):
            where.append("action = ?")
            params.append(filters["action"])
        if filters.get("app"):
            where.append("app LIKE ?")
            params.append(f"%{filters['app']}%")
        if filters.get("domain"):
            where.append("domain LIKE ?")
            params.append(f"%{filters['domain']}%")
    sql = f"SELECT * FROM packets WHERE {' AND '.join(where)} ORDER BY ts DESC LIMIT ? OFFSET ?"
    params += [limit, offset]
    rows = cur.execute(sql, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_packet_count(filters: dict = None):
    conn = get_conn()
    cur = conn.cursor()
    where = ["1=1"]
    params = []
    if filters:
        if filters.get("src_ip"):
            where.append("src_ip LIKE ?")
            params.append(f"%{filters['src_ip']}%")
        if filters.get("action"):
            where.append("action = ?")
            params.append(filters["action"])
    sql = f"SELECT COUNT(*) FROM packets WHERE {' AND '.join(where)}"
    count = cur.execute(sql, params).fetchone()[0]
    conn.close()
    return count


# ── Stats ──────────────────────────────────────────────────────────────────────

def get_summary_stats():
    conn = get_conn()
    cur = conn.cursor()
    row = cur.execute("""
        SELECT
            COUNT(*)                              AS total,
            SUM(CASE WHEN action='allow' THEN 1 ELSE 0 END) AS allowed,
            SUM(CASE WHEN action='block' THEN 1 ELSE 0 END) AS blocked,
            SUM(CASE WHEN action='log'   THEN 1 ELSE 0 END) AS logged,
            SUM(bytes)                            AS total_bytes,
            SUM(CASE WHEN protocol='TCP' THEN 1 ELSE 0 END) AS tcp,
            SUM(CASE WHEN protocol='UDP' THEN 1 ELSE 0 END) AS udp
        FROM packets
    """).fetchone()

    # Top apps
    apps = cur.execute("""
        SELECT app, COUNT(*) AS cnt FROM packets
        WHERE app IS NOT NULL GROUP BY app ORDER BY cnt DESC LIMIT 6
    """).fetchall()

    # Top talkers (src IPs)
    talkers = cur.execute("""
        SELECT src_ip, COUNT(*) AS cnt, SUM(bytes) AS total_bytes
        FROM packets GROUP BY src_ip ORDER BY cnt DESC LIMIT 5
    """).fetchall()

    # Top domains
    domains = cur.execute("""
        SELECT domain, COUNT(*) AS cnt FROM packets
        WHERE domain IS NOT NULL GROUP BY domain ORDER BY cnt DESC LIMIT 5
    """).fetchall()

    # Bandwidth history (last 60 data points, 5s buckets)
    history = cur.execute("""
        SELECT CAST(ts/5 AS INTEGER)*5 AS bucket,
               COUNT(*) AS pkt_count,
               SUM(bytes) AS byte_count
        FROM packets
        WHERE ts > strftime('%s','now') - 300
        GROUP BY bucket ORDER BY bucket
    """).fetchall()

    conn.close()
    return {
        "total":       row["total"]       or 0,
        "allowed":     row["allowed"]     or 0,
        "blocked":     row["blocked"]     or 0,
        "logged":      row["logged"]      or 0,
        "total_bytes": row["total_bytes"] or 0,
        "tcp":         row["tcp"]         or 0,
        "udp":         row["udp"]         or 0,
        "top_apps":    [dict(r) for r in apps],
        "top_talkers": [dict(r) for r in talkers],
        "top_domains": [dict(r) for r in domains],
        "bandwidth_history": [dict(r) for r in history],
    }


# ── Rules ──────────────────────────────────────────────────────────────────────

def get_rules():
    conn = get_conn()
    rows = conn.execute("SELECT * FROM rules ORDER BY priority DESC, id").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def add_rule(type_: str, value: str, action: str, priority: int, description: str = "") -> dict:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO rules (type,value,action,priority,enabled,description,created_at) VALUES (?,?,?,?,1,?,?)",
        (type_, value.strip().lower(), action, priority, description, time.time())
    )
    conn.commit()
    rule_id = cur.lastrowid
    row = conn.execute("SELECT * FROM rules WHERE id=?", (rule_id,)).fetchone()
    conn.close()
    return dict(row)


def delete_rule(rule_id: int):
    conn = get_conn()
    conn.execute("DELETE FROM rules WHERE id=?", (rule_id,))
    conn.commit()
    conn.close()


def toggle_rule(rule_id: int):
    conn = get_conn()
    conn.execute("UPDATE rules SET enabled = 1-enabled WHERE id=?", (rule_id,))
    conn.commit()
    row = conn.execute("SELECT * FROM rules WHERE id=?", (rule_id,)).fetchone()
    conn.close()
    return dict(row)


# ── Alerts ─────────────────────────────────────────────────────────────────────

def insert_alert(severity: str, title: str, detail: str, src_ip: str = None, dst_ip: str = None):
    conn = get_conn()
    conn.execute(
        "INSERT INTO alerts (ts,severity,title,detail,src_ip,dst_ip) VALUES (?,?,?,?,?,?)",
        (time.time(), severity, title, detail, src_ip, dst_ip)
    )
    conn.commit()
    conn.close()


def get_alerts(limit=50):
    conn = get_conn()
    rows = conn.execute("SELECT * FROM alerts ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def mark_alerts_seen():
    conn = get_conn()
    conn.execute("UPDATE alerts SET seen=1 WHERE seen=0")
    conn.commit()
    conn.close()


def unseen_alert_count():
    conn = get_conn()
    count = conn.execute("SELECT COUNT(*) FROM alerts WHERE seen=0").fetchone()[0]
    conn.close()
    return count