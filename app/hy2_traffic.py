"""Persistent Hysteria2 traffic deltas.

Traffic Stats counters are process-local cumulative counters. We persist the last
observed value and add only positive deltas to UTC daily aggregates. A counter
decrease is treated as a server restart/reset and the new value is the delta.
"""
from datetime import datetime, timezone
from pathlib import Path

from .db import connect


def record_snapshot(
    database_path: Path, traffic: dict, sampled_at: datetime | None = None,
    server_started_at: str | None = None,
) -> int:
    if not isinstance(traffic, dict):
        return 0
    moment = sampled_at or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    moment = moment.astimezone(timezone.utc)
    day = moment.date().isoformat()
    stamp = moment.isoformat(timespec="seconds")
    recorded = 0
    with connect(database_path) as conn:
        for name, counters in traffic.items():
            if not isinstance(name, str) or not name or not isinstance(counters, dict):
                continue
            tx, rx = counters.get("tx"), counters.get("rx")
            if not isinstance(tx, int) or isinstance(tx, bool) or tx < 0:
                continue
            if not isinstance(rx, int) or isinstance(rx, bool) or rx < 0:
                continue
            previous = conn.execute(
                "SELECT tx, rx, server_started_at FROM hy2_traffic_state WHERE name = ?", (name,)
            ).fetchone()
            if previous is None:
                delta_tx = delta_rx = 0  # first observation establishes a baseline
            elif server_started_at and previous["server_started_at"] and server_started_at != previous["server_started_at"]:
                delta_tx, delta_rx = tx, rx  # systemd confirms a new Hysteria process
            else:
                delta_tx = tx - previous["tx"] if tx >= previous["tx"] else tx
                delta_rx = rx - previous["rx"] if rx >= previous["rx"] else rx
            conn.execute(
                "INSERT INTO hy2_traffic_state(name, tx, rx, sampled_at, server_started_at) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(name) DO UPDATE SET tx=excluded.tx, rx=excluded.rx, sampled_at=excluded.sampled_at, "
                "server_started_at=excluded.server_started_at",
                (name, tx, rx, stamp, server_started_at),
            )
            if delta_tx or delta_rx:
                conn.execute(
                    "INSERT INTO hy2_traffic_daily(day, name, tx, rx) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(day, name) DO UPDATE SET tx=tx+excluded.tx, rx=rx+excluded.rx",
                    (day, name, delta_tx, delta_rx),
                )
                recorded += 1
    return recorded


def daily_totals(database_path: Path, start_day: str, end_day: str) -> list[dict]:
    with connect(database_path) as conn:
        rows = conn.execute(
            "SELECT name, SUM(tx) AS tx, SUM(rx) AS rx FROM hy2_traffic_daily "
            "WHERE day >= ? AND day <= ? GROUP BY name ORDER BY SUM(tx + rx) DESC, name",
            (start_day, end_day),
        ).fetchall()
    return [dict(row) for row in rows]


def daily_history(database_path: Path, start_day: str, end_day: str) -> list[dict]:
    with connect(database_path) as conn:
        rows = conn.execute(
            "SELECT day, SUM(tx) AS tx, SUM(rx) AS rx FROM hy2_traffic_daily "
            "WHERE day >= ? AND day <= ? GROUP BY day ORDER BY day",
            (start_day, end_day),
        ).fetchall()
    return [dict(row) for row in rows]
