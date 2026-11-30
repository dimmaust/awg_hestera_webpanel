from datetime import datetime, timezone

from app.db import initialize, connect
from app.hy2_traffic import daily_history, daily_totals, record_snapshot


def test_first_sample_sets_baseline_and_next_samples_add_deltas(tmp_path):
    database = tmp_path / "panel.sqlite3"
    initialize(database, "admin", "hash")
    first = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
    second = datetime(2026, 11, 30, 10, 1, tzinfo=timezone.utc)
    assert record_snapshot(database, {"anna": {"tx": 1000, "rx": 2000}}, first, "boot-a") == 0
    assert record_snapshot(database, {"anna": {"tx": 1600, "rx": 2500}}, second, "boot-a") == 1
    assert daily_totals(database, "2026-11-30", "2026-11-30") == [
        {"name": "anna", "tx": 600, "rx": 500}
    ]


def test_counter_decrease_and_systemd_generation_change_are_counted_as_restart(tmp_path):
    database = tmp_path / "panel.sqlite3"
    initialize(database, "admin", "hash")
    day = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
    record_snapshot(database, {"anna": {"tx": 10000, "rx": 20000}}, day, "boot-a")
    record_snapshot(database, {"anna": {"tx": 100, "rx": 300}}, day, "boot-a")
    record_snapshot(database, {"anna": {"tx": 500, "rx": 900}}, day, "boot-b")
    assert daily_totals(database, "2026-11-30", "2026-11-30") == [
        {"name": "anna", "tx": 600, "rx": 1200}
    ]


def test_bad_counters_are_ignored_and_daily_history_is_ordered(tmp_path):
    database = tmp_path / "panel.sqlite3"
    initialize(database, "admin", "hash")
    record_snapshot(database, {"anna": {"tx": 0, "rx": 0}, "bad": {"tx": "10", "rx": 1}})
    record_snapshot(database, {"anna": {"tx": 10, "rx": 20}})
    history = daily_history(database, "2000-01-01", "2100-01-01")
    assert len(history) == 1
    assert history[0]["tx"] == 10 and history[0]["rx"] == 20
