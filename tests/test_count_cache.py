"""Unit tests for collector.api.data._count_cached.

The paginated endpoints (/api/results, /api/credentials, /api/dpapi) recompute an
identical COUNT(*) on every page request. _count_cached reuses the last result
until the database changes, mirroring stats_service.count_workspace_creds.
"""

import sqlite3

from collector.api.data import _count_cached


def _count_sql():
    return "SELECT COUNT(*) FROM t WHERE workspace_id = ?"


def test_count_cached_reuses_unchanged_count(tmp_path):
    """A repeated identical COUNT is served from cache (no re-execution)."""
    db = tmp_path / "c.db"
    conn = sqlite3.connect(str(db))
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, workspace_id INTEGER)")
    conn.commit()
    cur = conn.cursor()

    statements = []
    conn.set_trace_callback(statements.append)

    try:
        assert _count_cached(cur, _count_sql(), [1]) == 0
        statements.clear()
        assert _count_cached(cur, _count_sql(), [1]) == 0
        assert not any(
            "COUNT(*)" in s.upper() for s in statements
        ), "unchanged count must be served from cache, not re-executed"
    finally:
        conn.set_trace_callback(None)
        conn.close()


def test_count_cached_observes_external_commit(tmp_path):
    """A commit from another connection bumps data_version → cache invalidated."""
    db = tmp_path / "c.db"
    conn = sqlite3.connect(str(db))
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, workspace_id INTEGER)")
    conn.commit()
    cur = conn.cursor()

    assert _count_cached(cur, _count_sql(), [1]) == 0

    ext = sqlite3.connect(str(db))
    ext.execute("INSERT INTO t(workspace_id) VALUES (1)")
    ext.commit()
    ext.close()

    assert _count_cached(cur, _count_sql(), [1]) == 1
    conn.close()


def test_count_cached_skips_cache_inside_transaction(tmp_path):
    """Inside an open transaction the count must see uncommitted rows, not cache."""
    db = tmp_path / "c.db"
    conn = sqlite3.connect(str(db))
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, workspace_id INTEGER)")
    conn.commit()
    cur = conn.cursor()

    assert _count_cached(cur, _count_sql(), [1]) == 0

    conn.execute("BEGIN")
    conn.execute("INSERT INTO t(workspace_id) VALUES (1)")
    assert _count_cached(cur, _count_sql(), [1]) == 1
    conn.rollback()

    assert _count_cached(cur, _count_sql(), [1]) == 0
    conn.close()


def test_count_cached_distinguishes_queries_by_key(tmp_path):
    """Different SQL or params must not collide in the cache."""
    db = tmp_path / "c.db"
    conn = sqlite3.connect(str(db))
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, workspace_id INTEGER)")
    conn.commit()
    cur = conn.cursor()
    conn.execute("INSERT INTO t(workspace_id) VALUES (1)")
    conn.execute("INSERT INTO t(workspace_id) VALUES (2)")
    conn.commit()

    assert _count_cached(cur, _count_sql(), [1]) == 1
    assert _count_cached(cur, _count_sql(), [2]) == 1
    assert _count_cached(cur, "SELECT COUNT(*) FROM t", []) == 2
    conn.close()
