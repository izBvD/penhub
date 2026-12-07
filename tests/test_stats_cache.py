import sqlite3
import uuid

from collector import db
from collector.services.stats_service import count_workspace_creds


def test_counter_reuses_reads_and_observes_local_and_external_commits(auth_client):
    ws = auth_client.post("/api/workspaces", json={"name": "cached-counter"}).json()["id"]
    statements = []
    with db.db_cursor() as cur:
        cur.connection.set_trace_callback(statements.append)
        try:
            assert count_workspace_creds(cur, ws) == 0
            statements.clear()
            assert count_workspace_creds(cur, ws) == 0
            assert not any("FROM CREDENTIALS" in sql.upper() for sql in statements)
        finally:
            cur.connection.set_trace_callback(None)

    insert = "INSERT INTO custom_credentials(workspace_id, login) VALUES (?, ?)"
    external = sqlite3.connect(db.DB_PATH)
    try:
        with external:
            external.execute(insert, (ws, "first"))
    finally:
        external.close()
    with db.db_cursor() as cur:
        assert count_workspace_creds(cur, ws) == 1
        cur.execute(insert, (ws, "second"))
        assert count_workspace_creds(cur, ws) == 2
        cur.connection.rollback()
        assert count_workspace_creds(cur, ws) == 1
        cur.execute(insert, (ws, "third"))
    with db.db_cursor() as cur:
        assert count_workspace_creds(cur, ws) == 2


def test_stats_admin_count_is_cached(auth_client):
    """get_stats' admin COUNT (3-table join over auth_relations) must be cached."""
    from collector.api.data import get_stats
    ws = auth_client.post("/api/workspaces", json={"name": f"__st_{uuid.uuid4().hex[:6]}__"}).json()["id"]
    statements = []
    with db.db_cursor() as cur:
        cur.connection.set_trace_callback(statements.append)
        try:
            get_stats(workspace_id=ws)
            statements.clear()
            get_stats(workspace_id=ws)
            assert not any(
                "FROM auth_relations" in sql.upper() for sql in statements
            ), "admin 3-table join COUNT must be served from cache, not re-executed"
        finally:
            cur.connection.set_trace_callback(None)
    with db.db_cursor() as cur:
        cur.execute("DELETE FROM workspaces WHERE id=?", (ws,))
