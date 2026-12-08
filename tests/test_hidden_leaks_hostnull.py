"""
F4 — NULL-host rows must survive the hidden-host filter.

GET /api/shares and GET /api/conf_checks LEFT JOIN hosts and filter on
h.hidden = 0. For rows with host_id IS NULL the join yields h.hidden = NULL,
so `h.hidden = 0` is not true and the row silently disappeared — from both
`rows` and `total`.

Contract:
- rows with host_id IS NULL are visible (rows and total);
- rows of a hidden host are not visible;
- rows of a visible host are visible (unchanged).
"""

import uuid

from collector.db import db_cursor


def _ws(auth_client, name):
    return auth_client.post("/api/workspaces", json={"name": name}).json()["id"]


def _add_host(ws_id, ip, hidden=0):
    with db_cursor() as cur:
        cur.execute(
            "INSERT INTO hosts(workspace_id, ip, hostname, hidden) VALUES(?,?,?,?)",
            (ws_id, ip, "h-" + ip, hidden),
        )
        assert cur.rowcount == 1
        return cur.lastrowid


def _add_share(ws_id, host_id, name):
    with db_cursor() as cur:
        cur.execute(
            "INSERT INTO shares(workspace_id, host_id, name, remark, read, write)"
            " VALUES(?,?,?,'r',1,0)",
            (ws_id, host_id, name),
        )
        assert cur.rowcount == 1


def _add_conf_check(ws_id, host_id, check_name):
    with db_cursor() as cur:
        cur.execute(
            "INSERT INTO conf_checks_results"
            " (workspace_id, host_id, check_name, secure, reasons)"
            " VALUES(?,?,?,1,'ok')",
            (ws_id, host_id, check_name),
        )
        assert cur.rowcount == 1


def _get(auth_client, endpoint, ws_id):
    r = auth_client.get(f"{endpoint}?workspace_id={ws_id}")
    assert r.status_code == 200
    return r.json()


# --- /api/shares -----------------------------------------------------------


def test_share_with_null_host_is_visible(auth_client):
    """A share without host must be listed (rows + total) even when the same
    workspace holds a share of a hidden host."""
    ws_id = _ws(auth_client, f"f4sh-{uuid.uuid4().hex[:8]}")
    _add_share(ws_id, None, "null-share")
    hidden = _add_host(ws_id, "10.0.0.1", hidden=1)
    _add_share(ws_id, hidden, "hidden-share")

    body = _get(auth_client, "/api/shares", ws_id)
    assert body["total"] == 1
    assert [row["name"] for row in body["rows"]] == ["null-share"]
    assert body["rows"][0]["ip"] is None


def test_share_hidden_vs_visible_host(auth_client):
    """Rows of a hidden host are gone; rows of a visible host stay."""
    ws_id = _ws(auth_client, f"f4sh-{uuid.uuid4().hex[:8]}")
    visible = _add_host(ws_id, "10.0.0.2", hidden=0)
    hidden = _add_host(ws_id, "10.0.0.3", hidden=1)
    _add_share(ws_id, visible, "visible-share")
    _add_share(ws_id, hidden, "hidden-share")

    body = _get(auth_client, "/api/shares", ws_id)
    assert body["total"] == 1
    assert [row["name"] for row in body["rows"]] == ["visible-share"]


# --- /api/conf_checks ------------------------------------------------------


def test_conf_check_with_null_host_is_visible(auth_client):
    """Same contract for conf checks: NULL-host rows survive."""
    ws_id = _ws(auth_client, f"f4cc-{uuid.uuid4().hex[:8]}")
    _add_conf_check(ws_id, None, "null-check")
    hidden = _add_host(ws_id, "10.0.1.1", hidden=1)
    _add_conf_check(ws_id, hidden, "hidden-check")

    body = _get(auth_client, "/api/conf_checks", ws_id)
    assert body["total"] == 1
    assert [row["check_name"] for row in body["rows"]] == ["null-check"]
    assert body["rows"][0]["ip"] is None


def test_conf_check_hidden_vs_visible_host(auth_client):
    """Rows of a hidden host are gone; rows of a visible host stay."""
    ws_id = _ws(auth_client, f"f4cc-{uuid.uuid4().hex[:8]}")
    visible = _add_host(ws_id, "10.0.1.2", hidden=0)
    hidden = _add_host(ws_id, "10.0.1.3", hidden=1)
    _add_conf_check(ws_id, visible, "visible-check")
    _add_conf_check(ws_id, hidden, "hidden-check")

    body = _get(auth_client, "/api/conf_checks", ws_id)
    assert body["total"] == 1
    assert [row["check_name"] for row in body["rows"]] == ["visible-check"]
