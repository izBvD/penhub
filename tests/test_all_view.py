"""Read-side performance regressions for the combined ALL table."""

from fastapi.testclient import TestClient

from collector.db import db_cursor
from penhub.app import app


def test_all_table_global_pages(auth_client):
    ws = auth_client.post("/api/workspaces", json={"name": "all-view-pages"}).json()["id"]
    with db_cursor() as cur:
        cur.executemany(
            "INSERT INTO credentials(workspace_id, proto, username, hidden) VALUES (?, 'SMB', ?, ?)",
            [(ws, "Анна", 0), (ws, "guest", 0), (ws, "Hidden", 1)],
        )
        cur.execute("INSERT INTO dpapi_secrets(workspace_id, username) VALUES (?, 'Bob')", (ws,))
        cur.execute("INSERT INTO custom_credentials(workspace_id, login) VALUES (?, 'anna')", (ws,))

    def fetch(**params):
        response = auth_client.get("/api/all-view", params={"workspace_id": ws, **params})
        assert response.status_code == 200
        return response.json()

    assert [r["username"] for r in fetch(limit=2)["rows"]] == ["anna", "Bob"]
    second = fetch(limit=2, page=2)
    assert second["total"] == 3
    assert [r["username"] for r in second["rows"]] == ["Анна"]
    assert fetch(limit=1, page=5) == {"rows": [], "total": 3}
    assert fetch(limit=0, hide_guest=False)["total"] == 4
    assert fetch(search="аНн", limit=1)["rows"][0]["_src"] == "samlsa"
    with TestClient(app) as anonymous:
        assert anonymous.get("/api/all-view", params={"workspace_id": ws}).status_code == 401


def test_all_view_cross_source_uniq_order_and_display_sort(auth_client):
    ws = auth_client.post("/api/workspaces", json={"name": "all-view-uniq"}).json()["id"]
    with db_cursor() as cur:
        cur.execute("INSERT INTO hosts(workspace_id, ip) VALUES (?, '10.0.0.10')", (ws,))
        host = cur.lastrowid
        cur.execute("""INSERT INTO credentials(workspace_id, proto, username, password, credtype, admin_cred)
                       VALUES (?, 'TEST', 'Duplicate', 'sample', 'hash', 1)""", (ws,))
        cur.execute("""INSERT INTO auth_relations(workspace_id, proto, credential_id, host_id, relation_type)
                       VALUES (?, 'TEST', ?, ?, 'loggedin')""", (ws, cur.lastrowid, host))
        cur.execute("""INSERT INTO dpapi_secrets(workspace_id, host_ip, username, password)
                       VALUES (?, '10.0.0.10', 'duplicate', 'sample')""", (ws,))
        cur.execute("""INSERT INTO custom_credentials(workspace_id, ip, login, password, brutforced)
                       VALUES (?, '10.0.0.2', 'duplicate', 'sample', 'AAA')""", (ws,))

    def view(**params):
        response = auth_client.get("/api/all-view", params={"workspace_id": ws, **params})
        response.raise_for_status()
        return response.json()

    assert view(uniq=False)["total"] == 3
    first = view(sort="", limit=1)
    assert first["total"] == 2
    assert first["rows"][0]["_src"] == "dpapi"
    assert first["rows"][0]["admin_cred"] == 1
    assert view(sort="ip", limit=1)["rows"][0]["ip"] == "10.0.0.2"
    assert view(sort="ip", direction="desc", limit=1)["rows"][0]["ip"] == "10.0.0.10"
    assert view(sort="password", limit=1)["rows"][0]["_src"] == "custom"
    assert view(sort="password", show_brutforced=False, limit=1)["rows"][0]["_src"] == "dpapi"
