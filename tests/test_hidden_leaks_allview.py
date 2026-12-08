"""Hidden-host disclosure leaks in the combined ALL table (/api/all-view)."""

from collector.db import db_cursor


def test_all_view_masks_and_excludes_hidden_host_sources(auth_client):
    ws = auth_client.post("/api/workspaces", json={"name": "allview-hidden-leaks"}).json()["id"]
    with db_cursor() as cur:
        cur.execute("INSERT INTO hosts(workspace_id, ip, hostname, hidden) VALUES (?, '10.0.0.1', 'ghost', 1)", (ws,))
        cur.execute("INSERT INTO hosts(workspace_id, ip, hostname, hidden) VALUES (?, '10.0.0.2', 'vis', 0)", (ws,))
        cur.executemany(
            "INSERT INTO credentials(workspace_id, proto, username, pillaged_from_ip) VALUES (?, 'SMB', ?, ?)",
            [(ws, "sam-hidden", "10.0.0.1"), (ws, "sam-visible", "10.0.0.2"), (ws, "sam-norow", "10.0.0.3")],
        )
        cur.executemany(
            "INSERT INTO custom_credentials(workspace_id, ip, login) VALUES (?, ?, ?)",
            [(ws, "10.0.0.1", "custom-hidden"), (ws, "10.0.0.2", "custom-visible"), (ws, "10.0.0.3", "custom-norow")],
        )
        cur.executemany(
            "INSERT INTO dpapi_secrets(workspace_id, host_ip, username) VALUES (?, ?, ?)",
            [(ws, "10.0.0.1", "dpapi-hidden"), (ws, "10.0.0.2", "dpapi-visible"), (ws, "10.0.0.3", "dpapi-norow")],
        )

    for uniq in (True, False):
        response = auth_client.get("/api/all-view", params={"workspace_id": ws, "uniq": uniq})
        assert response.status_code == 200
        data = response.json()
        rows = {r["username"]: r for r in data["rows"]}

        # rows tied to a hidden host are not disclosed at all
        assert "custom-hidden" not in rows
        assert "dpapi-hidden" not in rows
        # ...but the credential row stays, with its host reference masked
        assert rows["sam-hidden"]["ip"] is None
        assert rows["sam-hidden"]["hostname"] is None
        # visible host keeps everything
        assert rows["sam-visible"]["ip"] == "10.0.0.2"
        assert rows["sam-visible"]["hostname"] == "vis"
        assert rows["custom-visible"]["ip"] == "10.0.0.2"
        assert rows["dpapi-visible"]["ip"] == "10.0.0.2"
        # an IP without a hosts row is never masked
        assert rows["sam-norow"]["ip"] == "10.0.0.3"
        assert rows["custom-norow"]["ip"] == "10.0.0.3"
        assert rows["dpapi-norow"]["ip"] == "10.0.0.3"
        assert data["total"] == 7
