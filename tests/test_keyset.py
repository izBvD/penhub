"""Keyset pagination for the pull endpoints (/api/results uses ar.id < after_id)."""

import uuid

from collector.db import db_cursor


def _sync(auth_client, ws_name, creds, rels):
    auth_client.post("/api/sync", json={
        "workspace": ws_name, "operator": "tester",
        "data": {
            "hosts": [{"ip": "10.0.0.1"}],
            "credentials": creds,
            "auth_relations": rels,
            "dpapi_secrets": [], "shares": [], "ssh_keys": [],
            "conf_checks_results": [], "directory_listings": [], "vuln_findings": [],
        },
    })


def _cleanup(ws_id):
    with db_cursor() as cur:
        cur.execute("DELETE FROM workspaces WHERE id=?", (ws_id,))


def test_results_keyset_pages_without_overlap_or_gaps(auth_client):
    name = f"__ks_{uuid.uuid4().hex[:6]}__"
    ws_id = auth_client.post("/api/workspaces", json={"name": name}).json()["id"]
    try:
        creds = [
            {"proto": "SMB", "domain": "", "username": f"u{i}",
             "password": "p", "credtype": "plaintext"}
            for i in range(3)
        ]
        rels = [
            {"proto": "SMB", "host_ip": "10.0.0.1", "cred_domain": "",
             "cred_username": f"u{i}", "cred_password": "p",
             "cred_credtype": "plaintext", "relation_type": "admin"}
            for i in range(3)
        ]
        _sync(auth_client, name, creds, rels)

        page1 = auth_client.get(f"/api/results?workspace_id={ws_id}&limit=2").json()
        assert len(page1["rows"]) == 2
        assert page1["total"] == 3

        last_id = page1["rows"][-1]["id"]
        page2 = auth_client.get(
            f"/api/results?workspace_id={ws_id}&limit=2&after_id={last_id}"
        ).json()
        assert len(page2["rows"]) == 1

        ids1 = {r["id"] for r in page1["rows"]}
        ids2 = {r["id"] for r in page2["rows"]}
        assert not (ids1 & ids2), "keyset pages must not overlap"
        assert len(ids1 | ids2) == 3, "keyset pages must cover all rows"
    finally:
        _cleanup(ws_id)


def test_credentials_keyset_pages_without_overlap(auth_client):
    name = f"__ksc_{uuid.uuid4().hex[:6]}__"
    ws_id = auth_client.post("/api/workspaces", json={"name": name}).json()["id"]
    try:
        creds = [
            {"proto": "SMB", "domain": "", "username": f"c{i}",
             "password": "p", "credtype": "plaintext"}
            for i in range(3)
        ]
        _sync(auth_client, name, creds, [])

        page1 = auth_client.get(f"/api/credentials?workspace_id={ws_id}&limit=2").json()
        assert len(page1["rows"]) == 2
        assert page1["total"] == 3

        last_id = page1["rows"][-1]["id"]
        page2 = auth_client.get(
            f"/api/credentials?workspace_id={ws_id}&limit=2&after_id={last_id}"
        ).json()
        assert len(page2["rows"]) == 1

        ids1 = {r["id"] for r in page1["rows"]}
        ids2 = {r["id"] for r in page2["rows"]}
        assert not (ids1 & ids2)
        assert len(ids1 | ids2) == 3
    finally:
        _cleanup(ws_id)
