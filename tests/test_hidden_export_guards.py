"""Регрессии: скрытые креды не утекают в экспорт хэшей."""
import uuid

from collector.db import db_cursor


def _mk_ws(auth_client):
    name = f"hguard-{uuid.uuid4().hex[:8]}"
    r = auth_client.post("/api/workspaces", json={"name": name})
    assert r.status_code == 200
    return r.json()["id"]


def _ins_cred(wid, domain, username, password, credtype="plaintext",
              local_admin_cred=0, brutforced=None, hidden=0):
    with db_cursor() as cur:
        cur.execute(
            "INSERT INTO credentials(workspace_id, proto, domain, username, password,"
            " credtype, local_admin_cred, brutforced, hidden)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (wid, "SMB", domain, username, password, credtype,
             local_admin_cred, brutforced, hidden),
        )


def test_export_hashes_skips_hidden_credentials(auth_client):
    wid = _mk_ws(auth_client)
    _ins_cred(wid, "corp", "visible_hash", "aad3b435b51404eeaad3b435b51404ee",
              credtype="hash", brutforced=None, hidden=0)
    _ins_cred(wid, "corp", "hidden_hash", "8846f7eaee8fb117ad06bdd830b7586c",
              credtype="hash", brutforced=None, hidden=1)
    r = auth_client.get(f"/api/hk/export-hashes/{wid}")
    assert r.status_code == 200
    assert "aad3b435b51404eeaad3b435b51404ee" in r.text
    assert "8846f7eaee8fb117ad06bdd830b7586c" not in r.text, "hidden hash leaked"
