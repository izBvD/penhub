"""
U9 — hidden-credential leaks in GET /api/domain_admin_list/pending and
POST /api/domain_admin_list/clear_ghosts.

Contract: pending (ghost) rows are computed as if hidden credentials do not
exist — the same semantics every other read uses (c.hidden = 0). clear_ghosts
deletes ghost rows under the same rule: a hidden credential does not keep its
watchlist entry alive.

- A watchlist identity whose only matching credential is hidden (manually or by
  strike) must stay a ghost row: the pending output must be identical with and
  without that hidden credential (nothing about it is reflected).
- A visible credential is reflected as before: it consumes the ghost row,
  including a credential pillaged from a visible host.
- Ghost rows with no credential at all are untouched.
"""

import uuid

from collector.db import db_cursor


def _ws(auth_client, name):
    return auth_client.post("/api/workspaces", json={"name": name}).json()["id"]


def _upload(auth_client, ws_id, domain, *usernames):
    r = auth_client.post("/api/domain_admin_list/upload",
                         json={"workspace_id": ws_id, "domain": domain,
                               "usernames": list(usernames)})
    assert r.status_code == 200


def _pending(auth_client, ws_id):
    r = auth_client.get(f"/api/domain_admin_list/pending?workspace_id={ws_id}")
    assert r.status_code == 200
    return {(row["domain"], row["username"]) for row in r.json()["rows"]}


def _add_cred(ws_id, domain, username, password="Pass1", pillaged_from_ip=None):
    with db_cursor() as cur:
        cur.execute(
            "INSERT INTO credentials"
            " (workspace_id, proto, domain, username, password, credtype, pillaged_from_ip)"
            " VALUES(?, 'SMB', ?, ?, ?, 'plaintext', ?)",
            (ws_id, domain, username, password, pillaged_from_ip))
        assert cur.rowcount == 1


def _add_host(ws_id, ip, hidden=0):
    with db_cursor() as cur:
        cur.execute(
            "INSERT INTO hosts(workspace_id, ip, hostname, domain, hidden)"
            " VALUES(?, ?, 'H', 'corp.local', ?)",
            (ws_id, ip, hidden))
        assert cur.rowcount == 1


def _hide_cred_sql(ws_id, domain, username, hidden, hidden_by_strike=0):
    with db_cursor() as cur:
        cur.execute(
            "UPDATE credentials SET hidden=?, hidden_by_strike=?"
            " WHERE workspace_id=? AND LOWER(domain)=LOWER(?)"
            " AND LOWER(username)=LOWER(?)",
            (hidden, hidden_by_strike, ws_id, domain, username))
        assert cur.rowcount == 1


def _hide_cred_api(auth_client, ws_id, domain, username, hidden):
    r = auth_client.post("/api/credentials/set_hidden", json={
        "workspace_id": ws_id, "domain": domain,
        "username": username, "hidden": hidden})
    assert r.status_code == 200


def _clear_ghosts(auth_client, ws_id):
    r = auth_client.post("/api/domain_admin_list/clear_ghosts",
                         json={"workspace_id": ws_id})
    assert r.status_code == 200
    return r.json()["deleted"]


def test_ghost_without_credentials_stays_pending(auth_client):
    """Edge: a pure ghost (no sync match at all) must not disappear."""
    ws_id = _ws(auth_client, f"hldal-{uuid.uuid4().hex[:8]}")
    _upload(auth_client, ws_id, "corp.local", "ghost_user")
    assert ("corp.local", "ghost_user") in _pending(auth_client, ws_id)


def test_hidden_cred_is_not_reflected_in_pending(auth_client):
    """A hidden credential must not leak into the pending output.

    The ghost row stays and the output is identical to the state before the
    credential existed — hidden rows do not participate in matching.
    """
    ws_id = _ws(auth_client, f"hldal-{uuid.uuid4().hex[:8]}")
    _upload(auth_client, ws_id, "corp.local", "da_user")
    baseline = _pending(auth_client, ws_id)
    assert ("corp.local", "da_user") in baseline

    _add_cred(ws_id, "corp.local", "da_user")
    _hide_cred_api(auth_client, ws_id, "corp.local", "da_user", hidden=1)

    assert _pending(auth_client, ws_id) == baseline
    assert ("corp.local", "da_user") in _pending(auth_client, ws_id)


def test_struck_cred_is_not_reflected_in_pending(auth_client):
    """Strike-hidden credentials (hidden=1, hidden_by_strike=1) get the same
    treatment as manually hidden ones."""
    ws_id = _ws(auth_client, f"hldal-{uuid.uuid4().hex[:8]}")
    _upload(auth_client, ws_id, "corp.local", "struck_user")
    _add_cred(ws_id, "corp.local", "struck_user")
    _hide_cred_sql(ws_id, "corp.local", "struck_user",
                   hidden=1, hidden_by_strike=1)

    assert ("corp.local", "struck_user") in _pending(auth_client, ws_id)


def test_visible_cred_consumes_ghost(auth_client):
    """A visible credential is reflected as before: it consumes the ghost row,
    including a credential pillaged from a visible host. Hide/unhide roundtrip
    restores the ghost and consumes it again."""
    ws_id = _ws(auth_client, f"hldal-{uuid.uuid4().hex[:8]}")
    _add_host(ws_id, "10.0.0.10", hidden=0)
    _upload(auth_client, ws_id, "corp.local", "da_user")
    _add_cred(ws_id, "corp.local", "da_user", pillaged_from_ip="10.0.0.10")

    assert ("corp.local", "da_user") not in _pending(auth_client, ws_id)

    _hide_cred_sql(ws_id, "corp.local", "da_user", hidden=1)
    assert ("corp.local", "da_user") in _pending(auth_client, ws_id)

    _hide_cred_sql(ws_id, "corp.local", "da_user", hidden=0)
    assert ("corp.local", "da_user") not in _pending(auth_client, ws_id)


def test_clear_ghosts_deletes_entry_with_only_hidden_cred(auth_client):
    """A hidden credential must not keep its watchlist entry alive: with hidden
    rows treated as non-existent, the entry is a ghost and gets deleted."""
    ws_id = _ws(auth_client, f"hldal-{uuid.uuid4().hex[:8]}")
    _upload(auth_client, ws_id, "corp.local", "ghost_user")
    _add_cred(ws_id, "corp.local", "ghost_user")
    _hide_cred_sql(ws_id, "corp.local", "ghost_user", hidden=1)

    assert _clear_ghosts(auth_client, ws_id) == 1
    assert _pending(auth_client, ws_id) == set()


def test_clear_ghosts_deletes_entry_with_only_struck_cred(auth_client):
    """Strike-hidden credentials get the same treatment as manually hidden ones."""
    ws_id = _ws(auth_client, f"hldal-{uuid.uuid4().hex[:8]}")
    _upload(auth_client, ws_id, "corp.local", "struck_user")
    _add_cred(ws_id, "corp.local", "struck_user")
    _hide_cred_sql(ws_id, "corp.local", "struck_user",
                   hidden=1, hidden_by_strike=1)

    assert _clear_ghosts(auth_client, ws_id) == 1
    assert _pending(auth_client, ws_id) == set()


def test_clear_ghosts_keeps_entry_with_visible_cred(auth_client):
    """A visible credential with a real password consumes the ghost row:
    clear_ghosts must not delete the entry."""
    ws_id = _ws(auth_client, f"hldal-{uuid.uuid4().hex[:8]}")
    _upload(auth_client, ws_id, "corp.local", "da_user")
    _add_cred(ws_id, "corp.local", "da_user")

    assert _clear_ghosts(auth_client, ws_id) == 0
    assert _pending(auth_client, ws_id) == set()


def test_clear_ghosts_deletes_pure_ghost(auth_client):
    """Edge: a pure ghost (no credential at all) is deleted as before."""
    ws_id = _ws(auth_client, f"hldal-{uuid.uuid4().hex[:8]}")
    _upload(auth_client, ws_id, "corp.local", "ghost_user")

    assert _clear_ghosts(auth_client, ws_id) == 1
    assert _pending(auth_client, ws_id) == set()
