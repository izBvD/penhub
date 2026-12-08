"""
Hidden-credential / hidden-host leaks in DAL upload + notification emission.

A hidden credential (manually or by strike) must not:
- be flipped to admin_cred=1 by the watchlist UPDATE in dal.upload_dal,
- produce a domain_admin notification (upload or sync path),
- be consumed from /api/domain_admin_list/pending (ghost row stays).

A hidden host must not produce a pwn3d notification when it gains its first
admin relation in a sync.

A skipped emit writes NOTHING and must never run the retention trim — old
notifications are preserved as-is.
"""

import uuid

from collector.db import db_cursor
from collector.services import notification_service


def _ws(auth_client, name):
    return auth_client.post("/api/workspaces", json={"name": name}).json()["id"]


def _sync(auth_client, ws_name, hosts=None, credentials=None, auth_relations=None):
    r = auth_client.post("/api/sync", json={
        "workspace": ws_name, "operator": "tester",
        "data": {
            "hosts": hosts or [],
            "credentials": credentials or [],
            "auth_relations": auth_relations or [],
        },
    })
    assert r.status_code == 200
    return r


def _upload(auth_client, ws_id, domain, *usernames):
    r = auth_client.post("/api/domain_admin_list/upload",
                         json={"workspace_id": ws_id, "domain": domain,
                               "usernames": list(usernames)})
    assert r.status_code == 200
    return r


def _pending(auth_client, ws_id):
    r = auth_client.get(f"/api/domain_admin_list/pending?workspace_id={ws_id}")
    assert r.status_code == 200
    return {(row["domain"], row["username"]) for row in r.json()["rows"]}


def _notifs(auth_client, wid, ntype=None):
    r = auth_client.get(f"/api/notifications?workspace_id={wid}")
    assert r.status_code == 200
    rows = r.json()["rows"]
    return [x for x in rows if ntype is None or x["type"] == ntype]


def _add_cred(ws_id, domain, username, password="Pass1"):
    with db_cursor() as cur:
        cur.execute(
            "INSERT INTO credentials"
            " (workspace_id, proto, domain, username, password, credtype)"
            " VALUES(?, 'SMB', ?, ?, ?, 'plaintext')",
            (ws_id, domain, username, password))
        assert cur.rowcount == 1


def _hide_cred(ws_id, domain, username, hidden, hidden_by_strike=0):
    with db_cursor() as cur:
        cur.execute(
            "UPDATE credentials SET hidden=?, hidden_by_strike=?"
            " WHERE workspace_id=? AND LOWER(domain)=LOWER(?)"
            " AND LOWER(username)=LOWER(?)",
            (hidden, hidden_by_strike, ws_id, domain, username))
        assert cur.rowcount == 1


def _admin_cred(ws_id, domain, username):
    with db_cursor() as cur:
        row = cur.execute(
            "SELECT admin_cred FROM credentials"
            " WHERE workspace_id=? AND LOWER(domain)=LOWER(?)"
            " AND LOWER(username)=LOWER(?)",
            (ws_id, domain, username)).fetchone()
    assert row is not None
    return row["admin_cred"]


def _set_host_hidden(auth_client, ws_id, ip, hidden):
    with db_cursor() as cur:
        row = cur.execute(
            "SELECT id FROM hosts WHERE workspace_id=? AND ip=?", (ws_id, ip)
        ).fetchone()
    assert row is not None, f"host {ip} not found"
    r = auth_client.post("/api/hosts/set_hidden", json={
        "workspace_id": ws_id, "host_id": row["id"], "hidden": hidden,
    })
    assert r.status_code == 200


def _seed_notifications(ws_id, n):
    with db_cursor() as cur:
        for i in range(n):
            cur.execute(
                "INSERT INTO notifications(workspace_id, type, title, created_at)"
                " VALUES(?,?,?,?)",
                (ws_id, "pwn3d", f"old-{i}", "2026-01-01T00:00:00Z"),
            )


def _count_notifs(ws_id):
    with db_cursor() as cur:
        return cur.execute(
            "SELECT COUNT(*) FROM notifications WHERE workspace_id=?", (ws_id,)
        ).fetchone()[0]


def _cred(user, pw="Pw1", domain="corp.local"):
    return {"proto": "SMB", "domain": domain, "username": user,
            "password": pw, "credtype": "plaintext"}


def _admin(host_ip, user, pw="Pw1", domain="corp.local"):
    return {"proto": "SMB", "host_ip": host_ip, "relation_type": "admin",
            "cred_domain": domain, "cred_username": user, "cred_password": pw,
            "cred_credtype": "plaintext"}


# ── domain_admin via dal.upload_dal ──────────────────────────────────────────

def test_hidden_cred_upload_no_admin_no_event(auth_client):
    """Hidden cred + watchlist upload: no notification, admin_cred stays 0,
    ghost row stays pending."""
    wid = _ws(auth_client, f"hln-{uuid.uuid4().hex[:8]}")
    _add_cred(wid, "corp.local", "da_user")
    _hide_cred(wid, "corp.local", "da_user", hidden=1)

    _upload(auth_client, wid, "corp.local", "da_user")

    assert _notifs(auth_client, wid, "domain_admin") == [], \
        "hidden credential must not produce a domain_admin notification"
    assert _admin_cred(wid, "corp.local", "da_user") == 0, \
        "hidden credential must not be flipped to admin_cred=1"
    assert ("corp.local", "da_user") in _pending(auth_client, wid), \
        "ghost row must stay pending while only a hidden cred matches"


def test_struck_cred_upload_no_admin_no_event(auth_client):
    """Strike-hidden cred (hidden=1, hidden_by_strike=1) gets the same treatment."""
    wid = _ws(auth_client, f"hln-{uuid.uuid4().hex[:8]}")
    _add_cred(wid, "corp.local", "struck_user")
    _hide_cred(wid, "corp.local", "struck_user", hidden=1, hidden_by_strike=1)

    _upload(auth_client, wid, "corp.local", "struck_user")

    assert _notifs(auth_client, wid, "domain_admin") == []
    assert _admin_cred(wid, "corp.local", "struck_user") == 0
    assert ("corp.local", "struck_user") in _pending(auth_client, wid)


def test_visible_cred_upload_emits_marks_admin(auth_client):
    """Regression guard: a visible credential behaves exactly as before."""
    wid = _ws(auth_client, f"hln-{uuid.uuid4().hex[:8]}")
    _add_cred(wid, "corp.local", "vis_user")

    _upload(auth_client, wid, "corp.local", "vis_user")

    ev = _notifs(auth_client, wid, "domain_admin")
    assert len(ev) == 1
    assert ev[0]["ref_username"] == "vis_user"
    assert _admin_cred(wid, "corp.local", "vis_user") == 1
    assert ("corp.local", "vis_user") not in _pending(auth_client, wid)


def test_mixed_upload_only_visible_cred_flips(auth_client):
    """Mixed upload: only the visible cred is flipped/notified; the hidden one
    is untouched and stays a ghost."""
    wid = _ws(auth_client, f"hln-{uuid.uuid4().hex[:8]}")
    _add_cred(wid, "corp.local", "hid_user")
    _hide_cred(wid, "corp.local", "hid_user", hidden=1)
    _add_cred(wid, "corp.local", "vis_user2")

    _upload(auth_client, wid, "corp.local", "hid_user", "vis_user2")

    ev = _notifs(auth_client, wid, "domain_admin")
    assert len(ev) == 1
    assert ev[0]["ref_username"] == "vis_user2"
    assert _admin_cred(wid, "corp.local", "vis_user2") == 1
    assert _admin_cred(wid, "corp.local", "hid_user") == 0
    assert ("corp.local", "hid_user") in _pending(auth_client, wid)
    assert ("corp.local", "vis_user2") not in _pending(auth_client, wid)


# ── pwn3d via sync ───────────────────────────────────────────────────────────

def test_hidden_host_sync_admin_no_pwn3d(auth_client):
    """Hidden host gaining its first admin relation must not emit pwn3d;
    a visible host in the same sync emits exactly one."""
    name = f"hln-{uuid.uuid4().hex[:8]}"
    wid = _ws(auth_client, name)
    _sync(auth_client, name,
          hosts=[{"ip": "10.0.0.1", "hostname": "HID", "domain": "corp.local"},
                 {"ip": "10.0.0.2", "hostname": "VIS", "domain": "corp.local"}],
          credentials=[_cred("alice")])
    _set_host_hidden(auth_client, wid, "10.0.0.1", 1)

    _sync(auth_client, name,
          auth_relations=[_admin("10.0.0.1", "alice"),
                         _admin("10.0.0.2", "alice")])

    ev = _notifs(auth_client, wid, "pwn3d")
    assert len(ev) == 1, \
        "hidden host must not emit pwn3d, visible host must emit exactly one"
    assert "VIS" in ev[0]["title"]


# ── skipped emit must not touch history ──────────────────────────────────────

def test_skipped_emit_preserves_old_notifications(auth_client):
    """An emit that writes nothing must not run the retention trim: with 505
    seeded rows (> _NOTIF_KEEP) everything must survive, and no domain_admin
    row may appear for the hidden-only identity."""
    wid = _ws(auth_client, f"hln-{uuid.uuid4().hex[:8]}")
    _add_cred(wid, "corp.local", "ghost_da")
    _hide_cred(wid, "corp.local", "ghost_da", hidden=1)
    _seed_notifications(wid, 505)

    with db_cursor() as cur:
        notification_service.emit_domain_admins(
            cur, wid, [{"domain": "corp.local", "username": "ghost_da"}],
            "2026-01-01T00:00:00Z")

    assert _count_notifs(wid) == 505, \
        "skipped emit must neither write nor trim old notifications"
    assert _notifs(auth_client, wid, "domain_admin") == []


def test_emit_domain_admins_skips_hidden_only_identity(auth_client):
    """Direct service call: identity backed only by a hidden cred is skipped;
    the same identity with a visible cred still emits (no over-filtering)."""
    wid = _ws(auth_client, f"hln-{uuid.uuid4().hex[:8]}")
    _add_cred(wid, "corp.local", "ghost_da")
    _hide_cred(wid, "corp.local", "ghost_da", hidden=1)

    with db_cursor() as cur:
        notification_service.emit_domain_admins(
            cur, wid, [{"domain": "corp.local", "username": "ghost_da"}],
            "2026-01-01T00:00:00Z")
    assert _notifs(auth_client, wid, "domain_admin") == []

    _add_cred(wid, "corp.local", "vis_da")
    with db_cursor() as cur:
        notification_service.emit_domain_admins(
            cur, wid, [{"domain": "corp.local", "username": "vis_da"}],
            "2026-01-01T00:00:00Z")
    ev = _notifs(auth_client, wid, "domain_admin")
    assert len(ev) == 1
    assert ev[0]["ref_username"] == "vis_da"
