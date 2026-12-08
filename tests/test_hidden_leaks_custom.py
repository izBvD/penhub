# -*- coding: utf-8 -*-
"""Hidden-host leaks via custom_credentials (U3 + U4).

Contract: a custom_credentials row whose non-empty ``ip`` matches the ip of a
``hosts.hidden = 1`` row of the SAME workspace must not surface in the UI
(/api/custom_creds) nor in any toolbox export (logins / passwords / hashes /
ips / not-pwnd-ips / spray-archive). Rows with NULL/'' ip, with the ip of a
visible host, with an unknown ip, and rows whose ip matches a hidden host of
ANOTHER workspace must survive. admin_ips counts visible hosts only.
"""

import io
import zipfile

import pytest

from collector.db import db_cursor

HIDDEN_IP  = "10.77.7.1"    # hidden host of the seeded workspace
VISIBLE_IP = "10.77.7.2"    # visible host of the seeded workspace
UNKNOWN_IP = "10.77.7.99"   # no host row at all
FOREIGN_IP = "10.77.7.5"    # hidden host of ANOTHER workspace

NT_HIDDEN  = "0123456789abcdeffedcba9876543210"
NT_VISIBLE = "aaaabbbbccccddddeeeeffff00001111"

KEEP_LOGINS = {"cu_noip", "cu_empty_ip", "cu_visible", "cu_unknown",
               "cu_foreign", "cu_visible_hash"}
DROP_LOGINS = {"cu_hidden_a", "cu_hidden_b", "cu_hidden_hash"}

KEEP_PW = {"Pw_cu_noip!", "Pw_cu_empty_ip!", "Pw_cu_visible!",
           "Pw_cu_unknown!", "Pw_cu_foreign!"}
DROP_PW = {"Pw_cu_hidden_a!", "Pw_cu_hidden_b!"}

_CUSTOM_ROWS = [
    # login, ip, credtype, password
    ("cu_noip",         None,       "plaintext", "Pw_cu_noip!"),
    ("cu_empty_ip",     "",         "plaintext", "Pw_cu_empty_ip!"),
    ("cu_visible",      VISIBLE_IP, "plaintext", "Pw_cu_visible!"),
    ("cu_unknown",      UNKNOWN_IP, "plaintext", "Pw_cu_unknown!"),
    ("cu_foreign",      FOREIGN_IP, "plaintext", "Pw_cu_foreign!"),
    ("cu_hidden_a",     HIDDEN_IP,  "plaintext", "Pw_cu_hidden_a!"),
    ("cu_hidden_b",     HIDDEN_IP,  "plaintext", "Pw_cu_hidden_b!"),
    ("cu_hidden_hash",  HIDDEN_IP,  "hash",      NT_HIDDEN),
    ("cu_visible_hash", VISIBLE_IP, "hash",      NT_VISIBLE),
]


def _cleanup(*workspaces):
    with db_cursor() as cur:
        for ws in workspaces:
            for table in ("custom_credentials", "auth_relations",
                          "credentials", "hosts"):
                cur.execute(f"DELETE FROM {table} WHERE workspace_id=?", (ws,))
            cur.execute("DELETE FROM workspaces WHERE id=?", (ws,))


@pytest.fixture
def seeded(auth_client):
    """Factory: own workspace (+ foreign one with a hidden host) per test."""
    created = []

    def make(name):
        ws = auth_client.post("/api/workspaces", json={"name": name}).json()["id"]
        ws_f = auth_client.post("/api/workspaces", json={"name": name + "-foreign"}).json()["id"]
        with db_cursor() as cur:
            cur.execute("INSERT INTO hosts(workspace_id, ip, hidden) VALUES (?,?,1)",
                        (ws, HIDDEN_IP))
            cur.execute("INSERT INTO hosts(workspace_id, ip, hidden) VALUES (?,?,0)",
                        (ws, VISIBLE_IP))
            cur.execute("INSERT INTO hosts(workspace_id, ip, hidden) VALUES (?,?,1)",
                        (ws_f, FOREIGN_IP))
            cur.executemany(
                "INSERT INTO custom_credentials(workspace_id, ip, login, password, credtype)"
                " VALUES (?,?,?,?,?)",
                [(ws, ip, login, pw, ct) for login, ip, ct, pw in _CUSTOM_ROWS],
            )
        created.append((ws, ws_f))
        return ws, ws_f

    yield make
    for pair in created:
        _cleanup(*pair)


# ── U3: UI ───────────────────────────────────────────────────────────────────

def test_custom_creds_ui_excludes_hidden_host_ip(auth_client, seeded):
    ws, _ = seeded("hl-custom-ui")
    r = auth_client.get(f"/api/custom_creds?workspace_id={ws}&limit=0")
    assert r.status_code == 200
    body = r.json()
    logins = {row["username"] for row in body["rows"]}
    assert DROP_LOGINS.isdisjoint(logins), \
        "custom rows with the IP of a hidden host must not surface in the UI"
    assert KEEP_LOGINS <= logins, "rows without hidden-host IP must survive"
    assert body["total"] == len(KEEP_LOGINS), "COUNT must exclude the same rows"

    # search branch: COUNT + SELECT share the filter
    r = auth_client.get(f"/api/custom_creds?workspace_id={ws}&search=cu_hidden")
    assert r.json() == {"rows": [], "total": 0}


# ── U4: toolbox exports ──────────────────────────────────────────────────────

def test_logins_export_excludes_hidden_host_ip(auth_client, seeded):
    ws, _ = seeded("hl-logins")
    r = auth_client.get(f"/api/toolbox/logins?workspace_id={ws}")
    assert r.status_code == 200
    lines = set(r.text.splitlines())
    assert DROP_LOGINS.isdisjoint(lines), "hidden-host logins must not leak"
    assert KEEP_LOGINS <= lines


def test_passwords_export_excludes_hidden_host_ip(auth_client, seeded):
    ws, _ = seeded("hl-passwords")
    r = auth_client.get(f"/api/toolbox/passwords?workspace_id={ws}")
    assert r.status_code == 200
    lines = set(r.text.splitlines())
    assert DROP_PW.isdisjoint(lines), "hidden-host passwords must not leak"
    assert KEEP_PW <= lines


def test_hashes_export_excludes_hidden_host_ip(auth_client, seeded):
    ws, _ = seeded("hl-hashes")
    r = auth_client.get(f"/api/toolbox/hashes?workspace_id={ws}")
    assert r.status_code == 200
    lines = set(r.text.splitlines())
    assert NT_HIDDEN not in lines, "hidden-host custom hash must not leak"
    assert NT_VISIBLE in lines


def test_ips_export_excludes_hidden_host_ip(auth_client, seeded):
    ws, _ = seeded("hl-ips")
    r = auth_client.get(f"/api/toolbox/ips?workspace_id={ws}")
    assert r.status_code == 200
    lines = set(r.text.splitlines())
    assert HIDDEN_IP not in lines, \
        "IP of a hidden host must not leak through custom rows"
    assert {VISIBLE_IP, UNKNOWN_IP, FOREIGN_IP} <= lines


def test_not_pwnd_export_excludes_hidden_host_ip(auth_client, seeded):
    ws, _ = seeded("hl-notpwnd")
    r = auth_client.get(f"/api/toolbox/not-pwnd-ips?workspace_id={ws}")
    assert r.status_code == 200
    lines = set(r.text.splitlines())
    assert HIDDEN_IP not in lines
    assert {VISIBLE_IP, UNKNOWN_IP, FOREIGN_IP} <= lines


def test_spray_archive_excludes_hidden_host_ip(auth_client, seeded):
    ws, _ = seeded("hl-archive")
    r = auth_client.get(f"/api/toolbox/spray-archive?workspace_id={ws}")
    assert r.status_code == 200
    zf = zipfile.ZipFile(io.BytesIO(r.content))
    logins  = set(zf.read("plaintext_logins.txt").decode("utf-8").splitlines())
    passes  = set(zf.read("plaintext_passes.txt").decode("utf-8").splitlines())
    h_logins = set(zf.read("hashes_logins.txt").decode("utf-8").splitlines())
    h_passes = set(zf.read("hashes_passes.txt").decode("utf-8").splitlines())
    not_pwnd = zf.read("not_pwn3d_ip.txt").decode("utf-8")

    assert DROP_LOGINS.isdisjoint(logins | h_logins), \
        "hidden-host custom logins must not leak into the archive"
    assert KEEP_LOGINS <= (logins | h_logins)
    assert DROP_PW.isdisjoint(passes)
    assert KEEP_PW <= passes
    assert NT_HIDDEN not in h_passes
    assert NT_VISIBLE in h_passes
    assert HIDDEN_IP not in set(not_pwnd.splitlines())

    # archived file and standalone endpoint must stay identical
    standalone = auth_client.get(f"/api/toolbox/not-pwnd-ips?workspace_id={ws}").text
    assert not_pwnd == standalone


def test_admin_ips_counts_visible_hosts_only(auth_client):
    """admin_ips must not treat a hidden admin host as owned: its IP must not
    leak through a custom row of the same workspace."""
    ws = auth_client.post("/api/workspaces", json={"name": "hl-admin-ips"}).json()["id"]
    try:
        with db_cursor() as cur:
            cur.execute("INSERT INTO hosts(workspace_id, ip, hidden) VALUES (?,?,1)",
                        (ws, HIDDEN_IP))
            host = cur.lastrowid
            cur.execute(
                "INSERT INTO credentials(workspace_id, proto, username, password, credtype)"
                " VALUES (?,?,?,?,?)", (ws, "SMB", "hl_admin_user", "Adm1n!", "plaintext"))
            cred = cur.lastrowid
            cur.execute(
                "INSERT INTO auth_relations(workspace_id, proto, credential_id, host_id,"
                " relation_type) VALUES (?,?,?,?,?)", (ws, "SMB", cred, host, "admin"))
            cur.execute(
                "INSERT INTO custom_credentials(workspace_id, ip, login, password, credtype)"
                " VALUES (?,?,?,?,?)",
                (ws, HIDDEN_IP, "cu_hidden_admin", "Pw_cu_hidden_admin!", "plaintext"))
        r = auth_client.get(f"/api/toolbox/not-pwnd-ips?workspace_id={ws}")
        assert r.status_code == 200
        assert HIDDEN_IP not in set(r.text.splitlines()), \
            "hidden admin host IP must not leak via custom rows"
        assert auth_client.get(f"/api/custom_creds?workspace_id={ws}&limit=0").json() \
            == {"rows": [], "total": 0}
    finally:
        _cleanup(ws)


def test_exports_survive_fully_filtered_workspace(auth_client):
    """A workspace where every custom row is filtered out must still export."""
    ws = auth_client.post("/api/workspaces", json={"name": "hl-empty"}).json()["id"]
    try:
        with db_cursor() as cur:
            cur.execute("INSERT INTO hosts(workspace_id, ip, hidden) VALUES (?,?,1)",
                        (ws, HIDDEN_IP))
            cur.executemany(
                "INSERT INTO custom_credentials(workspace_id, ip, login, password, credtype)"
                " VALUES (?,?,?,?,?)",
                [(ws, HIDDEN_IP, "cu_e1", "Pw_e1!", "plaintext"),
                 (ws, HIDDEN_IP, "cu_e2", NT_HIDDEN, "hash")])
        assert auth_client.get(f"/api/custom_creds?workspace_id={ws}&limit=0").json() \
            == {"rows": [], "total": 0}
        for path in ("logins", "passwords", "hashes", "ips", "not-pwnd-ips"):
            r = auth_client.get(f"/api/toolbox/{path}?workspace_id={ws}")
            assert r.status_code == 200, path
            assert r.text == "", f"{path} must be empty, not broken"
        r = auth_client.get(f"/api/toolbox/spray-archive?workspace_id={ws}")
        assert r.status_code == 200
        zf = zipfile.ZipFile(io.BytesIO(r.content))
        for name in ("not_pwn3d_ip.txt", "plaintext_logins.txt",
                     "plaintext_passes.txt", "hashes_logins.txt", "hashes_passes.txt"):
            assert zf.read(name).decode("utf-8") == "", name
    finally:
        _cleanup(ws)
