# -*- coding: utf-8 -*-
"""Hidden-host leaks via dpapi_secrets.host_ip (F2) + CREDS counter filters (F5).

Contract: a dpapi_secrets row whose ``host_ip`` matches the ip of a
``hosts.hidden = 1`` row of the SAME workspace must not surface in the toolbox
exports (logins / passwords / spray-archive), nor in REUSED PASSWORDS, nor in
the CREDS counter (stats_service). The CREDS counter must also skip
custom_credentials rows whose non-empty ``ip`` matches a hidden host — the same
rule as _HIDDEN_CUSTOM_FILTER in data_manage.py. Rows with NULL/'' host_ip,
with a visible/unknown ip, and rows whose host_ip matches a hidden host of
ANOTHER workspace must survive everywhere.
"""

import io
import zipfile

import pytest

from collector.db import db_cursor

HIDDEN_IP  = "10.78.8.1"    # hidden host of the seeded workspace
VISIBLE_IP = "10.78.8.2"    # visible host of the seeded workspace
UNKNOWN_IP = "10.78.8.99"   # no host row at all
FOREIGN_IP = "10.78.8.5"    # hidden host of ANOTHER workspace

KEEP_LOGINS = {"dp_noip", "dp_visible", "dp_unknown", "dp_foreign"}
DROP_LOGINS = {"dp_hidden"}

KEEP_PW = {"Pw_dp_noip!", "Pw_dp_visible!", "Pw_dp_unknown!", "Pw_dp_foreign!"}
DROP_PW = {"Pw_dp_hidden!"}

_DPAPI_ROWS = [
    # host_ip, username, password, url
    (None,       "dp_noip",    "Pw_dp_noip!",    "https://noip"),
    (VISIBLE_IP, "dp_visible", "Pw_dp_visible!", "https://visible"),
    (UNKNOWN_IP, "dp_unknown", "Pw_dp_unknown!", "https://unknown"),
    (FOREIGN_IP, "dp_foreign", "Pw_dp_foreign!", "https://foreign"),
    (HIDDEN_IP,  "dp_hidden",  "Pw_dp_hidden!",  "https://hidden"),
]


def _cleanup(*workspaces):
    with db_cursor() as cur:
        for ws in workspaces:
            for table in ("dpapi_secrets", "custom_credentials", "auth_relations",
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
                "INSERT INTO dpapi_secrets(workspace_id, host_ip, username, password, url)"
                " VALUES (?,?,?,?,?)",
                [(ws, ip, user, pw, url) for ip, user, pw, url in _DPAPI_ROWS],
            )
        created.append((ws, ws_f))
        return ws, ws_f

    yield make
    for pair in created:
        _cleanup(*pair)


# ── F2: toolbox exports ──────────────────────────────────────────────────────

def test_logins_export_excludes_hidden_host_dpapi(auth_client, seeded):
    ws, _ = seeded("hldp-logins")
    r = auth_client.get(f"/api/toolbox/logins?workspace_id={ws}")
    assert r.status_code == 200
    lines = set(r.text.splitlines())
    assert DROP_LOGINS.isdisjoint(lines), "hidden-host dpapi login must not leak"
    assert KEEP_LOGINS <= lines, "visible/unknown/foreign/no-ip dpapi logins survive"


def test_passwords_export_excludes_hidden_host_dpapi(auth_client, seeded):
    ws, _ = seeded("hldp-passwords")
    r = auth_client.get(f"/api/toolbox/passwords?workspace_id={ws}")
    assert r.status_code == 200
    lines = set(r.text.splitlines())
    assert DROP_PW.isdisjoint(lines), "hidden-host dpapi password must not leak"
    assert KEEP_PW <= lines


def test_spray_archive_excludes_hidden_host_dpapi(auth_client, seeded):
    ws, _ = seeded("hldp-archive")
    r = auth_client.get(f"/api/toolbox/spray-archive?workspace_id={ws}")
    assert r.status_code == 200
    zf = zipfile.ZipFile(io.BytesIO(r.content))
    logins = set(zf.read("plaintext_logins.txt").decode("utf-8").splitlines())
    passes = set(zf.read("plaintext_passes.txt").decode("utf-8").splitlines())
    assert DROP_LOGINS.isdisjoint(logins), "hidden-host dpapi login must not leak into the archive"
    assert DROP_PW.isdisjoint(passes), "hidden-host dpapi password must not leak into the archive"
    assert KEEP_LOGINS <= logins
    assert KEEP_PW <= passes


# ── F2: REUSED PASSWORDS ─────────────────────────────────────────────────────

def test_reused_passwords_exclude_hidden_host_dpapi(auth_client):
    from collector.services.reused_password_service import find_reused_passwords
    ws = auth_client.post("/api/workspaces", json={"name": "hldp-reused"}).json()["id"]
    try:
        with db_cursor() as cur:
            cur.execute("INSERT INTO hosts(workspace_id, ip, hidden) VALUES (?,?,1)",
                        (ws, HIDDEN_IP))
            cur.execute("INSERT INTO hosts(workspace_id, ip, hidden) VALUES (?,?,0)",
                        (ws, VISIBLE_IP))
            # shared with a HIDDEN-host dpapi row -> must not form a reused group
            cur.execute(
                "INSERT INTO credentials(workspace_id, proto, domain, username, password,"
                " credtype) VALUES (?,?,?,?,?,?)",
                (ws, "SMB", "CORP", "jdoe", "Pw_shared_hidden!", "plaintext"))
            cur.execute(
                "INSERT INTO dpapi_secrets(workspace_id, host_ip, username, password, url)"
                " VALUES (?,?,?,?,?)",
                (ws, HIDDEN_IP, "dp_hidden", "Pw_shared_hidden!", "https://hidden"))
            # shared with a VISIBLE dpapi row -> must stay a reused group
            cur.execute(
                "INSERT INTO credentials(workspace_id, proto, domain, username, password,"
                " credtype) VALUES (?,?,?,?,?,?)",
                (ws, "SMB", "CORP", "alice", "Pw_shared_vis!", "plaintext"))
            cur.execute(
                "INSERT INTO dpapi_secrets(workspace_id, host_ip, username, password, url)"
                " VALUES (?,?,?,?,?)",
                (ws, VISIBLE_IP, "dp_vis", "Pw_shared_vis!", "https://vis"))
            rows = find_reused_passwords(cur, ws, min_count=2)
        secrets = {g["secret"] for g in rows}
        assert "Pw_shared_hidden!" not in secrets, \
            "hidden-host dpapi row must not join the reused report"
        assert "Pw_shared_vis!" in secrets, "visible dpapi data must stay"
        vis = next(g for g in rows if g["secret"] == "Pw_shared_vis!")
        assert vis["accounts"] == ["CORP\\alice"]
        assert vis["dpapi"] == ["https://vis;dp_vis"]
        all_dpapi = {e for g in rows for e in g["dpapi"]}
        assert not any("dp_hidden" in e for e in all_dpapi)
    finally:
        _cleanup(ws)


# ── F5: stats.dpapi counter ─────────────────────────────────────────────────

def test_stats_dpapi_excludes_hidden_host(auth_client, seeded):
    ws, _ = seeded("hldp-stats-dpapi")
    r = auth_client.get(f"/api/stats?workspace_id={ws}")
    assert r.status_code == 200
    body = r.json()
    assert body["dpapi"] == 4, (
        "stats.dpapi must skip only the hidden-host row:"
        f" no-ip/visible/unknown/foreign rows survive (got {body['dpapi']})"
    )


# ── F5: CREDS counter ────────────────────────────────────────────────────────

def test_stats_creds_exclude_hidden_custom_and_dpapi(auth_client):
    ws = auth_client.post("/api/workspaces", json={"name": "hldp-stats"}).json()["id"]
    try:
        with db_cursor() as cur:
            cur.execute("INSERT INTO hosts(workspace_id, ip, hidden) VALUES (?,?,1)",
                        (ws, HIDDEN_IP))
            cur.execute("INSERT INTO hosts(workspace_id, ip, hidden) VALUES (?,?,0)",
                        (ws, VISIBLE_IP))
            cur.execute(
                "INSERT INTO credentials(workspace_id, proto, domain, username, password,"
                " credtype) VALUES (?,?,?,?,?,?)",
                (ws, "SMB", "CORP", "alice", "Pw_alice!", "plaintext"))
            cur.execute(
                "INSERT INTO dpapi_secrets(workspace_id, host_ip, username, password, url)"
                " VALUES (?,?,?,?,?)",
                (ws, HIDDEN_IP, "dp_hidden", "Pw_dp_hidden!", "https://hidden"))
            cur.execute(
                "INSERT INTO dpapi_secrets(workspace_id, host_ip, username, password, url)"
                " VALUES (?,?,?,?,?)",
                (ws, VISIBLE_IP, "dp_visible", "Pw_dp_visible!", "https://visible"))
            cur.execute(
                "INSERT INTO custom_credentials(workspace_id, ip, login, password, credtype)"
                " VALUES (?,?,?,?,?)",
                (ws, HIDDEN_IP, "cu_hidden", "Pw_cu_hidden!", "plaintext"))
            cur.execute(
                "INSERT INTO custom_credentials(workspace_id, ip, login, password, credtype)"
                " VALUES (?,?,?,?,?)",
                (ws, VISIBLE_IP, "cu_visible", "Pw_cu_visible!", "plaintext"))
        r = auth_client.get(f"/api/stats?workspace_id={ws}")
        assert r.status_code == 200
        body = r.json()
        # visible-only: 1 credential + 1 visible dpapi + 1 visible custom row
        assert body["creds"] == 3, (
            "CREDS must count only visible rows: hidden-host dpapi and"
            f" hidden-ip custom rows must be excluded (got {body['creds']})"
        )
    finally:
        _cleanup(ws)


# ── F5: empty host_ip must not match an empty-ip hidden host ────────────────

def test_dpapi_empty_host_ip_survives_empty_hidden_host(auth_client):
    ws = auth_client.post("/api/workspaces", json={"name": "hldp-empty-ip"}).json()["id"]
    try:
        with db_cursor() as cur:
            # hidden host with empty ip — must NOT mask dpapi rows whose host_ip=''
            # (the COALESCE guard keeps '' from matching '')
            cur.execute("INSERT INTO hosts(workspace_id, ip, hidden) VALUES (?,?,1)", (ws, ""))
            cur.execute(
                "INSERT INTO dpapi_secrets(workspace_id, host_ip, username, password, url)"
                " VALUES (?,?,?,?,?)",
                (ws, "", "dp_emptyip", "Pw_dp_emptyip!", "https://emptyip"))
        r = auth_client.get(f"/api/dpapi?workspace_id={ws}")
        assert r.status_code == 200
        users = {row["username"] for row in r.json()["rows"]}
        assert "dp_emptyip" in users, (
            "dpapi row with host_ip='' must stay even when a hidden host has ip=''"
        )
    finally:
        _cleanup(ws)
