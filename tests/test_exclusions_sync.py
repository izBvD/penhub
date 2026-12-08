"""B5 — исключения применяются при синхронизации (POST /api/sync).

Новые данные по исключённым адресам сразу получают hidden (и креды/DPAPI —
маркер hidden_by_exclusion), независимо от чанка (chunk 2..N несут только
auth_relations). Скрытые хосты не порождают pwn3d-уведомлений (скрытие
применяется до emit_pwn3d). Без правил sync не трогает hidden (guard).
"""
import uuid

import pytest

from collector.db import db_cursor


@pytest.fixture
def ws(auth_client):
    name = f"exs-{uuid.uuid4().hex[:8]}"
    wid = auth_client.post("/api/workspaces", json={"name": name}).json()["id"]
    return name, wid


def _rule(auth_client, wid, text):
    r = auth_client.put(
        f"/api/toolbox/exclusions/{wid}", json={"text": text, "preview": False}
    )
    assert r.status_code == 200


def _sync(auth_client, ws_name, **data):
    payload = {"hosts": [], "credentials": [], "auth_relations": [],
               "dpapi_secrets": []}
    payload.update(data)
    r = auth_client.post("/api/sync", json={
        "workspace": ws_name, "operator": "tester", "data": payload,
    })
    assert r.status_code == 200
    return r


def _host(ip, hostname):
    return {"ip": ip, "hostname": hostname, "domain": "corp.local"}


def _cred(user, pw="Pw1"):
    return {"proto": "SMB", "domain": "corp.local", "username": user,
            "password": pw, "credtype": "plaintext"}


def _rel(host_ip, user, pw="Pw1", relation_type="loggedin"):
    return {"proto": "SMB", "host_ip": host_ip, "relation_type": relation_type,
            "cred_domain": "corp.local", "cred_username": user,
            "cred_password": pw, "cred_credtype": "plaintext"}


def _dpapi(host_ip, user="dpuser"):
    return {"host_ip": host_ip, "dpapi_type": "dpapi", "windows_user": "winuser",
            "username": user, "password": "dppw"}


def _host_ips(auth_client, wid):
    r = auth_client.get("/api/hosts", params={"workspace_id": wid})
    assert r.status_code == 200
    return {row["ip"] for row in r.json()["rows"]}


def _cred_users(auth_client, wid):
    r = auth_client.get("/api/credentials", params={"workspace_id": wid, "limit": 500})
    assert r.status_code == 200
    return {row["username"] for row in r.json()["rows"]}


def _flags(cur, table, wid, pk, cols=("hidden", "hidden_by_exclusion")):
    row = cur.execute(
        f"SELECT {', '.join(cols)} FROM {table} WHERE workspace_id=? AND id=?",
        (wid, pk),
    ).fetchone()
    return tuple(row[c] for c in cols)


def _cred_id(cur, wid, username):
    return cur.execute(
        "SELECT id FROM credentials WHERE workspace_id=? AND username=?",
        (wid, username),
    ).fetchone()[0]


# ── 1: хост по IP-правилу скрыт сразу при sync ───────────────────────────────


def test_sync_new_host_hidden_by_ip_rule(auth_client, ws):
    name, wid = ws
    _rule(auth_client, wid, "10.201.0.5")
    _sync(auth_client, name,
          hosts=[_host("10.201.0.5", "excluded"), _host("10.201.0.6", "normal")])

    ips = _host_ips(auth_client, wid)
    assert "10.201.0.5" not in ips, "новый хост по правилу не скрыт при sync"
    assert "10.201.0.6" in ips, "посторонний хост скрыт"
    # правило живо (sync его не съел)
    assert auth_client.get(f"/api/toolbox/exclusions/{wid}").json() == \
        {"text": "10.201.0.5", "count": 1}


# ── 2: кред только на исключённом хосте скрыт с маркером ─────────────────────


def test_cred_only_on_excluded_host_hidden(auth_client, ws):
    name, wid = ws
    _rule(auth_client, wid, "10.202.0.5")
    _sync(auth_client, name,
          hosts=[_host("10.202.0.5", "excluded")],
          credentials=[_cred("alice")],
          auth_relations=[_rel("10.202.0.5", "alice")])

    assert "alice" not in _cred_users(auth_client, wid), \
        "кред исключённого хоста виден"
    with db_cursor() as cur:
        assert _flags(cur, "credentials", wid, _cred_id(cur, wid, "alice")) == (1, 1)


# ── 3: кред на видимом хосте остаётся видимым ────────────────────────────────


def test_cred_on_visible_host_stays_visible(auth_client, ws):
    name, wid = ws
    _rule(auth_client, wid, "10.203.0.5")
    _sync(auth_client, name,
          hosts=[_host("10.203.0.5", "excluded"), _host("10.203.0.6", "normal")],
          credentials=[_cred("bob")],
          auth_relations=[_rel("10.203.0.6", "bob")])

    assert "bob" in _cred_users(auth_client, wid), "кред видимого хоста скрыт"
    with db_cursor() as cur:
        assert _flags(cur, "credentials", wid, _cred_id(cur, wid, "bob")) == (0, 0)


# ── 4: relations-only чанк идемпотентен, скрытое не раскрывает ───────────────


def test_relations_only_second_sync_idempotent(auth_client, ws):
    name, wid = ws
    _rule(auth_client, wid, "10.204.0.5")
    rel1 = _rel("10.204.0.5", "alice")
    _sync(auth_client, name,
          hosts=[_host("10.204.0.5", "excluded")],
          credentials=[_cred("alice")],
          auth_relations=[rel1])
    with db_cursor() as cur:
        assert _flags(cur, "credentials", wid, _cred_id(cur, wid, "alice")) == (1, 1)

    # chunk 2: только auth_relations (hosts/credentials пусты)
    rel2 = _rel("10.204.0.5", "alice", relation_type="admin")
    _sync(auth_client, name, auth_relations=[rel1, rel2])

    assert "alice" not in _cred_users(auth_client, wid), "чанк раскрыл кред"
    assert "10.204.0.5" not in _host_ips(auth_client, wid), "чанк раскрыл хост"
    with db_cursor() as cur:
        assert _flags(cur, "credentials", wid, _cred_id(cur, wid, "alice")) == (1, 1), \
            "повторный sync изменил hidden"
        hid = cur.execute(
            "SELECT id FROM hosts WHERE workspace_id=? AND ip='10.204.0.5'", (wid,)
        ).fetchone()[0]
        assert _flags(cur, "hosts", wid, hid, cols=("hidden",)) == (1,)


# ── 5: без правил sync не трогает вручную скрытый хост (guard) ───────────────


def test_no_rules_manual_hidden_host_untouched(auth_client, ws):
    name, wid = ws
    with db_cursor() as cur:
        cur.execute(
            "INSERT INTO hosts (workspace_id, ip, hostname, hidden)"
            " VALUES (?,?,?,1)",
            (wid, "10.205.0.5", "manual"),
        )

    _sync(auth_client, name,
          hosts=[_host("10.205.0.5", "manual"), _host("10.205.0.6", "normal")],
          credentials=[_cred("carol")],
          auth_relations=[_rel("10.205.0.5", "carol")])

    ips = _host_ips(auth_client, wid)
    assert "10.205.0.5" not in ips, "вручную скрытый хост воскрес без правил"
    assert "10.205.0.6" in ips
    with db_cursor() as cur:
        hid = cur.execute(
            "SELECT id FROM hosts WHERE workspace_id=? AND ip='10.205.0.5'", (wid,)
        ).fetchone()[0]
        assert _flags(cur, "hosts", wid, hid, cols=("hidden",)) == (1,)


# ── 6: скрытый хост не порождает pwn3d ───────────────────────────────────────


def test_hidden_host_no_pwn3d_notification(auth_client, ws):
    name, wid = ws
    _rule(auth_client, wid, "10.206.0.5")
    _sync(auth_client, name,
          hosts=[_host("10.206.0.5", "excluded"), _host("10.206.0.6", "normal")],
          credentials=[_cred("alice"), _cred("bob")],
          auth_relations=[_rel("10.206.0.5", "alice", relation_type="admin"),
                          _rel("10.206.0.6", "bob", relation_type="admin")])

    r = auth_client.get(f"/api/notifications?workspace_id={wid}")
    assert r.status_code == 200
    rows = r.json()["rows"]
    pwn = [x for x in rows if x["type"] == "pwn3d"]
    assert len(pwn) == 1, "pwn3d должен быть только по видимому хосту"
    assert "normal" in pwn[0]["title"]


# ── 7: DPAPI по host_ip исключённого хоста скрыт ─────────────────────────────


def test_dpapi_hidden_for_excluded_host(auth_client, ws):
    name, wid = ws
    _rule(auth_client, wid, "10.207.0.5")
    _sync(auth_client, name,
          hosts=[_host("10.207.0.5", "excluded"), _host("10.207.0.6", "normal")],
          dpapi_secrets=[_dpapi("10.207.0.5"), _dpapi("10.207.0.6", user="dpok")])

    with db_cursor() as cur:
        rows = {
            r["username"]: (r["hidden"], r["hidden_by_exclusion"])
            for r in cur.execute(
                "SELECT username, hidden, hidden_by_exclusion FROM dpapi_secrets"
                " WHERE workspace_id=?", (wid,)
            ).fetchall()
        }
    assert rows.get("dpuser") == (1, 1), "DPAPI исключённого хоста не скрыт"
    assert rows.get("dpok") == (0, 0), "DPAPI видимого хоста скрыт"
