"""B3/B4 — EXCLUSIONS API + применение правил.

B3: GET/PUT /api/toolbox/exclusions/{ws_id}:
- GET -> {"text", "count"}; пустой список -> text="", count=0.
- PUT body {text, preview}: 413 на >128KB, 422 detail.errors[{line,text,reason}]
  на невалидных строках (БД не меняется), preview -> счётчики без записи,
  save -> apply + save_rules в одной транзакции.
B4: apply_rules:
- hidden хостов: совпавшие с новыми правилами — hidden (honeypot сам по себе
  hidden не держит); скрытие снимается только у хостов удалённых правил
  (легаси/ручное hidden без правила сохраняется);
- креды/DPAPI: hidden_by_exclusion ставится только по хостам, совпавшим с
  правилами, и снимается, когда хост более не совпадает;
- DPAPI по host_ip; счётчики hidden/shown по хостам/кредам/dpapi.
- Guard: пустой список при отсутствии старых правил ничего не меняет
  (вручную скрытые хосты не «воскрешаются»).
"""
import uuid

import collector.db as db_mod
from collector.db import db_cursor


def _mk_ws(auth_client, prefix="exapi"):
    name = f"{prefix}-{uuid.uuid4().hex[:8]}"
    r = auth_client.post("/api/workspaces", json={"name": name})
    assert r.status_code == 200
    return r.json()["id"]


def _ins_host(cur, wid, ip, hostname=None, hidden=0, honeypot=0):
    cur.execute(
        "INSERT INTO hosts (workspace_id, ip, hostname, hidden, honeypot)"
        " VALUES (?,?,?,?,?)",
        (wid, ip, hostname, hidden, honeypot),
    )
    return cur.lastrowid


def _ins_cred(cur, wid, username, password="pw"):
    cur.execute(
        "INSERT INTO credentials (workspace_id, proto, domain, username, password,"
        " credtype) VALUES (?,?,?,?,?, 'plaintext')",
        (wid, "SMB", "corp", username, password),
    )
    return cur.lastrowid


def _link(cur, wid, cred_id, host_id, relation_type="loggedin"):
    cur.execute(
        "INSERT INTO auth_relations(workspace_id, proto, credential_id, host_id,"
        " relation_type) VALUES (?,?,?,?,?)",
        (wid, "SMB", cred_id, host_id, relation_type),
    )


def _ins_dpapi(cur, wid, host_ip, username="dpuser"):
    cur.execute(
        "INSERT INTO dpapi_secrets(workspace_id, host_ip, dpapi_type, windows_user,"
        " username, password) VALUES (?,?,?,?,?,?)",
        (wid, host_ip, "dpapi", "winuser", username, "dppw"),
    )
    return cur.lastrowid


def _put(auth_client, wid, text, preview=False):
    return auth_client.put(
        f"/api/toolbox/exclusions/{wid}", json={"text": text, "preview": preview}
    )


def _get(auth_client, wid):
    r = auth_client.get(f"/api/toolbox/exclusions/{wid}")
    assert r.status_code == 200
    return r.json()


def _host_ips(auth_client, wid):
    r = auth_client.get("/api/hosts", params={"workspace_id": wid})
    assert r.status_code == 200
    return {row["ip"] for row in r.json()["rows"]}


def _cred_users(auth_client, wid):
    r = auth_client.get(
        "/api/credentials", params={"workspace_id": wid, "limit": 500}
    )
    assert r.status_code == 200
    return {row["username"] for row in r.json()["rows"]}


def _flags(cur, table, wid, pk, cols=("hidden", "hidden_by_exclusion")):
    row = cur.execute(
        f"SELECT {', '.join(cols)} FROM {table} WHERE workspace_id=? AND id=?",
        (wid, pk),
    ).fetchone()
    return tuple(row[c] for c in cols)


# ── B3: GET ──────────────────────────────────────────────────────────────────


def test_get_empty(auth_client):
    """GET пустого списка -> text="", count=0."""
    wid = _mk_ws(auth_client)
    assert _get(auth_client, wid) == {"text": "", "count": 0}


# ── B3: PUT save ─────────────────────────────────────────────────────────────


def test_put_ip_hides_host_and_saves_rules(auth_client):
    """PUT с IP: хост скрыт, правила сохранены, счётчики точные."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.50.0.5", "target")
        _ins_host(cur, wid, "10.50.0.6", "other")

    r = _put(auth_client, wid, "10.50.0.5")
    assert r.status_code == 200
    data = r.json()
    assert data["preview"] is False
    assert data["rules"] == 1
    assert data["hosts_hidden"] == 1 and data["hosts_shown"] == 0
    assert data["creds_hidden"] == 0 and data["creds_shown"] == 0
    assert data["dpapi_hidden"] == 0 and data["dpapi_shown"] == 0

    ips = _host_ips(auth_client, wid)
    assert "10.50.0.5" not in ips, "хост по правилу не скрыт"
    assert "10.50.0.6" in ips, "посторонний хост скрыт"

    assert _get(auth_client, wid) == {"text": "10.50.0.5", "count": 1}


def test_put_empty_restores_host_cred_dpapi(auth_client):
    """Снятие правила (PUT с пустым текстом): хост, креды и DPAPI восстановлены."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.60.0.5", "ex-host")
        cred = _ins_cred(cur, wid, "alice")
        _link(cur, wid, cred, hid)
        dp = _ins_dpapi(cur, wid, "10.60.0.5")

    r = _put(auth_client, wid, "10.60.0.5")
    assert r.status_code == 200
    assert r.json()["hosts_hidden"] == 1
    assert r.json()["creds_hidden"] == 1
    assert r.json()["dpapi_hidden"] == 1

    r = _put(auth_client, wid, "")
    assert r.status_code == 200
    data = r.json()
    assert data["rules"] == 0
    assert data["hosts_hidden"] == 0 and data["hosts_shown"] == 1
    assert data["creds_hidden"] == 0 and data["creds_shown"] == 1
    assert data["dpapi_hidden"] == 0 and data["dpapi_shown"] == 1

    assert "10.60.0.5" in _host_ips(auth_client, wid), "хост не восстановлен"
    assert "alice" in _cred_users(auth_client, wid), "кред не восстановлен"
    with db_cursor() as cur:
        assert _flags(cur, "dpapi_secrets", wid, dp) == (0, 0), "DPAPI не восстановлен"
    assert _get(auth_client, wid) == {"text": "", "count": 0}


# ── B3: preview ──────────────────────────────────────────────────────────────


def test_preview_reports_without_changes(auth_client):
    """preview=True: счётчики как при применении, но БД не изменилась."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.70.0.5", "prev-host")
        cred = _ins_cred(cur, wid, "bob")
        _link(cur, wid, cred, hid)
        dp = _ins_dpapi(cur, wid, "10.70.0.5")

    r = _put(auth_client, wid, "10.70.0.5", preview=True)
    assert r.status_code == 200
    data = r.json()
    assert data["preview"] is True
    assert data["rules"] == 1
    assert data["hosts_hidden"] == 1 and data["hosts_shown"] == 0
    assert data["creds_hidden"] == 1 and data["creds_shown"] == 0
    assert data["dpapi_hidden"] == 1 and data["dpapi_shown"] == 0

    assert "10.70.0.5" in _host_ips(auth_client, wid), "preview скрыл хост"
    assert "bob" in _cred_users(auth_client, wid), "preview скрыл кред"
    with db_cursor() as cur:
        assert _flags(cur, "hosts", wid, hid, cols=("hidden",)) == (0,)
        assert _flags(cur, "credentials", wid, cred) == (0, 0)
        assert _flags(cur, "dpapi_secrets", wid, dp) == (0, 0)
    assert _get(auth_client, wid) == {"text": "", "count": 0}, "preview записал правила"


# ── B3: валидация ────────────────────────────────────────────────────────────


def test_put_invalid_line_422_and_no_changes(auth_client):
    """Невалидная строка -> 422 с line; правила и hidden в БД не изменены."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.80.0.5", "keep-host")

    assert _put(auth_client, wid, "10.80.0.5").status_code == 200

    r = _put(auth_client, wid, "10.0.0.999")
    assert r.status_code == 422
    errors = r.json()["detail"]["errors"]
    assert errors[0]["line"] == 1
    assert errors[0]["text"] == "10.0.0.999"
    assert errors[0]["reason"]

    assert _get(auth_client, wid) == {"text": "10.80.0.5", "count": 1}, "правила затёрты"
    assert "10.80.0.5" not in _host_ips(auth_client, wid), "hidden изменён при 422"


def test_put_validation_boundaries(auth_client):
    """413 на списке >128KB; 404 для несуществующего workspace (GET и PUT)."""
    wid = _mk_ws(auth_client)
    r = _put(auth_client, wid, "x" * 200000)
    assert r.status_code == 413

    missing = 99999999
    assert auth_client.get(f"/api/toolbox/exclusions/{missing}").status_code == 404
    assert _put(auth_client, missing, "10.0.0.5").status_code == 404
    assert _get(auth_client, wid) == {"text": "", "count": 0}


# ── B4: применение правил ────────────────────────────────────────────────────


def test_cidr_rule(auth_client):
    """CIDR 10.0.0.0/24 скрывает 10.0.0.5 и не трогает 10.0.1.5."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.0.0.5", "inside")
        _ins_host(cur, wid, "10.0.1.5", "outside")

    assert _put(auth_client, wid, "10.0.0.0/24").status_code == 200
    ips = _host_ips(auth_client, wid)
    assert "10.0.0.5" not in ips, "хост из CIDR не скрыт"
    assert "10.0.1.5" in ips, "хост вне CIDR скрыт"


def test_hostname_rule_case_insensitive(auth_client):
    """Hostname-правило матчится без учёта регистра."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.90.0.5", "SRV-DC01")

    assert _put(auth_client, wid, "srv-dc01").status_code == 200
    assert "10.90.0.5" not in _host_ips(auth_client, wid), "хост по hostname не скрыт"
    assert _get(auth_client, wid) == {"text": "srv-dc01", "count": 1}


def test_cred_visibility_by_hidden_host(auth_client):
    """Кред только на скрытом хосте -> hidden; на видимом+скрытом -> видим.

    После снятия правила скрытый кред восстановлен.
    """
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        h1 = _ins_host(cur, wid, "10.100.0.5", "hidden-one")
        h2 = _ins_host(cur, wid, "10.100.0.6", "visible-one")
        a = _ins_cred(cur, wid, "alice")
        _link(cur, wid, a, h1)
        b = _ins_cred(cur, wid, "bob")
        _link(cur, wid, b, h1)
        _link(cur, wid, b, h2)

    r = _put(auth_client, wid, "10.100.0.5")
    assert r.status_code == 200
    assert r.json()["creds_hidden"] == 1

    users = _cred_users(auth_client, wid)
    assert "alice" not in users, "кред только скрытого хоста виден"
    assert "bob" in users, "кред видимого хоста скрыт"
    with db_cursor() as cur:
        assert _flags(cur, "credentials", wid, a) == (1, 1)
        assert _flags(cur, "credentials", wid, b) == (0, 0)

    r = _put(auth_client, wid, "")
    assert r.status_code == 200
    assert r.json()["creds_shown"] == 1
    assert "alice" in _cred_users(auth_client, wid), "кред не восстановлен после снятия"
    with db_cursor() as cur:
        assert _flags(cur, "credentials", wid, a) == (0, 0)


def test_dpapi_by_host_ip(auth_client):
    """DPAPI скрывается по host_ip скрытого хоста и восстанавливается при снятии."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.110.0.5", "dp-host")
        dp = _ins_dpapi(cur, wid, "10.110.0.5")

    r = _put(auth_client, wid, "10.110.0.5")
    assert r.status_code == 200
    assert r.json()["dpapi_hidden"] == 1
    with db_cursor() as cur:
        assert _flags(cur, "dpapi_secrets", wid, dp) == (1, 1)

    r = _put(auth_client, wid, "")
    assert r.status_code == 200
    assert r.json()["dpapi_shown"] == 1
    with db_cursor() as cur:
        assert _flags(cur, "dpapi_secrets", wid, dp) == (0, 0), "DPAPI не восстановлен"


def test_honeypot_flag_not_source_but_legacy_hidden_preserved(auth_client):
    """Honeypot-флаг сам по себе hidden не держит, но легаси hidden сохраняется.

    Хост hidden=1, honeypot=1 вне правил не показывается правилом на другой IP
    и остаётся скрытым при сохранении и снятии правил.
    """
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hp = _ins_host(cur, wid, "10.120.0.9", "hp", hidden=1, honeypot=1)
        _ins_host(cur, wid, "10.120.0.5", "normal")

    r = _put(auth_client, wid, "10.120.0.5")
    assert r.status_code == 200
    assert r.json()["hosts_hidden"] == 1  # только normal; легаси hidden не пересчитывается
    assert "10.120.0.9" not in _host_ips(auth_client, wid), "легаси hidden потерян"

    r = _put(auth_client, wid, "")
    assert r.status_code == 200
    assert r.json()["hosts_shown"] == 1  # только normal
    assert "10.120.0.9" not in _host_ips(auth_client, wid), "легаси hidden потерян при снятии правил"
    with db_cursor() as cur:
        assert _flags(cur, "hosts", wid, hp, cols=("hidden",))[0] == 1


def test_empty_list_no_old_rules_keeps_manual_hidden(auth_client):
    """Пустой список без старых правил не меняет hidden вручную скрытого хоста."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        m = _ins_host(cur, wid, "10.130.0.5", "manual", hidden=1)

    assert _get(auth_client, wid) == {"text": "", "count": 0}, "лишние правила в БД"

    r = _put(auth_client, wid, "")
    assert r.status_code == 200
    data = r.json()
    assert data["hosts_hidden"] == 0 and data["hosts_shown"] == 0
    assert data["creds_hidden"] == 0 and data["creds_shown"] == 0
    assert data["dpapi_hidden"] == 0 and data["dpapi_shown"] == 0

    assert "10.130.0.5" not in _host_ips(auth_client, wid), "вручную скрытый хост воскрес"


# ── F6c: служебные ключи ws-config не отдаются клиенту ────────────────────────


def test_ws_config_hides_service_keys(auth_client):
    """GET ws-config не содержит exclusions_seeded (пишется сидингом), BH-ключи на месте."""
    wid = _mk_ws(auth_client, prefix="wscfg")
    with db_cursor() as cur:
        m = _ins_host(cur, wid, "10.140.0.5", hidden=1)  # -> сидинг создаст правило + флаг

    db_mod.init_db()  # сидинг пишет exclusions_seeded в workspace_config

    with db_cursor() as cur:
        flag = cur.execute(
            "SELECT value FROM workspace_config"
            " WHERE workspace_id=? AND key='exclusions_seeded'",
            (wid,),
        ).fetchone()
    assert flag is not None, "сидинг не записал exclusions_seeded"

    r = auth_client.put(
        f"/api/toolbox/ws-config/{wid}",
        json={"bh_ip": "10.9.9.9", "bh_enable": "false"},
    )
    assert r.status_code == 200

    cfg = auth_client.get(f"/api/toolbox/ws-config/{wid}").json()
    assert "exclusions_seeded" not in cfg, "служебный ключ отдан клиенту"
    assert not any(k.startswith("exclusions_") for k in cfg), "exclusions_-ключ отдан"
    assert cfg["bh_ip"] == "10.9.9.9"
    assert cfg["bh_enable"] == "false"
    assert cfg["bh_login"] == "neo4j"  # default не потерян
    with db_cursor() as cur:
        assert _flags(cur, "hosts", wid, m, cols=("hidden",))[0] == 1


def test_legacy_hidden_non_ipv4_host_stays_hidden(auth_client):
    """Легаси hidden-хост с не-IPv4 ip не «воскрешается» правилами (F1).

    hosts_shown не включает его ни при сохранении правил, ни при снятии.
    """
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        legacy = _ins_host(cur, wid, "fe80::1", "legacy-v6", hidden=1)

    r = _put(auth_client, wid, "10.0.0.5")
    assert r.status_code == 200
    data = r.json()
    assert data["hosts_hidden"] == 0 and data["hosts_shown"] == 0, \
        "легаси hidden-хост попал в пересчёт"

    with db_cursor() as cur:
        assert _flags(cur, "hosts", wid, legacy, cols=("hidden",)) == (1,), \
            "легаси hidden-хост воскрешён"

    r = _put(auth_client, wid, "")
    assert r.status_code == 200
    assert r.json()["hosts_shown"] == 0
    with db_cursor() as cur:
        assert _flags(cur, "hosts", wid, legacy, cols=("hidden",)) == (1,), \
            "легаси hidden-хост воскрешён при снятии правил"


def test_honeypot_cred_dpapi_never_marked_by_exclusion(auth_client):
    """Хост, не совпавший с правилом, не маркирует креды/DPAPI (F2).

    Правило на другой IP их не трогает; PUT "" тоже не меняет их флаги.
    """
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hp = _ins_host(cur, wid, "10.140.0.9", "hp", hidden=1, honeypot=1)
        _ins_host(cur, wid, "10.140.0.5", "normal")
        cred = _ins_cred(cur, wid, "hp_user")
        _link(cur, wid, cred, hp)
        dp = _ins_dpapi(cur, wid, "10.140.0.9")

    r = _put(auth_client, wid, "10.140.0.5")
    assert r.status_code == 200
    assert r.json()["hosts_hidden"] == 1  # normal скрыт; хост вне правил не пересчитывается
    with db_cursor() as cur:
        assert _flags(cur, "credentials", wid, cred) == (0, 0), \
            "кред хоста вне правил помечен hidden_by_exclusion"
        assert _flags(cur, "dpapi_secrets", wid, dp) == (0, 0), \
            "DPAPI хоста вне правил помечен hidden_by_exclusion"

    r = _put(auth_client, wid, "")
    assert r.status_code == 200
    with db_cursor() as cur:
        assert _flags(cur, "credentials", wid, cred) == (0, 0), \
            "PUT '' изменил кред хоста вне правил"
        assert _flags(cur, "dpapi_secrets", wid, dp) == (0, 0), \
            "PUT '' изменил DPAPI хоста вне правил"


def test_honeypot_visible_without_rule(auth_client):
    """Honeypot-флаг сам по себе не скрывает: хост без правила остаётся видимым."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hp = _ins_host(cur, wid, "10.150.0.9", "hp", honeypot=1)

    r = _put(auth_client, wid, "10.150.0.5")
    assert r.status_code == 200
    assert "10.150.0.9" in _host_ips(auth_client, wid), "honeypot скрыт без правила"
    with db_cursor() as cur:
        assert _flags(cur, "hosts", wid, hp, cols=("hidden",))[0] == 0

    r = _put(auth_client, wid, "")
    assert r.status_code == 200
    assert "10.150.0.9" in _host_ips(auth_client, wid), "honeypot скрыт после снятия правил"


def test_remove_exact_rule_keeps_cred_hidden_under_cidr(auth_client):
    """Удаление exact-IP строки не «поднимает» кред скрытого под CIDR хоста (F1).

    exact 10.55.0.5 + CIDR 10.55.0.0/24: удаление exact оставляет хост скрытым
    по CIDR; легаси-кред (hidden_by_strike=1) остаётся hidden=1,
    hidden_by_exclusion=1 и не виден в /api/credentials. PUT "" поднимает всё.
    """
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.55.0.5", "cidr-host", hidden=1)
        cred = _ins_cred(cur, wid, "legacy_user")
        cur.execute(
            "UPDATE credentials SET hidden=1, hidden_by_strike=1,"
            " hidden_by_exclusion=1 WHERE id=?",
            (cred,),
        )
        _link(cur, wid, cred, hid)

    assert _put(auth_client, wid, "10.55.0.5\n10.55.0.0/24").status_code == 200

    assert _put(auth_client, wid, "10.55.0.0/24").status_code == 200
    with db_cursor() as cur:
        assert _flags(cur, "hosts", wid, hid, cols=("hidden",)) == (1,), \
            "хост под CIDR воскрешён удалением exact-правила"
        assert _flags(cur, "credentials", wid, cred) == (1, 1), \
            "легаси-кред поднят при удалении exact-правила"
    assert "legacy_user" not in _cred_users(auth_client, wid), \
        "кред скрытого под CIDR хоста стал виден"

    assert _put(auth_client, wid, "").status_code == 200
    with db_cursor() as cur:
        assert _flags(cur, "credentials", wid, cred) == (0, 0), \
            "кред не восстановлен после снятия всех правил"
    assert "legacy_user" in _cred_users(auth_client, wid), \
        "кред не виден после снятия всех правил"
