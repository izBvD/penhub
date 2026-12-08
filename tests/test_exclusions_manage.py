"""B6 — управление скрытием хостов через правила исключений.

Правило — единственный источник скрытия; маркер кредов — hidden_by_exclusion.

- set_hidden(true) создаёт exact-IP правило в host_exclusions (хост скрыт);
  set_hidden(false) снимает его (409, если хост покрыт другим правилом).
- restore_strike снимает exact-IP правило (409 при покрытии другим правилом,
  restore бессмыслен — хост останется скрытым правилом).
- strike создаёт exact-IP правило (manage-скрытие): скрытый хост виден
  в GET exclusions, restore_strike снимает правило и возвращает хост.
- honeypot в скрытии не участвует: флаг больше не пишется, strike/restore
  сбрасывают его как гигиену легаси.
"""
import uuid

from collector.db import db_cursor


def _mk_ws(auth_client, prefix="exmg"):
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


def _link(cur, wid, cred_id, host_id):
    cur.execute(
        "INSERT INTO auth_relations(workspace_id, proto, credential_id, host_id,"
        " relation_type) VALUES (?,?,?,?, 'loggedin')",
        (wid, "SMB", cred_id, host_id),
    )


def _set_hidden(auth_client, wid, host_id, hidden):
    return auth_client.post("/api/hosts/set_hidden", json={
        "workspace_id": wid, "host_id": host_id, "hidden": hidden,
    })


def _strike(auth_client, wid, ip):
    return auth_client.post(
        "/api/hosts/strike", json={"workspace_id": wid, "host_ip": ip}
    )


def _restore(auth_client, wid, ip):
    return auth_client.post(
        "/api/hosts/restore_strike", json={"workspace_id": wid, "host_ip": ip}
    )


def _put(auth_client, wid, text):
    return auth_client.put(
        f"/api/toolbox/exclusions/{wid}", json={"text": text, "preview": False}
    )


def _get(auth_client, wid):
    r = auth_client.get(f"/api/toolbox/exclusions/{wid}")
    assert r.status_code == 200
    return r.json()


def _host_visible(auth_client, wid, ip):
    r = auth_client.get("/api/hosts", params={"workspace_id": wid})
    assert r.status_code == 200
    return ip in {row["ip"] for row in r.json()["rows"]}


def _host_flags(cur, wid, host_id):
    row = cur.execute(
        "SELECT hidden, honeypot FROM hosts WHERE workspace_id=? AND id=?",
        (wid, host_id),
    ).fetchone()
    return row["hidden"], row["honeypot"]


def _cred_flags(cur, wid, username):
    row = cur.execute(
        "SELECT hidden, hidden_by_exclusion FROM credentials"
        " WHERE workspace_id=? AND username=?",
        (wid, username),
    ).fetchone()
    return row["hidden"], row["hidden_by_exclusion"]


def _cred_visible(auth_client, wid, username):
    r = auth_client.get("/api/credentials", params={"workspace_id": wid, "limit": 500})
    assert r.status_code == 200
    return username in {row["username"] for row in r.json()["rows"]}


# ── set_hidden: правило + видимость ──────────────────────────────────────────


def test_set_hidden_true_creates_exact_rule_and_hides_host(auth_client):
    """hidden=true -> exact-IP правило в GET exclusions, хост скрыт."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.20.0.5", "mg-hide")

    r = _set_hidden(auth_client, wid, hid, True)
    assert r.status_code == 200

    assert _get(auth_client, wid) == {"text": "10.20.0.5", "count": 1}, \
        "exact-IP правило не создано"
    assert not _host_visible(auth_client, wid, "10.20.0.5"), "хост не скрыт"


def test_set_hidden_false_removes_rule_and_shows_host(auth_client):
    """hidden=false -> правило удалено, хост виден (и в /api/hosts).

    Пересчёт восстанавливает кред хоста, скрытого по правилу.
    """
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.20.1.5", "mg-show")
        cred = _ins_cred(cur, wid, "mg_user")
        _link(cur, wid, cred, hid)

    assert _set_hidden(auth_client, wid, hid, True).status_code == 200
    with db_cursor() as cur:
        assert _cred_flags(cur, wid, "mg_user") == (1, 1), \
            "кред скрытого хоста не скрыт правилом"

    r = _set_hidden(auth_client, wid, hid, False)
    assert r.status_code == 200

    assert _get(auth_client, wid) == {"text": "", "count": 0}, "правило не удалено"
    assert _host_visible(auth_client, wid, "10.20.1.5"), "хост не виден"
    with db_cursor() as cur:
        assert _cred_flags(cur, wid, "mg_user") == (0, 0), "кред не восстановлен"


def test_set_hidden_false_409_when_covered_by_cidr(auth_client):
    """Хост покрыт CIDR-правилом -> 409, правило на месте, хост скрыт."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.21.0.5", "mg-cidr")

    assert _put(auth_client, wid, "10.21.0.0/24").status_code == 200
    assert not _host_visible(auth_client, wid, "10.21.0.5")

    r = _set_hidden(auth_client, wid, hid, False)
    assert r.status_code == 409
    assert "покрыт" in r.json()["detail"]

    assert _get(auth_client, wid) == {"text": "10.21.0.0/24", "count": 1}, \
        "CIDR-правило затёрто"
    assert not _host_visible(auth_client, wid, "10.21.0.5"), \
        "хост показан, хотя покрыт правилом"


def test_set_hidden_false_removes_exact_rule(auth_client):
    """Хост с легаси honeypot=1: set_hidden(true) скрывает, set_hidden(false)
    показывает без 409 (honeypot больше не блокирует показ).

    exact-правило снято, хост виден, кред восстановлен.
    """
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.26.0.5", "mg-hp", honeypot=1)
        cred = _ins_cred(cur, wid, "hp_user")
        _link(cur, wid, cred, hid)

    assert _set_hidden(auth_client, wid, hid, True).status_code == 200
    assert not _host_visible(auth_client, wid, "10.26.0.5"), "хост не скрыт"
    with db_cursor() as cur:
        assert _cred_flags(cur, wid, "hp_user") == (1, 1), "кред не скрыт правилом"

    r = _set_hidden(auth_client, wid, hid, False)
    assert r.status_code == 200, "honeypot-особый 409 вернулся"

    assert _get(auth_client, wid) == {"text": "", "count": 0}, "exact-правило не снято"
    assert _host_visible(auth_client, wid, "10.26.0.5"), "хост не виден"
    with db_cursor() as cur:
        assert _cred_flags(cur, wid, "hp_user") == (0, 0), "кред не восстановлен"


# ── restore_strike: снятие exact-правила ─────────────────────────────────────


def test_restore_strike_removes_exact_rule(auth_client):
    """restore при exact-правиле -> правило удалено, хост виден.

    strike держит hidden=1 (honeypot=0 — гигиена легаси), restore всё снимает.
    """
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.22.0.5", "mg-rest")

    assert _set_hidden(auth_client, wid, hid, True).status_code == 200
    assert _strike(auth_client, wid, "10.22.0.5").status_code == 200
    with db_cursor() as cur:
        assert _host_flags(cur, wid, hid) == (1, 0), \
            "strike не скрыл хост / honeypot не приведён к 0"

    r = _restore(auth_client, wid, "10.22.0.5")
    assert r.status_code == 200

    assert _get(auth_client, wid) == {"text": "", "count": 0}, \
        "exact-правило не снято"
    assert _host_visible(auth_client, wid, "10.22.0.5"), "хост не виден"
    with db_cursor() as cur:
        assert _host_flags(cur, wid, hid) == (0, 0), "hidden не снят после restore"


def test_restore_strike_409_when_covered_by_cidr(auth_client):
    """restore при CIDR-правиле -> 409, хост остаётся скрытым, правило на месте."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.23.0.5", "mg-rest-cidr")

    assert _put(auth_client, wid, "10.23.0.0/24").status_code == 200

    r = _restore(auth_client, wid, "10.23.0.5")
    assert r.status_code == 409
    assert "покрыт" in r.json()["detail"]

    assert _get(auth_client, wid) == {"text": "10.23.0.0/24", "count": 1}, \
        "CIDR-правило затёрто"
    assert not _host_visible(auth_client, wid, "10.23.0.5"), \
        "хост показан, хотя покрыт правилом"


# ── strike: точечное правило manage-скрытия ──────────────────────────────────


def test_strike_creates_rule_and_restore_removes_it(auth_client):
    """strike -> exact-IP правило в GET exclusions, хост скрыт, кред
    hidden=1/hidden_by_exclusion=1 (honeypot=0 — гигиена); restore -> правило
    удалено, хост виден, кред восстановлен."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.24.0.5", "mg-strike")
        cred = _ins_cred(cur, wid, "strike_user")
        _link(cur, wid, cred, hid)

    assert _get(auth_client, wid) == {"text": "", "count": 0}
    r = _strike(auth_client, wid, "10.24.0.5")
    assert r.status_code == 200
    assert r.json()["creds_hidden"] == 1, "strike не вернул creds_hidden"

    assert _get(auth_client, wid) == {"text": "10.24.0.5", "count": 1}, \
        "strike не создал exact-правило"
    assert not _host_visible(auth_client, wid, "10.24.0.5"), "хост виден после strike"
    with db_cursor() as cur:
        assert _host_flags(cur, wid, hid) == (1, 0), \
            "hidden/honeypot после strike неверны"
        assert _cred_flags(cur, wid, "strike_user") == (1, 1), \
            "кред скрыт неверно (hidden/hidden_by_exclusion)"

    r = _restore(auth_client, wid, "10.24.0.5")
    assert r.status_code == 200
    assert r.json()["creds_restored"] == 1, "restore не вернул creds_restored"

    assert _get(auth_client, wid) == {"text": "", "count": 0}, \
        "restore не снял exact-правило"
    assert _host_visible(auth_client, wid, "10.24.0.5"), "хост не виден"
    with db_cursor() as cur:
        assert _host_flags(cur, wid, hid) == (0, 0), "hidden не снят"
        assert _cred_flags(cur, wid, "strike_user") == (0, 0), \
            "кред не восстановлен"


# ── единый маркер скрытия кредов ─────────────────────────────────────────────

def test_hide_show_unified_marker(auth_client):
    """hide хоста -> кред hidden=1, hidden_by_exclusion=1;
    show -> кред hidden=0, hidden_by_exclusion=0."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.25.0.5", "mg-marker")
        cred = _ins_cred(cur, wid, "marker_user")
        _link(cur, wid, cred, hid)

    assert _set_hidden(auth_client, wid, hid, True).status_code == 200
    with db_cursor() as cur:
        assert _cred_flags(cur, wid, "marker_user") == (1, 1), \
            "hide не пометил кред hidden_by_exclusion"

    assert _set_hidden(auth_client, wid, hid, False).status_code == 200
    with db_cursor() as cur:
        assert _cred_flags(cur, wid, "marker_user") == (0, 0), \
            "show не снял hidden/hidden_by_exclusion"


# ── хост под правилом: кред не «воскресает» от strike ─────────────────────────


def test_honeypot_under_rule_keeps_cred_hidden_until_restore(auth_client):
    """Хост, покрытый точным правилом, остаётся в наборе исключённых:
    кред, привязанный только к нему, не «воскресает» после strike.

    PUT правилом -> кред hidden=1/hidden_by_exclusion=1; strike -> кред
    остаётся hidden; restore_strike -> правило снято, хост и кред видимы.
    """
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.27.0.5", "mg-hp-rule")
        cred = _ins_cred(cur, wid, "hpr_user")
        _link(cur, wid, cred, hid)

    assert _put(auth_client, wid, "10.27.0.5").status_code == 200
    with db_cursor() as cur:
        assert _cred_flags(cur, wid, "hpr_user") == (1, 1), \
            "кред не скрыт правилом"
    assert not _cred_visible(auth_client, wid, "hpr_user"), "кред виден при правиле"

    assert _strike(auth_client, wid, "10.27.0.5").status_code == 200
    with db_cursor() as cur:
        hidden, by_excl = _cred_flags(cur, wid, "hpr_user")
    assert hidden == 1, "strike воскресил кред, покрытый правилом"
    assert by_excl == 1, "причина скрытия потеряна"
    assert not _cred_visible(auth_client, wid, "hpr_user"), \
        "кред снова виден после strike"

    assert _restore(auth_client, wid, "10.27.0.5").status_code == 200
    with db_cursor() as cur:
        assert _cred_flags(cur, wid, "hpr_user") == (0, 0), \
            "кред не восстановлен после restore"
    assert _host_visible(auth_client, wid, "10.27.0.5"), "хост не виден"
    assert _cred_visible(auth_client, wid, "hpr_user"), "кред не виден"


# ── PUT exclusions: удаление exact-IP строки = полный показ ──────────────────


def test_remove_struck_ip_from_list_fully_unhides(auth_client):
    """Удаление exact-IP строки, добавленной strike'ом, = полный показ хоста.

    hidden снимает apply_rules (honeypot=0 — гигиена легаси), кред
    восстанавливается — как при restore_strike.
    """
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.28.0.5", "mg-rm-strike")
        cred = _ins_cred(cur, wid, "rm_strike_user")
        _link(cur, wid, cred, hid)

    assert _strike(auth_client, wid, "10.28.0.5").status_code == 200
    with db_cursor() as cur:
        assert _host_flags(cur, wid, hid) == (1, 0), "strike не скрыл хост"
        assert _cred_flags(cur, wid, "rm_strike_user") == (1, 1), \
            "strike не скрыл кред"
    assert "10.28.0.5" in _get(auth_client, wid)["text"], \
        "strike не создал exact-правило"

    assert _put(auth_client, wid, "").status_code == 200

    with db_cursor() as cur:
        assert _host_flags(cur, wid, hid) == (0, 0), \
            "hidden не снят при удалении строки"
        assert _cred_flags(cur, wid, "rm_strike_user") == (0, 0), \
            "кред не восстановлен при удалении строки"
    assert _host_visible(auth_client, wid, "10.28.0.5"), "хост не виден"
    assert _get(auth_client, wid)["count"] == 0, "правило не удалено"


def test_remove_manual_hidden_ip_from_list_shows_host(auth_client):
    """Удаление exact-IP строки ручного скрытия (set_hidden) показывает хост."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.29.0.5", "mg-rm-manual")

    assert _set_hidden(auth_client, wid, hid, True).status_code == 200
    assert not _host_visible(auth_client, wid, "10.29.0.5"), "хост не скрыт"

    assert _put(auth_client, wid, "").status_code == 200

    with db_cursor() as cur:
        assert _host_flags(cur, wid, hid) == (0, 0), \
            "hidden не снят при удалении строки"
    assert _host_visible(auth_client, wid, "10.29.0.5"), "хост не виден"
