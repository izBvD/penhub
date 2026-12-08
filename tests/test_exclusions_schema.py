"""B1 — схема host_exclusions + маркеры hidden_by_exclusion + сидинг легаси.

- init_db создаёт таблицу host_exclusions, колонки hidden_by_exclusion
  (credentials, dpapi_secrets) и индексы.
- seed_legacy_exclusions превращает ВСЕ скрытые (hidden=1) хосты
  в exact-IP правила (honeypot тоже — он больше не источник hidden);
  не-IPv4 хосты пропускаются, но остаются hidden=1; нормализует
  hidden_by_strike-креды в hidden=1, hidden_by_exclusion=1; повторный вызов
  идемпотентен (флаг exclusions_unified_seeded в workspace_config,
  exclusions_seeded ставится для совместимости).
- ipv4_to_int: валидный IPv4 -> int, IPv6/мусор -> None.
"""

import pytest

import collector.db as db_mod
from collector.db import db_cursor
from collector.services.exclusions_service import ipv4_to_int, seed_legacy_exclusions


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    """Свежая временная БД вместо сессионной (thread-local коннект тоже меняем)."""
    db_path = tmp_path / "exclusions.db"
    monkeypatch.setattr(db_mod, "DB_PATH", db_path)
    saved_conn = getattr(db_mod._local, "conn", None)
    db_mod._local.conn = None
    try:
        yield db_path
    finally:
        new_conn = getattr(db_mod._local, "conn", None)
        if new_conn is not None and new_conn is not saved_conn:
            new_conn.close()
        db_mod._local.conn = saved_conn


def _mk_ws(cur, name):
    cur.execute("INSERT INTO workspaces(name) VALUES(?)", (name,))
    return cur.lastrowid


def _ins_host(cur, wid, ip, hidden=1, honeypot=0, hostname="host"):
    cur.execute(
        "INSERT INTO hosts (workspace_id, ip, hostname, hidden, honeypot)"
        " VALUES (?,?,?,?,?)",
        (wid, ip, hostname, hidden, honeypot),
    )
    return cur.lastrowid


def _ins_cred(cur, wid, username, hidden=0, hidden_by_strike=0):
    cur.execute(
        "INSERT INTO credentials (workspace_id, proto, domain, username, password,"
        " credtype, hidden, hidden_by_strike)"
        " VALUES (?,?,?,?,?, 'plaintext', ?, ?)",
        (wid, "SMB", "corp", username, "pw", hidden, hidden_by_strike),
    )
    return cur.lastrowid


def _rules(cur, wid):
    return cur.execute(
        "SELECT kind, value, ip_lo, ip_hi FROM host_exclusions"
        " WHERE workspace_id=? ORDER BY value",
        (wid,),
    ).fetchall()


def test_init_db_creates_exclusions_schema(temp_db):
    """Таблица, колонки-маркеры и индексы создаются; повторный init_db идемпотентен."""
    db_mod.init_db()
    db_mod.init_db()  # повторный запуск не должен падать и не должен дублировать

    with db_cursor() as cur:
        tbl = cur.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='host_exclusions'"
        ).fetchone()
        assert tbl is not None, "таблица host_exclusions не создана"

        cols = {r["name"] for r in cur.execute("PRAGMA table_info(host_exclusions)")}
        assert {"workspace_id", "kind", "value", "ip_lo", "ip_hi", "created_at"} <= cols

        cred_cols = {r["name"] for r in cur.execute("PRAGMA table_info(credentials)")}
        dpapi_cols = {
            r["name"] for r in cur.execute("PRAGMA table_info(dpapi_secrets)")
        }
        assert "hidden_by_exclusion" in cred_cols
        assert "hidden_by_exclusion" in dpapi_cols

        idx = {
            r["name"]
            for r in cur.execute("SELECT name FROM sqlite_master WHERE type='index'")
        }
        # idx_host_exclusions_ws дублирует префикс PK (workspace_id, kind, value) —
        # F10: не создаётся, workspace_id-запросы используют PK-индекс.
        assert "idx_host_exclusions_ws" not in idx
        assert "idx_creds_hidden_by_exclusion" in idx
        assert "idx_dpapi_hidden_by_exclusion" in idx


def test_init_db_drops_legacy_host_exclusions_ws_index(temp_db):
    """F10: миграция удаляет старый idx_host_exclusions_ws на существующих БД."""
    db_mod.init_db()
    with db_cursor() as cur:
        cur.execute("CREATE INDEX idx_host_exclusions_ws ON host_exclusions(workspace_id)")

    db_mod.init_db()

    with db_cursor() as cur:
        idx = {
            r["name"]
            for r in cur.execute("SELECT name FROM sqlite_master WHERE type='index'")
        }
    assert "idx_host_exclusions_ws" not in idx


def test_seed_creates_exact_ip_rule_for_hidden_host(temp_db):
    """Скрытый хост с валидным IPv4 -> правило kind='ip'."""
    db_mod.init_db()
    with db_cursor() as cur:
        w1 = _mk_ws(cur, "seed-a")
        _ins_host(cur, w1, "10.0.0.5")

        n = seed_legacy_exclusions(cur)
        assert n == 1

        rows = _rules(cur, w1)
        assert len(rows) == 1
        row = rows[0]
        assert row["kind"] == "ip"
        assert row["value"] == "10.0.0.5"
        assert row["ip_lo"] == ipv4_to_int("10.0.0.5")
        assert row["ip_hi"] == ipv4_to_int("10.0.0.5")


def test_seed_includes_honeypot_skips_visible(temp_db):
    """Honeypot-хост с hidden=1 получает правило (honeypot больше не источник
    hidden); видимый хост (hidden=0) — нет."""
    db_mod.init_db()
    with db_cursor() as cur:
        w1 = _mk_ws(cur, "seed-hp")
        _ins_host(cur, w1, "10.0.0.6", honeypot=1)
        _ins_host(cur, w1, "10.0.0.7", hidden=0)

        n = seed_legacy_exclusions(cur)
        assert n == 1
        assert [r["value"] for r in _rules(cur, w1)] == ["10.0.0.6"]


def test_seed_normalizes_strike_credentials(temp_db):
    """hidden_by_strike перестаёт быть отдельным маркером: кред с
    hidden_by_strike=1 нормализуется в hidden=1, hidden_by_exclusion=1;
    обычный кред не трогается. Идемпотентно."""
    db_mod.init_db()
    with db_cursor() as cur:
        w1 = _mk_ws(cur, "seed-strike")
        struck = _ins_cred(cur, w1, "struck", hidden=1, hidden_by_strike=1)
        normal = _ins_cred(cur, w1, "normal", hidden=0)

        seed_legacy_exclusions(cur)
        seed_legacy_exclusions(cur)  # повторная нормализация ничего не меняет

        row = cur.execute(
            "SELECT hidden, hidden_by_exclusion FROM credentials WHERE id=?",
            (struck,),
        ).fetchone()
        assert row["hidden"] == 1
        assert row["hidden_by_exclusion"] == 1

        row = cur.execute(
            "SELECT hidden, hidden_by_exclusion FROM credentials WHERE id=?",
            (normal,),
        ).fetchone()
        assert row["hidden"] == 0
        assert row["hidden_by_exclusion"] == 0


def test_seed_skips_non_ipv4_but_keeps_hidden(temp_db):
    """IPv6/мусор/пустой ip -> без правила, но hidden=1 остаётся (не ломаем)."""
    db_mod.init_db()
    with db_cursor() as cur:
        w1 = _mk_ws(cur, "seed-v6")
        ids = [
            _ins_host(cur, w1, "2001:db8::1"),
            _ins_host(cur, w1, "not-an-ip"),
            _ins_host(cur, w1, ""),
        ]

        n = seed_legacy_exclusions(cur)
        assert n == 0
        assert _rules(cur, w1) == []

        for hid in ids:
            row = cur.execute(
                "SELECT hidden FROM hosts WHERE id=?", (hid,)
            ).fetchone()
            assert row["hidden"] == 1, f"hidden сброшен у хоста {hid}"


def test_seed_is_idempotent_via_flag(temp_db):
    """Повторный вызов не дублирует правила: флаг exclusions_seeded='1'."""
    db_mod.init_db()
    with db_cursor() as cur:
        w1 = _mk_ws(cur, "seed-idem")
        _ins_host(cur, w1, "10.0.0.5")

        assert seed_legacy_exclusions(cur) == 1
        assert seed_legacy_exclusions(cur) == 0
        assert seed_legacy_exclusions(cur) == 0
        assert len(_rules(cur, w1)) == 1

        flag = cur.execute(
            "SELECT value FROM workspace_config"
            " WHERE workspace_id=? AND key='exclusions_seeded'",
            (w1,),
        ).fetchone()
        assert flag is not None and flag["value"] == "1"

        # хост, скрытый ПОСЛЕ сидинга, не должен сам стать правилом
        _ins_host(cur, w1, "10.0.0.9")
        assert seed_legacy_exclusions(cur) == 0
        assert len(_rules(cur, w1)) == 1


def test_seed_rules_do_not_cross_workspaces(temp_db):
    """Правила разных workspace не смешиваются (даже при одинаковом ip)."""
    db_mod.init_db()
    with db_cursor() as cur:
        w1 = _mk_ws(cur, "seed-w1")
        w2 = _mk_ws(cur, "seed-w2")
        _ins_host(cur, w1, "10.0.0.5")
        _ins_host(cur, w2, "10.0.0.5")
        _ins_host(cur, w2, "10.0.0.7")

        assert seed_legacy_exclusions(cur) == 3

        r1 = [r["value"] for r in _rules(cur, w1)]
        r2 = [r["value"] for r in _rules(cur, w2)]
        assert r1 == ["10.0.0.5"]
        assert r2 == ["10.0.0.5", "10.0.0.7"]


def test_init_db_runs_seeding(temp_db):
    """init_db() в конце вызывает сидинг: повторный init подхватывает hidden хостов."""
    db_mod.init_db()
    with db_cursor() as cur:
        w1 = _mk_ws(cur, "seed-init")
        _ins_host(cur, w1, "10.0.0.5")

    db_mod.init_db()

    with db_cursor() as cur:
        assert [r["value"] for r in _rules(cur, w1)] == ["10.0.0.5"]


def test_ipv4_to_int():
    assert ipv4_to_int("192.168.1.1") == 3232235777
    assert ipv4_to_int("0.0.0.0") == 0
    assert ipv4_to_int("255.255.255.255") == 4294967295
    assert ipv4_to_int("2001:db8::1") is None      # IPv6
    assert ipv4_to_int("10.0.0.256") is None       # невалидный IPv4
    assert ipv4_to_int("not-an-ip") is None        # мусор
    assert ipv4_to_int("") is None                 # пустая строка
    assert ipv4_to_int(None) is None               # NULL
