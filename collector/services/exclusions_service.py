"""Исключения хостов (этап B) — сидинг легаси, парсер правил и применение.

- Одноразовый сидинг: хосты, скрытые вручную (hosts.hidden=1),
  становятся exact-IP правилами в host_exclusions, чтобы первое сохранение
  списка исключений их не «воскресило». Honeypot-хосты правил не создают.
- parse_rules/ip_matches/host_matches: построчный разбор списка правил
  (ip / cidr / hostname, inline-комментарии `#` отрезаются) и матчинг — без БД.
- load_rules/rules_to_text/save_rules/apply_rules/preview_rules (B3/B4):
  CRUD правил в host_exclusions и материализация в hidden флагов
  hosts/credentials/dpapi_secrets.
- add_ip_rule/remove_ip_rule/covering_rule (B6): exact-IP правила ручного
  скрытия хостов (set_host_hidden/restore_strike) и проверка покрытия хоста
  другими правилами.
- unhide_ip_fully (B6): удаление exact-IP строки из списка = полный показ
  хоста и его кредов (apply_rules по оставшимся правилам), если IP не покрыт
  другим правилом (CIDR/hostname); иначе остаётся скрытым.
"""
import ipaddress
import re
from dataclasses import dataclass

_HOSTNAME_RE = re.compile(r"^[a-z0-9._-]+$")


@dataclass(frozen=True)
class Rule:
    """Правило исключения. kind: 'ip' | 'cidr' | 'hostname'.

    Для hostname ip_lo/ip_hi = None.
    """

    kind: str
    value: str
    ip_lo: int | None = None
    ip_hi: int | None = None


@dataclass
class RuleError:
    """Ошибка строки списка правил. line_no — с 1."""

    line_no: int
    text: str
    reason: str


def parse_rules(text: str, max_lines: int = 5000) -> tuple[list[Rule], list[RuleError]]:
    """Разобрать построчный список правил.

    Формат строки: `<a.b.c.d>/<prefix>` (CIDR), IPv4-адрес или hostname.
    Комментарии (`# ...`, включая inline после правила) отрезаются до
    разбора; пустые после очистки строки пропускаются и в лимит не считаются.
    hostname нормализуется в нижний регистр. Дубли по (kind, value)
    отбрасываются (сохраняется первое вхождение, порядок строк). Ошибка
    строки не прерывает разбор; при превышении `max_lines` непустых строк
    возвращается ошибка с лимитом и остаток не обрабатывается.
    Возвращает (правила, ошибки).
    """
    rules: list[Rule] = []
    errors: list[RuleError] = []
    seen: set[tuple[str, str]] = set()
    non_empty = 0

    for line_no, raw in enumerate(text.split("\n"), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        non_empty += 1
        if non_empty > max_lines:
            errors.append(
                RuleError(line_no, line, f"превышен лимит строк ({max_lines})")
            )
            break

        rule = _parse_line(line, line_no, errors)
        if rule is None:
            continue
        key = (rule.kind, rule.value)
        if key in seen:
            continue
        seen.add(key)
        rules.append(rule)

    return rules, errors


def _parse_line(line: str, line_no: int, errors: list[RuleError]) -> Rule | None:
    """Разобрать одну строку правила (без комментария — он отрезан в parse_rules);
    при ошибке добавить в errors и вернуть None."""
    if "/" in line:
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            errors.append(RuleError(line_no, line, "некорректный CIDR"))
            return None
        if isinstance(net, ipaddress.IPv6Network):
            errors.append(RuleError(line_no, line, "IPv6 не поддерживается"))
            return None
        return Rule(
            "cidr",
            f"{net.network_address}/{net.prefixlen}",
            int(net.network_address),
            int(net.broadcast_address),
        )

    if line.replace(".", "").isdigit():
        try:
            addr = ipaddress.ip_address(line)
        except ValueError:
            errors.append(RuleError(line_no, line, "некорректный IP"))
            return None
        if isinstance(addr, ipaddress.IPv6Address):
            errors.append(RuleError(line_no, line, "IPv6 не поддерживается"))
            return None
        return Rule("ip", str(addr), int(addr), int(addr))

    try:
        addr = ipaddress.ip_address(line)
    except ValueError:
        addr = None
    if addr is not None:  # валидный IPv6 (содержит ':')
        errors.append(RuleError(line_no, line, "IPv6 не поддерживается"))
        return None

    host = line.lower()
    if not (1 <= len(host) <= 253) or not _HOSTNAME_RE.match(host):
        errors.append(RuleError(line_no, line, "некорректный hostname"))
        return None
    return Rule("hostname", host)


def ip_matches(rules, ip: str) -> bool:
    """True, если IPv4 `ip` попадает в хотя бы одно правило ip/cidr.

    Невалидный ip и IPv6 — False.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if not isinstance(addr, ipaddress.IPv4Address):
        return False
    value = int(addr)
    return any(
        r.ip_lo is not None and r.ip_lo <= value <= r.ip_hi  # type: ignore[operator]
        for r in rules
    )


def host_matches(rules, ip: str, hostname: str | None = None) -> bool:
    """True, если IP матчится ИЛИ hostname (case-insensitive) равен правилу.

    hostname=None — только матчинг по IP.
    """
    if ip_matches(rules, ip):
        return True
    if hostname is None:
        return False
    host = hostname.lower()
    return any(r.kind == "hostname" and r.value == host for r in rules)


def ipv4_to_int(value) -> int | None:
    """IPv4-строка -> int; IPv6/мусор/NULL -> None."""
    try:
        addr = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return None
    return int(addr) if isinstance(addr, ipaddress.IPv4Address) else None


def seed_legacy_exclusions(cur) -> int:
    """Одноразово превратить вручную скрытые хосты в exact-IP правила и
    нормализовать strike-креды.

    Для каждого workspace, где ещё нет флага `exclusions_unified_seeded` в
    workspace_config: вставить `INSERT OR IGNORE` правила kind='ip' для всех
    `hosts WHERE hidden=1 AND ip<>''` с валидным IPv4 (ip_lo=ip_hi=ipv4_to_int(ip)),
    затем нормализовать креды (hidden_by_strike=1 -> hidden=1,
    hidden_by_exclusion=1) и поставить флаги `exclusions_seeded='1'` и
    `exclusions_unified_seeded='1'`.

    Honeypot больше не источник hidden: сидинг покрывает и honeypot-хосты —
    все скрытые хосты получают exact-IP правила. hidden_by_strike больше не
    отдельный маркер скрытия: strike-креды нормализуются в hidden +
    hidden_by_exclusion. Старые БД с уже стоящим `exclusions_seeded`
    досеиваются благодаря новому флагу `exclusions_unified_seeded`.
    Хосты с не-IPv4 ip пропускаются, но остаются hidden=1.

    Возвращает число вставленных правил. Идемпотентно (повторный вызов — 0).
    """
    inserted = 0
    for (ws_id,) in cur.execute("SELECT id FROM workspaces").fetchall():
        seeded = cur.execute(
            "SELECT 1 FROM workspace_config"
            " WHERE workspace_id=? AND key='exclusions_unified_seeded'",
            (ws_id,),
        ).fetchone()
        if seeded:
            continue
        hosts = cur.execute(
            "SELECT ip FROM hosts"
            " WHERE workspace_id=? AND hidden=1 AND ip<>''",
            (ws_id,),
        ).fetchall()
        for (ip,) in hosts:
            ip_int = ipv4_to_int(ip)
            if ip_int is None:
                continue
            cur.execute(
                "INSERT OR IGNORE INTO host_exclusions"
                " (workspace_id, kind, value, ip_lo, ip_hi, created_at)"
                " VALUES (?, 'ip', ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))",
                (ws_id, ip, ip_int, ip_int),
            )
            inserted += max(cur.rowcount, 0)
        # hidden_by_strike перестаёт быть отдельным маркером скрытия:
        # нормализуем в hidden=1, hidden_by_exclusion=1 (идемпотентно).
        cur.execute(
            "UPDATE credentials SET hidden=1, hidden_by_exclusion=1"
            " WHERE workspace_id=? AND hidden_by_strike=1 AND hidden_by_exclusion=0",
            (ws_id,),
        )
        cur.execute(
            "INSERT OR REPLACE INTO workspace_config(workspace_id, key, value)"
            " VALUES (?, 'exclusions_seeded', '1')",
            (ws_id,),
        )
        cur.execute(
            "INSERT OR REPLACE INTO workspace_config(workspace_id, key, value)"
            " VALUES (?, 'exclusions_unified_seeded', '1')",
            (ws_id,),
        )
    return inserted


# ── B3/B4: CRUD правил и применение ──────────────────────────────────────────


def add_ip_rule(cur, ws_id: int, ip: str) -> None:
    """INSERT OR IGNORE exact-IP правила kind='ip' для ручного скрытия хоста.

    ip_lo=ip_hi=ipv4_to_int(ip); если ip не IPv4 — ничего не делать.
    """
    ip_int = ipv4_to_int(ip)
    if ip_int is None:
        return
    cur.execute(
        "INSERT OR IGNORE INTO host_exclusions"
        " (workspace_id, kind, value, ip_lo, ip_hi, created_at)"
        " VALUES (?, 'ip', ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))",
        (ws_id, ip, ip_int, ip_int),
    )


def remove_ip_rule(cur, ws_id: int, ip: str) -> int:
    """DELETE exact-IP правила kind='ip'; вернуть число удалённых строк."""
    cur.execute(
        "DELETE FROM host_exclusions"
        " WHERE workspace_id=? AND kind='ip' AND value=?",
        (ws_id, ip),
    )
    return max(cur.rowcount, 0)


def covering_rule(cur, ws_id: int, ip: str, hostname: str | None) -> Rule | None:
    """Первое правило (cidr/hostname/ip-другого адреса), матчащее хост.

    exact-IP правило самого `ip` (kind='ip' AND value=ip) не учитывается —
    оно управляется отдельно (add_ip_rule/remove_ip_rule). None — хост ничем
    не покрыт, exact-правило можно снять.
    """
    for r in load_rules(cur, ws_id):
        if r.kind == "ip" and r.value == ip:
            continue
        if host_matches([r], ip, hostname):
            return r
    return None


def unhide_ip_fully(cur, ws_id: int, ip: str) -> None:
    """Удаление exact-IP правила; hidden и креды приводит apply_rules.

    Вызывается при удалении exact-IP строки из списка исключений ДО
    apply_rules (правило ещё в БД). hidden снимает сам apply_rules
    (old_match без new_match -> target=0) — так hosts_shown остаётся точным.
    Креды тоже приводит apply_rules по оставшимся правилам: снятие hidden
    здесь оставляло бы маркер hidden_by_exclusion=1, из-за чего повторно
    скрыть apply_rules не мог и кред скрытого (под CIDR) хоста становился
    виден. honeypot очищается как гигиена deprecated-флага.
    """
    # hidden здесь не трогаем: его снимает apply_rules и это входит в
    # hosts_shown (снятие hidden в этом UPDATE прятало бы хост от счётчика).
    cur.execute("UPDATE hosts SET honeypot=0 WHERE workspace_id=? AND ip=?", (ws_id, ip))


def load_rules(cur, ws_id: int) -> list[Rule]:
    """Загрузить правила исключений workspace (стабильный порядок)."""
    rows = cur.execute(
        "SELECT kind, value, ip_lo, ip_hi FROM host_exclusions"
        " WHERE workspace_id=? ORDER BY kind, value",
        (ws_id,),
    ).fetchall()
    return [Rule(r["kind"], r["value"], r["ip_lo"], r["ip_hi"]) for r in rows]


def rules_to_text(rules: list[Rule]) -> str:
    """Правила -> текст списка (по строке на правило)."""
    return "\n".join(r.value for r in rules)


def save_rules(cur, ws_id: int, rules: list[Rule]) -> None:
    """Полностью заменить правила workspace: DELETE всех, затем INSERT."""
    cur.execute("DELETE FROM host_exclusions WHERE workspace_id=?", (ws_id,))
    for r in rules:
        cur.execute(
            "INSERT INTO host_exclusions"
            " (workspace_id, kind, value, ip_lo, ip_hi, created_at)"
            " VALUES (?,?,?,?,?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))",
            (ws_id, r.kind, r.value, r.ip_lo, r.ip_hi),
        )


def apply_rules(cur, ws_id: int, rules: list[Rule]) -> dict:
    """Материализовать правила в hidden флаги hosts/credentials/dpapi_secrets.

    `rules` — новый список; `old_rules` берутся из БД (вызов до save_rules).
    Источник истины — правила. Хосты: hidden ставится при совпадении с новыми
    правилами (honeypot сам по себе hidden не держит); показываются только
    хосты, скрытые УДАЛЁННЫМИ правилами (old_match без new_match); легаси/ручное
    hidden без правила сохраняется.
    Креды/DPAPI: hidden_by_exclusion ставится только по IP хостов, совпавших с
    новыми правилами (включая honeypot под правилом) — их IP в TEMP-таблице
    `_excl_ips` — и снимается, когда хост более не совпадает с правилами.
    Скрытие — только при непустых `rules`, восстановление — всегда. Guard:
    пустой список при отсутствии прежних правил ничего не меняет (легаси
    hidden не «воскрешается»). Порядок: хосты -> креды восстановить -> креды
    скрыть -> DPAPI восстановить -> DPAPI скрыть. Возвращает счётчики изменений.
    """
    old_rules = load_rules(cur, ws_id)
    if not rules and not old_rules:
        return {
            "rules": 0,
            "hosts_hidden": 0, "hosts_shown": 0,
            "creds_hidden": 0, "creds_shown": 0,
            "dpapi_hidden": 0, "dpapi_shown": 0,
        }

    hosts_hidden = hosts_shown = 0
    excluded_ips: list[str] = []
    for row in cur.execute(
        "SELECT id, ip, hostname, hidden FROM hosts WHERE workspace_id=?",
        (ws_id,),
    ).fetchall():
        new_match = host_matches(rules, row["ip"], row["hostname"])
        if new_match and row["ip"]:
            excluded_ips.append(row["ip"])
        if new_match:
            target = 1
        elif not host_matches(old_rules, row["ip"], row["hostname"]):
            target = row["hidden"]  # ручное/легаси hidden не трогаем
        else:
            target = 0  # скрывалось удалённым правилом -> показываем
        if target == row["hidden"]:
            continue
        cur.execute("UPDATE hosts SET hidden=? WHERE id=?", (target, row["id"]))
        if target:
            hosts_hidden += 1
        else:
            hosts_shown += 1

    cur.execute("CREATE TEMP TABLE IF NOT EXISTS _excl_ips(ip TEXT PRIMARY KEY)")
    cur.execute("DELETE FROM _excl_ips")
    if excluded_ips:
        cur.executemany(
            "INSERT OR IGNORE INTO _excl_ips(ip) VALUES (?)",
            [(ip,) for ip in excluded_ips],
        )

    # Всегда: снять exclusion-скрытие кредов, чьи хосты больше не исключены.
    cur.execute(
        "UPDATE credentials SET hidden=0, hidden_by_exclusion=0"
        " WHERE workspace_id=? AND hidden_by_exclusion=1"
        " AND EXISTS (SELECT 1 FROM auth_relations ar JOIN hosts h ON h.id=ar.host_id"
        " WHERE ar.credential_id=credentials.id"
        " AND ar.workspace_id=credentials.workspace_id"
        " AND NOT EXISTS (SELECT 1 FROM _excl_ips e WHERE e.ip=h.ip))"
        , (ws_id,)
    )
    creds_shown = max(cur.rowcount, 0)

    creds_hidden = 0
    if rules:
        cur.execute(
            "UPDATE credentials SET hidden=1, hidden_by_exclusion=1"
            " WHERE workspace_id=? AND hidden=0"
            " AND hidden_by_exclusion=0"
            " AND EXISTS (SELECT 1 FROM auth_relations ar"
            " WHERE ar.credential_id=credentials.id"
            " AND ar.workspace_id=credentials.workspace_id)"
            " AND NOT EXISTS (SELECT 1 FROM auth_relations ar"
            " JOIN hosts h ON h.id=ar.host_id"
            " WHERE ar.credential_id=credentials.id"
            " AND ar.workspace_id=credentials.workspace_id"
            " AND NOT EXISTS (SELECT 1 FROM _excl_ips e WHERE e.ip=h.ip))"
            , (ws_id,)
        )
        creds_hidden = max(cur.rowcount, 0)

    # Всегда: восстановить DPAPI, чей хост больше не исключён.
    cur.execute(
        "UPDATE dpapi_secrets SET hidden=0, hidden_by_exclusion=0"
        " WHERE workspace_id=? AND hidden_by_exclusion=1"
        " AND host_ip NOT IN (SELECT ip FROM _excl_ips)"
        , (ws_id,)
    )
    dpapi_shown = max(cur.rowcount, 0)

    dpapi_hidden = 0
    if rules:
        cur.execute(
            "UPDATE dpapi_secrets SET hidden=1, hidden_by_exclusion=1"
            " WHERE workspace_id=? AND hidden=0 AND hidden_by_exclusion=0"
            " AND host_ip IN (SELECT ip FROM _excl_ips)"
            , (ws_id,)
        )
        dpapi_hidden = max(cur.rowcount, 0)

    return {
        "rules": len(rules),
        "hosts_hidden": hosts_hidden, "hosts_shown": hosts_shown,
        "creds_hidden": creds_hidden, "creds_shown": creds_shown,
        "dpapi_hidden": dpapi_hidden, "dpapi_shown": dpapi_shown,
    }


def preview_rules(cur, ws_id: int, rules: list[Rule]) -> dict:
    """Счётчики применения правил без изменения БД (savepoint + rollback)."""
    cur.execute("SAVEPOINT excl_preview")
    try:
        counts = apply_rules(cur, ws_id, rules)
    finally:
        cur.execute("ROLLBACK TO excl_preview")
        cur.execute("RELEASE excl_preview")
    return counts
