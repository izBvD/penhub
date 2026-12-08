"""Host/network routes: /api/hosts, /api/shares, /api/conf_checks, /api/directory_listings, /api/hosts/*"""

from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException

from collector.core.auth import verify_token
from collector.core.visibility import hidden_ip_condition
from collector.db import db_cursor
from collector.services.exclusions_service import (
    add_ip_rule,
    apply_rules,
    covering_rule,
    load_rules,
    remove_ip_rule,
)

router = APIRouter()


@router.get("/api/hosts", dependencies=[Depends(verify_token)])
def get_hosts(
    workspace_id: int,
    proto: Optional[str] = None,
    search: Optional[str] = None,
    page: int = 1,
    limit: int = 2000,
    hidden: Optional[bool] = None,
):
    conditions = ["workspace_id = ?"]
    params: list = [workspace_id]
    conditions.append("hidden = 1" if hidden is True else "hidden = 0")

    p = (proto or "").upper()
    if p == "LDAP":
        # LDAP scanner populates signing_required; only those hosts were scanned via LDAP
        conditions.append("signing_required IS NOT NULL")
    elif p == "RDP":
        conditions.append("port = 3389")
    elif p == "SSH":
        # SSH scanner sets port; exclude RDP (3389) and FTP (21/2121) ports
        conditions.append(
            "port IS NOT NULL AND port NOT IN (3389,21,2121,5900,5901)"
            " AND signing IS NULL AND signing_required IS NULL"
        )
    elif p == "SMB":
        conditions.append("signing IS NOT NULL")

    if search:
        conditions.append(
            "(icontains(?,ip) OR icontains(?,hostname) OR icontains(?,domain)"
            " OR icontains(?,os) OR icontains(?,banner))"
        )
        params += [search] * 5

    where = " AND ".join(conditions)
    with db_cursor() as cur:
        total = cur.execute(
            f"SELECT COUNT(*) FROM hosts WHERE {where}", params
        ).fetchone()[0]
        offset = (page - 1) * limit
        rows = cur.execute(f"""
            SELECT id, ip, hostname, domain, os,
                   dc, smbv1, signing, spooler, zerologon, petitpotam,
                   nla, signing_required, channel_binding, port, banner,
                   operator, updated_at, honeypot
            FROM hosts WHERE {where}
            ORDER BY ip
            LIMIT ? OFFSET ?
        """, params + [limit, offset]).fetchall()

        # Workspace-wide duplicate hostname detection (visible hosts only).
        # Computed regardless of current search/proto filter so flag is stable when user searches.
        dup_hostnames: set = set()
        if hidden is not True:
            dup_rows = cur.execute(
                "SELECT LOWER(hostname) AS hn FROM hosts"
                " WHERE workspace_id=? AND hidden=0"
                " AND hostname IS NOT NULL AND hostname != ''"
                " GROUP BY LOWER(hostname) HAVING COUNT(*) > 1",
                (workspace_id,),
            ).fetchall()
            dup_hostnames = {r["hn"] for r in dup_rows}

    result = []
    for r in rows:
        d = dict(r)
        hn = (d.get("hostname") or "").strip().lower()
        d["_dup_hostname"] = bool(hn and hn in dup_hostnames)
        result.append(d)
    return {"rows": result, "total": total}


@router.get("/api/shares", dependencies=[Depends(verify_token)])
def get_shares(
    workspace_id: int,
    search: Optional[str] = None,
    page: int = 1,
    limit: int = 100,
):
    conditions = ["s.workspace_id = ?"]
    params: list = [workspace_id]
    if search:
        conditions.append(
            "(icontains(?,h.ip) OR icontains(?,c.username) OR icontains(?,s.name)"
            " OR icontains(?,s.remark))"
        )
        params += [search] * 4
    where = " AND ".join(conditions)
    base_q = f"""
        FROM shares s
        LEFT JOIN hosts h ON s.host_id = h.id
        LEFT JOIN credentials c ON s.credential_id = c.id AND c.hidden = 0
        WHERE {where} AND (h.hidden = 0 OR h.id IS NULL)
    """
    with db_cursor() as cur:
        total = cur.execute(f"SELECT COUNT(*) {base_q}", params).fetchone()[0]
        offset = (page - 1) * limit
        rows = cur.execute(f"""
            SELECT h.ip, c.domain, c.username, c.password, c.brutforced, s.name, s.remark, s.read, s.write, s.operator
            {base_q}
            ORDER BY s.id DESC
            LIMIT ? OFFSET ?
        """, params + [limit, offset]).fetchall()
    return {"rows": [dict(r) for r in rows], "total": total}


@router.get("/api/conf_checks", dependencies=[Depends(verify_token)])
def get_conf_checks(
    workspace_id: int,
    search: Optional[str] = None,
    page: int = 1,
    limit: int = 100,
):
    conditions = ["cc.workspace_id = ?"]
    params: list = [workspace_id]
    if search:
        conditions.append(
            "(icontains(?,h.ip) OR icontains(?,h.hostname) OR icontains(?,cc.check_name)"
            " OR icontains(?,cc.reasons))"
        )
        params += [search] * 4
    where = " AND ".join(conditions)
    base_q = f"""
        FROM conf_checks_results cc
        LEFT JOIN hosts h ON cc.host_id = h.id
        WHERE {where} AND (h.hidden = 0 OR h.id IS NULL)
    """
    with db_cursor() as cur:
        total = cur.execute(f"SELECT COUNT(*) {base_q}", params).fetchone()[0]
        offset = (page - 1) * limit
        rows = cur.execute(f"""
            SELECT h.ip, h.hostname, cc.check_name, cc.secure, cc.reasons, cc.operator
            {base_q}
            ORDER BY h.ip, cc.check_name
            LIMIT ? OFFSET ?
        """, params + [limit, offset]).fetchall()
    return {"rows": [dict(r) for r in rows], "total": total}


@router.get("/api/directory_listings", dependencies=[Depends(verify_token)])
def get_directory_listings(
    workspace_id: int,
    proto: Optional[str] = None,
    search: Optional[str] = None,
    page: int = 1,
    limit: int = 100,
):
    conditions = ["workspace_id = ?"]
    params: list = [workspace_id]
    conditions.append(hidden_ip_condition("directory_listings", "host_ip"))
    if proto:
        conditions.append("proto = ?")
        params.append(proto.upper())
    if search:
        conditions.append(
            "(icontains(?,host_ip) OR icontains(?,username) OR icontains(?,data))"
        )
        params += [search] * 3
    where = " AND ".join(conditions)
    with db_cursor() as cur:
        total = cur.execute(
            f"SELECT COUNT(*) FROM directory_listings WHERE {where}", params
        ).fetchone()[0]
        offset = (page - 1) * limit
        rows = cur.execute(f"""
            SELECT proto, host_ip, username, data, operator
            FROM directory_listings WHERE {where}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
        """, params + [limit, offset]).fetchall()
    return {"rows": [dict(r) for r in rows], "total": total}


@router.post("/api/hosts/set_hidden", dependencies=[Depends(verify_token)])
def set_host_hidden(
    workspace_id: int = Body(...),
    host_id:      int = Body(...),
    hidden:       int = Body(...),
):
    with db_cursor() as cur:
        host = cur.execute(
            "SELECT ip, hostname FROM hosts WHERE id=? AND workspace_id=?",
            (host_id, workspace_id),
        ).fetchone()
        if not host:
            raise HTTPException(status_code=404, detail="Host not found")
        ip, hostname = host["ip"], host["hostname"]
        if hidden:
            add_ip_rule(cur, workspace_id, ip)
            apply_rules(cur, workspace_id, load_rules(cur, workspace_id))
        else:
            if covering_rule(cur, workspace_id, ip, hostname):
                raise HTTPException(
                    status_code=409,
                    detail="хост покрыт правилом исключения — измените список",
                )
            # Пересчёт до DELETE exact-правила: apply_rules берёт old_count из БД
            # в момент вызова, и при удалении до вызова guard «пустой список без
            # прежних правил» блокировал бы восстановление кредов/DPAPI
            # единственного правила (hidden-leak). Правила после снятия — те же,
            # что вернёт load_rules после DELETE.
            rules = [
                r for r in load_rules(cur, workspace_id)
                if not (r.kind == "ip" and r.value == ip)
            ]
            apply_rules(cur, workspace_id, rules)
            remove_ip_rule(cur, workspace_id, ip)
        cur.execute(
            "UPDATE hosts SET hidden=? WHERE id=? AND workspace_id=?",
            (hidden, host_id, workspace_id),
        )
    return {"ok": True}


@router.post("/api/hosts/strike", dependencies=[Depends(verify_token)])
def strike_host_ip(workspace_id: int = Body(...), host_ip: str = Body(...)):
    """Strike: добавить exact-IP правило исключения для хоста (единственный
    источник скрытия). Хост и все его креды скрывает apply_rules
    (hidden / hidden_by_exclusion)."""
    with db_cursor() as cur:
        host = cur.execute(
            "SELECT id FROM hosts WHERE workspace_id=? AND ip=?", (workspace_id, host_ip)
        ).fetchone()
        if not host:
            raise HTTPException(status_code=404, detail="Host not found")
        host_id = host["id"]
        # Гигиена легаси-флага: honeypot больше не источник hidden и не пишется.
        cur.execute(
            "UPDATE hosts SET honeypot=0 WHERE id=? AND workspace_id=?",
            (host_id, workspace_id),
        )
        # Скрытый через manage хост попадает в GET /api/toolbox/exclusions;
        # restore_strike снимает exact-правило и возвращает хост.
        add_ip_rule(cur, workspace_id, host_ip)
        counts = apply_rules(cur, workspace_id, load_rules(cur, workspace_id))
    return {"ok": True, "host_id": host_id, "creds_hidden": counts["creds_hidden"]}


@router.post("/api/hosts/restore_strike", dependencies=[Depends(verify_token)])
def restore_strike_host_ip(workspace_id: int = Body(...), host_ip: str = Body(...)):
    """Restore_strike: снять exact-IP правило исключения. Показ хоста/кредов/DPAPI
    делает apply_rules (без правила они видимы)."""
    with db_cursor() as cur:
        host = cur.execute(
            "SELECT id, hostname FROM hosts WHERE workspace_id=? AND ip=?",
            (workspace_id, host_ip),
        ).fetchone()
        if not host:
            raise HTTPException(status_code=404, detail="Host not found")
        if covering_rule(cur, workspace_id, host_ip, host["hostname"]):
            raise HTTPException(
                status_code=409,
                detail="хост покрыт правилом исключения — измените список",
            )
        host_id = host["id"]
        # Пересчёт до DELETE exact-правила (см. set_host_hidden про guard):
        # восстанавливает hidden_by_exclusion креды/DPAPI этого хоста.
        rules = [
            r for r in load_rules(cur, workspace_id)
            if not (r.kind == "ip" and r.value == host_ip)
        ]
        counts = apply_rules(cur, workspace_id, rules)
        remove_ip_rule(cur, workspace_id, host_ip)
        # Гигиена легаси-флага: honeypot больше не источник hidden и не пишется.
        cur.execute(
            "UPDATE hosts SET honeypot=0 WHERE id=? AND workspace_id=?",
            (host_id, workspace_id),
        )
    return {"ok": True, "host_id": host_id, "creds_restored": counts["creds_shown"]}
