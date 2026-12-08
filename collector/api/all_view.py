"""One globally sorted page for the combined browser table."""

from fastapi import APIRouter, Depends, Query

from collector.core.auth import verify_token
from collector.core.constants import _GUEST_NAMES_SQL
from collector.core.visibility import hidden_custom_filter, hidden_dpapi_filter, masked_pillaged_ip
from collector.db import db_cursor

router = APIRouter()
_HOST_STATUS_SORTS = {"smbv1", "signing", "spooler", "zerologon", "petitpotam"}


def _search_clause(fields, *, like=False):
    if like:
        terms = [f"{field} LIKE '%' || :search || '%'" for field in fields.split()]
    else:
        terms = [f"icontains(:search, {field})" for field in fields.split()]
    return " AND (" + " OR ".join(terms) + ")"


def _combined_query(hide_guest, search, sort):
    guest = (
        f" AND c.username != '' AND casefold(c.username) NOT IN {_GUEST_NAMES_SQL}"
        if hide_guest else ""
    )
    # Each source keeps the search fields, visibility and natural ordering of
    # its standalone view. The final order also breaks ties across pages.
    results = dpapi = samlsa = custom = ""
    if search:
        results = _search_clause("h.ip h.hostname c.username c.password c.brutforced c.domain c.credtype")
        dpapi = _search_clause("host_ip windows_user username password url")
        samlsa = _search_clause("c.domain c.username c.password c.brutforced c.credtype h.ip h.hostname")
        custom = _search_clause("login password ip domain proto url source comment", like=True)
    # The sort selection can carry over from VULNS when switching views.
    status = f"h.{sort}" if sort in _HOST_STATUS_SORTS else "NULL"
    return f"""
        combined(src, seq, _src, id, proto, ip, hostname, domain, host_domain, os,
                 username, password, credtype, brutforced, admin_cred, local_admin_cred,
                 relation_type, operator, url, dpapi_type, windows_user, status) AS (
            SELECT 0, -ar.id, 'result', NULL, ar.proto, h.ip, h.hostname, c.domain, h.domain, h.os,
                   c.username, c.password, c.credtype, c.brutforced, c.admin_cred, c.local_admin_cred,
                   ar.relation_type, ar.operator, '', NULL, NULL, {status}
            FROM auth_relations ar
            JOIN hosts h ON h.id=ar.host_id AND h.hidden=0
            JOIN credentials c ON c.id=ar.credential_id AND c.hidden=0
            WHERE ar.workspace_id=:ws {guest} {results}
            UNION ALL
            SELECT 1, -id, 'dpapi', NULL, dpapi_type, host_ip, '', '', '', '',
                   username, password, 'plaintext', NULL, NULL, NULL,
                   NULL, operator, url, dpapi_type, windows_user, NULL
            FROM dpapi_secrets WHERE workspace_id=:ws AND hidden=0 {dpapi}
              -- GUARD: rows tied to a hidden host are not disclosed at all.
              AND {hidden_dpapi_filter('dpapi_secrets')}
            UNION ALL
            SELECT 2, -c.id, 'samlsa', NULL, c.proto,
                   -- GUARD: a hidden source host must not be disclosed through a
                   -- visible credential — the row stays, only its host reference is
                   -- masked (same contract as _MASKED_PILLAGED_IP_SQL in data.py).
                   {masked_pillaged_ip('c')} AS ip,
                   h.hostname, c.domain, '', '',
                   c.username, c.password, c.credtype, c.brutforced, c.admin_cred, NULL,
                   NULL, c.operator, '', NULL, NULL, NULL
            FROM credentials c LEFT JOIN hosts h ON h.workspace_id=c.workspace_id AND h.ip=c.pillaged_from_ip AND h.hidden=0
            WHERE c.workspace_id=:ws AND c.hidden=0 AND c.proto='SMB' {guest} {samlsa}
              AND (c.pillaged_from_ip IS NOT NULL OR NOT EXISTS (
                    SELECT 1 FROM auth_relations ar WHERE ar.workspace_id=c.workspace_id AND ar.credential_id=c.id))
            UNION ALL
            SELECT 3, id, 'custom', id, proto, ip, '', domain, '', '',
                   login, password, COALESCE(NULLIF(credtype,''),'plaintext'), brutforced, NULL, NULL,
                   NULL, NULL, url, NULL, NULL, NULL
            FROM custom_credentials WHERE workspace_id=:ws {custom}
              -- GUARD: rows tied to a hidden host are not disclosed at all
              -- (canonical contract as _HIDDEN_CUSTOM_FILTER in data_manage.py).
              AND {hidden_custom_filter('custom_credentials')}
        )"""


# Map insertion order in the old browser UNIQ view came from the first
# occurrence, even when a later row won on rank. Keep both positions.
_UNIQ = """
    , numbered AS (
        SELECT *, row_number() OVER (ORDER BY src, seq) AS pos,
               view_lower(domain) || '|' || view_lower(username) || '|' ||
               coalesce(password,'') || '|' || coalesce(ip,'') AS identity_key,
               CASE WHEN credtype='plaintext' THEN 4 ELSE 0 END +
               CASE WHEN relation_type='admin' THEN 2 ELSE 0 END +
               CASE WHEN coalesce(ip,'')<>'' THEN 1 ELSE 0 END +
               CASE proto WHEN 'SMB' THEN 2 WHEN 'LDAP' THEN 1 ELSE 0 END AS score
        FROM combined
    ), ranked AS (
        SELECT *, row_number() OVER (PARTITION BY identity_key ORDER BY score DESC, pos) AS winner,
               min(pos) OVER same_identity AS first_pos,
               max(admin_cred) OVER same_identity AS group_admin
        FROM numbered WINDOW same_identity AS (PARTITION BY identity_key)
    ), visible AS (SELECT * FROM ranked WHERE winner=1)
"""

_SORT = {
    "proto": "proto", "hostname": "hostname", "domain": "coalesce(nullif(domain,''),host_domain)",
    "os": "os", "username": "username", "password": "password", "type": "credtype",
    "rel": "relation_type", "op": "operator", "url": "url", "ip": "view_ip(ip)",
    "dpapi_type": "dpapi_type", "windows_user": "windows_user",
}


def _ip_sort(value):
    parts = (value or "").split(".")
    if len(parts) == 4 and all(p.isascii() and p.isdecimal() for p in parts):
        return ".".join((p.lstrip("0") or "0").zfill(3) for p in parts)
    return value or ""


def _lower(value):
    return (value or "").lower()


@router.get("/api/all-view", dependencies=[Depends(verify_token)])
def all_view(
    workspace_id: int,
    page: int = Query(1, ge=1, le=2**31 - 1),
    limit: int = Query(100, ge=0, le=2**31 - 1),
    hide_guest: bool = True,
    search: str = "",
    uniq: bool = True,
    sort: str = "username",
    direction: str = "asc",
    show_brutforced: bool = True,
):
    source = _combined_query(hide_guest, search, sort)
    columns = (
        "_src, id, proto, ip, hostname, domain, os, username, password, credtype, "
        "brutforced, local_admin_cred, relation_type, operator, url"
    )
    if uniq:
        source += _UNIQ
        columns += ", CASE WHEN group_admin=1 THEN 1 ELSE admin_cred END AS admin_cred"
        order = "first_pos"
    else:
        source += ", visible AS (SELECT * FROM combined)"
        columns += ", admin_cred"
        order = "src, seq"
    expression = _SORT.get(sort)
    if show_brutforced and sort in ("password", "type"):
        value = "brutforced" if sort == "password" else "'plaintext'"
        expression = f"CASE WHEN coalesce(brutforced,'')<>'' THEN {value} ELSE {expression} END"
    sort_column = ""
    if expression:
        sort_column = f", view_sort({expression}) AS sort_key"
    elif sort in _HOST_STATUS_SORTS:
        sort_column = ", CASE status WHEN 1 THEN 2 WHEN 0 THEN 1 ELSE 0 END AS sort_key"
    if sort_column:
        direction_sql = "DESC" if direction == "desc" else "ASC"
        order = f"sort_key {direction_sql}, {order}"
    # LEFT JOIN supplies an accurate total even for empty/out-of-range pages.
    query = f"""WITH {source},
        page_rows AS (SELECT * {sort_column} FROM visible ORDER BY {order} LIMIT :limit OFFSET :offset)
        SELECT {columns}, n.total FROM (SELECT count(*) AS total FROM visible) n
        LEFT JOIN page_rows ON TRUE ORDER BY {order}"""
    with db_cursor() as cur:
        conn = cur.connection
        conn.create_function("view_lower", 1, _lower, deterministic=True)
        conn.create_function("view_sort", 1, lambda s: _lower(s).encode("utf-16-be"), deterministic=True)
        conn.create_function("view_ip", 1, _ip_sort, deterministic=True)
        rows = cur.execute(query, {"ws": workspace_id, "search": search, "limit": limit or -1,
                                   "offset": (page - 1) * limit}).fetchall()
    total = rows[0]["total"]
    result = [dict(row) for row in rows if row["_src"] is not None]
    for row in result:
        del row["total"]
    return {"rows": result, "total": total}
