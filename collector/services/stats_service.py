"""
Workspace credential counter shared by /api/stats (topbar) and /api/workspaces (projects page).
"""

from collector.core.constants import _GUEST_NAMES_SQL
from collector.core.visibility import hidden_custom_filter, hidden_dpapi_filter
from collector.services.count_cache import CountCache
from collector.services.data_service import apply_brutforced, smart_dedup_creds


_cache = CountCache()


# Canonical hidden-host filters (shared contract with data_manage.py /
# toolbox_exports.py): a custom row is hidden when its non-empty ip matches a
# hidden host of the same workspace; a dpapi row — when its host_ip does.
_HIDDEN_CUSTOM_FILTER = hidden_custom_filter("custom_credentials")
_HIDDEN_DPAPI_FILTER = hidden_dpapi_filter("dpapi_secrets")


def count_workspace_creds(cur, workspace_id: int) -> int:
    return _cache.get(cur, workspace_id, lambda: _count_workspace_creds(cur, workspace_id))


def _count_workspace_creds(cur, workspace_id: int) -> int:
    """Unique creds: smart-deduped credentials + DISTINCT DPAPI secrets + custom_credentials.

    GUARD: single source of the CREDS counter — topbar stats and the projects
    page must always agree (see BACKLOG 2026-06-05 stats/allcred mismatch).
    """
    cred_rows = [dict(r) for r in cur.execute(
        "SELECT DISTINCT proto, domain, username, password, credtype, brutforced"
        " FROM credentials"
        " WHERE workspace_id=? AND username != '' AND username IS NOT NULL"
        " AND hidden = 0"
        " AND casefold(username) NOT IN"
        f" {_GUEST_NAMES_SQL}",
        (workspace_id,)
    ).fetchall()]
    creds = len(smart_dedup_creds(apply_brutforced(cred_rows)))
    creds += cur.execute(
        "SELECT COUNT(*) FROM ("
        "  SELECT DISTINCT dpapi_type, host_ip, url, username, password"
        "  FROM dpapi_secrets"
        "  WHERE workspace_id=? AND username IS NOT NULL AND username != '' AND hidden=0"
        f"  AND {_HIDDEN_DPAPI_FILTER}"
        ")",
        (workspace_id,)
    ).fetchone()[0]
    creds += cur.execute(
        f"SELECT COUNT(*) FROM custom_credentials WHERE workspace_id=?"
        f" AND {_HIDDEN_CUSTOM_FILTER}",
        (workspace_id,)
    ).fetchone()[0]
    return creds
