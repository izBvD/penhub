"""
F2/F3/F4 — hidden leaks in data.py (collector/api/data.py).

- F2 /api/dpapi + /api/search dpapi block: dpapi_secrets whose host_ip belongs
  to a hidden host are excluded (rows AND total).
- F3 /api/search creds-without-auth block: a search by the IP of a hidden source
  host must not match the credential (predicate uses the masked pillaged ip).
- F4 /api/search shares block: shares without a host (host_id IS NULL) stay
  visible; shares of hidden hosts stay excluded.
"""
import uuid

from collector.db import db_cursor


def _mk_ws(auth_client, prefix="f234"):
    name = f"{prefix}-{uuid.uuid4().hex[:8]}"
    return auth_client.post("/api/workspaces", json={"name": name}).json()["id"]


def _ins_host(cur, wid, ip, hostname, hidden, os=None):
    cur.execute(
        "INSERT INTO hosts (workspace_id, ip, hostname, os, hidden) VALUES (?,?,?,?,?)",
        (wid, ip, hostname, os, hidden),
    )
    return cur.lastrowid


def _ins_cred(cur, wid, username, password, pfip=None):
    cur.execute(
        "INSERT INTO credentials (workspace_id, proto, domain, username, password,"
        " credtype, hidden, pillaged_from_ip) VALUES (?,?,?,?,?,?,?,?)",
        (wid, "SMB", "corp", username, password, "plaintext", 0, pfip),
    )
    return cur.lastrowid


def _ins_dpapi(cur, wid, host_ip, username, password):
    cur.execute(
        "INSERT INTO dpapi_secrets (workspace_id, host_ip, dpapi_type, windows_user,"
        " username, password) VALUES (?,?,?,?,?,?)",
        (wid, host_ip, "password", "winuser", username, password),
    )
    return cur.lastrowid


def _ins_share(cur, wid, host_id, cred_id, name):
    cur.execute(
        "INSERT INTO shares (workspace_id, host_id, credential_id, name) VALUES (?,?,?,?)",
        (wid, host_id, cred_id, name),
    )


def _search_rows(auth_client, wid, q):
    r = auth_client.get(f"/api/search?workspace_id={wid}&q={q}")
    assert r.status_code == 200
    return r.json()["rows"]


# ── F2: dpapi_secrets of a hidden host ───────────────────────────────────────

def test_get_dpapi_hidden_host_secret_excluded(auth_client):
    """Secret with host_ip of a hidden host must not show up in /api/dpapi."""
    wid = _mk_ws(auth_client, prefix="f2")
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.60.0.1", "F2HID01", 1)
        _ins_dpapi(cur, wid, "10.60.0.1", "f2hiduser", "f2hidpw")
        _ins_host(cur, wid, "10.60.0.2", "F2VIS02", 0)
        _ins_dpapi(cur, wid, "10.60.0.2", "f2visuser", "f2vispw")
    data = auth_client.get(f"/api/dpapi?workspace_id={wid}").json()
    names = [r["username"] for r in data["rows"]]
    assert "f2hiduser" not in names, "dpapi secret of hidden host leaked into /api/dpapi"
    assert all(r.get("host_ip") != "10.60.0.1" for r in data["rows"]), "hidden host IP leaked"
    assert "f2visuser" in names, "visible-host secret must stay"
    assert data["total"] == 1, "COUNT included hidden-host secret"


def test_get_dpapi_hidden_host_other_workspace_ignored(auth_client):
    """Hidden host with the same IP in ANOTHER workspace must not exclude anything."""
    wid = _mk_ws(auth_client, prefix="f2b")
    ws2 = _mk_ws(auth_client, prefix="f2b2")
    with db_cursor() as cur:
        _ins_host(cur, ws2, "10.60.0.9", "F2OTHERHID", 1)
        _ins_dpapi(cur, wid, "10.60.0.9", "f2othuser", "f2othpw")
    data = auth_client.get(f"/api/dpapi?workspace_id={wid}").json()
    names = [r["username"] for r in data["rows"]]
    assert "f2othuser" in names, "other-workspace hidden host must not filter secrets"


def test_search_dpapi_hidden_host_secret_excluded(auth_client):
    """/api/search dpapi block: secret of a hidden host must not show up."""
    wid = _mk_ws(auth_client, prefix="f2s")
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.60.0.3", "F2HID03", 1)
        _ins_dpapi(cur, wid, "10.60.0.3", "DPTHIDUSR", "DPTHIDPW")
        _ins_host(cur, wid, "10.60.0.4", "F2VIS04", 0)
        _ins_dpapi(cur, wid, "10.60.0.4", "DP2VISUSR", "DP2VISPW")
    rows = _search_rows(auth_client, wid, "DPTHIDUSR")
    assert not [r for r in rows if r.get("_type") == "dpapi"], \
        "dpapi secret of hidden host leaked into /api/search"
    assert "DPTHIDPW" not in str(rows), "dpapi secret of hidden host leaked as text"
    vis_rows = [r for r in _search_rows(auth_client, wid, "DP2VISUSR")
                if r.get("_type") == "dpapi"]
    assert len(vis_rows) == 1, "visible-host dpapi secret must stay"
    assert vis_rows[0].get("ip") == "10.60.0.4"


# ── F3: search by pillaged_from_ip of a hidden source host ───────────────────

def test_search_hidden_source_ip_returns_empty(auth_client):
    """q=<hidden host IP> must not surface the credential pillaged from it."""
    wid = _mk_ws(auth_client, prefix="f3")
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.61.0.1", "F3HID01", 1)
        _ins_cred(cur, wid, "f3hiduser", "f3hidpw", pfip="10.61.0.1")
    rows = _search_rows(auth_client, wid, "10.61.0.1")
    assert rows == [], f"search by hidden host IP leaked: {[r.get('_type') for r in rows]}"


def test_search_visible_source_ip_returns_cred(auth_client):
    """q=<visible host IP> still finds the credential pillaged from it."""
    wid = _mk_ws(auth_client, prefix="f3v")
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.61.0.2", "F3VIS02", 0)
        _ins_cred(cur, wid, "f3visuser", "f3vispw", pfip="10.61.0.2")
    rows = _search_rows(auth_client, wid, "10.61.0.2")
    cred_rows = [r for r in rows if r.get("_type") == "cred"]
    assert len(cred_rows) == 1, "visible-source cred must be found by its IP"
    assert cred_rows[0]["username"] == "f3visuser"
    assert cred_rows[0]["ip"] == "10.61.0.2"


# ── F4: shares without a host ────────────────────────────────────────────────

def test_search_share_null_host_visible(auth_client):
    """Share with host_id IS NULL must stay visible in /api/search."""
    wid = _mk_ws(auth_client, prefix="f4")
    with db_cursor() as cur:
        _ins_share(cur, wid, None, None, "F4NOSHOST")
    rows = _search_rows(auth_client, wid, "F4NOSHOST")
    share_rows = [r for r in rows if r.get("_type") == "share"]
    assert len(share_rows) == 1, "share without host_id dropped from /api/search"
    assert share_rows[0].get("password") == "F4NOSHOST"  # share name in password column


def test_search_share_hidden_host_not_visible(auth_client):
    """Share of a hidden host must stay excluded after the NULL-host fix."""
    wid = _mk_ws(auth_client, prefix="f4h")
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.62.0.1", "F4HID01", 1)
        vis = _ins_host(cur, wid, "10.62.0.2", "F4VIS02", 0)
        _ins_share(cur, wid, hid, None, "F4HIDSHARE")
        _ins_share(cur, wid, vis, None, "F4VISSHARE")
    names = [r.get("password") for r in _search_rows(auth_client, wid, "SHARE")
             if r.get("_type") == "share"]
    assert "F4HIDSHARE" not in names, "share of hidden host leaked into /api/search"
    assert "F4VISSHARE" in names, "visible share must stay"
