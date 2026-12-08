"""
U6 — hidden leaks in data.py (collector/api/data.py).

- /api/search shares block: rows of hidden hosts are filtered out (h.hidden=0);
  hidden credential columns are blanked via the LEFT JOIN ON (share row stays).
- /api/search creds-without-auth block: the source host behind a hidden
  pillaged_from_ip is not disclosed (host fields + ip masked), the cred row stays.
- /api/credentials: pillaged_from_ip / pillaged_from_hostname of a visible cred
  do not disclose a hidden source host (fields NULL, cred row stays).
"""
import uuid

from collector.db import db_cursor


def _mk_ws(auth_client, prefix="hl6"):
    name = f"{prefix}-{uuid.uuid4().hex[:8]}"
    return auth_client.post("/api/workspaces", json={"name": name}).json()["id"]


def _ins_host(cur, wid, ip, hostname, hidden, os=None):
    cur.execute(
        "INSERT INTO hosts (workspace_id, ip, hostname, os, hidden) VALUES (?,?,?,?,?)",
        (wid, ip, hostname, os, hidden),
    )
    return cur.lastrowid


def _ins_cred(cur, wid, username, password, hidden=0, pfip=None):
    cur.execute(
        "INSERT INTO credentials (workspace_id, proto, domain, username, password,"
        " credtype, hidden, pillaged_from_ip) VALUES (?,?,?,?,?,?,?,?)",
        (wid, "SMB", "corp", username, password, "plaintext", hidden, pfip),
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


# ── /api/search — shares block ───────────────────────────────────────────────

def test_search_shares_hidden_host_excluded(auth_client):
    """Share rows of a hidden host must not show up in global search."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.40.0.1", "HIDHOST01", 1)
        vis = _ins_host(cur, wid, "10.40.0.2", "VISHOST02", 0)
        _ins_share(cur, wid, hid, None, "HIDSHARE")
        _ins_share(cur, wid, vis, None, "VISSHARE")
    rows = _search_rows(auth_client, wid, "SHARE")
    names = [r.get("password") for r in rows]  # share name lands in the password column
    assert "HIDSHARE" not in names, "share of hidden host leaked into /api/search"
    assert "VISSHARE" in names, "visible share must stay"
    assert all(r.get("ip") != "10.40.0.1" for r in rows), "hidden host IP leaked"
    vis_row = next(r for r in rows if r.get("password") == "VISSHARE")
    assert vis_row.get("ip") == "10.40.0.2", "visible host IP must stay"


def test_search_shares_hidden_cred_masked(auth_client):
    """Hidden credential columns are blanked (ON-clause filter), share row stays."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        vis = _ins_host(cur, wid, "10.40.0.3", "VISHOST03", 0)
        hid_cred = _ins_cred(cur, wid, "hiduser", "hidpw", hidden=1)
        _ins_share(cur, wid, vis, hid_cred, "PLAINSHARE")
    rows = _search_rows(auth_client, wid, "PLAINSHARE")
    share_rows = [r for r in rows if r.get("_type") == "share"]
    assert share_rows, "share row itself must stay (filter is in ON)"
    assert all(r.get("username") != "hiduser" for r in rows), "hidden credential login leaked"
    assert "hidpw" not in str(rows), "hidden credential password leaked"


# ── /api/search — creds without auth_relations ───────────────────────────────

def test_search_creds_no_auth_hidden_source_host_masked(auth_client):
    """Cred row stays, but its hidden source host is not disclosed."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.41.0.1", "HIDHOST01", 1, os="Windows Server 2019")
        _ins_cred(cur, wid, "samuser", "sampass", pfip="10.41.0.1")
    rows = _search_rows(auth_client, wid, "samuser")
    cred_rows = [r for r in rows if r.get("_type") == "cred"]
    assert len(cred_rows) == 1, "cred row itself must stay"
    row = cred_rows[0]
    assert row["username"] == "samuser"
    assert row.get("hostname") is None, "hidden source hostname leaked"
    assert row.get("host_domain") is None, "hidden source domain leaked"
    assert row.get("os") is None, "hidden source OS leaked"
    assert row.get("ip") is None, "hidden source IP leaked (pillaged_from_ip)"
    assert "HIDHOST01" not in str(rows), "hidden source hostname leaked as text"


def test_search_creds_no_auth_visible_source_host_intact(auth_client):
    """Visible source hosts are not masked — visible rows stay untouched."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.41.0.2", "VISHOST02", 0, os="Linux")
        _ins_cred(cur, wid, "visuser", "vispass", pfip="10.41.0.2")
    rows = _search_rows(auth_client, wid, "visuser")
    cred_rows = [r for r in rows if r.get("_type") == "cred"]
    assert len(cred_rows) == 1
    row = cred_rows[0]
    assert row["ip"] == "10.41.0.2"
    assert row["hostname"] == "VISHOST02"
    assert row["os"] == "Linux"


# ── /api/credentials — pillaged_from_* fields ────────────────────────────────

def test_get_credentials_hidden_source_host_masked(auth_client):
    """Visible cred stays; pillaged fields must not disclose the hidden host."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.42.0.1", "HIDHOST01", 1)
        _ins_cred(cur, wid, "restored", "rpw", pfip="10.42.0.1")
    r = auth_client.get(f"/api/credentials?workspace_id={wid}")
    assert r.status_code == 200
    rows = [x for x in r.json()["rows"] if x["username"] == "restored"]
    assert len(rows) == 1, "cred row must stay visible"
    assert rows[0]["pillaged_from_ip"] is None, "hidden source IP leaked"
    assert rows[0]["pillaged_from_hostname"] is None, "hidden source hostname leaked"


def test_get_credentials_visible_source_host_intact(auth_client):
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.42.0.2", "VISHOST02", 0)
        _ins_cred(cur, wid, "visuser2", "vpw2", pfip="10.42.0.2")
    rows = auth_client.get(f"/api/credentials?workspace_id={wid}").json()["rows"]
    row = next(x for x in rows if x["username"] == "visuser2")
    assert row["pillaged_from_ip"] == "10.42.0.2"
    assert row["pillaged_from_hostname"] == "VISHOST02"


def test_get_credentials_hidden_host_other_workspace_ignored(auth_client):
    """A hidden host with the same IP in ANOTHER workspace must not mask anything."""
    wid = _mk_ws(auth_client)
    ws2 = _mk_ws(auth_client, prefix="hl6b")
    with db_cursor() as cur:
        _ins_host(cur, ws2, "10.44.0.9", "OTHERWS_HID", 1)
        _ins_cred(cur, wid, "othuser", "opw", pfip="10.44.0.9")
    rows = auth_client.get(f"/api/credentials?workspace_id={wid}").json()["rows"]
    row = next(x for x in rows if x["username"] == "othuser")
    assert row["pillaged_from_ip"] == "10.44.0.9", "other workspace must not affect masking"
    assert row["pillaged_from_hostname"] is None


def test_get_credentials_unknown_pillaged_ip_stays(auth_client):
    """No host with this IP -> the original value stays."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_cred(cur, wid, "uknuser", "uknpw", pfip="10.44.0.77")
    rows = auth_client.get(f"/api/credentials?workspace_id={wid}").json()["rows"]
    row = next(x for x in rows if x["username"] == "uknuser")
    assert row["pillaged_from_ip"] == "10.44.0.77"
    assert row["pillaged_from_hostname"] is None


def test_get_credentials_null_pillaged_ok(auth_client):
    """NULL/empty pillaged_from_ip -> NULL, no errors."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_cred(cur, wid, "nopfuser", "npw", pfip=None)
    rows = auth_client.get(f"/api/credentials?workspace_id={wid}").json()["rows"]
    row = next(x for x in rows if x["username"] == "nopfuser")
    assert row["pillaged_from_ip"] is None
    assert row["pillaged_from_hostname"] is None


# ── /api/search — custom_credentials block ───────────────────────────────────

def _ins_custom(cur, wid, login, password, ip):
    cur.execute(
        "INSERT INTO custom_credentials (workspace_id, proto, ip, login, password)"
        " VALUES (?,?,?,?,?)",
        (wid, "SMB", ip, login, password),
    )


def test_search_custom_hidden_host_ip_excluded(auth_client):
    """Custom row whose ip matches a hidden host must not show up in /api/search."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.45.0.1", "HIDHOST01", 1)
        _ins_custom(cur, wid, "hlogin", "hidcpw", "10.45.0.1")
    rows = _search_rows(auth_client, wid, "hidcpw")
    assert not [r for r in rows if r.get("_type") == "custom"], \
        "custom row of hidden host leaked into /api/search"
    assert "hlogin" not in str(rows), "custom login of hidden host leaked"


def test_search_custom_visible_stays(auth_client):
    """Visible custom rows are not filtered — visible rows stay untouched."""
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.45.0.2", "VISHOST02", 0)
        _ins_custom(cur, wid, "vlogin", "viscpw", "10.45.0.2")
    rows = _search_rows(auth_client, wid, "viscpw")
    logins = [r.get("username") for r in rows if r.get("_type") == "custom"]
    assert "vlogin" in logins, "visible custom row must stay"


# ── U1: hidden leaks in data_hosts.py ────────────────────────────────────────

def _u1_ins_conf(cur, wid, host_id, check_name, secure=1, reasons="ok"):
    cur.execute(
        "INSERT INTO conf_checks_results (workspace_id, host_id, check_name, secure, reasons)"
        " VALUES (?,?,?,?,?)",
        (wid, host_id, check_name, secure, reasons),
    )


def _u1_ins_dir(cur, wid, host_ip, username, data):
    cur.execute(
        "INSERT INTO directory_listings (workspace_id, proto, host_ip, username, data)"
        " VALUES (?,?,?,?,?)",
        (wid, "SMB", host_ip, username, data),
    )


def test_u1_shares_hidden_host_excluded(auth_client):
    """Share rows of a hidden host must not show up in /api/shares (rows AND total)."""
    wid = _mk_ws(auth_client, prefix="u1")
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.50.0.1", "U1HID01", 1)
        vis = _ins_host(cur, wid, "10.50.0.2", "U1VIS02", 0)
        _ins_share(cur, wid, hid, None, "U1HIDSHARE")
        _ins_share(cur, wid, vis, None, "U1VISSHARE")
    data = auth_client.get(f"/api/shares?workspace_id={wid}").json()
    names = [r["name"] for r in data["rows"]]
    assert "U1HIDSHARE" not in names, "share of hidden host leaked into /api/shares"
    assert "U1VISSHARE" in names, "visible share must stay"
    assert data["total"] == 1, "COUNT included hidden-host share"


def test_u1_shares_hidden_cred_masked(auth_client):
    """Hidden credential columns blanked (ON filter), share row stays."""
    wid = _mk_ws(auth_client, prefix="u1")
    with db_cursor() as cur:
        vis = _ins_host(cur, wid, "10.50.0.3", "U1VIS03", 0)
        hid_cred = _ins_cred(cur, wid, "u1hiduser", "u1hidpw", hidden=1)
        _ins_share(cur, wid, vis, hid_cred, "U1MASKSHARE")
    data = auth_client.get(f"/api/shares?workspace_id={wid}").json()
    rows = [r for r in data["rows"] if r["name"] == "U1MASKSHARE"]
    assert len(rows) == 1, "share row must stay when only the credential is hidden"
    row = rows[0]
    assert row["username"] is None, "hidden credential username leaked"
    assert row["password"] is None, "hidden credential password leaked"
    assert row["domain"] is None, "hidden credential domain leaked"


def test_u1_shares_visible_full(auth_client):
    """Visible host + visible credential -> full row."""
    wid = _mk_ws(auth_client, prefix="u1")
    with db_cursor() as cur:
        vis = _ins_host(cur, wid, "10.50.0.4", "U1VIS04", 0)
        cred = _ins_cred(cur, wid, "u1visuser", "u1vispw", hidden=0)
        _ins_share(cur, wid, vis, cred, "U1FULLSHARE")
    data = auth_client.get(f"/api/shares?workspace_id={wid}").json()
    row = next(r for r in data["rows"] if r["name"] == "U1FULLSHARE")
    assert row["ip"] == "10.50.0.4"
    assert row["username"] == "u1visuser"
    assert row["password"] == "u1vispw"


def test_u1_shares_null_cred_stays(auth_client):
    """Share with credential_id IS NULL must stay."""
    wid = _mk_ws(auth_client, prefix="u1")
    with db_cursor() as cur:
        vis = _ins_host(cur, wid, "10.50.0.5", "U1VIS05", 0)
        _ins_share(cur, wid, vis, None, "U1NOCREDSHARE")
    data = auth_client.get(f"/api/shares?workspace_id={wid}").json()
    names = [r["name"] for r in data["rows"]]
    assert "U1NOCREDSHARE" in names, "share without credential must stay"


def test_u1_conf_checks_hidden_host_excluded(auth_client):
    """Conf-check rows of a hidden host must not show up (rows AND total)."""
    wid = _mk_ws(auth_client, prefix="u1")
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.51.0.1", "U1CCHID", 1)
        vis = _ins_host(cur, wid, "10.51.0.2", "U1CCVIS", 0)
        _u1_ins_conf(cur, wid, hid, "U1_CHECK")
        _u1_ins_conf(cur, wid, vis, "U1_CHECK")
    data = auth_client.get(f"/api/conf_checks?workspace_id={wid}").json()
    ips = [r["ip"] for r in data["rows"]]
    assert "10.51.0.1" not in ips, "conf check of hidden host leaked"
    assert "10.51.0.2" in ips, "visible host conf check must stay"
    assert data["total"] == 1, "COUNT included hidden-host conf check"


def test_u1_conf_checks_visible_stays(auth_client):
    """Visible host conf check stays with full fields."""
    wid = _mk_ws(auth_client, prefix="u1")
    with db_cursor() as cur:
        vis = _ins_host(cur, wid, "10.51.0.3", "U1CCVIS3", 0)
        _u1_ins_conf(cur, wid, vis, "U1_SINGING", secure=0, reasons="not set")
    data = auth_client.get(f"/api/conf_checks?workspace_id={wid}").json()
    row = next(r for r in data["rows"] if r["check_name"] == "U1_SINGING")
    assert row["ip"] == "10.51.0.3"
    assert row["secure"] == 0
    assert row["reasons"] == "not set"


def test_u1_dir_hidden_host_ip_excluded(auth_client):
    """Directory listings whose host_ip belongs to a hidden host are excluded."""
    wid = _mk_ws(auth_client, prefix="u1")
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.52.0.1", "U1DLHID", 1)
        _ins_host(cur, wid, "10.52.0.2", "U1DLVIS", 0)
        _u1_ins_dir(cur, wid, "10.52.0.1", "u1dluser", "U1HIDDIR")
        _u1_ins_dir(cur, wid, "10.52.0.2", "u1dluser", "U1VISDIR")
    data = auth_client.get(f"/api/directory_listings?workspace_id={wid}").json()
    datas = [r["data"] for r in data["rows"]]
    assert "U1HIDDIR" not in datas, "directory listing of hidden host leaked"
    assert "U1VISDIR" in datas, "visible host listing must stay"
    assert data["total"] == 1, "COUNT included hidden-host listing"


def test_u1_dir_unknown_ip_stays(auth_client):
    """host_ip with no matching host -> row stays."""
    wid = _mk_ws(auth_client, prefix="u1")
    with db_cursor() as cur:
        _u1_ins_dir(cur, wid, "10.52.77.77", "u1dluser", "U1UNKDIR")
    data = auth_client.get(f"/api/directory_listings?workspace_id={wid}").json()
    datas = [r["data"] for r in data["rows"]]
    assert "U1UNKDIR" in datas, "listing with unknown IP must stay"


def test_u1_dir_other_workspace_hidden_ignored(auth_client):
    """Hidden host with the same IP in ANOTHER workspace must not filter the row."""
    wid = _mk_ws(auth_client, prefix="u1")
    ws2 = _mk_ws(auth_client, prefix="u1b")
    with db_cursor() as cur:
        _ins_host(cur, ws2, "10.52.0.9", "U1OTHERHID", 1)
        _u1_ins_dir(cur, wid, "10.52.0.9", "u1dluser", "U1OTHERDIR")
    data = auth_client.get(f"/api/directory_listings?workspace_id={wid}").json()
    datas = [r["data"] for r in data["rows"]]
    assert "U1OTHERDIR" in datas, "other workspace hidden host must not filter rows"
