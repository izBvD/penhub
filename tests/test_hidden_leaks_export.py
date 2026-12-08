"""
U2 — hidden leaks in XLSX export (collector/api/export.py).

- view=shares (own SQL): hidden host rows excluded; hidden credential data
  not leaked (c.hidden = 0 goes into the LEFT JOIN ON, share row stays).
- view=search (own SQL): custom_credentials rows whose non-empty ip matches
  a hidden host in the SAME workspace are excluded.
- view=search (own SQL, cred branch, U6b): the source host behind a hidden
  pillaged_from_ip is not disclosed (hostname/os/pillaged_ip masked), the cred
  row itself stays.
- views all/custom/allcred take custom rows via get_custom_creds (data_manage.py),
  so the custom filter lives there (U3) — not duplicated here.
"""
import uuid
from io import BytesIO

import openpyxl
import pytest

from collector.db import db_cursor


@pytest.fixture
def ws(auth_client):
    name = f"hl-{uuid.uuid4().hex[:8]}"
    wid = auth_client.post("/api/workspaces", json={"name": name}).json()["id"]
    return wid


def _xlsx_cells(auth_client, wid, **params) -> list:
    """Fetch /api/export/xlsx and return every non-empty cell as a string."""
    qs = "&".join(f"{k}={v}" for k, v in params.items())
    r = auth_client.get(f"/api/export/xlsx?workspace_id={wid}&{qs}")
    assert r.status_code == 200
    wb = openpyxl.load_workbook(BytesIO(r.content))
    cells = []
    for sheet in wb.worksheets:
        for row in sheet.iter_rows(values_only=True):
            for v in row:
                if v is not None:
                    cells.append(str(v))
    return cells


def _flat(cells: list) -> str:
    return "\n".join(cells)


def _ins_host(cur, wid, ip, hostname, hidden):
    cur.execute(
        "INSERT INTO hosts (workspace_id, ip, hostname, hidden) VALUES (?,?,?,?)",
        (wid, ip, hostname, hidden),
    )
    return cur.lastrowid


def _ins_cred(cur, wid, username, password, hidden):
    cur.execute(
        "INSERT INTO credentials (workspace_id, proto, domain, username, password,"
        " credtype, hidden) VALUES (?,?,?,?,?,?,?)",
        (wid, "SMB", "corp", username, password, "plaintext", hidden),
    )
    return cur.lastrowid


def _ins_share(cur, wid, host_id, cred_id, name):
    cur.execute(
        "INSERT INTO shares (workspace_id, host_id, credential_id, name)"
        " VALUES (?,?,?,?)",
        (wid, host_id, cred_id, name),
    )


def _ins_custom(cur, wid, login, password, ip):
    cur.execute(
        "INSERT INTO custom_credentials (workspace_id, proto, ip, login, password)"
        " VALUES (?,?,?,?,?)",
        (wid, "SMB", ip, login, password),
    )


# ── view=shares ───────────────────────────────────────────────────────────────

def test_shares_hidden_host_excluded(auth_client, ws):
    wid = ws
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.12.0.1", "HIDDEN01", 1)
        vis = _ins_host(cur, wid, "10.12.0.2", "VISIBLE02", 0)
        _ins_share(cur, wid, hid, None, "HIDSHARE")
        _ins_share(cur, wid, vis, None, "VISSHARE")
    flat = _flat(_xlsx_cells(auth_client, wid, view="shares"))
    assert "HIDSHARE" not in flat, "share of hidden host leaked"
    assert "10.12.0.1" not in flat, "hidden host IP leaked"
    assert "VISSHARE" in flat, "visible share must stay"
    assert "10.12.0.2" in flat, "visible host IP must stay"


def test_shares_hidden_cred_not_leaked(auth_client, ws):
    """Hidden credential columns are blanked (ON-clause filter), share row stays."""
    wid = ws
    with db_cursor() as cur:
        vis = _ins_host(cur, wid, "10.13.0.2", "VISIBLE02", 0)
        hid_cred = _ins_cred(cur, wid, "hcred", "hpass", 1)
        vis_cred = _ins_cred(cur, wid, "vcred", "vpass", 0)
        _ins_share(cur, wid, vis, hid_cred, "HIDCREDSHARE")
        _ins_share(cur, wid, vis, vis_cred, "VISCREDSHARE")
    flat = _flat(_xlsx_cells(auth_client, wid, view="shares"))
    assert "hcred" not in flat, "hidden credential login leaked"
    assert "hpass" not in flat, "hidden credential password leaked"
    assert "HIDCREDSHARE" in flat, "share row itself must stay (filter is in ON)"
    assert "vcred" in flat, "visible credential must stay"
    assert "vpass" in flat, "visible credential password must stay"


def test_shares_export_empty_when_all_hidden(auth_client, ws):
    """No visible rows -> empty workbook, no crash."""
    wid = ws
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.14.0.1", "HIDDEN01", 1)
        _ins_share(cur, wid, hid, None, "HIDSHARE")
    cells = _xlsx_cells(auth_client, wid, view="shares")
    flat = _flat(cells)
    assert "HIDSHARE" not in flat
    assert "10.14.0.1" not in flat
    # header row must still be there
    assert "Share" in flat


# ── view=search (custom branch) ───────────────────────────────────────────────

def test_search_custom_hidden_host_ip_excluded(auth_client, ws):
    wid = ws
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.11.0.1", "HIDDEN01", 1)
        _ins_host(cur, wid, "10.11.0.2", "VISIBLE02", 0)
        _ins_custom(cur, wid, "hlogin", "hpw", "10.11.0.1")
        _ins_custom(cur, wid, "vlogin", "vpw", "10.11.0.2")
    flat = _flat(_xlsx_cells(auth_client, wid, view="search", q="pw"))
    assert "hlogin" not in flat, "custom row of hidden host leaked"
    assert "hpw" not in flat, "custom password of hidden host leaked"
    assert "vlogin" in flat, "visible custom row must stay"
    assert "vpw" in flat, "visible custom password must stay"


def test_search_custom_empty_ip_stays(auth_client, ws):
    """Custom rows with NULL/empty ip are never host-bound -> always visible."""
    wid = ws
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.15.0.1", "HIDDEN01", 1)
        _ins_custom(cur, wid, "noiplogin", "npw", None)
        _ins_custom(cur, wid, "emptyiplogin", "epw", "")
    flat = _flat(_xlsx_cells(auth_client, wid, view="search", q="pw"))
    assert "noiplogin" in flat, "custom row with NULL ip must stay"
    assert "emptyiplogin" in flat, "custom row with empty ip must stay"


def test_search_custom_other_workspace_hidden_ip_stays(auth_client, ws):
    """A hidden host with the same IP in ANOTHER workspace must not hide the row."""
    wid = ws
    ws2 = auth_client.post(
        "/api/workspaces", json={"name": f"hl2-{uuid.uuid4().hex[:8]}"}
    ).json()["id"]
    with db_cursor() as cur:
        _ins_host(cur, ws2, "10.16.0.9", "OTHERWS_HIDDEN", 1)
        _ins_custom(cur, wid, "othlogin", "opw", "10.16.0.9")
    flat = _flat(_xlsx_cells(auth_client, wid, view="search", q="pw"))
    assert "othlogin" in flat, "same IP hidden in other workspace must not affect this one"
    assert "opw" in flat


def test_search_export_empty_when_all_custom_hidden(auth_client, ws):
    """No visible rows -> empty workbook, no crash."""
    wid = ws
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.17.0.1", "HIDDEN01", 1)
        _ins_custom(cur, wid, "hlogin", "hpw", "10.17.0.1")
    cells = _xlsx_cells(auth_client, wid, view="search", q="pw")
    flat = _flat(cells)
    assert "hlogin" not in flat
    assert "hpw" not in flat
    # header row must still be there
    assert "Username" in flat


# ── view=search (cred branch) ────────────────────────────────────────────────

def _ins_cred_pfip(cur, wid, username, password, pfip):
    cur.execute(
        "INSERT INTO credentials (workspace_id, proto, domain, username, password,"
        " credtype, pillaged_from_ip) VALUES (?,?,?,?,?,?,?)",
        (wid, "SMB", "corp", username, password, "plaintext", pfip),
    )


def _ins_host_os(cur, wid, ip, hostname, os, hidden):
    cur.execute(
        "INSERT INTO hosts (workspace_id, ip, hostname, os, hidden) VALUES (?,?,?,?,?)",
        (wid, ip, hostname, os, hidden),
    )


def test_search_cred_hidden_source_host_masked(auth_client, ws):
    """U6b — cred row stays, but the hidden source host is not disclosed."""
    wid = ws
    with db_cursor() as cur:
        _ins_host_os(cur, wid, "10.18.0.1", "HIDHOST01", "Windows Server 2019", 1)
        _ins_cred_pfip(cur, wid, "hpfuser", "hpfpw", "10.18.0.1")
    flat = _flat(_xlsx_cells(auth_client, wid, view="search", q="hpfpw"))
    assert "hpfuser" in flat, "cred row itself must stay"
    assert "HIDHOST01" not in flat, "hidden source hostname leaked"
    assert "Windows Server 2019" not in flat, "hidden source OS leaked"
    assert "10.18.0.1" not in flat, "hidden source IP leaked (pillaged_from_ip)"


def test_search_cred_visible_source_host_intact(auth_client, ws):
    """Visible rows are not masked."""
    wid = ws
    with db_cursor() as cur:
        _ins_host_os(cur, wid, "10.18.0.2", "VISHOST02", "Linux Ubuntu", 0)
        _ins_cred_pfip(cur, wid, "vpfuser", "vpfpw", "10.18.0.2")
    flat = _flat(_xlsx_cells(auth_client, wid, view="search", q="vpfpw"))
    assert "vpfuser" in flat
    assert "VISHOST02" in flat
    assert "Linux Ubuntu" in flat
    assert "10.18.0.2" in flat


def test_search_cred_unknown_pillaged_ip_stays(auth_client, ws):
    """No host with this IP -> the original pillaged_from_ip value stays."""
    wid = ws
    with db_cursor() as cur:
        _ins_cred_pfip(cur, wid, "uknuser", "uknpw", "10.18.0.77")
    flat = _flat(_xlsx_cells(auth_client, wid, view="search", q="uknpw"))
    assert "uknuser" in flat
    assert "10.18.0.77" in flat
