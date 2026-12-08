"""
F2/F4 — hidden leaks in XLSX export, part 2 (collector/api/export.py).

- view=search dpapi branch: a dpapi secret whose host_ip matches a hidden host
  in the SAME workspace must not be exported (mirrors the F2 guard in get_dpapi,
  data.py). The visible-host secret stays.
- /api/export/allcred DPAPI section: same rule.
- view=shares: a share with host_id=NULL must stay (LEFT JOIN -> h.id IS NULL);
  a share of a hidden host must not (regression guard for the loosened filter).
- F3 view=search cred branch: a search by the IP of a hidden source host must not
  match the credential (predicate uses the masked pillaged ip — mirrors data.py).
"""
import uuid
from io import BytesIO

import openpyxl
import pytest

from collector.db import db_cursor


@pytest.fixture
def ws(auth_client):
    name = f"hl2-{uuid.uuid4().hex[:8]}"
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


def _ins_dpapi(cur, wid, host_ip, username, password, url=None):
    cur.execute(
        "INSERT INTO dpapi_secrets (workspace_id, host_ip, dpapi_type,"
        " windows_user, username, password, url) VALUES (?,?,?,?,?,?,?)",
        (wid, host_ip, "browser", "winuser", username, password, url),
    )


def _ins_cred(cur, wid, username, password, pfip=None):
    cur.execute(
        "INSERT INTO credentials (workspace_id, proto, domain, username, password,"
        " credtype, hidden, pillaged_from_ip) VALUES (?,?,?,?,?,?,?,?)",
        (wid, "SMB", "corp", username, password, "plaintext", 0, pfip),
    )
    return cur.lastrowid


def _ins_share(cur, wid, host_id, name):
    cur.execute(
        "INSERT INTO shares (workspace_id, host_id, name) VALUES (?,?,?)",
        (wid, host_id, name),
    )


# ── F2: dpapi of a hidden host must not leak ─────────────────────────────────

def test_search_dpapi_hidden_host_excluded(auth_client, ws):
    wid = ws
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.20.0.1", "HIDHOST01", 1)
        _ins_host(cur, wid, "10.20.0.2", "VISHOST02", 0)
        _ins_dpapi(cur, wid, "10.20.0.1", "hdpuser", "hdppass")
        _ins_dpapi(cur, wid, "10.20.0.2", "vdpuser", "vdppass")
    flat = _flat(_xlsx_cells(auth_client, wid, view="search", q="dppass"))
    assert "hdpuser" not in flat, "dpapi login of hidden host leaked"
    assert "hdppass" not in flat, "dpapi password of hidden host leaked"
    assert "10.20.0.1" not in flat, "hidden host IP leaked via dpapi"
    assert "vdpuser" in flat, "visible-host dpapi login must stay"
    assert "vdppass" in flat, "visible-host dpapi password must stay"
    assert "10.20.0.2" in flat, "visible host IP must stay"


def test_allcred_dpapi_hidden_host_excluded(auth_client, ws):
    wid = ws
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.21.0.1", "HIDHOST01", 1)
        _ins_host(cur, wid, "10.21.0.2", "VISHOST02", 0)
        _ins_dpapi(cur, wid, "10.21.0.1", "hacuser", "hacpass")
        _ins_dpapi(cur, wid, "10.21.0.2", "vacuser", "vacpass")
    r = auth_client.get(f"/api/export/allcred?workspace_id={wid}")
    assert r.status_code == 200
    wb = openpyxl.load_workbook(BytesIO(r.content))
    flat = "\n".join(
        str(v)
        for sheet in wb.worksheets
        for row in sheet.iter_rows(values_only=True)
        for v in row
        if v is not None
    )
    assert "hacuser" not in flat, "allcred dpapi login of hidden host leaked"
    assert "hacpass" not in flat, "allcred dpapi password of hidden host leaked"
    assert "10.21.0.1" not in flat, "allcred hidden host IP leaked via dpapi"
    assert "vacuser" in flat, "allcred visible-host dpapi login must stay"
    assert "vacpass" in flat, "allcred visible-host dpapi password must stay"


# ── F4: shares with/without host ─────────────────────────────────────────────

def test_shares_no_host_row_stays(auth_client, ws):
    """F4 — share with host_id=NULL: LEFT JOIN gives h.id NULL -> row must stay."""
    wid = ws
    with db_cursor() as cur:
        _ins_share(cur, wid, None, "ORPHANSHARE")
    flat = _flat(_xlsx_cells(auth_client, wid, view="shares"))
    assert "ORPHANSHARE" in flat, "share without host was dropped"


def test_shares_hidden_host_stays_excluded(auth_client, ws):
    """Regression guard: loosening the filter must not re-include hidden hosts."""
    wid = ws
    with db_cursor() as cur:
        hid = _ins_host(cur, wid, "10.22.0.1", "HIDHOST01", 1)
        vis = _ins_host(cur, wid, "10.22.0.2", "VISHOST02", 0)
        _ins_share(cur, wid, hid, "HIDSHARE")
        _ins_share(cur, wid, vis, "VISSHARE")
    flat = _flat(_xlsx_cells(auth_client, wid, view="shares"))
    assert "HIDSHARE" not in flat, "share of hidden host leaked"
    assert "10.22.0.1" not in flat, "hidden host IP leaked"
    assert "VISSHARE" in flat, "visible share must stay"
    assert "10.22.0.2" in flat, "visible host IP must stay"


# ── F3: view=search — cred pillaged from a hidden source host ─────────────────

def test_search_xlsx_hidden_source_ip_finds_no_cred(auth_client, ws):
    """q=<hidden host IP> must not surface the credential pillaged from it."""
    wid = ws
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.23.0.1", "HIDHOST01", 1)
        _ins_cred(cur, wid, "hidcreduser", "hidcredpw", pfip="10.23.0.1")
    flat = _flat(_xlsx_cells(auth_client, wid, view="search", q="10.23.0.1"))
    assert "hidcreduser" not in flat, "cred found by hidden source IP (username leaked)"
    assert "hidcredpw" not in flat, "cred found by hidden source IP (password leaked)"


def test_search_xlsx_visible_source_ip_finds_cred(auth_client, ws):
    """q=<visible host IP> still finds the credential pillaged from it."""
    wid = ws
    with db_cursor() as cur:
        _ins_host(cur, wid, "10.23.0.2", "VISHOST02", 0)
        _ins_cred(cur, wid, "viscreduser", "viscredpw", pfip="10.23.0.2")
    flat = _flat(_xlsx_cells(auth_client, wid, view="search", q="10.23.0.2"))
    assert "viscreduser" in flat, "visible-source cred must be found by its IP"
    assert "viscredpw" in flat, "visible-source cred password must stay"


def test_search_xlsx_cred_without_pillaged_ip_unaffected(auth_client, ws):
    """Masking the predicate must not break creds with NULL pillaged_from_ip."""
    wid = ws
    with db_cursor() as cur:
        _ins_cred(cur, wid, "nopfipuser", "nopfippw", pfip=None)
    flat = _flat(_xlsx_cells(auth_client, wid, view="search", q="nopfipuser"))
    assert "nopfipuser" in flat, "cred without pillaged_from_ip lost from search"
    assert "nopfippw" in flat, "cred without pillaged_from_ip lost from search"
