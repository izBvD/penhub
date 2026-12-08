"""
U5 — hidden-host leaks in GET /api/vulns (spine over hosts/findings/overrides).

A vuln_finding or vuln_override whose ip belongs to a hidden=1 host in the same
workspace must not surface in /api/vulns: not in the spine, not in rows, not in
total. Findings for IPs with no hosts row stay visible (hidden status unknowable).
"""

import uuid

import pytest

from collector.db import db_cursor


def _host(ip, **vulns):
    h = {"ip": ip, "hostname": "H", "domain": "corp.local", "os": "Win",
         "dc": 0, "smbv1": None, "signing": None, "spooler": None,
         "zerologon": None, "petitpotam": None, "nla": None,
         "signing_required": None, "channel_binding": None,
         "port": 445, "banner": None, "instances": None}
    h.update(vulns)
    return h


def _finding(ip, vuln_name, is_vulnerable, details="", hostname="H", domain="corp.local"):
    return {
        "ip": ip, "hostname": hostname, "domain": domain,
        "protocol": "smb", "port": 445,
        "vuln_name": vuln_name, "is_vulnerable": is_vulnerable, "details": details,
    }


@pytest.fixture
def ws(auth_client):
    name = f"hlv-{uuid.uuid4().hex[:8]}"
    wid = auth_client.post("/api/workspaces", json={"name": name}).json()["id"]
    return name, wid


def _sync(auth_client, ws_name, hosts=None, findings=None):
    r = auth_client.post("/api/sync", json={
        "workspace": ws_name, "operator": "tester",
        "data": {"hosts": hosts or [], "vuln_findings": findings or []},
    })
    assert r.status_code == 200


def _set_override(auth_client, wid, ip, vuln_name, is_vulnerable):
    r = auth_client.post("/api/vulns/set_override", json={
        "workspace_id": wid, "ip": ip,
        "vuln_name": vuln_name, "is_vulnerable": is_vulnerable,
    })
    assert r.status_code == 200


def _set_hidden(auth_client, wid, ip, hidden):
    with db_cursor() as cur:
        row = cur.execute(
            "SELECT id FROM hosts WHERE workspace_id=? AND ip=?", (wid, ip)
        ).fetchone()
    assert row is not None, f"host {ip} not found"
    r = auth_client.post("/api/hosts/set_hidden", json={
        "workspace_id": wid, "host_id": row["id"], "hidden": hidden,
    })
    assert r.status_code == 200


def _rows(auth_client, wid, **params):
    q = "".join(f"&{k}={v}" for k, v in params.items())
    r = auth_client.get(f"/api/vulns?workspace_id={wid}{q}")
    assert r.status_code == 200
    return r.json()["rows"], r.json()["total"]


def _row(rows, ip):
    return next((r for r in rows if r["ip"] == ip), None)


def test_hidden_host_finding_and_override_not_in_output(auth_client, ws):
    """Hidden host with a vulnerable finding AND a forced override: gone from spine/rows/total."""
    name, wid = ws
    _sync(auth_client, name,
          hosts=[_host("10.30.0.1"), _host("10.30.0.2")],
          findings=[_finding("10.30.0.1", "ms17_010", 1),
                    _finding("10.30.0.2", "ms17_010", 1)])
    _set_override(auth_client, wid, "10.30.0.1", "webdav", 1)  # forced YES on hidden host
    _set_hidden(auth_client, wid, "10.30.0.1", 1)

    # visible host gets an explicit hidden=0 (hide → unhide) and must stay visible
    _set_hidden(auth_client, wid, "10.30.0.2", 1)
    _set_hidden(auth_client, wid, "10.30.0.2", 0)

    rows, total = _rows(auth_client, wid)  # default ALL filter
    assert _row(rows, "10.30.0.1") is None, \
        "hidden host's finding/override must not surface in /api/vulns"
    assert total == 1, f"hidden host must not count towards total, got total={total}"
    r = _row(rows, "10.30.0.2")
    assert r is not None and r["ms17_010"] == 1, "visible host must stay visible"

    rows_all, total_all = _rows(auth_client, wid, show_all=1)  # manage mode = full spine
    assert _row(rows_all, "10.30.0.1") is None, \
        "spine (union of hosts/findings/overrides IPs) must not contain the hidden host IP"
    assert total_all == 1


def test_hidden_host_override_only_not_in_output(auth_client, ws):
    """A hidden host made 'vulnerable' only by an override must not surface or count."""
    name, wid = ws
    _sync(auth_client, name, hosts=[_host("10.30.0.3")])
    _set_override(auth_client, wid, "10.30.0.3", "ms17_010", 1)
    _set_hidden(auth_client, wid, "10.30.0.3", 1)

    rows, total = _rows(auth_client, wid)
    assert _row(rows, "10.30.0.3") is None, "override of a hidden host must not surface"
    assert total == 0, f"override of a hidden host must not affect counters, got total={total}"

    rows_all, _ = _rows(auth_client, wid, show_all=1)
    assert _row(rows_all, "10.30.0.3") is None, "hidden host's override IP must not enter the spine"


def test_finding_without_host_row_stays_visible(auth_client, ws):
    """Finding for an IP with no hosts row: hidden status is unknowable → stays visible."""
    name, wid = ws
    _sync(auth_client, name,
          hosts=[_host("10.30.0.10")],
          findings=[_finding("10.30.0.10", "ms17_010", 1),
                    _finding("10.30.0.9", "ms17_010", 1, hostname="orphan")])
    rows, _ = _rows(auth_client, wid)
    r = _row(rows, "10.30.0.9")
    assert r is not None, "finding for IP without a hosts row must stay visible"
    assert r["ms17_010"] == 1
    assert _row(rows, "10.30.0.10") is not None, "visible host with finding must stay visible"
