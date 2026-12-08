"""U4 — ручной показ креда/DPAPI, скрытого правилом исключения, запрещён (409).

- /api/credentials/set_hidden hidden=0 для hidden_by_exclusion=1 → 409, флаги не меняются.
- hidden=1 для того же креда → 200, остаётся скрытым.
- видимый кред: hide → 200 (hidden=1, hidden_by_exclusion=0), show → 200 (ручной показ
  не под правилом разрешён).
- /api/dpapi/set_hidden: те же правила для dpapi_secrets.
"""
import uuid

from collector.db import db_cursor


def _mk_ws(auth_client, prefix="mnhg"):
    name = f"{prefix}-{uuid.uuid4().hex[:8]}"
    r = auth_client.post("/api/workspaces", json={"name": name})
    assert r.status_code == 200
    return r.json()["id"]


def _ins_cred(cur, wid, username, password="pw", domain="corp.local",
              hidden=0, hidden_by_exclusion=0):
    cur.execute(
        "INSERT INTO credentials (workspace_id, proto, domain, username, password,"
        " credtype, hidden, hidden_by_exclusion) VALUES (?,?,?,?,?, 'plaintext', ?, ?)",
        (wid, "SMB", domain, username, password, hidden, hidden_by_exclusion),
    )
    return cur.lastrowid


def _ins_dpapi(cur, wid, username, password="pw", hidden=0, hidden_by_exclusion=0):
    cur.execute(
        "INSERT INTO dpapi_secrets (workspace_id, host_ip, dpapi_type, windows_user,"
        " username, password, hidden, hidden_by_exclusion)"
        " VALUES (?, '10.0.0.5', 'chrome', 'winuser', ?, ?, ?, ?)",
        (wid, username, password, hidden, hidden_by_exclusion),
    )
    return cur.lastrowid


def _cred_flags(cur, wid, username):
    row = cur.execute(
        "SELECT hidden, hidden_by_exclusion FROM credentials"
        " WHERE workspace_id=? AND username=?", (wid, username)).fetchone()
    return row["hidden"], row["hidden_by_exclusion"]


def _dpapi_flags(cur, wid, dpapi_id):
    row = cur.execute(
        "SELECT hidden, hidden_by_exclusion FROM dpapi_secrets"
        " WHERE workspace_id=? AND id=?", (wid, dpapi_id)).fetchone()
    return row["hidden"], row["hidden_by_exclusion"]


def _set_cred_hidden(auth_client, wid, username, hidden):
    return auth_client.post("/api/credentials/set_hidden", json={
        "workspace_id": wid, "domain": "corp.local", "username": username,
        "password": "pw", "hidden": hidden,
    })


def _set_dpapi_hidden(auth_client, wid, dpapi_id, hidden):
    return auth_client.post("/api/dpapi/set_hidden", json={
        "workspace_id": wid, "dpapi_id": dpapi_id, "hidden": hidden,
    })


# --- credentials -------------------------------------------------------------

def test_show_exclusion_hidden_cred_409_and_flags_unchanged(auth_client):
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_cred(cur, wid, "excl_user", hidden=1, hidden_by_exclusion=1)
    r = _set_cred_hidden(auth_client, wid, "excl_user", 0)
    assert r.status_code == 409, "ручной показ креда, скрытого правилом, должен давать 409"
    assert "EXCLUSIONS" in r.json()["detail"]
    with db_cursor() as cur:
        assert _cred_flags(cur, wid, "excl_user") == (1, 1), \
            "флаги изменились после 409"


def test_hide_exclusion_hidden_cred_200_stays_hidden(auth_client):
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_cred(cur, wid, "excl_user", hidden=1, hidden_by_exclusion=1)
    r = _set_cred_hidden(auth_client, wid, "excl_user", 1)
    assert r.status_code == 200
    with db_cursor() as cur:
        assert _cred_flags(cur, wid, "excl_user") == (1, 1), \
            "скрытый правилом кред должен остаться скрытым"


def test_visible_cred_hide_show_roundtrip(auth_client):
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        _ins_cred(cur, wid, "plain_user", hidden=0, hidden_by_exclusion=0)
    r = _set_cred_hidden(auth_client, wid, "plain_user", 1)
    assert r.status_code == 200
    with db_cursor() as cur:
        assert _cred_flags(cur, wid, "plain_user") == (1, 0)
    r = _set_cred_hidden(auth_client, wid, "plain_user", 0)
    assert r.status_code == 200, "ручной показ без правила исключения разрешён"
    with db_cursor() as cur:
        assert _cred_flags(cur, wid, "plain_user") == (0, 0)


# --- dpapi -------------------------------------------------------------------

def test_show_exclusion_hidden_dpapi_409_and_flags_unchanged(auth_client):
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        dp_id = _ins_dpapi(cur, wid, "dpapi_user", hidden=1, hidden_by_exclusion=1)
    r = _set_dpapi_hidden(auth_client, wid, dp_id, 0)
    assert r.status_code == 409, "ручной показ DPAPI, скрытого правилом, должен давать 409"
    assert "EXCLUSIONS" in r.json()["detail"]
    with db_cursor() as cur:
        assert _dpapi_flags(cur, wid, dp_id) == (1, 1), \
            "флаги DPAPI изменились после 409"


def test_visible_dpapi_hide_show_roundtrip(auth_client):
    wid = _mk_ws(auth_client)
    with db_cursor() as cur:
        dp_id = _ins_dpapi(cur, wid, "dpapi_plain", hidden=0, hidden_by_exclusion=0)
    r = _set_dpapi_hidden(auth_client, wid, dp_id, 1)
    assert r.status_code == 200
    with db_cursor() as cur:
        assert _dpapi_flags(cur, wid, dp_id) == (1, 0)
    r = _set_dpapi_hidden(auth_client, wid, dp_id, 0)
    assert r.status_code == 200
    with db_cursor() as cur:
        assert _dpapi_flags(cur, wid, dp_id) == (0, 0)
