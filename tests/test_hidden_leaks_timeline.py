"""TIMELINE must not leak hidden hosts / hidden admin creds (hidden-leaks, U8).

Covers:
- first_pwned via notifications: skip events whose ref_host_id is a hidden host.
- first_pwned fallback (_host_title): do not reveal a hidden host's name/IP/domain,
  and never carry the credential secret of a hidden host (username:password).
- first_pwned fallback picks only visible hosts (h.hidden=0), even when a hidden
  host's admin relation is earlier; hidden-only -> first_pwned stays pending.
- _first_admin_cred: skip hidden credentials and relations on
  hidden hosts (no `user:secret` in the pwned detail).
- _pwned_detail defence in depth: host_title=None -> no detail, no secret.
- first_da via notification: _secret_for skips hidden creds
  (old notification kept, secret suppressed).
- first_da fallback (admin_cred=1): skip hidden credentials.
- guards: visible host / visible admin_cred still resolve; ref_host_id NULL or
  pointing at a deleted host is kept (not over-filtered).
"""

import collector.db as db


def _mk_ws(cur, name):
    cur.execute("INSERT INTO workspaces(name) VALUES(?)", (name,))
    return cur.execute("SELECT id FROM workspaces WHERE name=?", (name,)).fetchone()["id"]


def _mk_host(cur, wid, ip, hostname, domain, hidden=0):
    cur.execute(
        "INSERT INTO hosts(workspace_id,ip,hostname,domain,hidden) VALUES(?,?,?,?,?)",
        (wid, ip, hostname, domain, hidden))
    return cur.execute(
        "SELECT id FROM hosts WHERE workspace_id=? AND ip=?", (wid, ip)).fetchone()["id"]


def _mk_cred(cur, wid, domain, username, password, credtype,
             admin_cred=0, hidden=0, hidden_by_strike=0,
             updated_at="2026-07-04T10:00:00Z"):
    """hidden_by_strike остаётся в INSERT только как легаси-колонка (всегда 0):
    видимость определяется единственным маркером hidden."""
    cur.execute(
        "INSERT INTO credentials(workspace_id,proto,domain,username,password,credtype,"
        " admin_cred,hidden,hidden_by_strike,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (wid, "SMB", domain, username, password, credtype,
         admin_cred, hidden, hidden_by_strike, updated_at))
    return cur.execute(
        "SELECT id FROM credentials WHERE workspace_id=? AND username=?",
        (wid, username)).fetchone()["id"]


def _build(wid):
    from collector.services.timeline_service import build_timeline
    with db.db_cursor() as cur:
        return build_timeline(cur, wid)


# --- first_pwned: notifications path -----------------------------------------

def test_first_pwned_skips_hidden_ref_host_notification(auth_client):
    with db.db_cursor() as cur:
        wid = _mk_ws(cur, "tl-leak-pwn-notif")
        hid_hidden = _mk_host(cur, wid, "10.0.0.9", "SECRETHOST", "secret.local", hidden=1)
        hid_visible = _mk_host(cur, wid, "10.0.0.5", "VISIBLEHOST", "corp.local", hidden=0)
        # hidden-host event fires earlier
        cur.execute(
            "INSERT INTO notifications(workspace_id,type,ref_host_id,title,created_at)"
            " VALUES(?,?,?,?,?)",
            (wid, "pwn3d", hid_hidden, "SECRETHOST (secret.local)", "2026-07-03T10:00:00Z"))
        # visible-host event fires later
        cur.execute(
            "INSERT INTO notifications(workspace_id,type,ref_host_id,title,created_at)"
            " VALUES(?,?,?,?,?)",
            (wid, "pwn3d", hid_visible, "VISIBLEHOST (corp.local)", "2026-07-03T15:20:00Z"))
    tl = _build(wid)
    blob = " ".join(n.get("detail", "") for n in tl["nodes"])
    assert "SECRETHOST" not in blob
    assert "secret.local" not in blob
    assert "10.0.0.9" not in blob
    pwn = [n for n in tl["nodes"] if n["kind"] == "first_pwned"]
    assert pwn, "first_pwned should resolve from the visible-host event"
    assert "VISIBLEHOST" in pwn[0]["detail"]


def test_first_pwned_fallback_hides_hidden_host(auth_client):
    with db.db_cursor() as cur:
        wid = _mk_ws(cur, "tl-leak-pwn-fallback")
        hid_hidden = _mk_host(cur, wid, "10.0.0.9", "SECRETHOST", "secret.local", hidden=1)
        hid_visible = _mk_host(cur, wid, "10.0.0.5", "VISIBLEHOST", "corp.local", hidden=0)
        cid_hidden = _mk_cred(cur, wid, "CORP", "jdoe", "nthash", "hash", hidden=0)
        cid_visible = _mk_cred(cur, wid, "CORP", "janedoe", "JanePass", "plaintext", hidden=0)
        # hidden-host admin relation fires EARLIER and must not win the fallback
        cur.execute(
            "INSERT INTO auth_relations(workspace_id,proto,credential_id,host_id,relation_type,updated_at)"
            " VALUES(?,?,?,?,?,?)",
            (wid, "SMB", cid_hidden, hid_hidden, "admin", "2026-07-03T10:00:00Z"))
        # visible-host admin relation fires later
        cur.execute(
            "INSERT INTO auth_relations(workspace_id,proto,credential_id,host_id,relation_type,updated_at)"
            " VALUES(?,?,?,?,?,?)",
            (wid, "SMB", cid_visible, hid_visible, "admin", "2026-07-03T15:20:00Z"))
        # NO pwn3d notification -> forces the auth_relations fallback (_host_title).
    tl = _build(wid)
    pwn = [n for n in tl["nodes"] if n["kind"] == "first_pwned"]
    assert pwn, "first_pwned should resolve from the visible-host admin relation"
    d = pwn[0]["detail"]
    assert "VISIBLEHOST" in d                    # visible host still works
    assert "CORP\\janedoe:JanePass" in d         # visible cred still shown
    assert "SECRETHOST" not in d
    assert "secret.local" not in d
    assert "10.0.0.9" not in d
    assert "jdoe:nthash" not in d                # username:password of hidden-host cred
    assert "nthash" not in d                     # password of hidden-host cred


def test_first_pwned_fallback_hidden_only_not_selected(auth_client):
    with db.db_cursor() as cur:
        wid = _mk_ws(cur, "tl-leak-pwn-hidden-only")
        hid_hidden = _mk_host(cur, wid, "10.0.0.9", "SECRETHOST", "secret.local", hidden=1)
        cid = _mk_cred(cur, wid, "CORP", "jdoe", "nthash", "hash", hidden=0)
        cur.execute(
            "INSERT INTO auth_relations(workspace_id,proto,credential_id,host_id,relation_type,updated_at)"
            " VALUES(?,?,?,?,?,?)",
            (wid, "SMB", cid, hid_hidden, "admin", "2026-07-03T15:20:00Z"))
        # NO pwn3d notification -> forces the auth_relations fallback (_host_title).
    tl = _build(wid)
    pwn = [n for n in tl["nodes"] if n["kind"] == "first_pwned"]
    assert not pwn, "hidden host must not be selected by the first_pwned fallback"
    assert "First PWNED" in tl["pending"]
    blob = " ".join(n.get("detail", "") for n in tl["nodes"])
    assert "SECRETHOST" not in blob
    assert "secret.local" not in blob
    assert "10.0.0.9" not in blob
    # defence in depth: a hidden host's pwned detail carries no credential secret
    from collector.services import timeline_service as ts
    with db.db_cursor() as cur:
        d = ts._pwned_detail(cur, wid, ts._host_title(cur, hid_hidden), hid_hidden)
    assert not d, "hidden host must yield no pwned detail (no cred, no secret)"
    assert "jdoe:nthash" not in (d or "")        # username:password
    assert "nthash" not in (d or "")             # password


# --- _first_admin_cred: hidden creds must not leak into the pwned detail -------

def test_first_pwned_hidden_admin_cred_secret_not_leaked(auth_client):
    with db.db_cursor() as cur:
        wid = _mk_ws(cur, "tl-leak-pwn-hidcred")
        hid_visible = _mk_host(cur, wid, "10.0.0.5", "VISIBLEHOST", "corp.local", hidden=0)
        cid = _mk_cred(cur, wid, "CORP", "jdoe", "HidPass", "plaintext", hidden=1)
        cur.execute(
            "INSERT INTO auth_relations(workspace_id,proto,credential_id,host_id,relation_type,updated_at)"
            " VALUES(?,?,?,?,?,?)",
            (wid, "SMB", cid, hid_visible, "admin", "2026-07-03T15:20:00Z"))
        cur.execute(
            "INSERT INTO notifications(workspace_id,type,ref_host_id,title,created_at)"
            " VALUES(?,?,?,?,?)",
            (wid, "pwn3d", hid_visible, "VISIBLEHOST (corp.local)", "2026-07-03T15:20:00Z"))
    tl = _build(wid)
    pwn = [n for n in tl["nodes"] if n["kind"] == "first_pwned"]
    assert pwn, "visible-host event must still resolve"
    d = pwn[0]["detail"]
    assert "VISIBLEHOST" in d
    assert "jdoe:HidPass" not in d               # username:password of the hidden cred
    assert "HidPass" not in d                    # password of the hidden cred


def test_first_pwned_hidden_admin_cred_secret_not_leaked_2(auth_client):
    """Скрытый кред (hidden=1, легаси-колонка hidden_by_strike=0) не утекает."""
    with db.db_cursor() as cur:
        wid = _mk_ws(cur, "tl-leak-pwn-strikecred")
        hid_visible = _mk_host(cur, wid, "10.0.0.5", "VISIBLEHOST", "corp.local", hidden=0)
        cid = _mk_cred(cur, wid, "CORP", "jdoe", "StrikePass", "plaintext",
                       hidden=1, hidden_by_strike=0)
        cur.execute(
            "INSERT INTO auth_relations(workspace_id,proto,credential_id,host_id,relation_type,updated_at)"
            " VALUES(?,?,?,?,?,?)",
            (wid, "SMB", cid, hid_visible, "admin", "2026-07-03T15:20:00Z"))
        cur.execute(
            "INSERT INTO notifications(workspace_id,type,ref_host_id,title,created_at)"
            " VALUES(?,?,?,?,?)",
            (wid, "pwn3d", hid_visible, "VISIBLEHOST (corp.local)", "2026-07-03T15:20:00Z"))
    tl = _build(wid)
    pwn = [n for n in tl["nodes"] if n["kind"] == "first_pwned"]
    assert pwn, "visible-host event must still resolve"
    d = pwn[0]["detail"]
    assert "VISIBLEHOST" in d
    assert "jdoe:StrikePass" not in d            # username:password of the hidden cred
    assert "StrikePass" not in d                 # password of the hidden cred


# --- first_da via notification: hidden creds must not leak their secret --------

def test_first_da_notification_hidden_cred_secret_not_leaked(auth_client):
    with db.db_cursor() as cur:
        wid = _mk_ws(cur, "tl-leak-da-notif-secret")
        _mk_cred(cur, wid, "CORP", "dadmin", "HidPass", "plaintext", hidden=1)
        _mk_cred(cur, wid, "CORP", "dadmin", "StrikePass", "plaintext",
                 hidden=1, hidden_by_strike=0)
        cur.execute(
            "INSERT INTO notifications(workspace_id,type,ref_domain,ref_username,title,created_at)"
            " VALUES(?,?,?,?,?,?)",
            (wid, "domain_admin", "CORP", "dadmin", "CORP\\dadmin", "2026-07-04T10:00:00Z"))
    tl = _build(wid)
    da = [n for n in tl["nodes"] if n["kind"] == "first_da"]
    assert da, "the stored (old) notification must still resolve first_da"
    d = da[0]["detail"]
    assert d == "CORP\\dadmin"                   # account kept, secret suppressed
    assert "HidPass" not in d and "StrikePass" not in d
    assert ":" not in d                          # no `:secret` part at all


# --- first_da: admin_cred=1 fallback -----------------------------------------

def test_first_da_admin_fallback_skips_hidden_cred(auth_client):
    with db.db_cursor() as cur:
        wid = _mk_ws(cur, "tl-leak-da-hidden")
        _mk_cred(cur, wid, "CORP", "dadmin", "DaPass1", "plaintext", admin_cred=1, hidden=1)
        # no domain_admin notification -> forces the admin_cred=1 fallback
    tl = _build(wid)
    da = [n for n in tl["nodes"] if n["kind"] == "first_da"]
    assert not da, "hidden admin_cred must not resolve first_da"
    assert "First Domain Admin" in tl["pending"]
    blob = " ".join(n.get("detail", "") for n in tl["nodes"])
    assert "dadmin" not in blob and "DaPass1" not in blob


def test_first_da_admin_fallback_skips_hidden_cred_2(auth_client):
    """Скрытый кред (hidden=1, легаси-колонка hidden_by_strike=0) не резолвит first_da."""
    with db.db_cursor() as cur:
        wid = _mk_ws(cur, "tl-leak-da-strike")
        _mk_cred(cur, wid, "CORP", "dadmin", "DaPass1", "plaintext",
                 admin_cred=1, hidden=1, hidden_by_strike=0)
    tl = _build(wid)
    da = [n for n in tl["nodes"] if n["kind"] == "first_da"]
    assert not da, "hidden admin_cred must not resolve first_da"
    assert "First Domain Admin" in tl["pending"]


def test_first_da_admin_fallback_visible_cred_shown(auth_client):
    with db.db_cursor() as cur:
        wid = _mk_ws(cur, "tl-leak-da-visible")
        _mk_cred(cur, wid, "CORP", "dadmin", "DaPass1", "plaintext",
                 admin_cred=1, hidden=0, hidden_by_strike=0)
    tl = _build(wid)
    da = [n for n in tl["nodes"] if n["kind"] == "first_da"]
    assert da, "visible admin_cred should still resolve first_da"
    assert da[0]["detail"] == "CORP\\dadmin:DaPass1"


# --- guards: ref_host_id NULL / deleted host kept ----------------------------

def test_pwn3d_null_ref_host_kept(auth_client):
    with db.db_cursor() as cur:
        wid = _mk_ws(cur, "tl-leak-pwn-nullref")
        cur.execute(
            "INSERT INTO notifications(workspace_id,type,ref_host_id,title,created_at)"
            " VALUES(?,?,?,?,?)",
            (wid, "pwn3d", None, "SomeHost (corp.local)", "2026-07-03T15:20:00Z"))
    tl = _build(wid)
    pwn = [n for n in tl["nodes"] if n["kind"] == "first_pwned"]
    assert pwn, "NULL ref_host_id event must be kept"
    assert "SomeHost" in pwn[0]["detail"]


def test_pwn3d_deleted_host_ref_kept(auth_client):
    with db.db_cursor() as cur:
        wid = _mk_ws(cur, "tl-leak-pwn-delhost")
        # ref_host_id points at a host that does not exist (deleted) -> keep the event
        cur.execute(
            "INSERT INTO notifications(workspace_id,type,ref_host_id,title,created_at)"
            " VALUES(?,?,?,?,?)",
            (wid, "pwn3d", 999999, "Ghost (corp.local)", "2026-07-03T15:20:00Z"))
    tl = _build(wid)
    pwn = [n for n in tl["nodes"] if n["kind"] == "first_pwned"]
    assert pwn, "event whose host was deleted must be kept"
    assert "Ghost" in pwn[0]["detail"]
