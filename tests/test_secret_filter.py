# -*- coding: utf-8 -*-
"""
Mojibake / binary-blob filter (collector.core.secret_filter.is_clean_secret) and
its integration into the three spray-wordlist producers:

  - /api/toolbox/passwords     (all_uniq_pass)
  - hashkiller smart_enrich    (login/plaintext → NT pairs)
  - /api/toolbox/spray-archive (plaintext_passes.txt)

DPAPI secrets are decrypted blobs; some rows are binary decoded as text
(e.g. ``H\xddT\xc4\xe5[\xf4``). Such strings only bloat wordlists and the
HashKiller dictionary, so they are dropped at the point the lists are built.
Normal ASCII and Cyrillic passwords — and the empty-password line — must survive.
"""

from io import BytesIO

import collector.hashkiller_db as hk_db
from collector.core.secret_filter import is_clean_secret
from collector.db import db_cursor
from collector.nt_hash import nt_hash

# The three real-world garbage samples the user reported (built from codepoints
# so the source file stays clean regardless of editor / console encoding).
JUNK1 = "H\u00ddT\u00c4\u00e5[\u00f4"                                  # H..T....[.
JUNK2 = "+\u00a9x[\u00a5.D\u00f8\u00d7\u00dc \u00c3\u00bd"             # +.x[..D.....
JUNK3 = ("\u00c6|\u00daV\u00cb\u00ee\u00f6\u00df" "Y9\u00c1\u00e3"
         "\u00c4\u00c5\u00db\u00c8r }\u00be\u00a6\u00dc\u00f7S")
CJK   = "\u5bc6\u7801123"                                              # 密码123
JUNK  = [JUNK1, JUNK2, JUNK3, CJK]


# ── unit: is_clean_secret ────────────────────────────────────────────────────

def test_is_clean_secret_drops_mojibake_and_cjk():
    for s in JUNK:
        assert is_clean_secret(s) is False


def test_is_clean_secret_keeps_ascii_and_cyrillic():
    for s in ["Summer2024!", "P@ssw0rd", "admin", "qwe 123", "~", " ",
              "\u041f\u0430\u0440\u043e\u043b\u044c123"]:  # Пароль123
        assert is_clean_secret(s) is True


def test_is_clean_secret_rejects_empty_and_control_and_accented_latin():
    assert is_clean_secret("") is False
    assert is_clean_secret("pass\x01") is False          # C0 control byte
    assert is_clean_secret("caf\u00e9") is False         # accented latin é (Latin-1)


# ── integration: passwords export (all_uniq_pass) ────────────────────────────

def test_passwords_export_drops_dpapi_mojibake(auth_client, workspace_id):
    GOOD = "__clean_spray_pw_91__"
    with db_cursor() as cur:
        for i, pw in enumerate((GOOD, JUNK1, JUNK2, CJK)):
            cur.execute(
                "INSERT INTO dpapi_secrets"
                " (workspace_id, host_ip, dpapi_type, username, password, url, hidden)"
                " VALUES (?,?,?,?,?,?,0)",
                (workspace_id, "10.0.0.88", "CREDENTIAL", "dpuser", pw, f"http://dp/{i}"),
            )
    try:
        r = auth_client.get(f"/api/toolbox/passwords?workspace_id={workspace_id}")
        assert r.status_code == 200
        lines = r.text.splitlines()
        assert GOOD in lines, "clean DPAPI password must survive"
        for bad in (JUNK1, JUNK2, CJK):
            assert bad not in lines, "mojibake / CJK DPAPI password must be dropped"
    finally:
        with db_cursor() as cur:
            cur.execute("DELETE FROM dpapi_secrets WHERE workspace_id=? AND host_ip=?",
                        (workspace_id, "10.0.0.88"))


# ── integration: smart_enrich ────────────────────────────────────────────────

def test_smart_enrich_drops_dpapi_mojibake(auth_client, workspace_id):
    GOOD = "__clean_enrich_pw_91__"
    hk_db.init_hk_db()
    hk_db.delete_by_value(GOOD)
    for bad in (JUNK1, JUNK2, CJK):
        hk_db.delete_by_value(bad)
    with db_cursor() as cur:
        for i, pw in enumerate((GOOD, JUNK1, JUNK2, CJK)):
            cur.execute(
                "INSERT INTO dpapi_secrets"
                " (workspace_id, host_ip, dpapi_type, username, password, url, hidden)"
                " VALUES (?,?,?,?,?,?,0)",
                (workspace_id, "10.0.0.89", "CREDENTIAL", "dpuser", pw, f"http://dp/{i}"),
            )
    try:
        hk_db.smart_enrich_workspace(workspace_id)
        smart = {(p["nt_hash"], p["plaintext"]) for p in hk_db.get_smart_pairs()}
        assert (nt_hash(GOOD), GOOD) in smart, "clean plaintext must enrich"
        for bad in (JUNK1, JUNK2, CJK):
            assert (nt_hash(bad), bad) not in smart, "mojibake / CJK must not enrich"
    finally:
        with db_cursor() as cur:
            cur.execute("DELETE FROM dpapi_secrets WHERE workspace_id=? AND host_ip=?",
                        (workspace_id, "10.0.0.89"))
        hk_db.delete_by_value(GOOD)
        for bad in (JUNK1, JUNK2, CJK):
            hk_db.delete_by_value(bad)


# ── integration: smart_enrich × hidden rows ─────────────────────────────────

def test_smart_enrich_skips_hidden_credentials_and_dpapi(auth_client, workspace_id):
    """Plaintext of hidden (hidden=1) credentials and DPAPI secrets must NOT leak
    into the HK wordlist — neither as smart pairs nor anywhere in hk_pairs."""
    VIS   = "VisiblePw1!"
    HID   = "HiddenPw1!"
    HIDDP = "HiddenDp1!"
    hk_db.init_hk_db()
    for pw in (VIS, HID, HIDDP):
        hk_db.delete_by_value(pw)
    with db_cursor() as cur:
        cur.execute(
            "INSERT INTO hosts (workspace_id, ip, hidden) VALUES (?,?,1)",
            (workspace_id, "10.77.0.9"),
        )
        cur.execute(
            "INSERT INTO credentials (workspace_id, proto, domain, username, password,"
            " credtype, hidden) VALUES (?,?,?,?,?,?,1)",
            (workspace_id, "SMB", "hidfix.local", "hidden_user", HID, "plaintext"),
        )
        cur.execute(
            "INSERT INTO credentials (workspace_id, proto, domain, username, password,"
            " credtype, hidden) VALUES (?,?,?,?,?,?,0)",
            (workspace_id, "SMB", "hidfix.local", "visible_user", VIS, "plaintext"),
        )
        cur.execute(
            "INSERT INTO dpapi_secrets"
            " (workspace_id, host_ip, dpapi_type, username, password, url, hidden)"
            " VALUES (?,?,?,?,?,?,1)",
            (workspace_id, "10.77.0.9", "CREDENTIAL", "hidden_user", HIDDP, "http://dp/hid"),
        )
    try:
        hk_db.smart_enrich_workspace(workspace_id)
        smart = {(p["nt_hash"], p["plaintext"]) for p in hk_db.get_smart_pairs()}
        assert (nt_hash(VIS), VIS) in smart, "visible plaintext must enrich"
        plains = {r[0] for r in hk_db._get_hk_db()
                  .execute("SELECT plaintext FROM hk_pairs").fetchall()}
        for hidden_pw in (HID, HIDDP):
            assert (nt_hash(hidden_pw), hidden_pw) not in smart, \
                f"{hidden_pw} leaked into smart pairs"
            assert hidden_pw not in plains, f"{hidden_pw} leaked into hk_pairs"
    finally:
        with db_cursor() as cur:
            cur.execute("DELETE FROM dpapi_secrets WHERE workspace_id=? AND host_ip=?",
                        (workspace_id, "10.77.0.9"))
            cur.execute("DELETE FROM credentials WHERE workspace_id=? AND domain=?",
                        (workspace_id, "hidfix.local"))
            cur.execute("DELETE FROM hosts WHERE workspace_id=? AND ip=?",
                        (workspace_id, "10.77.0.9"))
        for pw in (VIS, HID, HIDDP):
            hk_db.delete_by_value(pw)


# ── integration: spray-archive ───────────────────────────────────────────────

def test_spray_archive_drops_dpapi_mojibake(auth_client, workspace_id):
    import zipfile
    GOOD = "__clean_archive_pw_91__"
    with db_cursor() as cur:
        for i, pw in enumerate((GOOD, JUNK1, JUNK3, CJK)):
            cur.execute(
                "INSERT INTO dpapi_secrets"
                " (workspace_id, host_ip, dpapi_type, username, password, url, hidden)"
                " VALUES (?,?,?,?,?,?,0)",
                (workspace_id, "10.0.0.90", "CREDENTIAL", "dpuser", pw, f"http://dp/{i}"),
            )
    try:
        r = auth_client.get(f"/api/toolbox/spray-archive?workspace_id={workspace_id}")
        assert r.status_code == 200
        zf = zipfile.ZipFile(BytesIO(r.content))
        plain = zf.read("plaintext_passes.txt").decode("utf-8").splitlines()
        assert GOOD in plain, "clean DPAPI password must survive into spray archive"
        for bad in (JUNK1, JUNK3, CJK):
            assert bad not in plain, "mojibake / CJK must be dropped from spray archive"
    finally:
        with db_cursor() as cur:
            cur.execute("DELETE FROM dpapi_secrets WHERE workspace_id=? AND host_ip=?",
                        (workspace_id, "10.0.0.90"))


def test_spray_archive_pairs_stay_aligned_after_filtering(auth_client, workspace_id):
    """Dropping a mojibake row must remove the WHOLE (login, pass) pair, so the
    two paired files keep equal length and line-N-to-line-N correspondence."""
    import zipfile
    # credentials: one clean, one whose PASSWORD is junk, one whose LOGIN is junk.
    syncs = [
        ("cleanuser",  "CleanAligned_1!"),
        ("junkpwuser", JUNK1),          # junk password → whole pair dropped
        (JUNK2,        "GoodPwJunkLogin_1!"),  # junk login → whole pair dropped
    ]
    from collector.db import db_cursor
    for i, (u, p) in enumerate(syncs):
        auth_client.post("/api/sync", json={
            "workspace": "test-ws", "operator": "t",
            "data": {"hosts": [], "credentials": [
                {"proto": "SMB", "domain": "aln.local", "username": u,
                 "password": p, "credtype": "plaintext"}], "results": []},
        })
    try:
        r = auth_client.get(f"/api/toolbox/spray-archive?workspace_id={workspace_id}")
        assert r.status_code == 200
        zf = zipfile.ZipFile(BytesIO(r.content))
        logins = zf.read("plaintext_logins.txt").decode("utf-8").splitlines()
        passes = zf.read("plaintext_passes.txt").decode("utf-8").splitlines()

        # 1) equal length — no shift
        assert len(logins) == len(passes)
        # 2) the clean pair is present and correctly aligned
        assert "cleanuser" in logins
        assert passes[logins.index("cleanuser")] == "CleanAligned_1!"
        # 3) junk rows dropped entirely from BOTH sides
        assert "junkpwuser" not in logins        # its junk pw took the login with it
        assert JUNK1 not in passes
        assert JUNK2.casefold() not in logins
        assert "GoodPwJunkLogin_1!" not in passes  # junk login took its good pw with it
        # 4) every login lines up with a non-junk password (global invariant)
        for lg, pw in zip(logins, passes):
            assert is_clean_secret(lg) and (pw == "" or is_clean_secret(pw))
    finally:
        with db_cursor() as cur:
            cur.execute("DELETE FROM credentials WHERE workspace_id=? AND domain=?",
                        (workspace_id, "aln.local"))
