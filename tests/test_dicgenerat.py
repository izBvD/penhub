"""
Unit tests for dicgenerat — pure generation logic (no network/disk).
"""

import importlib.util
import textwrap
from pathlib import Path


def _load():
    spec = importlib.util.spec_from_file_location(
        "dicgenerat_ut", Path(__file__).parent.parent / "dicgenerat.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


dg = _load()


# ── Task 1: extraction helpers ──────────────────────────────────────────────

def test_is_skip_user():
    assert dg.is_skip_user("guest")
    assert dg.is_skip_user("GUEST")
    assert dg.is_skip_user("Гость")
    assert dg.is_skip_user("defaultaccount")
    assert dg.is_skip_user("")
    assert not dg.is_skip_user("epifanov")


def test_plaintext_of_plaintext():
    assert dg.plaintext_of({"credtype": "plaintext", "password": "Summer2024"}) == "Summer2024"


def test_plaintext_of_bruted_hash():
    row = {"credtype": "hash", "password": "aad3...:abcd", "brutforced": "Winter1"}
    assert dg.plaintext_of(row) == "Winter1"


def test_plaintext_of_unbruted_hash_is_none():
    assert dg.plaintext_of({"credtype": "hash", "password": "abcd", "brutforced": None}) is None


def test_plaintext_of_empty_sentinel_is_none():
    assert dg.plaintext_of({"credtype": "plaintext", "password": "<empty_password>"}) is None
    assert dg.plaintext_of({"credtype": "plaintext", "password": ""}) is None


# ── Task 2: build_base ──────────────────────────────────────────────────────

def test_build_base_merges_all_sources():
    creds = [
        {"credtype": "plaintext", "password": "Summer2024", "username": "epifanov", "domain": "CORP"},
        {"credtype": "hash", "password": "h", "brutforced": "Bruted1", "username": "guest", "domain": "CORP"},
    ]
    custom = [
        {"credtype": "plaintext", "password": "Custom1", "username": "svc_web", "domain": "corp"},
    ]
    dpapi = [
        {"username": "dp_user", "password": "DpPass1"},
        {"username": "GUEST", "password": "SecretY"},
    ]
    out = dg.build_base(creds, custom, dpapi)

    # passwords (incl bruteforced, custom, dpapi)
    assert "Summer2024" in out and "Bruted1" in out and "Custom1" in out
    assert "DpPass1" in out and "SecretY" in out
    # logins minus skip-users
    assert "epifanov" in out and "svc_web" in out and "dp_user" in out
    assert "guest" not in out and "GUEST" not in out
    # domains lowercased & deduped
    assert "corp" in out and "CORP" not in out
    # sorted unique
    assert out == sorted(set(out))


# ── Task 3: strip_login ─────────────────────────────────────────────────────

def test_strip_login_defaults_noop():
    assert dg.strip_login("epifanov") == "epifanov"


def test_strip_login_sb_cuts_through_first_left_sep():
    assert dg.strip_login("av_epifanov", sb="_") == "epifanov"
    assert dg.strip_login("a_b_epifanov", sb="_") == "b_epifanov"  # first from left


def test_strip_login_sa_cuts_from_last_sep():
    assert dg.strip_login("epifanov_av", sa="_") == "epifanov"
    assert dg.strip_login("epifanov_a_b", sa="_") == "epifanov_a"  # last sep


def test_strip_login_sep_not_found_noop():
    assert dg.strip_login("epifanov", sb="_", sa=".") == "epifanov"


def test_strip_login_b_a_exact_counts():
    assert dg.strip_login("avepifanov", b=2) == "epifanov"
    assert dg.strip_login("epifanovav", a=2) == "epifanov"


def test_strip_login_order_and_overshoot():
    assert dg.strip_login("av_epifanovXY", sb="_", a=2) == "epifanov"
    assert dg.strip_login("abc", b=5) == ""      # b longer than login
    assert dg.strip_login("abc", a=5) == ""      # a longer than login


# ── Task 4: translit_variants ───────────────────────────────────────────────

def test_translit_basic_and_cap():
    v = dg.translit_variants("boss")
    assert "босс" in v
    assert len(v) <= 8
    assert v[0]  # primary present, non-empty


def test_translit_sh_branches():
    v = dg.translit_variants("shakov")
    assert "шаков" in v and "щаков" in v          # sh -> ш | щ


def test_translit_digraphs():
    assert "чехов" in dg.translit_variants("chehov")   # ch, h->х primary
    assert "жуков" in dg.translit_variants("zhukov")    # zh


def test_translit_surname_ending():
    assert "иванов" in dg.translit_variants("ivanof")   # -of -> -ов
    assert "иванов" in dg.translit_variants("ivanov")   # -ov natural


def test_translit_soft_sign_cluster():
    assert "кузьмин" in dg.translit_variants("kuzmin")  # зм -> зьм


def test_translit_deterministic():
    assert dg.translit_variants("nikiforov") == dg.translit_variants("nikiforov")


# ── Task 5: to_en_layout ────────────────────────────────────────────────────

def test_layout_lowercase_word():
    assert dg.to_en_layout("босс") == ",jcc"


def test_layout_uppercase_is_shift_symbol():
    assert dg.to_en_layout("Б") == "<"          # Shift on the б key
    assert dg.to_en_layout("Босс") == "<jcc"


def test_layout_passthrough_unknown():
    assert dg.to_en_layout("abc123") == "abc123"  # latin/digits not in RU map


# ── Task 6: append_tails + years_since ──────────────────────────────────────

def test_charset_b_is_20_chars():
    assert dg.CHARSET_B == "0123456789!@#$%&*_-."
    assert len(dg.CHARSET_B) == 20


def test_years_since():
    assert dg.years_since(1972) == ["1970", "1971", "1972"]
    assert dg.years_since(1969) == []


def test_append_tails_small_charset():
    out = list(dg.append_tails("x", "ab", ["1970", "1971"]))
    # base(1) + (2 + 4 + 8) + years(2) = 17
    assert len(out) == 17
    assert out[0] == "x"
    assert "xa" in out and "xab" in out and "xaba" in out
    assert "x1970" in out and "x1971" in out


def test_append_tails_counts_full_charset():
    out = list(dg.append_tails("x", dg.CHARSET_B, []))
    # base + 20 + 400 + 8000
    assert len(out) == 1 + 20 + 400 + 8000


# ── Task 7: mutate_login ────────────────────────────────────────────────────

def test_mutate_login_empty_stem_yields_nothing():
    assert list(dg.mutate_login("abc", b=5)) == []


def test_mutate_login_pipeline_small():
    # charset empty, no years -> one line per (translit variant x case form)
    out = list(dg.mutate_login("boss", charset="", years=[]))
    # base 'босс' -> ",jcc"; capitalized 'Босс' -> "<jcc"
    assert ",jcc" in out
    assert "<jcc" in out


def test_mutate_login_applies_strip_first():
    out = list(dg.mutate_login("av_boss", sb="_", charset="", years=[]))
    assert ",jcc" in out                        # stem 'boss' after -sb "_"
    assert not any("fd" in v for v in out)       # 'av'->'ав'->'fd' initials gone


def test_mutate_login_enriches_with_tails():
    out = list(dg.mutate_login("boss", charset="1", years=["2024"]))
    assert ",jcc1" in out
    assert ",jcc2024" in out


# ── Task 8: IO helpers (no network/disk-heavy) ──────────────────────────────

def test_load_config_normalizes_server(tmp_path):
    conf = tmp_path / ".nxc-collector.conf"
    conf.write_text(textwrap.dedent("""
        [collector]
        server = 10.0.0.5
        port = 322
        password = secret
        workspace = proj1
    """), encoding="utf-8")
    c = dg.load_config(conf)
    assert c["server"] == "http://10.0.0.5:322"
    assert c["workspace"] == "proj1"
    assert c["password"] == "secret"


def test_collect_logins_unique_minus_skip():
    creds = [{"username": "epifanov"}, {"username": "guest"}, {"username": "epifanov"}]
    custom = [{"username": "svc"}]
    dpapi = [{"username": "dp"}, {"username": ""}]
    assert dg.collect_logins(creds, custom, dpapi) == ["dp", "epifanov", "svc"]


def test_argparse_defaults():
    args = dg._parse_args(["-ws", "proj", "-b", "2", "-sb", "_"])
    assert args.workspace == "proj" and args.b == 2 and args.sb == "_"
    assert args.a == 0 and args.sa is None


# ── Task 9: --offline-file (logins from a file, no API) ──────────────────────

def test_parse_args_offline_file():
    args = dg._parse_args(["--offline-file", "/tmp/logins.txt"])
    assert args.offline_file == "/tmp/logins.txt"
    assert dg._parse_args([]).offline_file is None


def test_read_offline_logins_strips_and_skips_blank(tmp_path):
    f = tmp_path / "logins.txt"
    f.write_text("alexeev\n\n  boss  \n\t\nivanov\n", encoding="utf-8")
    assert dg.read_offline_logins(str(f)) == ["alexeev", "boss", "ivanov"]


def test_offline_logins_get_same_mutations(tmp_path):
    # a login read from file goes through the exact same pipeline as the API path
    f = tmp_path / "logins.txt"
    f.write_text("alexeev\n", encoding="utf-8")
    logins = dg.read_offline_logins(str(f))
    muts = list(dg.mutate_login(logins[0], charset="", years=[]))
    assert "fktrcttd" in muts                      # алексеев on EN layout


# ── Task 10: original latin stem is enriched (ivanov -> ivanov123) ───────────

def test_mutate_login_emits_original_latin_stem():
    out = list(dg.mutate_login("ivanov", charset="123", years=["2024"]))
    assert "ivanov" in out                          # bare latin stem
    assert "Ivanov" in out                          # capitalized latin stem
    assert "ivanov1" in out and "Ivanov1" in out    # + charset tails
    assert "ivanov2024" in out                       # + year tail


def test_mutate_login_latin_stem_after_strip():
    # stem = strip('avivanov', b=2) -> 'ivanov'; latin stem must be the stripped form
    out = list(dg.mutate_login("avivanov", b=2, charset="", years=[]))
    assert "ivanov" in out
    assert "avivanov" not in out


def test_mutate_login_keeps_layout_variants():
    # the translit->layout forms must still be produced alongside the latin stem
    out = list(dg.mutate_login("boss", charset="", years=[]))
    assert ",jcc" in out and "<jcc" in out
    assert "boss" in out and "Boss" in out


# ── Task 11: parse_rule / build_rules ────────────────────────────────────────

def test_parse_rule_combines_flags():
    assert dg.parse_rule("-b 2 -a 1") == (None, None, 2, 1)
    assert dg.parse_rule("-sb _ -a 1") == ("_", None, 0, 1)
    assert dg.parse_rule("-sb . -sa @ -b 3 -a 2") == (".", "@", 3, 2)


def test_parse_rule_rejects_unknown_token():
    import pytest
    with pytest.raises(SystemExit):
        dg.parse_rule("-x 5")


def test_build_rules_main_only():
    args = dg._parse_args(["-b", "2"])
    assert dg.build_rules(args) == [(None, None, 2, 0)]


def test_build_rules_add_original_and_additional():
    args = dg._parse_args(["-b", "2", "-a", "1", "--add-original",
                           "--additional-rule", "-b 2 -a 1",
                           "--additional-rule", "-sb _"])
    rules = dg.build_rules(args)
    assert (None, None, 2, 1) in rules            # main rule
    assert (None, None, 0, 0) in rules            # --add-original
    assert ("_", None, 0, 0) in rules             # additional rule


def test_build_rules_dedups_identical():
    # main == '-b 2 -a 1' and an additional rule '-b 2 -a 1' collapse to one
    args = dg._parse_args(["-b", "2", "-a", "1", "--additional-rule", "-b 2 -a 1"])
    rules = dg.build_rules(args)
    assert rules == [(None, None, 2, 1)]


def test_additional_rule_space_syntax_parses():
    # the quoted "-b 2 -a 1" (value starting with '-') must survive argparse
    args = dg._parse_args(["--additional-rule", "-b 2 -a 1"])
    assert args.additional_rule == ["-b 2 -a 1"]


def test_add_original_flag_default_false():
    assert dg._parse_args([]).add_original is False
    assert dg._parse_args(["--add-original"]).add_original is True


# ── Mojibake / CJK filter (matches server collector.core.secret_filter) ──────

def test_is_clean_secret_drops_junk_keeps_ascii_and_cyrillic():
    junk = [
        "H\u00ddT\u00c4\u00e5[\u00f4",
        "+\u00a9x[\u00a5.D\u00f8\u00d7\u00dc \u00c3\u00bd",
        "\u00c6|\u00daV\u00cb\u00ee\u00f6\u00dfY9",
        "\u5bc6\u7801123",          # CJK 密码123
        "caf\u00e9",                # accented latin
        "",                          # empty
    ]
    for s in junk:
        assert dg.is_clean_secret(s) is False
    for s in ["Summer2024!", "admin", "\u041f\u0430\u0440\u043e\u043b\u044c123"]:
        assert dg.is_clean_secret(s) is True


def test_build_base_drops_dpapi_mojibake():
    JUNK = "H\u00ddT\u00c4\u00e5[\u00f4"
    dpapi = [
        {"username": "dp_user", "password": "CleanPass1"},
        {"username": "blob_user", "password": JUNK},
        {"username": JUNK, "password": "AlsoClean2"},
    ]
    out = dg.build_base([], [], dpapi)
    assert "CleanPass1" in out and "AlsoClean2" in out
    assert JUNK not in out          # neither the junk password nor the junk login


def test_collect_logins_drops_mojibake_username():
    JUNK = "\u00c6|\u00daV\u00cb"
    creds = [{"username": "epifanov"}, {"username": JUNK}]
    assert dg.collect_logins(creds, [], []) == ["epifanov"]


# ── Cross-platform unique-sort (GNU sort or Python fallback) ─────────────────

def test_dedup_sort_file_sorts_and_dedups(tmp_path):
    from pathlib import Path
    src = tmp_path / "in.txt"
    src.write_text("banana\napple\napple\ncherry\nbanana\n", encoding="utf-8")
    out = tmp_path / "out.txt"
    dg.dedup_sort_file(str(src), out)
    assert out.read_text(encoding="utf-8").splitlines() == ["apple", "banana", "cherry"]


def test_dedup_sort_python_fallback_matches_cyrillic_byte_order(tmp_path):
    # The pure-Python fallback must produce the same order as LC_ALL=C sort on
    # UTF-8 (byte order == codepoint order). Exercise it directly + across the
    # chunk boundary would need huge input, so just verify correctness here.
    src = tmp_path / "in.txt"
    lines = ["\u044f", "admin", "\u0410", "admin", "zzz", "\u0430"]  # я A а
    src.write_text("\n".join(lines) + "\n", encoding="utf-8")
    out = tmp_path / "out.txt"
    dg._dedup_sort_python(str(src), out)
    got = out.read_text(encoding="utf-8").splitlines()
    assert got == sorted(set(lines))          # unique + codepoint order
    assert got == ["admin", "zzz", "\u0410", "\u0430", "\u044f"]  # ASCII before Cyrillic


def test_dedup_sort_python_multi_chunk(tmp_path, monkeypatch):
    # Force tiny chunks so the k-way merge path across multiple files is covered.
    monkeypatch.setattr(dg, "_SORT_CHUNK_LINES", 3)
    src = tmp_path / "in.txt"
    vals = ["m", "a", "z", "a", "b", "m", "q", "c", "z"]
    src.write_text("\n".join(vals) + "\n", encoding="utf-8")
    out = tmp_path / "out.txt"
    dg._dedup_sort_python(str(src), out)
    assert out.read_text(encoding="utf-8").splitlines() == sorted(set(vals))


# ── End-to-end main() via --offline-file (now cross-platform) ────────────────

def test_main_offline_end_to_end(tmp_path):
    """Full pipeline through main(): reads an offline login file, writes base +
    mutated files. Works on any OS thanks to the Python unique-sort fallback."""
    src = tmp_path / "logins.txt"
    src.write_text("ivanov\npetrov_ii\nadmin\n", encoding="utf-8")
    out_dir = tmp_path / "out"

    rc = dg.main([
        "--offline-file", str(src),
        "-b", "2",
        "--additional-rule", "-a 2",
        "--add-original",
        "-o", str(out_dir),
    ])
    assert rc == 0

    base = (out_dir / "logins_base.txt").read_text(encoding="utf-8").splitlines()
    mut  = (out_dir / "logins_mutated.txt").read_text(encoding="utf-8").splitlines()

    # base has the raw logins (guest-filtered, lowercased), mutated is sorted+unique
    assert "ivanov" in base and "admin" in base
    assert mut == sorted(mut) and len(mut) == len(set(mut))
    # all three rules present: -b 2 (ivanov->anov), original (ivanov), -a 2 (ivanov->ivan)
    m = set(mut)
    assert "ivanov" in m and "ivanov123" in m   # --add-original
    assert "anov" in m                          # -b 2
    assert "ivan" in m                          # --additional-rule "-a 2"


# ── Progress bar (cross-platform: TTY live bar vs piped milestone lines) ─────

import io as _io


class _FakeTTY(_io.StringIO):
    def isatty(self):
        return True


def test_progress_tty_renders_live_bar():
    s = _FakeTTY()
    p = dg.Progress(4, label="логинов", stream=s)
    assert p.enabled and p.is_tty
    for _ in range(4):
        p.update()
    p.done()
    out = s.getvalue()
    assert "\r" in out                      # in-place update, carriage return
    assert "\x1b" not in out                # no ANSI escapes (Windows-safe)
    assert "100%" in out and "(4/4)" in out
    assert "#" * 30 in out                  # full bar at completion
    assert out.endswith("\n")               # done() ends the line


def test_progress_piped_prints_milestone_lines():
    s = _io.StringIO()                      # isatty() -> False
    p = dg.Progress(10, label="логинов", stream=s)
    assert p.enabled and not p.is_tty
    for _ in range(10):
        p.update()
    p.done()
    lines = s.getvalue().splitlines()
    assert "\r" not in s.getvalue()         # piped: no carriage returns in a log
    # one line per 10% milestone, 10 total
    assert len(lines) == 10
    assert lines[0].startswith("[*]  10% (1/10)")
    assert lines[-1].startswith("[*] 100% (10/10)")


def test_progress_updates_once_per_percent_on_large_totals():
    s = _io.StringIO()
    p = dg.Progress(1000, stream=s)
    for _ in range(1000):
        p.update()
    # 1000 items but milestones only at each 10% → at most 10 lines, no flood
    assert len(s.getvalue().splitlines()) == 10


def test_progress_disabled_is_silent():
    s = _FakeTTY()
    p = dg.Progress(5, stream=s, enabled=False)
    assert not p.enabled
    for _ in range(5):
        p.update()
    p.done()
    assert s.getvalue() == ""


def test_progress_zero_total_is_silent():
    s = _FakeTTY()
    p = dg.Progress(0, stream=s)
    assert not p.enabled
    p.update()
    p.done()
    assert s.getvalue() == ""


def test_main_no_progress_flag_silences_stderr(tmp_path, capsys):
    src = tmp_path / "logins.txt"
    src.write_text("ivanov\nadmin\n", encoding="utf-8")
    rc = dg.main(["--offline-file", str(src), "--no-progress", "-o", str(tmp_path)])
    assert rc == 0
    err = capsys.readouterr().err
    assert "[*]" not in err                 # no progress / sort status on stderr


# ── Sort/dedup phase progress (Python fallback only) ────────────────────────

def test_dedup_sort_python_progress_two_phases(tmp_path, capsys):
    src = tmp_path / "in.txt"
    lines = [f"v{i:04d}" for i in range(50)]
    src.write_text("\n".join(lines) + "\n", encoding="utf-8")
    out = tmp_path / "out.txt"
    dg._dedup_sort_python(str(src), out, total_lines=50, show_progress=True)
    err = capsys.readouterr().err
    assert "сортировка" in err        # phase 1 bar (read + chunk-sort)
    assert "дедупликация" in err      # phase 2 bar (merge)
    assert "100% (50/50)" in err      # sort phase reaches 100% of total_lines
    assert out.read_text(encoding="utf-8").splitlines() == sorted(lines)


def test_dedup_sort_python_progress_silent_when_disabled(tmp_path, capsys):
    src = tmp_path / "in.txt"
    src.write_text("b\na\na\n", encoding="utf-8")
    out = tmp_path / "out.txt"
    dg._dedup_sort_python(str(src), out, total_lines=3, show_progress=False)
    assert capsys.readouterr().err == ""
    assert out.read_text(encoding="utf-8").splitlines() == ["a", "b"]


def test_dedup_sort_python_progress_counts_across_chunks(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(dg, "_SORT_CHUNK_LINES", 20)  # force multiple chunks
    src = tmp_path / "in.txt"
    lines = [f"v{i:04d}" for i in range(100)]
    src.write_text("\n".join(lines) + "\n", encoding="utf-8")
    out = tmp_path / "out.txt"
    dg._dedup_sort_python(str(src), out, total_lines=100, show_progress=True)
    err = capsys.readouterr().err
    # sort phase counts every input line across all 5 chunks → hits 100/100
    assert "100% (100/100)" in err
    assert out.read_text(encoding="utf-8").splitlines() == sorted(lines)


# ── Bounded-fan-in merge (EMFILE fix) + disk hygiene ────────────────────────

def test_dedup_sort_python_bounded_fanin_no_emfile(tmp_path, monkeypatch):
    """Many small chunks + a tiny fan-in must NOT open every chunk at once
    (that was the errno-24 "too many open files" bug). Force 1 line per chunk
    and a fan-in of 2 → dozens of chunks merged in multi-pass rounds."""
    monkeypatch.setattr(dg, "_SORT_CHUNK_LINES", 1)
    monkeypatch.setattr(dg, "_MERGE_FANIN", 2)
    src = tmp_path / "in.txt"
    vals = [f"v{i:03d}" for i in range(50)] + ["v010", "v020"]  # a couple of dupes
    src.write_text("\n".join(vals) + "\n", encoding="utf-8")
    out = tmp_path / "out.txt"
    dg._dedup_sort_python(str(src), out)
    assert out.read_text(encoding="utf-8").splitlines() == sorted(set(vals))


def test_dedup_sort_python_cleans_up_chunk_and_merge_files(tmp_path, monkeypatch):
    """After sorting, no leftover .chunk/.merge scratch files remain on disk
    (progressive deletion + final cleanup)."""
    monkeypatch.setattr(dg, "_SORT_CHUNK_LINES", 2)
    monkeypatch.setattr(dg, "_MERGE_FANIN", 2)
    src = tmp_path / "in.txt"
    src.write_text("\n".join(f"v{i:03d}" for i in range(40)) + "\n", encoding="utf-8")
    out = tmp_path / "sub" / "out.txt"
    out.parent.mkdir()
    dg._dedup_sort_python(str(src), out)
    leftovers = [p.name for p in out.parent.iterdir()
                 if p.suffix in (".chunk", ".merge")]
    assert leftovers == []
    assert out.read_text(encoding="utf-8").splitlines() == \
        sorted(f"v{i:03d}" for i in range(40))


def test_write_sorted_unique_python_path_no_temp_file(tmp_path, monkeypatch):
    """write_sorted_unique on the Python path streams an iterable straight to a
    sorted+unique file without a giant intermediate temp (disk optimisation)."""
    monkeypatch.setattr(dg, "_have_gnu_sort", lambda: False)
    monkeypatch.setattr(dg, "_SORT_CHUNK_LINES", 3)
    out = tmp_path / "out.txt"
    src = ["pear", "apple", "apple", "kiwi", "pear", "fig", "date", "fig"]
    dg.write_sorted_unique(iter(src), out, tmp_path)
    assert out.read_text(encoding="utf-8").splitlines() == sorted(set(src))
    assert [p.name for p in tmp_path.iterdir()] == ["out.txt"]
