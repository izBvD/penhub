#!/usr/bin/env python3
"""
dicgenerat — генератор словарей для credential-спрея.

Тянет креды воркспейса с сервера PenHub и строит два файла:
  <ws>_base.txt    — уникальные пароли/логины/домены/DPAPI
  <ws>_mutated.txt — модифицированные логины (транслит → раскладка → хвосты)

Standalone операторский скрипт. Зависимости: только stdlib.
Не входит в инсталлер/cron.
"""

import argparse
import datetime
import hashlib
import heapq
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from configparser import ConfigParser
from pathlib import Path

CONF_FILE = Path.home() / ".nxc-collector.conf"

EMPTY_PASSWORD = "<empty_password>"

_SKIP_USERS = {"guest", "гость", "defaultaccount", "wdagutilityaccount", ""}


# ── Extraction helpers ──────────────────────────────────────────────────────

def is_skip_user(name: str) -> bool:
    return (name or "").casefold() in _SKIP_USERS


# Inclusive (lo, hi) codepoint ranges allowed in a spray value. Mirrors the
# server-side collector.core.secret_filter policy — kept inline here because
# dicgenerat is stdlib-only and cannot import the collector package.
_CLEAN_RANGES = ((0x20, 0x7E), (0x0400, 0x04FF))  # printable ASCII + Cyrillic


def is_clean_secret(s: str) -> bool:
    """True if ``s`` is non-empty and every char is printable ASCII or Cyrillic.

    Drops DPAPI binary-blob mojibake (``H\xddT\xc4\xe5[\xf4`` …) and CJK so the
    hashcat wordlist is not bloated with junk. Also drops accented Latin.
    """
    if not s:
        return False
    return all(any(lo <= ord(ch) <= hi for lo, hi in _CLEAN_RANGES) for ch in s)


def plaintext_of(row: dict) -> "str | None":
    """Извлечь plaintext-пароль из cred/custom-строки.

    plaintext -> password; hash + brutforced -> brutforced; чистый hash -> None.
    Пустые и сентинел <empty_password> -> None.
    """
    ct = (row.get("credtype") or "").lower()
    val = row.get("brutforced") if ct == "hash" else row.get("password")
    if not val or val == EMPTY_PASSWORD:
        return None
    return val


def build_base(creds: list, custom: list, dpapi: list) -> list:
    """File 1: уникальные пароли (вкл. bruteforced) + логины (минус skip) +
    домены (lower) + DPAPI логины/пароли. Отсортированный уникальный список."""
    out: set = set()
    for row in list(creds) + list(custom):
        pw = plaintext_of(row)
        if pw and is_clean_secret(pw):
            out.add(pw)
        u = row.get("username") or ""
        if u and not is_skip_user(u) and is_clean_secret(u):
            out.add(u)
        d = (row.get("domain") or "").lower()
        if d and is_clean_secret(d):
            out.add(d)
    for row in dpapi:
        pw = row.get("password") or ""
        if pw and pw != EMPTY_PASSWORD and is_clean_secret(pw):
            out.add(pw)
        u = row.get("username") or ""
        if u and not is_skip_user(u) and is_clean_secret(u):
            out.add(u)
    return sorted(out)


# ── Login strip (-sb / -sa / -b / -a) ───────────────────────────────────────

def strip_login(login: str, sb=None, sa=None, b: int = 0, a: int = 0) -> str:
    """Один детерминированный stem. Порядок: sb -> sa -> b -> a.
    Сепаратор не найден -> без изменений. Может вернуть ''."""
    s = login
    if sb and sb in s:
        s = s[s.find(sb) + len(sb):]
    if sa and sa in s:
        s = s[:s.rfind(sa)]
    if b:
        s = s[b:]
    if a:
        s = s[:max(0, len(s) - a)]
    return s


# ── Transliteration EN → RU ─────────────────────────────────────────────────
# Ambiguous tokens branch into multiple russian variants (primary first).
_MULTI = [
    ("shch", ["щ"]),
    ("sch",  ["щ"]),
    ("sh",   ["ш", "щ"]),
    ("ch",   ["ч"]),
    ("zh",   ["ж"]),
    ("kh",   ["х"]),
    ("ts",   ["ц"]),
    ("yo",   ["ё", "е"]),
    ("yu",   ["ю"]),
    ("ya",   ["я"]),
    ("ye",   ["е", "э"]),
    ("ph",   ["ф"]),
]
_SINGLE = {
    "a": ["а"], "b": ["б"], "c": ["к", "ц", "с"], "d": ["д"], "e": ["е", "э"],
    "f": ["ф"], "g": ["г"], "h": ["х", "г"], "i": ["и"], "j": ["дж", "й"],
    "k": ["к"], "l": ["л"], "m": ["м"], "n": ["н"], "o": ["о"], "p": ["п"],
    "q": ["к"], "r": ["р"], "s": ["с"], "t": ["т"], "u": ["у"], "v": ["в"],
    "w": ["в", "у"], "x": ["кс", "х"], "y": ["ы", "й"], "z": ["з"],
}
_SURNAME_ENDINGS = [("eff", "ев"), ("off", "ов"), ("of", "ов")]
_SOFT_CLUSTERS = ["зм", "нм", "см"]


def _translit_core(word: str, cap: int) -> list:
    variants = [""]
    i = 0
    while i < len(word):
        step, alts = 1, None
        for digr, a in _MULTI:
            if word.startswith(digr, i):
                step, alts = len(digr), a
                break
        if alts is None:
            alts = _SINGLE.get(word[i], [word[i]])
        variants = [v + alt for v in variants for alt in alts][:cap]
        i += step
    return variants


def translit_variants(word: str, cap: int = 8) -> list:
    word = word.lower()
    out = list(_translit_core(word, cap))

    # surname endings: add stem-translit + russian ending
    for eng, rus in _SURNAME_ENDINGS:
        if word.endswith(eng):
            for stem in _translit_core(word[: -len(eng)], cap):
                out.append(stem + rus)
            break

    # soft-sign clusters: insert ь after the first consonant of the cluster
    for base in list(out):
        for cl in _SOFT_CLUSTERS:
            idx = base.find(cl)
            if idx != -1:
                out.append(base[: idx + 1] + "ь" + base[idx + 1:])

    seen, dedup = set(), []
    for v in out:
        if v and v not in seen:
            seen.add(v)
            dedup.append(v)
    return dedup[:cap]


# ── Keyboard layout RU → EN (both cases) ────────────────────────────────────
_EN = "`qwertyuiop[]asdfghjkl;'zxcvbnm,./~QWERTYUIOP{}ASDFGHJKL:\"ZXCVBNM<>?"
_RU = "ёйцукенгшщзхъфывапролджэячсмитьбю.ЁЙЦУКЕНГШЩЗХЪФЫВАПРОЛДЖЭЯЧСМИТЬБЮ,"
assert len(_EN) == len(_RU), "layout maps must be equal length"
_LAYOUT = {ru: en for ru, en in zip(_RU, _EN)}


def to_en_layout(text: str) -> str:
    return "".join(_LAYOUT.get(ch, ch) for ch in text)


# ── Tail enrichment ─────────────────────────────────────────────────────────
CHARSET_B = "0123456789!@#$%&*_-."


def years_since(now_year: int, start: int = 1970) -> list:
    return [str(y) for y in range(start, now_year + 1)]


def append_tails(s: str, charset: str, years: list):
    """s + хвосты 1/2/3 из charset + годовые хвосты."""
    yield s
    for c1 in charset:
        yield s + c1
        for c2 in charset:
            yield s + c1 + c2
            for c3 in charset:
                yield s + c1 + c2 + c3
    for y in years:
        yield s + y


# ── Full mutation pipeline for one login ────────────────────────────────────

def mutate_login(login: str, sb=None, sa=None, b: int = 0, a: int = 0,
                 charset: str = CHARSET_B, years=None):
    """Полный пайплайн File 2 для одного логина.

    Из stem (после стрипа) генерируются:
      1) сам латинский stem + capitalized (ivanov -> ivanov123, Ivanov123, ...);
      2) транслит-варианты в раскладке EN (капитализация в русском -> раскладка).
    Каждая форма обогащается хвостами (append_tails).
    """
    if years is None:
        years = []
    stem = strip_login(login.lower(), sb, sa, b, a)
    if not stem:
        return

    # 1) Оригинальный латинский stem как есть + его Capitalized-форма.
    yield from append_tails(stem, charset, years)
    stem_cap = stem[:1].upper() + stem[1:]
    if stem_cap != stem:
        yield from append_tails(stem_cap, charset, years)

    # 2) Транслит -> раскладка (capitalize в русском ДО to_en_layout, чтобы
    #    заглавная буква давала shift-символ соответствующей клавиши).
    for r in translit_variants(stem):
        forms = [r]
        cap = r[:1].upper() + r[1:]
        if cap != r:
            forms.append(cap)
        for form in forms:
            s = to_en_layout(form)
            yield from append_tails(s, charset, years)


# ── IO layer ────────────────────────────────────────────────────────────────

def load_config(conf_path: Path) -> dict:
    if not conf_path.exists():
        sys.exit(f"Config not found: {conf_path}\nRun: nxc_collector --workspace-setup")
    cfg = ConfigParser()
    cfg.read(str(conf_path))
    if "collector" not in cfg:
        sys.exit(f"Missing [collector] section in {conf_path}")
    c = cfg["collector"]
    server = c.get("server", "http://192.168.0.1").rstrip("/")
    if not server.startswith(("http://", "https://")):
        server = f"http://{server}"
    port = c.get("port", "322").strip()
    if port and not re.search(r":\d+$", server):
        server = f"{server}:{port}"
    return {
        "server": server,
        "password": c.get("password", "StrongPassword123"),
        "operator": c.get("operator", "Operator"),
        "workspace": c.get("workspace", "default"),
    }


def _token(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def resolve_workspace(server: str, token: str, ws_name: str):
    req = urllib.request.Request(f"{server}/api/workspaces", headers={"X-Auth-Token": token})
    with urllib.request.urlopen(req, timeout=10) as resp:
        ws_list = json.loads(resp.read())
    ws = next((w for w in ws_list if w["name"] == ws_name), None)
    if ws is None:
        sys.exit(f"Workspace '{ws_name}' not found on server")
    return ws["id"]


def fetch_all(server: str, token: str, path: str, params: dict) -> list:
    all_rows, page = [], 1
    while True:
        p = {**params, "page": page, "limit": 2000}
        url = f"{server}{path}?{urllib.parse.urlencode(p)}"
        req = urllib.request.Request(url, headers={"X-Auth-Token": token})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read())
        rows = data.get("rows", [])
        all_rows.extend(rows)
        total = data.get("total", len(all_rows))
        if len(all_rows) >= total or not rows:
            break
        page += 1
    return all_rows


def read_offline_logins(path: str) -> list:
    """Логины из локального файла (по одному на строку) — для режима --offline-file.
    Пустые/пробельные строки пропускаются, пробелы по краям срезаются. API не трогается."""
    with open(path, encoding="utf-8", errors="replace") as f:
        return [line.strip() for line in f if line.strip()]


def collect_logins(creds: list, custom: list, dpapi: list) -> list:
    out: set = set()
    for row in list(creds) + list(custom) + list(dpapi):
        u = row.get("username") or ""
        if u and not is_skip_user(u) and is_clean_secret(u):
            out.add(u)
    return sorted(out)


def parse_rule(rule_str: str) -> tuple:
    """Разобрать строку доп.правила ('-b 2 -a 1', '-sb _ -a 1') в (sb, sa, b, a).

    Поддерживает те же флаги, что и основной запуск: -sb / -sa / -b / -a.
    Флаги комбинируются (порядок применения задаёт strip_login: sb -> sa -> b -> a).
    """
    rp = argparse.ArgumentParser(prog="--additional-rule", add_help=False)
    rp.add_argument("-sb", default=None)
    rp.add_argument("-sa", default=None)
    rp.add_argument("-b", type=int, default=0)
    rp.add_argument("-a", type=int, default=0)
    try:
        ns, extra = rp.parse_known_args(shlex.split(rule_str))
    except SystemExit:
        raise SystemExit(f"Некорректное --additional-rule: {rule_str!r}")
    if extra:
        raise SystemExit(
            f"Неизвестные токены в --additional-rule {rule_str!r}: {' '.join(extra)}")
    return (ns.sb, ns.sa, ns.b, ns.a)


def build_rules(args) -> list:
    """Список стрип-правил (sb, sa, b, a), которые прогоняются по каждому логину.

    - основное правило из -sb/-sa/-b/-a;
    - --add-original: правило без стрипа (None, None, 0, 0);
    - каждое --additional-rule: разобранный набор флагов.
    Дубликаты правил убираются (тот же логин по тому же правилу не гоняется дважды)."""
    rules = [(args.sb, args.sa, args.b, args.a)]
    if getattr(args, "add_original", False):
        rules.append((None, None, 0, 0))
    for rstr in (getattr(args, "additional_rule", None) or []):
        rules.append(parse_rule(rstr))
    seen, uniq = set(), []
    for r in rules:
        if r not in seen:
            seen.add(r)
            uniq.append(r)
    return uniq


def _glue_additional_rule(argv: list) -> list:
    """argparse не принимает значение, начинающееся с '-' (напр. '-b 2 -a 1'),
    как отдельный токен для --additional-rule. Склеиваем
    '--additional-rule VALUE' -> '--additional-rule=VALUE', чтобы работал
    привычный синтаксис в кавычках: --additional-rule "-b 2 -a 1"."""
    out, i = [], 0
    while i < len(argv):
        if argv[i] == "--additional-rule" and i + 1 < len(argv):
            out.append(f"--additional-rule={argv[i + 1]}")
            i += 2
        else:
            out.append(argv[i])
            i += 1
    return out


# ── On-disk unique sort (memory-bounded, cross-platform) ────────────────────

_SORT_CHUNK_LINES = 1_000_000  # lines held in RAM per chunk (bounds memory)
_MERGE_FANIN = 64              # max chunk files merged (and open) at once (bounds FDs)


def _write_chunk(buf: list, out_dir: Path) -> tuple:
    """Sort+dedup one in-RAM chunk, write it to a temp .chunk file. Return
    ``(path, unique_line_count)``."""
    buf = sorted(set(buf))
    cf = tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", delete=False, dir=str(out_dir), suffix=".chunk")
    cf.write("\n".join(buf))
    cf.write("\n" if buf else "")
    cf.close()
    return cf.name, len(buf)


def _iter_to_chunks(lines, out_dir: Path) -> list:
    """Stream `lines` into sorted+deduped chunk files on disk. Duplicates are
    dropped per chunk right away, so nothing piles up in RAM or in one giant
    intermediate temp file. Returns a list of ``(path, unique_count)`` tuples."""
    chunks: list = []
    buf: list = []
    for line in lines:
        buf.append(line)
        if len(buf) >= _SORT_CHUNK_LINES:
            chunks.append(_write_chunk(buf, out_dir))
            buf = []
    if buf:
        chunks.append(_write_chunk(buf, out_dir))
    return chunks


def _drain(path: str):
    """Yield the lines of a chunk file, then delete it — so disk is reclaimed
    progressively as the merge consumes each chunk, not all at the very end."""
    with open(path, encoding="utf-8") as h:
        for ln in h:
            yield ln.rstrip("\n")
    try:
        os.unlink(path)
    except OSError:
        pass


def _merge_pass(inputs: list, out_path, dedup: bool = True, progress=None) -> int:
    """K-way merge `inputs` (``(path, count)`` tuples) into `out_path`, dropping
    duplicates when `dedup`. Opens at most ``len(inputs)`` files at once, so the
    caller must keep that within the FD limit. Each input is deleted as it is
    drained. Returns the number of lines written."""
    written = 0
    try:
        prev = object()  # sentinel that never equals a real line
        with open(out_path, "w", encoding="utf-8") as out:
            for line in heapq.merge(*(_drain(p) for p, _ in inputs)):
                if progress:
                    progress.update()
                if not dedup or line != prev:
                    out.write(line + "\n")
                    prev = line
                    written += 1
    finally:
        # Safety net: drop any input left undrained (e.g. on an error mid-merge).
        for p, _ in inputs:
            try:
                os.unlink(p)
            except OSError:
                pass
    return written


def _merge_chunks(chunks: list, out_path: Path, out_dir: Path,
                  show_progress: bool = False) -> None:
    """Merge sorted `chunks` (``(path, count)`` tuples) into `out_path` with
    dedup, keeping at most ``_MERGE_FANIN`` files open at once. When there are
    more chunks than that, merge them in rounds of intermediate files first —
    this bounded fan-in is what avoids EMFILE ("too many open files") on large
    login lists. The final pass drives a "дедупликация" progress bar."""
    if not chunks:
        open(out_path, "w", encoding="utf-8").close()
        return

    # Collapse to <= _MERGE_FANIN chunks via intermediate merge rounds.
    while len(chunks) > _MERGE_FANIN:
        merged: list = []
        for i in range(0, len(chunks), _MERGE_FANIN):
            group = chunks[i:i + _MERGE_FANIN]
            tmp = tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", delete=False,
                dir=str(out_dir), suffix=".merge")
            tmp_name = tmp.name
            tmp.close()
            count = _merge_pass(group, tmp_name)
            merged.append((tmp_name, count))
        chunks = merged

    # Final pass → out_path, progress over the lines read in this pass.
    final_total = sum(c for _, c in chunks)
    mp = Progress(final_total, label="дедупликация") if show_progress else None
    _merge_pass(chunks, str(out_path), progress=mp)
    if mp:
        mp.done()


def _dedup_sort_python(src: str, out_path: Path, total_lines: int = 0,
                       show_progress: bool = False) -> None:
    """Pure-Python external merge sort with dedup — used when GNU sort is
    unavailable (e.g. on Windows, where `sort.exe` lacks -u/-o).

    Memory stays bounded to ~_SORT_CHUNK_LINES and open file descriptors to
    ~_MERGE_FANIN. Byte-for-byte order matches `LC_ALL=C sort` because UTF-8
    byte order equals Unicode code-point order (Python's default str ordering).

    Two optional progress bars: "сортировка" over the read/chunk pass
    (denominator ``total_lines``) and "дедупликация" over the final merge."""
    sp = Progress(total_lines, label="сортировка") if show_progress else None

    def _lines():
        with open(src, encoding="utf-8") as f:
            for line in f:
                if sp:
                    sp.update()
                yield line.rstrip("\n")

    chunks = _iter_to_chunks(_lines(), out_path.parent)
    if sp:
        sp.done()
    _merge_chunks(chunks, out_path, out_path.parent, show_progress=show_progress)


_GNU_SORT = None


def _have_gnu_sort() -> bool:
    """True iff GNU coreutils `sort` is on PATH (cached for the process). Only
    GNU sort gives us the `-u`/`-o` + stdin streaming we rely on; Windows
    `sort.exe` and busybox do not qualify → we use the Python external sort."""
    global _GNU_SORT
    if _GNU_SORT is None:
        try:
            r = subprocess.run(
                ["sort", "--version"], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)
            out = (r.stdout or b"").lower()
            _GNU_SORT = r.returncode == 0 and (b"coreutils" in out or b"gnu" in out)
        except (OSError, subprocess.SubprocessError):
            _GNU_SORT = False
    return _GNU_SORT


def _sort_stream_gnu(lines, out_path: Path) -> None:
    """Feed `lines` straight into `sort -u` over a pipe (no giant temp file on
    disk) and let GNU sort do the external, memory- and FD-bounded merge into
    `out_path`."""
    p = subprocess.Popen(
        ["sort", "-u", "-o", str(out_path)], stdin=subprocess.PIPE,
        encoding="utf-8", env={**os.environ, "LC_ALL": "C"})
    try:
        w = p.stdin
        for line in lines:
            w.write(line)
            w.write("\n")
    finally:
        if p.stdin is not None:
            p.stdin.close()
    rc = p.wait()
    if rc != 0:
        raise RuntimeError(f"external sort failed (exit {rc})")


def write_sorted_unique(lines, out_path: Path, out_dir: Path,
                        show_progress: bool = False) -> None:
    """Consume the `lines` iterable once and write a sorted, de-duplicated file
    to `out_path`. Uses GNU `sort -u` streamed over a pipe when available (fast,
    no intermediate temp file); otherwise a pure-Python external merge sort with
    bounded memory, bounded open FDs and progressive chunk deletion. Either way
    peak disk stays close to the size of the unique output — no full copy of the
    raw (duplicate-heavy) candidate stream is ever materialised."""
    if _have_gnu_sort():
        _sort_stream_gnu(lines, out_path)
    else:
        chunks = _iter_to_chunks(lines, out_dir)
        _merge_chunks(chunks, out_path, out_dir, show_progress=show_progress)


def dedup_sort_file(src: str, out_path: Path, total_lines: int = 0,
                    show_progress: bool = False) -> None:
    """Unique-sort an existing file `src` into `out_path`. Streams the file
    through ``write_sorted_unique`` so it shares the GNU/Python code paths.

    ``total_lines`` / ``show_progress`` drive a "сортировка" progress bar over
    the read pass (plus "дедупликация" on the Python path)."""
    sp = Progress(total_lines, label="сортировка") if show_progress else None

    def _lines():
        with open(src, encoding="utf-8") as f:
            for line in f:
                if sp:
                    sp.update()
                yield line.rstrip("\n")

    write_sorted_unique(_lines(), out_path, out_path.parent,
                        show_progress=show_progress)
    if sp:
        sp.done()


# ── Progress bar (stdlib-only, works on Windows and Linux terminals) ─────────

class Progress:
    """Minimal, dependency-free progress indicator for the mutation loop.

    Writes to a stream (stderr by default) so stdout stays clean for piping.
    Uses only a carriage return (``\\r``) — no ANSI escape codes — because that
    is the one in-place-update mechanism that behaves identically in cmd.exe,
    PowerShell, Windows Terminal and every Linux terminal. When the stream is
    not a TTY (piped / cron), it prints one plain line per 10% milestone instead
    of spamming carriage returns into a log file.
    """

    def __init__(self, total: int, label: str = "", stream=None, enabled=None):
        self.total = max(int(total), 0)
        self.label = label
        self.stream = stream if stream is not None else sys.stderr
        self.n = 0
        self.width = 30
        self.is_tty = bool(getattr(self.stream, "isatty", lambda: False)())
        # On by default; TTY-ness only selects the render style (live bar vs
        # 10%-milestone lines), not whether progress runs at all.
        self.enabled = (True if enabled is None else enabled) and self.total > 0
        self._digits = len(str(self.total))
        self._last_pct = -1
        self._rendered = False  # any in-place bar drawn? (guards done() newline)

    def update(self, step: int = 1) -> None:
        self.n += step
        if not self.enabled:
            return
        pct = self.n * 100 // self.total
        if pct == self._last_pct:
            return
        self._last_pct = pct
        if self.is_tty:
            filled = self.width * self.n // self.total
            bar = "#" * filled + "-" * (self.width - filled)
            self.stream.write(
                f"\r[{bar}] {pct:3d}% ({self.n:>{self._digits}}/{self.total}) {self.label}")
            self.stream.flush()
            self._rendered = True
        elif pct and pct % 10 == 0:  # non-TTY: one line per 10% milestone (log-friendly)
            self.stream.write(f"[*] {pct:3d}% ({self.n}/{self.total}) {self.label}\n")
            self.stream.flush()

    def done(self) -> None:
        if self._rendered and self.is_tty:
            self.stream.write("\n")
            self.stream.flush()


def _parse_args(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    argv = _glue_additional_rule(list(argv))
    ap = argparse.ArgumentParser(
        prog="dicgenerat",
        description="Генератор словарей для credential-спрея (сервер PenHub).")
    ap.add_argument("-ws", "--workspace", help="Override воркспейса из конфига")
    ap.add_argument("-o", "--out", default=".", help="Каталог вывода (default: cwd)")
    ap.add_argument("-sb", default=None, help="Срезать первый слева SEP и всё до него")
    ap.add_argument("-sa", default=None, help="Срезать последний SEP и всё после него")
    ap.add_argument("-b", type=int, default=0, help="Срезать ровно N символов спереди")
    ap.add_argument("-a", type=int, default=0, help="Срезать ровно N символов сзади")
    ap.add_argument("--add-original", action="store_true",
                    help="Дополнительно прогнать логины без стрипа (-a/-b/сепараторов) и смержить")
    ap.add_argument("--additional-rule", action="append", default=None, metavar="RULE",
                    help='Доп. набор стрип-правил в кавычках, напр. --additional-rule "-b 2 -a 1" '
                         "(можно указывать несколько раз)")
    ap.add_argument("--offline-file", default=None,
                    help="Взять логины из локального файла (по одному на строку), без обращения к API")
    ap.add_argument("--no-progress", action="store_true",
                    help="Не показывать прогресс-бар")
    return ap.parse_args(argv)


def main(argv=None) -> int:
    args = _parse_args(argv)

    if args.offline_file:
        # Offline: логины из файла, к API не обращаемся (конфиг/сервер не нужны).
        logins = read_offline_logins(args.offline_file)
        ws_name = args.workspace or Path(args.offline_file).stem
        creds = [{"username": u} for u in logins]
        custom, dpapi = [], []
    else:
        config = load_config(CONF_FILE)
        ws_name = args.workspace or config["workspace"]
        token = _token(config["password"])
        server = config["server"]
        ws_id = resolve_workspace(server, token, ws_name)
        creds = fetch_all(server, token, "/api/credentials",
                          {"workspace_id": ws_id, "hide_guest": "false"})
        custom = fetch_all(server, token, "/api/custom_creds", {"workspace_id": ws_id})
        dpapi = fetch_all(server, token, "/api/dpapi", {"workspace_id": ws_id})

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    # File 1 — base (small, in-memory set)
    base = build_base(creds, custom, dpapi)
    base_path = out_dir / f"{ws_name}_base.txt"
    base_path.write_text("\n".join(base) + ("\n" if base else ""), encoding="utf-8")

    # File 2 — mutated. Candidates (основное правило + --add-original +
    # --additional-rule) стримятся напрямую в unique-sort (GNU `sort -u` через
    # pipe, либо чистый Python external merge sort) — БЕЗ гигантского
    # промежуточного temp-файла, поэтому и память, и место на диске остаются
    # ограниченными даже на очень больших списках логинов.
    logins = collect_logins(creds, custom, dpapi)
    rules = build_rules(args)
    years = years_since(datetime.date.today().year)
    mut_path = out_dir / f"{ws_name}_mutated.txt"
    prog = Progress(len(logins), label="логинов",
                    enabled=False if args.no_progress else None)

    def _candidates():
        for login in logins:
            for sb, sa, b, a in rules:
                for cand in mutate_login(login, sb, sa, b, a, CHARSET_B, years):
                    yield cand
            prog.update()

    # "логинов" progress advances as the generator is consumed (during chunking,
    # or while feeding GNU sort); "дедупликация" shows on the Python merge path.
    write_sorted_unique(_candidates(), mut_path, out_dir,
                        show_progress=not args.no_progress)
    prog.done()

    def _count(p):
        with open(p, encoding="utf-8") as f:
            return sum(1 for _ in f)

    print(f"[+] {base_path}  ({len(base)} строк)")
    print(f"[+] {mut_path}  ({_count(mut_path)} строк)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
