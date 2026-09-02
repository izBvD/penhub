"""Shared filter for dropping mojibake / binary-blob junk from spray wordlists.

DPAPI secrets are decrypted blobs; some rows are not real passwords but binary
data decoded as text, e.g. ``HÝTÄå[ô`` or `` Æ|ÚVËîöß…``. Such strings only bloat
spray lists and the HashKiller dictionary, so they are filtered out at the point
where password/login lists are built.

Policy (deliberately conservative for a RU-focused pentest tool): a value is
"clean" only if every character is printable ASCII (0x20–0x7E) or Cyrillic
(U+0400–U+04FF). Everything else — C0/C1 control bytes, Latin-1 accented letters,
symbols (© ¥ × ½ …), CJK ideographs — is treated as junk. This is intentionally
strict: it also drops legitimate accented-Latin passwords (é, ü, ñ). Widen
``_ALLOWED_RANGES`` if a project needs another script.
"""

# Inclusive (lo, hi) codepoint ranges considered valid password characters.
_ALLOWED_RANGES = (
    (0x20, 0x7E),      # printable ASCII (space … ~)
    (0x0400, 0x04FF),  # Cyrillic
)


def is_clean_secret(s: str) -> bool:
    """True if ``s`` is a non-empty string whose every character is allowed.

    Empty / None → False (nothing to spray). Mojibake and CJK → False.
    """
    if not s:
        return False
    for ch in s:
        o = ord(ch)
        if not any(lo <= o <= hi for lo, hi in _ALLOWED_RANGES):
            return False
    return True
