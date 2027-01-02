"""The text of a settings file that a user wrote, also on Windows."""

from __future__ import annotations

import codecs


def settings_text(data: bytes) -> str:
    """Decode a file. A mark at its beginning names the encoding, as PowerShell 5 writes it.

    Without a mark it is UTF-8. ``UnicodeDecodeError`` for another encoding.
    """
    wide = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    return data.decode("utf-16" if wide else "utf-8-sig")
