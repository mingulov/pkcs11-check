"""Text I/O must name its encoding, or it silently means "whatever the locale says".

Python's text mode defaults to the locale encoding. On Linux that is UTF-8, so an omitted
`encoding=` is invisible; on a stock Windows it is cp1252, where byte 0x81 is *undefined* and
decoding raises. That asymmetry is why this class of bug reaches Windows users and CI while
every local Linux run is green.

It really happened: the smoke-windows job failed 39 meta-tests, 17 of them with the identical
`UnicodeDecodeError: 'charmap' codec can't decode byte 0x81 in position 39420`, because guard
tests read project sources with a bare `read_text()` and one source file contains `10⁶`
(U+2076, whose UTF-8 continuation byte is 0x81). Four *product* sites had the same defect in
`subprocess.run(..., text=True)`, which decodes a child's output with the locale codec -- so a
provider or child emitting any non-ASCII byte would crash the harness on Windows.

The fix is to say `encoding="utf-8"` and mean it. UTF-8 mode (PYTHONUTF8=1) would also make
the symptom disappear, but it was deliberately NOT used: a real Windows user does not have it
set, so relying on it would hide exactly the class of defect this project exists to surface.

Binary mode is exempt -- it has no encoding. Everything else must be explicit.

This guard is a heuristic over this repo's call shapes, not a type checker: AST
cannot tell what a receiver variable is. Binary-ness is judged only from the
mode-position literal, never from a filename or other argument text (the ``b``
in ``build.log`` once exempted a text write). Known bytes-opening APIs are
exempt: ``gzip``/``bz2``/``lzma`` module ``open`` (their ``r``/``w`` modes are
binary; only an explicit ``t`` mode is text), ``tarfile.open``, and member opens
on receivers named like archives (``archive``/``zf``/``tf``/``*zip*``/``*tar*``).
Known text-capable APIs flag unless the mode literal is binary: builtin
``open``, ``io.open``, ``os.fdopen``, and ``Path.open`` (``Path(...)`` calls,
``*path*`` receivers, and path-division receivers). Any other ``.open``
receiver fails toward flagging when a visible mode-position literal is a text
mode, and is left alone when no mode is visible (a bare ``receiver.open()``
may be a binary member stream). A variable mode on a known text-capable API
flags (binary cannot be proven); on an unknown receiver it is left alone.
"""

from __future__ import annotations

import ast
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_TREES = (_ROOT / "src", _ROOT / "tests", _ROOT / "scripts")

#: Calls that open a text stream and therefore need an encoding.
_PATH_TEXT_METHODS = frozenset({"read_text", "write_text"})
#: Calls that decode a child process's output when asked for text.
_SUBPROCESS_FUNCS = frozenset({"run", "Popen", "check_output", "call", "check_call"})
_TEXT_FLAGS = frozenset({"text", "universal_newlines"})
#: Modules whose ``open`` yields bytes unless the mode carries an explicit ``t``.
_BYTES_MODULES = frozenset({"gzip", "bz2", "lzma"})
#: Modules whose ``open`` yields a binary container stream (``os``: raw fds).
_BINARY_MODULES = frozenset({"tarfile", "zipfile", "os"})
#: Receiver names that mark a zip/tar member stream (always binary).
_ARCHIVE_NAMES = frozenset({"archive", "zf", "tf"})


def _kwarg(call: ast.Call, name: str) -> ast.keyword | None:
    return next((k for k in call.keywords if k.arg == name), None)


def _const_str(expr: ast.expr) -> str | None:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return str(expr.value)
    return None


def _mode_literal(call: ast.Call, index: int) -> str | None:
    """The literal at one callee's mode position, else None.

    The position differs by callee: builtin ``open(file, mode)``, ``io.open``
    and ``os.fdopen`` put mode second (index 1), while ``Path.open(mode)``
    puts it first (index 0); a ``mode=`` kwarg wins for both. Only that one
    position is ever consulted -- judging every string argument is what made
    the ``b`` in ``build.log`` look like a binary mode. None covers both an
    absent mode and a non-literal mode.
    """
    mode = _kwarg(call, "mode")
    if mode is not None:
        return _const_str(mode.value)
    if len(call.args) > index:
        return _const_str(call.args[index])
    return None


def _is_binary_literal(mode: str | None) -> bool:
    # ":" catches tarfile's "r:gz"/"w:bz2", which are binary despite carrying no "b".
    return mode is not None and ("b" in mode or ":" in mode)


def _attr_name(func: ast.expr) -> str | None:
    return func.attr if isinstance(func, ast.Attribute) else None


def _simple_name(expr: ast.expr) -> str | None:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return None


def _receiver_is_path_like(receiver: ast.expr) -> bool:
    if isinstance(receiver, ast.Call):
        callee = _simple_name(receiver.func)
        return callee is not None and callee.endswith("Path")
    if isinstance(receiver, ast.BinOp) and isinstance(receiver.op, ast.Div):
        return True
    name = _simple_name(receiver)
    return name is not None and "path" in name.lower()


def _receiver_is_archive_like(receiver: ast.expr) -> bool:
    if isinstance(receiver, ast.Call):
        return _simple_name(receiver.func) in {"ZipFile", "TarFile"}
    name = _simple_name(receiver)
    if name is None:
        return False
    lowered = name.lower()
    return lowered in _ARCHIVE_NAMES or "zip" in lowered or "tar" in lowered or "archive" in lowered


def _looks_like_mode(value: str) -> bool:
    return bool(value) and all(c in "rwxatb+:" for c in value) and any(c in "rwxa" for c in value)


def _unknown_open_mode(call: ast.Call) -> str | None:
    """Visible mode literal for an ``.open`` receiver of unknown type, else None.

    Two positional args put the mode second (file-first shapes); a single
    positional arg counts as a mode only when it looks like one, so a lone
    filename or member name is never judged as a mode.
    """
    if _kwarg(call, "mode") is not None:
        return _mode_literal(call, 1)
    if len(call.args) >= 2:
        return _const_str(call.args[1])
    if len(call.args) == 1:
        only = _const_str(call.args[0])
        if only is not None and _looks_like_mode(only):
            return only
    return None


def offenders_in(source: str, label: str) -> list[str]:
    """Return `label:line  reason` for every implicit-encoding text call."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        if _kwarg(node, "encoding") is not None:
            continue
        attr = _attr_name(node.func)
        name = node.func.id if isinstance(node.func, ast.Name) else attr
        receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
        receiver_name = receiver.id if isinstance(receiver, ast.Name) else None

        if attr in _PATH_TEXT_METHODS:
            found.append(f"{label}:{node.lineno}  .{attr}() without encoding=")
        elif isinstance(node.func, ast.Name) and name == "open":
            # Builtin open(file, mode): a missing mode means text mode, so it
            # needs an encoding; only a binary mode literal exempts it.
            if not _is_binary_literal(_mode_literal(node, 1)):
                found.append(f"{label}:{node.lineno}  open() in text mode without encoding=")
        elif attr == "fdopen" or (isinstance(node.func, ast.Name) and name == "fdopen"):
            # os.fdopen(fd, mode): same text-by-default contract as builtin open.
            if not _is_binary_literal(_mode_literal(node, 1)):
                found.append(f"{label}:{node.lineno}  fdopen() in text mode without encoding=")
        elif attr == "open" and receiver is not None:
            if receiver_name in _BYTES_MODULES:
                # gzip/bz2/lzma .open(file, mode): binary unless mode says text.
                mode = _mode_literal(node, 1)
                if mode is not None and "t" in mode and not _is_binary_literal(mode):
                    found.append(f"{label}:{node.lineno}  .open() in text mode without encoding=")
            elif receiver_name in _BINARY_MODULES or receiver_name == "io":
                # tarfile/zipfile module opens and os.open (raw fds) take no
                # encoding; io.open is builtin open under another name.
                if receiver_name == "io" and not _is_binary_literal(_mode_literal(node, 1)):
                    found.append(f"{label}:{node.lineno}  .open() in text mode without encoding=")
            elif _receiver_is_path_like(receiver):
                # Path.open(mode): judged at the first position; an absent or
                # variable mode cannot prove binary, so it flags.
                if not _is_binary_literal(_mode_literal(node, 0)):
                    found.append(f"{label}:{node.lineno}  .open() in text mode without encoding=")
            elif _receiver_is_archive_like(receiver):
                # Zip/tar member stream: always binary, takes no encoding.
                pass
            else:
                # Unknown receiver: fail toward flagging on a visible text
                # mode literal; a bare call may be a binary member stream.
                mode = _unknown_open_mode(node)
                if mode is not None and not _is_binary_literal(mode):
                    found.append(f"{label}:{node.lineno}  .open() in text mode without encoding=")
        elif attr in _SUBPROCESS_FUNCS or name in _SUBPROCESS_FUNCS:
            asks_text = any(
                k.arg in _TEXT_FLAGS and isinstance(k.value, ast.Constant) and k.value.value
                for k in node.keywords
            )
            if asks_text:
                found.append(f"{label}:{node.lineno}  subprocess text=True without encoding=")
    return found


def test_no_implicit_text_encoding() -> None:
    bad: list[str] = []
    for tree in _TREES:
        for path in sorted(tree.rglob("*.py")):
            rel = path.relative_to(_ROOT).as_posix()
            bad.extend(offenders_in(path.read_text(encoding="utf-8"), rel))
    assert not bad, (
        "text I/O without an explicit encoding (locale-dependent; breaks on cp1252 Windows):\n"
        + "\n".join("  " + b for b in bad)
    )


def test_detector_actually_fires() -> None:
    """A guard that cannot fail is not a guard.

    Without this, a bug in the AST walk above would make the suite silently green on a
    codebase full of offenders -- which is exactly the failure mode this file exists to stop.
    """
    sample = (
        "import subprocess\n"
        "from pathlib import Path\n"
        "Path('a').read_text()\n"
        "Path('b').write_text('x')\n"
        "open('c').read()\n"
        "Path('d').open('w').write('x')\n"
        "subprocess.run(['x'], text=True)\n"
        "open('build.log', 'w')\n"
        "Path('build.log').open('w')\n"
        "io.open('build.log', 'w')\n"
        "os.fdopen(fd, 'w')\n"
    )
    assert len(offenders_in(sample, "sample.py")) == 9

    clean = (
        "import subprocess\n"
        "from pathlib import Path\n"
        "Path('a').read_text(encoding='utf-8')\n"
        "Path('b').write_text('x', encoding='utf-8')\n"
        "open('c', encoding='utf-8').read()\n"
        "open('d', 'rb').read()\n"
        "Path('e').open('wb').write(b'x')\n"
        "tarfile.open('f', mode='r:gz')\n"
        "tarfile.open('f', 'w')\n"
        "gzip.open(gz, 'r')\n"
        "bz2.open('f', 'w')\n"
        "lzma.open('f', 'r')\n"
        "archive.open('entry', 'w')\n"
        "io.open('d', 'rb')\n"
        "os.fdopen(fd, 'wb')\n"
        "subprocess.run(['x'], text=True, encoding='utf-8')\n"
        "subprocess.run(['x'], capture_output=True)\n"
    )
    assert offenders_in(clean, "clean.py") == []
