"""Empty Linux/Debian fixture root: explicit files only; no provider configurations.

No retry outside this boundary. This backend currently targets glibc x86-64.
The Python standard library is system-supplied; user paths, site-packages,
credential stores, token DBs, device files and system configuration are not mounted.
"""

import platform
import re
import sys
from pathlib import Path

from .elf import missing_dependencies
from .isolation import FixtureUnavailableError
from .metadata_schedule import encode
from .schema import Pins

ARCHLIB = Path("/usr/lib/x86_64-linux-gnu")
RUNTIME = (
    "libm.so.6",
    "libz.so.1",
    "libexpat.so.1",
    "libc.so.6",
    "libffi.so.8",
    "libseccomp.so.2",
    "libcrypto.so.3",
    "libuuid.so.1",
    "libbz2.so.1.0",
    "liblzma.so.5",
    "libgcc_s.so.1",
    "libzstd.so.1",
    "libstdc++.so.6",
)
# Versioned NSS reference fixture. No cert DB, token labels or host configuration.
NSS = (
    "libsqlite3.so.0",
    "libnssutil3.so",
    "libplc4.so",
    "libplds4.so",
    "libnspr4.so",
    "libfreeblpriv3.so",
    "libfreeblpriv3.chk",
    "libfreebl3.so",
    "libfreebl3.chk",
    "libsoftokn3.chk",
    "libnssdbm3.so",
    "libnssdbm3.chk",
)


def command(
    module: Path,
    mode: str,
    strategy: str,
    ceiling: int,
    seconds: int,
    slot: int,
    expected: str = "",
    fixture: str = "standard",
    prior_mask: int = 0,
    pinned: Pins = (),
    info_limit: int = 0,
    info_targets: tuple[int, ...] | None = None,
) -> list[str]:
    if sys.platform != "linux" or platform.machine() != "x86_64":
        raise FixtureUnavailableError("unsupported-platform")
    # Use OS runtime, not a developer's personal Python installation/virtualenv.
    py = Path("/usr/bin/python3").resolve()
    match = re.fullmatch(r"python3\.(\d+)", py.name)
    if not match or int(match[1]) < 12:
        raise FixtureUnavailableError("system-python-3.12-or-newer-required")
    std = Path("/usr/lib") / py.name
    if not Path("/usr/bin/bwrap").is_file() or not std.is_dir():
        raise FixtureUnavailableError("fixture-runtime-unavailable")
    name = module.name
    if not re.fullmatch(r"[a-zA-Z0-9_+-][a-zA-Z0-9_+.\-]{0,100}\.so(?:\.\d+)*", name):
        raise FixtureUnavailableError("expected-shared-library")
    if mode != "selfcheck" and (
        not module.is_file() or not 1 <= module.stat().st_size <= 128 << 20
    ):
        raise FixtureUnavailableError("module-unavailable-or-too-large")
    if fixture not in ("standard", "nss-nodb", "softhsm-readonly") or (
        fixture == "nss-nodb" and (name != "libsoftokn3.so" or not expected)
    ):
        raise FixtureUnavailableError("nss-nodb-needs-pinned-softoken")
    if (fixture == "softhsm-readonly") != bool(pinned):
        raise FixtureUnavailableError("specify-disposable-fixture-store")
    if fixture == "softhsm-readonly" and (name != "libsofthsm2.so" or not expected):
        raise FixtureUnavailableError("softhsm-readonly-needs-pinned-module")
    package = Path(__file__).resolve().parents[1]
    # Only importable Python product sources. Avoid project, package parent,
    # editable-install roots or tests wholesale, and never mount symlink targets.
    dirs = ("active", "raw", "core")
    sources = [package / "__init__.py", *[p for d in dirs for p in (package / d).glob("*.py")]]
    if any(p.is_symlink() or not p.is_file() for p in sources):
        raise FixtureUnavailableError("unverified-source")
    argv = [
        "/usr/bin/bwrap",
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--disable-userns",
        "--assert-userns-disabled",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--dir",
        "/fixture",
        "--dir",
        "/app",
    ]

    def mount(src: Path | str, dst: Path | str) -> None:
        if not Path(src).is_file() and not Path(src).is_dir():
            raise FixtureUnavailableError("fixture-runtime-unavailable")
        argv.extend(("--ro-bind", str(src), str(dst)))

    if pinned:
        argv.extend(("--setenv", "SOFTHSM2_CONF", "/fixture/softhsm.conf"))
        for fd, guest in pinned:
            # Generated public config is a sealed anonymous file, never provider
            # data. bwrap needs its data form; actual token files stay FD-bound.
            opt = "--ro-bind-data" if guest == "/fixture/softhsm.conf" else "--ro-bind-fd"
            argv.extend((opt, str(fd), guest))
    mount(py, "/usr/bin/" + py.name)
    mount(std, str(std))
    mount(ARCHLIB / "ld-linux-x86-64.so.2", "/lib64/ld-linux-x86-64.so.2")
    for src in sources:
        mount(src, Path("/app/pkcs11_check") / src.relative_to(package))
    mounted = {"ld-linux-x86-64.so.2": ARCHLIB / "ld-linux-x86-64.so.2"}
    for leaf in RUNTIME + (NSS if name in ("libsoftokn3.so", "libnssckbi.so") else ()):
        if (ARCHLIB / leaf).is_file():
            mount(ARCHLIB / leaf, "/lib/x86_64-linux-gnu/" + leaf)
            if not leaf.endswith(".chk"):
                mounted[leaf] = ARCHLIB / leaf
    # A missing implicit dynamic dependency is a packaging limitation, not a
    # module initialization verdict. This analyzes data and never calls ldd.
    if missing_dependencies([module, py, *mounted.values()], mounted):
        raise FixtureUnavailableError("fixture-missing-elf-dependency")
    mount(module, Path("/fixture") / name)
    entry = (
        "import sys;sys.path.insert(0,'/app');from pkcs11_check.active.worker import main;main()"
    )
    return argv + [
        "--remount-ro",
        "/",
        "--chdir",
        "/fixture",
        "/usr/bin/" + py.name,
        "-ISB",
        "-c",
        entry,
        name,
        mode,
        strategy,
        str(ceiling),
        str(seconds),
        str(slot),
        expected,
        fixture,
        str(prior_mask),
        encode(info_limit, info_targets),
    ]
