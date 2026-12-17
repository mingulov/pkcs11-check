"""Inert only. No provider library appears in this command or mount list."""

import json
import os
import selectors
import signal
import subprocess
import sys
import time
from pathlib import Path

root = Path(__file__).resolve().parents[2]
base = Path("/usr/lib/x86_64-linux-gnu")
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
    "--perms",
    "0555",
    "--dir",
    "/checked",
    "--dir",
    "/usr",
    "--dir",
    "/usr/lib",
    "--dir",
    "/usr/bin",
    "--dir",
    "/lib",
    "--dir",
    "/lib64",
]
for src, dst in [
    (Path("/usr/bin/python3.13"), "/usr/bin/python3.13"),
    (Path("/usr/lib/python3.13"), "/usr/lib/python3.13"),
    (base / "ld-linux-x86-64.so.2", "/lib64/ld-linux-x86-64.so.2"),
    (root / "src/pkcs11_check/active/isolation.py", "/checked/isolation.py"),
    (root / "tests/active/sentinels/public.txt", "/checked/public.txt"),
    (root / "tests/active/composite_inert.py", "/checked/main.py"),
    *[
        (base / name, "/lib/x86_64-linux-gnu/" + name)
        for name in (
            "libm.so.6",
            "libz.so.1",
            "libexpat.so.1",
            "libc.so.6",
            "libffi.so.8",
            "libseccomp.so.2",
        )
    ],
]:
    argv += ["--ro-bind", str(src), dst]
argv += [
    "--remount-ro",
    "/",
    "--chdir",
    "/checked",
    "/usr/bin/python3.13",
    "-ISB",
    "/checked/main.py",
]
if "--deadline" in sys.argv:
    argv.append("--hold")
p = subprocess.Popen(
    argv,
    stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    env={},
    close_fds=True,
    start_new_session=True,
)
if "--deadline" in sys.argv:
    sel = selectors.DefaultSelector()
    sel.register(p.stdout, selectors.EVENT_READ)
    if not sel.select(3):
        p.kill()
        p.wait()
        raise RuntimeError("no confinement preflight")
    line = p.stdout.readline()
    assert all(json.loads(line).values()), line
    seen = {p.pid}
    todo = [p.pid]
    while todo:
        n = todo.pop()
        children = subprocess.run(
            ["/usr/bin/ps", "-o", "pid=", "--ppid", str(n)], capture_output=True, check=False
        ).stdout.split()
        for raw in children:
            c = int(raw)
            if c not in seen:
                seen.add(c)
                todo.append(c)
    assert len(seen) >= 2, seen
    start = time.monotonic()
    os.killpg(p.pid, signal.SIGKILL)
    p.wait(timeout=2)

    def live(n):
        try:
            return Path(f"/proc/{n}/stat").read_text().split(") ", 1)[1][0] not in ("Z", "X")
        except FileNotFoundError:
            return False

    while any(live(n) for n in seen) and time.monotonic() - start < 2:
        time.sleep(0.01)
    assert not any(live(n) for n in seen)
    print(
        "forced deadline: observed",
        len(seen),
        "processes; no survivors;",
        round(time.monotonic() - start, 3),
        "seconds",
    )
else:
    try:
        out, err = p.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        raise
    print("return", p.returncode, "control", out.decode()[:2500], "setup", err.decode()[:350])
    sys.exit(p.returncode)
