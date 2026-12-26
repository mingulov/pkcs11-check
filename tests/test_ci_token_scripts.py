"""The scripts that make several tokens for a CI job or a local run, with stand-in programs."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from pkcs11_check.core.worker_config import read_worker_config

_GITHUB = Path(__file__).resolve().parents[1] / ".github"

pytestmark = pytest.mark.skipif(
    not Path("/dev/shm").is_dir() or not all(map(shutil.which, ("bash", "curl", "python3"))),
    reason="the scripts run on Linux with bash, curl and python3",
)

#: Stands in for `dotnet BouncyHsm.dll`: an HTTP server that knows POST /Slot.
_SERVER = """\
import http.server, json, os, pathlib, sys, threading
state = pathlib.Path(os.environ["STATE"])
starts = len(list(state.glob("start*")))
(state / f"start{starts}").write_text(
    os.environ["ASPNETCORE_URLS"] + " " + os.environ["BouncyHsmSetup__TcpEndpoint__Endpoint"])
if os.environ["MODE"] == "broken":
    sys.exit("no such framework")
if os.environ["MODE"] == "port-taken" and starts == 0:
    sys.exit("SocketException (98): Address already in use")
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_error(404)
    def do_POST(self):
        token = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["Token"]
        with (state / "slots").open("a") as out:
            print(token["Label"], token["UserPin"], file=out)
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers()
        self.wfile.write(b"{}")
    def log_message(self, *args): pass
port = int(os.environ["ASPNETCORE_URLS"].rsplit(":", 1)[1])
server = http.server.HTTPServer(("127.0.0.1", port), Handler)
if os.environ["MODE"] == "dies":
    def watch():
        while not (state / "command-runs").exists(): pass
        print("server: out of memory", flush=True); os._exit(1)
    threading.Thread(target=watch, daemon=True).start()
server.serve_forever()
"""


def _program(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)
    return path


def _bouncyhsm(
    tmp_path: Path, mode: str, count: int, command: str
) -> subprocess.CompletedProcess[str]:
    release = tmp_path / "release"
    release.mkdir()
    (tmp_path / "server.py").write_text(_SERVER, encoding="utf-8")
    dotnet = _program(
        tmp_path / "dotnet", f'#!/bin/sh\nexec "{sys.executable}" "{tmp_path}/server.py"\n'
    )
    return subprocess.run(
        ["bash", str(_GITHUB / "bouncyhsm/with-tokens.sh"), str(release), str(count)]
        + ["bash", "-c", command, "command"],
        env={**os.environ, "DOTNET": str(dotnet), "STATE": str(tmp_path), "MODE": mode},
        capture_output=True,
        encoding="utf-8",
        errors="backslashreplace",
        timeout=50,
    )


def test_one_bouncyhsm_server_gets_a_slot_for_every_worker(tmp_path: Path) -> None:
    keep = f'cp "$2" "{tmp_path}/workers.toml"; echo "$@ [$BOUNCY_HSM_CFG_STRING]"; exit 7'
    done = _bouncyhsm(tmp_path, "good", 3, keep)
    assert done.returncode == 7, done.stderr
    assert "--worker-config" in done.stdout and "--workers 3 [Server=127.0.0.1; Port=" in (
        done.stdout
    )
    workers = read_worker_config(tmp_path / "workers.toml")
    assert [w.uri for w in workers] == [f"pkcs11:token=pkcs11-check-{i}" for i in (1, 2, 3)]
    slots = (tmp_path / "slots").read_text(encoding="utf-8").splitlines()
    assert slots == [f"pkcs11-check-{i} 1234" for i in (1, 2, 3)]
    assert len(list(tmp_path.glob("start*"))) == 1


def test_a_port_that_was_taken_meanwhile_gets_another_try(tmp_path: Path) -> None:
    done = _bouncyhsm(tmp_path, "port-taken", 1, "exit 0")
    assert done.returncode == 0, done.stderr
    first, second = (p.read_text(encoding="utf-8") for p in sorted(tmp_path.glob("start*")))
    assert first != second


def test_a_bouncyhsm_server_that_does_not_start_shows_its_log(tmp_path: Path) -> None:
    done = _bouncyhsm(tmp_path, "broken", 1, "echo ran")
    assert done.returncode == 3
    assert "did not start" in done.stderr and "no such framework" in done.stderr
    assert "ran" not in done.stdout
    assert len(list(tmp_path.glob("start*"))) == 1


def test_a_bouncyhsm_server_that_dies_stops_the_command(tmp_path: Path) -> None:
    command = f'echo "$2"; touch "{tmp_path}/command-runs"; exec sleep 300'
    done = _bouncyhsm(tmp_path, "dies", 1, command)
    assert done.returncode == 3
    assert "ended before the tests" in done.stderr and "out of memory" in done.stderr
    assert done.stdout.startswith("/dev/shm/bouncyhsm.")
    assert not Path(done.stdout.strip()).parent.exists()


def _haskoki(tmp_path: Path, tool: str, command: str) -> subprocess.CompletedProcess[str]:
    _program(tmp_path / "bin/haskoki-ctl", tool)
    return subprocess.run(
        ["bash", str(_GITHUB / "haskoki/with-tokens.sh"), str(tmp_path), "2"]
        + ["bash", "-c", command, "command"],
        capture_output=True,
        encoding="utf-8",
        errors="backslashreplace",
        timeout=50,
    )


def test_every_haskoki_worker_gets_a_store_of_its_own(tmp_path: Path) -> None:
    done = _haskoki(
        tmp_path, '#!/bin/sh\nmkdir "$4"\n', f'cp "$2" "{tmp_path}/workers.toml"; exit 5'
    )
    assert done.returncode == 5, done.stderr
    stores = [w.env["HASKOKI_CONFIG"] for w in read_worker_config(tmp_path / "workers.toml")]
    assert len(set(stores)) == 2 and all(s.startswith("/dev/shm/haskoki.") for s in stores)
    assert not any(Path(store).parents[1].exists() for store in stores)


def test_a_haskoki_token_that_cannot_be_made_stops_the_job(tmp_path: Path) -> None:
    done = _haskoki(tmp_path, "#!/bin/sh\necho no space left\nexit 1\n", "echo ran")
    assert done.returncode == 1 and "no space left" in done.stderr and "ran" not in done.stdout
