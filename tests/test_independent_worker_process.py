"""Private launch/handback seam with a closed fake tee; no child or provider runs."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from pkcs11_check.core import file_runner
from pkcs11_check.core.local_workers import WorkerStop
from pkcs11_check.core.process_observation import build_process_observation


class IndependentProcessTests(TestCase):
    def prepare(self, root, env):
        return file_runner._prepare_local_process(
            lambda report: ("fixed-inert-command", "--report-log", str(report)),
            env=env,
            target_environment=lambda base: {**base, "TOY_TARGET": "b"},
            timeout=10,
            private_root=root,
        )

    def test_explicit_cwd_environment_and_retained_zero(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            env = {"TOY_SETTING": "original"}
            prepared = self.prepare(root, env)
            env["TOY_SETTING"] = "changed-later"
            self.assertEqual(prepared.directory.parent, root)
            self.assertEqual(prepared.directory.stat().st_mode & 0o777, 0o700)
            self.assertEqual(prepared.report.parent, prepared.directory)
            self.assertEqual(prepared.environment["TOY_SETTING"], "original")
            self.assertEqual(prepared.environment["TOY_TARGET"], "b")
            observation = build_process_observation("", "unit", 0, 0)
            with patch.object(
                file_runner,
                "_run_subprocess_tee",
                return_value=(
                    0,
                    "private-out",
                    "private-err",
                    observation,
                ),
            ) as tee:
                result = file_runner._execute_local_process(prepared, WorkerStop())
            call = tee.call_args.kwargs
            self.assertEqual(call["cwd"], prepared.directory)
            self.assertFalse(call["display"])
            self.assertEqual(call["env"]["TMPDIR"], str(prepared.directory))
            self.assertEqual(result.raw_code, 0)
            self.assertEqual(result.state, "reaped")
            disposition = json.loads((prepared.directory / "process.json").read_bytes())
            self.assertEqual(disposition["raw_code"], 0)
            self.assertNotIn("TOY_TARGET", str(disposition))
            self.assertEqual((prepared.directory / "stdout.txt").read_text(), "private-out")
            self.assertEqual((prepared.directory / "stderr.txt").read_text(), "private-err")

    def test_pre_dispatch_stop_is_not_a_process_or_exit(self):
        with TemporaryDirectory() as tmp:
            prepared = self.prepare(Path(tmp).resolve(), {})
            stop = WorkerStop()
            stop.request()
            with patch.object(file_runner, "_run_subprocess_tee") as tee:
                result = file_runner._execute_local_process(prepared, stop)
            tee.assert_not_called()
            self.assertEqual(result.state, "not-started")
            self.assertIsNone(result.raw_code)
            self.assertIsNone(result.observation)

    def test_retention_failure_does_not_replace_observed_signal(self):
        with TemporaryDirectory() as tmp:
            prepared = self.prepare(Path(tmp).resolve(), {})
            observation = build_process_observation("", "unit", 0, -9)
            with (
                patch.object(
                    file_runner,
                    "_run_subprocess_tee",
                    return_value=(
                        -9,
                        "",
                        "",
                        observation,
                    ),
                ),
                patch.object(file_runner, "_retain_local_process", side_effect=OSError),
            ):
                result = file_runner._execute_local_process(prepared, WorkerStop())
            self.assertEqual(result.state, "reaped")
            self.assertEqual(result.raw_code, -9)
            self.assertFalse(result.retained)
            self.assertEqual(result.observation, observation)

    def test_owned_interrupt_escalates_and_does_not_infer_unreaped_status(self):
        import signal
        import subprocess
        import time
        from unittest.mock import Mock

        proc = Mock(pid=731)
        proc.wait.side_effect = subprocess.TimeoutExpired("fixed-inert-command", 1)
        stop = WorkerStop()
        stop.request()
        with (
            patch.object(file_runner.os, "killpg") as signal_group,
            patch.object(file_runner, "_kill_process_tree") as force_group,
            self.assertRaises(file_runner._ClosureUnconfirmedError),
        ):
            file_runner._wait_local_process(proc, stop, time.monotonic() + 1)
        signal_group.assert_called_once_with(731, signal.SIGINT)
        force_group.assert_called_once_with(proc)
        self.assertEqual(proc.wait.call_count, 2)
