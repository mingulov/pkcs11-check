"""Child probe: use the module, and end without C_CloseSession and C_Finalize.

A command-line program that stops at an error does that. The operating system takes everything
back, and what the module does by itself at the end of the process must not crash.
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.testcases._probes.session import Level, ProbeContext, leave_open, probe_main


def _run_case(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    leave_open(ctx)
    print("LEFT_OPEN", flush=True)


def main() -> None:
    import sys

    from pkcs11_check.testcases._probes.params import ProbeParams

    session = bool(ProbeParams.load(sys.argv[1]).extra.get("session"))
    probe_main(_run_case, level=Level.SESSION if session else Level.INIT, bad_arguments=False)


if __name__ == "__main__":
    main()
