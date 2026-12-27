"""Child: run ``openssl genpkey`` (RSA-2048) in isolation to catch a provider crash.

This is NOT a PKCS#11 probe (it loads no module via ctypes); it is a crash-isolation
wrapper for ``test_interop_openssl.py::test_openssl_genrsa_no_crash``.  It runs the openssl
CLI in its own process, with the pkcs11-provider for the module loaded and the RSA keygen of
OpenSSL itself, so that nothing is left on the token. A crash kills only the CLI, and the
parent reads it from the return code.

Inputs arrive via environment variables (no source interpolation):

  P11CHECK_OPENSSL_BIN   -- path to the openssl executable
  PKCS11_PROVIDER_MODULE -- PKCS#11 module path (read by the pkcs11-provider); already set
                            in this process's env by the parent and inherited by openssl.

Output protocol:
  rc=<int>   -- the openssl subprocess return code, negative after a signal
"""

from __future__ import annotations

import os
import subprocess

from pkcs11_check.core.time_factor import stretched


def main() -> None:
    """Run openssl genpkey and print its return code as ``rc=<int>``."""
    openssl = os.environ["P11CHECK_OPENSSL_BIN"]
    env = os.environ.copy()  # PKCS11_PROVIDER_MODULE already present; kept explicit
    result = subprocess.run(
        [
            openssl,
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-provider",
            "pkcs11",
            "-provider",
            "default",
            "-propquery",
            "provider=default",  # a key of the token could stay there
            "-out",
            "/dev/null",
        ],
        capture_output=True,
        timeout=stretched(30),
        env=env,
        check=False,
    )
    print(f"rc={result.returncode}")


if __name__ == "__main__":
    main()
