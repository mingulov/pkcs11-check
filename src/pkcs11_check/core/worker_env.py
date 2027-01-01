"""The variable that tells a test process which worker it belongs to.

In a file of its own: every helper process needs the name, and none of them the rest of
``provider_workers``, which loads the console.
"""

from __future__ import annotations

WORKER_ENV = "PKCS11_CHECK_WORKER"
