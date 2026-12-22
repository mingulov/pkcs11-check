"""Source text that ends a child process the way a crashing module does."""

from __future__ import annotations

import sys

#: One expression without imports of its own. On Windows ``os.abort()`` ends with the
#: ordinary exit code 3, so an access violation is used there.
CRASH = (
    "__import__('ctypes').windll.kernel32.TerminateProcess("
    "__import__('ctypes').c_void_p(-1), __import__('ctypes').c_uint(0xC0000005))"
    if sys.platform == "win32"
    else "__import__('os').abort()"
)
