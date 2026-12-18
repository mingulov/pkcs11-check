"""Child test guard: reject provider loads without blocking Windows console setup."""

PROFILE_PROVIDER_AUDIT = """\
import os
import sys


def reject_provider_load(event, args):
    if event != "ctypes.dlopen" or not args or args[0] is None:
        return
    name = args[0]
    # pytest's Windows console dependency asks for the system KnownDLL by
    # bare name. No filesystem path, including a different kernel32.dll,
    # belongs to this exception.
    if (
        os.name == "nt"
        and isinstance(name, str)
        and name.casefold() in {"kernel32", "kernel32.dll"}
    ):
        return
    os._exit(97)


sys.addaudithook(reject_provider_load)
"""
