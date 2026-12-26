"""A fake key generator returns what the real one returns: a handle that has its size."""

from __future__ import annotations

import functools
import inspect
import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

#: The generators whose keys have a size, by their names in the test modules. A key of any
#: other function has none, so a test that asks for its length fails here as in a real run.
_GENERATORS = {
    "AES": r"_?gen_(\w+_)?aes_key(_or_xfail)?|_build_target_aes_key",
    "RSA": r"_?gen_(\w+_)?rsa_(\w+_)?keypair(_or_xfail)?|_make_rsa_pair|_rsa_\w*keypair\w*"
    r"|_gen_recover_key(pair)?|_(try|qc10b)_gen_always_auth_keypair",
    "EC": r"gen_nist_keypair(_or_xfail)?|_gen_ec(_pairs)?|_generate_ec_keypair",
    "ML_DSA": r"_generate_\w*ml_?dsa_keypair",
    "ML_KEM": r"_gen(erate)?_ml_kem_keypair",
}


def _size(sizes: Any, kind: str, original: Any, args: Any, kwargs: Any) -> Any:
    """What the test asked for: an argument, the default of the real function, or the first."""
    try:
        bound = inspect.signature(original).bind(*args, **kwargs)
    except (TypeError, ValueError):
        return sizes.SIZES[kind][0]
    bound.apply_defaults()
    asked = bound.arguments.get("bits")
    return asked if isinstance(asked, int) else sizes.SIZES[kind][0]


def sized_fake(target: Any, name: str, fake: Any) -> Any:
    """``fake`` for ``target.name``, or a function that gives its keys the size asked for."""
    from pkcs11_check.testcases import _usable_sizes as sizes

    original = getattr(target, name, None)
    of_a_test = str(getattr(original, "__module__", "")).startswith("pkcs11_check.testcases")
    kind = next((k for k, names in _GENERATORS.items() if re.fullmatch(names, name)), None)
    if kind is None or not of_a_test or not callable(fake):
        return fake
    of_kind = getattr(sizes, kind)

    @functools.wraps(fake, updated=())
    def generate(*args: Any, **kwargs: Any) -> Any:
        made = fake(*args, **kwargs)
        size = _size(sizes, of_kind, original, args, kwargs)

        def with_size(each: Any) -> Any:
            if isinstance(each, tuple | list):
                return type(each)(with_size(key) for key in each)
            return each if isinstance(each, sizes.SizedKey) else sizes.sized(of_kind, size, each)

        return with_size(made)

    # The next replacement of the same name sees the real function too.
    generate.__module__, generate.__wrapped__ = original.__module__, original  # type: ignore[attr-defined]
    return generate


def give_fake_keys_a_size(monkeypatch: Any) -> None:
    """Let ``monkeypatch.setattr`` replace a key generator with a `sized_fake`."""
    setattr_as_ever: Callable[..., None] = monkeypatch.setattr

    def setattr_sized(target: Any, name: Any, *value: Any, **kwargs: Any) -> None:
        if value and isinstance(name, str):
            value = (sized_fake(target, name, value[0]), *value[1:])
        setattr_as_ever(target, name, *value, **kwargs)

    monkeypatch.setattr = setattr_sized
