"""Stand in for a check that runs in a process of its own."""

from __future__ import annotations

from collections.abc import Callable, Generator

from pkcs11_check.core.process_check import ProcessCheck


def answering[**P, T](answer: Callable[P, T]) -> ProcessCheck[P, T]:
    """A check without a process: ``answer`` is called at its start."""

    def steps(*args: P.args, **kwargs: P.kwargs) -> Generator[None, None, T]:
        result = answer(*args, **kwargs)
        yield
        return result

    return ProcessCheck(steps)
