"""A check in a process of its own that can run beside others of its kind."""

from __future__ import annotations

import functools
from collections.abc import Callable, Generator, Iterable


class Begun[T]:
    """A check whose process runs."""

    def __init__(self, steps: Generator[None, None, T]) -> None:
        self._steps = steps
        next(steps)

    def answer(self) -> T:
        """Wait for the end of the process."""
        try:
            next(self._steps)
        except StopIteration as end:
            answer: T = end.value
            return answer
        raise RuntimeError("the check goes on after its answer")

    def end(self) -> None:
        """End the process, unless it has answered."""
        self._steps.close()


class ProcessCheck[**P, T]:
    """Made of a function that starts a process, yields once and then returns the answer.

    Call it for the answer. ``begin`` only starts the process, with the environment of now.
    """

    def __init__(self, steps: Callable[P, Generator[None, None, T]]) -> None:
        self._steps = steps
        functools.update_wrapper(self, steps)

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> T:
        return self.begin(*args, **kwargs).answer()

    def begin(self, *args: P.args, **kwargs: P.kwargs) -> Begun[T]:
        return Begun(self._steps(*args, **kwargs))


def answers_of[T](checks: Iterable[Begun[T]]) -> list[T]:
    """Start all of them, then wait for each. After an interrupt none of them goes on."""
    begun: list[Begun[T]] = []
    try:
        for check in checks:
            begun.append(check)
        return [check.answer() for check in begun]
    finally:
        for check in begun:
            check.end()
