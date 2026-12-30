"""Keep ``-k`` blind for markers that were added to tests which people already select.

pytest matches ``-k`` also against marker names. A marker with a common word in its name
would so change saved selections: with ``fips186_4_legacy`` on the old RSA vectors,
``-k "not legacy"`` would drop them all, and ``-k key`` would find each test with the mark
``key_is_a_means``. ``-m`` sees these markers as usual.
"""

from __future__ import annotations

import pytest
from _pytest.mark import deselect_by_keyword

from pkcs11_check._plugin_state import _is_testcase_item

MARKERS_OUTSIDE_KEYWORDS = frozenset({"fips", "fips186_4_legacy", "key_is_a_means"})
_KEYWORD = pytest.StashKey[str]()


def select_by_keyword(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Do the ``-k`` step of pytest without these markers, and leave it nothing to repeat.

    Only for tests of the suite; other test files keep the rule of pytest.
    """
    keyword = getattr(getattr(config, "option", None), "keyword", None)
    if not isinstance(keyword, str) or not keyword.strip():
        return
    hidden = {
        node: node.own_markers
        for item in items
        if _is_testcase_item(item)
        for node in item.listchain()
        if any(mark.name in MARKERS_OUTSIDE_KEYWORDS for mark in node.own_markers)
    }
    if not hidden:
        return
    try:
        for node, marks in hidden.items():
            node.own_markers = [m for m in marks if m.name not in MARKERS_OUTSIDE_KEYWORDS]
        deselect_by_keyword(items, config)
    finally:
        for node, marks in hidden.items():
            node.own_markers = marks
    config.stash[_KEYWORD] = keyword
    config.option.keyword = ""


def restore_keyword(config: pytest.Config) -> None:
    """Give the option its value back after the collection."""
    keyword = config.stash.get(_KEYWORD, None)
    if keyword is not None:
        config.option.keyword = keyword
        del config.stash[_KEYWORD]
