"""Display untested parameter questions from the reader's data-only registry.

This module is never imported in the native sandbox. Importing the declarative
test recipe registry does not collect, schedule, or execute any test.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Sequence

from pkcs11_check import __version__
from pkcs11_check.testcases.mechanism_registry import get_config

from .schema import Document


def card(mid: int) -> Document | None:
    recipe = get_config(mid)
    if recipe is None:
        return None
    # Deliberately do not render free text, 'multi_part_supported', 'expected_flags'
    # or other per-test scheduling assumptions as behavior of the target provider.
    shape = {
        "mechanism": mid,
        "parameter_style": recipe.param_recipe.style,
        "example_parameters": dict(sorted(recipe.param_recipe.defaults.items())),
        "example_key_sizes_bits": list(recipe.key_sizes),
    }
    encoded = json.dumps(shape, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return {
        "basis": "current-reader-test-recipe",
        "reader_version": __version__,
        "recipe_projection_sha256": hashlib.sha256(encoded).hexdigest(),
        **shape,
    }


def counts(advertised: Sequence[int] | None) -> Document | None:
    if advertised is None:
        return None
    ids = set(advertised)
    styles: Counter[str] = Counter()
    for mid in ids:
        cfg = get_config(mid)
        if cfg is not None:
            styles[cfg.param_recipe.style] += 1
    return {
        "declared_ids_with_reader_recipe": sum(styles.values()),
        "declared_ids_without_reader_recipe": len(ids) - sum(styles.values()),
        "styles": dict(sorted(styles.items())),
    }


def range_note(mid: int, minimum: int, maximum: int) -> Document | None:
    # Explicit reviewed mechanism IDs only; do not infer units from an "AES" prefix.
    # PKCS #11 v2.40/v3.2 AES-CBC and AES-CBC-PAD specify byte units.
    # FIPS 197-upd1 lists the three AES key sizes; a bound is not a tested member.
    if mid not in {0x1082, 0x1085}:
        return None
    return {
        "scope": "reference-only",
        "unit": "bytes",
        "standard_aes_sizes_within_reported_bounds": [
            x for x in (16, 24, 32) if minimum <= x <= maximum
        ],
        "range_state": "ordered" if minimum <= maximum else "reversed",
    }
