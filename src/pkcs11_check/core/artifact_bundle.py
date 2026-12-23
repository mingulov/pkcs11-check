"""Staged publication of a whole artifact bundle directory (FW1).

A bundle is built in a staging sibling directory and swapped into
place only when complete: a failure at any point before the swap
leaves a previously published bundle byte-identical. This is the
shared publisher behind strict planned-shard merge (CI5); the plan
builder's refuse-existing staging (``shard_plan.build_shard_plan``)
is the older single-purpose precedent.

Swap algorithm for a populated output: rename the previous bundle to
a nonce backup sibling, rename staging into place, then delete the
backup; any failure before the second rename restores the backup.
There is an unavoidable non-atomic instant between the two renames
on POSIX (the output path is briefly absent); durability here means
"previous preserved on failure", not lock-free atomicity.
"""

from __future__ import annotations

import secrets
import shutil
from pathlib import Path

from pkcs11_check.core._durability_io import replace_when_free


def publish_bundle(staged_dir: Path, output_dir: Path) -> None:
    """Swap a fully built staging directory into ``output_dir``.

    Refuses a symlinked or non-directory output. On success the
    staging path no longer exists (it became the output); on failure
    the previous output (if any) is restored and the staging tree is
    left for the caller to clean up.
    """
    staged = Path(staged_dir)
    output = Path(output_dir)
    if not staged.is_dir():
        raise ValueError(f"staged bundle is not a directory: {staged}")
    if staged.resolve() == output.resolve():
        raise ValueError("staged bundle and output are the same directory")
    if output.is_symlink():
        raise ValueError(f"refusing to publish over a symlinked output: {output}")
    if output.exists() and not output.is_dir():
        raise ValueError(f"refusing to publish over a non-directory output: {output}")
    if output.is_dir() and any(output.iterdir()) and not (output / "results.json").is_file():
        # A populated directory that is not a recognised earlier bundle
        # (no results.json) is never swapped away -- unrelated files in
        # it must survive a mistyped --output (tier-2 R19 I5).
        raise ValueError(
            f"refusing to replace non-empty output without a results.json bundle: {output}"
        )
    if not output.exists():
        replace_when_free(staged, output)
        return
    backup = output.with_name(f".{output.name}.old-{secrets.token_hex(8)}")
    replace_when_free(output, backup)
    try:
        replace_when_free(staged, output)
    except BaseException:
        try:
            replace_when_free(backup, output)
        except OSError as restore_exc:
            raise ValueError(
                f"publish failed and previous bundle could not be restored: "
                f"backup preserved at {backup} (restore error: {restore_exc})"
            ) from restore_exc
        raise
    shutil.rmtree(backup, ignore_errors=True)
