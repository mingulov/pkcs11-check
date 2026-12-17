"""Project only direct, byte-aligned ACVP SHA / SHA3 / SHAKE one-shot cases."""

from __future__ import annotations

from typing import Any

from pkcs11_check.testcases.acvp.acvp_loader import has_direct_message


def _bits(case: dict[str, Any], field: str, label: str) -> int:
    value = case.get(field)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label}: {field} must be a nonnegative bit count")
    return value


def _field_bytes(row: dict[str, Any], field: str, bits: int, label: str) -> bytes:
    text = row.get(field)
    if not isinstance(text, str):
        raise ValueError(f"{label}: missing or non-string {field}")
    # ACVP SHA and SHA3 JSON specifications section 8.2 illustrate the
    # zero-bit message as "00". At len=8 the very same hex is one octet.
    if field == "msg" and bits == 0 and text in ("", "00"):
        return b""
    if len(text) != bits // 4:
        raise ValueError(f"{label}: {field} does not encode {bits} bits")
    try:
        value = bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError(f"{label}: invalid {field} hex") from exc
    if len(value) * 8 != bits:  # fromhex can ignore embedded whitespace
        raise ValueError(f"{label}: {field} does not encode {bits} bits")
    return value


def digest_cases(
    algorithm: str,
    rows: list[dict[str, Any]],
    *,
    digest_bytes: int | None,
    limit: int,
) -> list[tuple[str, dict[str, Any]]]:
    """Use the algorithm's fixed width or SHAKE's input outLen, never the answer.

    Keep the per-family sample cap after selection. MCT seeds and large
    message descriptors are not inputs to a one-shot digest. Partial bits
    cannot be represented by the byte API. Inconsistent direct cases are
    corpus errors, not provider findings or a reason to select another row.
    """
    selected: list[tuple[str, dict[str, Any]]] = []
    for row in rows:
        inp, expected = row["input"], row["expected"]
        kind = row.get("group", {}).get("testType")
        if kind in ("MCT", "LDT"):
            continue
        if kind is None and ("largeMsg" in inp or "resultsArray" in expected):
            continue
        tc_id = inp["tcId"]
        label = f"ACVP {algorithm} tcId={tc_id}"
        if not has_direct_message(inp):
            raise ValueError(f"{label}: missing msg for direct digest")
        bits = _bits(inp, "len", label)
        if bits % 8:
            continue
        if digest_bytes is None:
            output_bits = _bits(inp, "outLen", label)
            if output_bits == 0:
                raise ValueError(f"{label}: outLen must be positive")
            if output_bits % 8:
                continue
        else:
            output_bits = digest_bytes * 8
        case: dict[str, Any] = {
            "alg_name": algorithm,
            "msg": _field_bytes(inp, "msg", bits, label),
            "msg_len": bits,
            "expected_md": _field_bytes(expected, "md", output_bits, label),
            "tc_id": tc_id,
            "_source": row.get("_source"),
            "_vector_id": row.get("_vector_id"),
        }
        if digest_bytes is None:
            case.update(out_len_bits=output_bits, out_len_bytes=output_bits // 8)
        selected.append((f"{algorithm}-tc{tc_id}", case))
        if len(selected) == limit:
            break
    return selected
