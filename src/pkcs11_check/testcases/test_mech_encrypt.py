"""Mechanism-driven encrypt/decrypt tests.

The round-trip fixture still requires both directions; the KAT has its own fixture.
Tests each eligible encrypt mechanism advertised
by the module that also has a registry config.

Key types covered:
- AES block modes (ECB, CBC, CBC-PAD, OFB, CFB*, CTS): 32-byte plaintext, block-aligned where needed
- AES stream modes (CTR): any-length plaintext, CK_AES_CTR_PARAMS
- AES-AEAD (GCM, CCM): 32-byte plaintext, random IV, auth tag included in ciphertext
- AES-XTS: 32-byte plaintext, IV param required
- RSA-PKCS / RSA-OAEP: small plaintext (< modulus), asymmetric keypair
- DES/DES3/SEED/Camellia/ARIA/etc.: follow AES block/stream patterns via registry config

Mechanisms not yet parameterised (complex wraps, SSL3/TLS key-mat, etc.) are
skipped with a clear message.
"""

from __future__ import annotations

import pytest

from pkcs11_check.classification import (
    Classification,
    raise_strongest,
    record_as,
    xfail_as,
)
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
    encrypt_single,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_ENCRYPT,
    CKA_TOKEN,
    CKK,
    CKM,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._announced_sizes import NOT_ANNOUNCED, outside
from pkcs11_check.testcases._capability_claims import claim_refusal_passes
from pkcs11_check.testcases._named_length import output_after_a_query
from pkcs11_check.testcases._oaep import with_usable_param
from pkcs11_check.testcases._operability import not_operational_reason
from pkcs11_check.testcases._usable_sizes import rsa_len
from pkcs11_check.testcases.conftest import (
    assert_correct,
    import_secret_key_negotiated,
    is_known_error,
)
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import (
    build_params_from_vector,
    generate_key_for_encrypt,
    get_test_plaintext_bytes,
    make_mech_param_or_skip,
)

pytestmark = [pytest.mark.mechanism_coverage, pytest.mark.encrypt]

# Positive-KAT setup rejects classified as not-operational at this site. The
# set is deliberately narrower than the dedicated AES import allowlist: only
# the two template-shape refusals exhausted by negotiated import classify
# here; every other status propagates as a real failure.
_ENCRYPT_KAT_IMPORT_REJECT_RVS = (
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)


# These refused Init calls did not start Encrypt and describe a key or
# parameter shape, not device/session health or uncertain terminal state.
_ENCRYPT_KAT_SAFE_INIT_REFUSALS = (
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_PARAM_INVALID,
)


def _record_encrypt_kat_import_not_operational(
    exc: AssertionError, entry: MechEntry, source: str, vector_id: str
) -> Classification:
    """Record the setup XFAIL before considering independently usable keys.

    A clean template refusal after negotiation exhaustion on an advertised
    encrypt mechanism is advertised-but-not-operational -> xfail with the
    actual CKR recorded, matching the dedicated/sign KAT setup evidence.
    Every other failure (typed or plain) propagates unchanged.
    """
    if is_known_error(exc, _ENCRYPT_KAT_IMPORT_REJECT_RVS):
        return record_as(
            "not_operational",
            kind="crypto",
            label=f"{entry.mech_name}:key-import",
            operation="C_CreateObject",
            mechanism=entry.mech_name,
            source=source,
            vector_id=vector_id,
            actual=getattr(exc, "rv", None),
            summary=not_operational_reason(
                f"{entry.mech_name}:key-import",
                f"secret key: {ckr_name(exc.rv)}"
                if isinstance(exc, CkrAssertionError)
                else f"secret key: {exc}",
            ),
        )
    raise exc


def _judge_raw_rsa(name: str, size: int, plaintext: bytes, ct: bytes, pt: bytes) -> None:
    """Judge raw RSA: the value, and that both outputs have all ``size`` bytes of the modulus.

    PKCS#11 v3.2, table X.509 (raw) RSA: Key and Data Length: both outputs have k bytes. A module
    that leaves out the zeros in front has the right number in another form.
    """
    assert_correct(
        actual=pt.lstrip(b"\x00"),
        expected=plaintext.lstrip(b"\x00"),
        label=f"{name}: decryption of its own ciphertext",
        operation="C_Decrypt",
        mechanism=name,
    )
    for operation, output in (("C_Decrypt", pt), ("C_Encrypt", ct)):
        if len(output) != size:
            xfail_as(
                "honest_deviation",
                kind="metadata",
                label=f"{name}: length of the output",
                operation=operation,
                mechanism=name,
                expected=f"{size} bytes",
                actual=f"{len(output)} bytes",
                summary=f"{name}: {operation} gave {len(output)} bytes, but raw RSA gives as many "
                f"bytes as the modulus has, here {size}",
            )


class TestMechEncryptRoundtrip:
    """Encrypt then decrypt roundtrip for every advertised encrypt mechanism."""

    def test_roundtrip(self, p11_module_session: RawSession, mech_encrypt_entry: MechEntry) -> None:
        """Encrypt then decrypt, verify recovered plaintext matches original."""
        rs = p11_module_session
        entry = mech_encrypt_entry
        config = entry.config
        assert config is not None

        enc_key, dec_key = generate_key_for_encrypt(rs, entry, config)
        dec_key_handle = dec_key if dec_key is not None else enc_key

        try:
            plaintext = get_test_plaintext_bytes()
            mech_param = make_mech_param_or_skip(entry)

            overhead = 16 if config.auth_tag_included else 0
            try:
                mech_param, ct = with_usable_param(
                    entry.mech_id,
                    mech_param,
                    lambda param: encrypt_single(
                        rs.raw,
                        rs.sh,
                        enc_key,
                        CKM(entry.mech_id),
                        plaintext,
                        mech_param=param,
                        output_overhead=overhead,
                        retry_on_buffer_too_small=config.auth_tag_included,
                    ),
                    asked="encryption",
                )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:encrypt"):
                    return
            try:
                pt = decrypt_single(
                    rs.raw,
                    rs.sh,
                    dec_key_handle,
                    CKM(entry.mech_id),
                    ct,
                    mech_param=mech_param,
                )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:decrypt"):
                    return
            if config.input_constraint == "raw_block":
                _judge_raw_rsa(entry.mech_name, rsa_len(enc_key), plaintext, ct, pt)
                return
            assert_correct(
                actual=pt,
                expected=plaintext,
                label=f"{entry.mech_name}: decryption of its own ciphertext",
                operation="C_Decrypt",
                mechanism=entry.mech_name,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, enc_key)
            if dec_key is not None:
                destroy_quietly(rs.raw, rs.sh, dec_key)


class TestMechEncryptLengthQuery:
    """C_Encrypt with NULL_PTR names a length that has room for the tag too (section 5.2).

    The other tests know the tag and give the room for it, so they never ask.
    """

    def test_query_names_enough(
        self, p11_module_session: RawSession, mech_aead_entry: MechEntry
    ) -> None:
        """Encrypt with enough room, then ask for the length and give exactly that much."""
        rs, entry = p11_module_session, mech_aead_entry
        config = entry.config
        assert config is not None
        key, _ = generate_key_for_encrypt(rs, entry, config)
        plaintext = get_test_plaintext_bytes()

        def encrypt(room: int) -> bytes:
            # New parameters each time: a module may refuse a nonce that this key had before.
            return encrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM(entry.mech_id),
                plaintext,
                mech_param=make_mech_param_or_skip(entry),
                output_overhead=room,
                retry_on_buffer_too_small=room > 0,
            )

        try:
            try:
                needed = len(encrypt(16))
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:encrypt"):
                    return
            output_after_a_query(
                lambda: encrypt(0),
                needed,
                operation="C_Encrypt",
                mechanism=f"CKM_{entry.mech_name.removeprefix('CKM_')}",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestMechEncryptKAT:
    """Known-answer encryption tests from pre-generated vectors."""

    def test_kat_vector(
        self, p11_module_session: RawSession, mech_encrypt_kat_entry: MechEntry
    ) -> None:
        """Encrypt known plaintext with known key -- verify ciphertext matches vector."""
        rs = p11_module_session
        entry = mech_encrypt_kat_entry
        config = entry.config
        if config is None or config.key_type is None or not config.vector_file:
            pytest.skip("No KAT vectors for this mechanism")

        from pkcs11_check.testcases.mechanism_vectors import (
            is_encrypt_kat_vector,
            load_positive_vectors,
        )

        vectors = load_positive_vectors(config.vector_file)
        if not vectors:
            pytest.skip(f"No positive vectors in {config.vector_file}")

        rows = [vec for vec in vectors if is_encrypt_kat_vector(vec, int(entry.mech_id))]
        if not rows:
            pytest.skip(
                f"{entry.mech_name}: no eligible Encrypt KAT answers in {config.vector_file}"
            )

        statuses = ["not run"] * len(rows)
        vector_ids = [str(vec.get("id", "?")) for vec in rows]
        findings: list[Classification] = []
        for i, (vec, vector_id) in enumerate(zip(rows, vector_ids, strict=True)):
            key_bytes = bytes.fromhex(vec["key_hex"])
            try:
                key = import_secret_key_negotiated(
                    rs,
                    CKK(int(config.key_type)),
                    key_bytes,
                    attrs={CKA_ENCRYPT: True, CKA_TOKEN: False},
                )
            except AssertionError as exc:
                if outside(rs, exc, entry.mech_name) is not None:
                    statuses[i] = NOT_ANNOUNCED
                    continue
                findings.append(
                    _record_encrypt_kat_import_not_operational(
                        exc, entry, config.vector_file, vector_id
                    )
                )
                statuses[i] = "setup refused"
                # Negotiated secret import only issues C_CreateObject. Its
                # older raw wrapper provides a typed CKR even when the operation
                # field is absent. A plain assertion cannot establish that boundary.
                if isinstance(exc, CkrAssertionError) and exc.operation in (None, "C_CreateObject"):
                    continue
                break
            try:
                params = build_params_from_vector(entry.mech_id, config.param_recipe, vec)
                if params == "SKIP":
                    statuses[i] = "unusable parameters"
                    continue
                try:
                    overhead = 16 if config.auth_tag_included else 0
                    ct = encrypt_single(
                        rs.raw,
                        rs.sh,
                        key,
                        CKM(entry.mech_id),
                        bytes.fromhex(vec["plaintext_hex"]),
                        mech_param=params,
                        output_overhead=overhead,
                        retry_on_buffer_too_small=config.auth_tag_included,
                    )
                except CkrAssertionError as exc:
                    label = f"{entry.mech_name}:encrypt"
                    if exc.operation == "C_EncryptInit" and outside(rs, exc) is not None:
                        statuses[i] = NOT_ANNOUNCED
                        continue
                    if exc.rv == CKR_OPERATION_NOT_VALIDATED:
                        claim_refusal_passes(
                            exc,
                            rs,
                            probe_key=label,
                            operation=exc.operation,
                            source=config.vector_file,
                            vector_id=vector_id,
                        )
                        statuses[i] = "validation policy (CKR_OPERATION_NOT_VALIDATED)"
                        if exc.operation == "C_EncryptInit":
                            continue
                    else:
                        # Defer the existing not-operational verdict, not the
                        # evidence. A clean Init refusal is confined to this row.
                        findings.append(
                            record_as(
                                "not_operational",
                                label=label,
                                actual=exc.rv,
                                operation=exc.operation,
                                source=config.vector_file,
                                vector_id=vector_id,
                                summary=not_operational_reason(label, ckr_name(exc.rv)),
                            )
                        )
                        statuses[i] = "operation refused"
                        if (
                            exc.operation == "C_EncryptInit"
                            and exc.rv in _ENCRYPT_KAT_SAFE_INIT_REFUSALS
                        ):
                            continue
                    # A terminal refusal has only best-effort crypto cleanup;
                    # a device/session problem is uncertain even at Init.
                    break
                expected_ct = bytes.fromhex(vec["ciphertext_hex"])
                tag_hex = vec.get("tag_hex", "")
                if tag_hex:
                    expected_ct += bytes.fromhex(tag_hex)
                if ct != expected_ct:
                    label = f"KAT ciphertext mismatch for {vector_id}"
                    findings.append(
                        record_as(
                            "wrong_result",
                            kind="crypto",
                            label=label,
                            operation="C_Encrypt",
                            mechanism=entry.mech_name,
                            source=config.vector_file,
                            vector_id=vector_id,
                            summary=f"{label}: got {ct.hex()!r}, expected {expected_ct.hex()!r}",
                        )
                    )
                    statuses[i] = "wrong ciphertext"
                else:
                    statuses[i] = "checked"
            finally:
                destroy_quietly(rs.raw, rs.sh, key)

        if all(status == "checked" for status in statuses):
            return
        by_status: dict[str, list[str]] = {}
        for vector_id, status in zip(vector_ids, statuses, strict=True):
            by_status.setdefault(status, []).append(vector_id)
        disposition = "; ".join(f"{status}: {', '.join(ids)}" for status, ids in by_status.items())
        if findings:
            for finding in findings:
                finding.summary = f"{finding.summary}; {disposition}"
            raise_strongest(findings)
        if all(status == "unusable parameters" for status in statuses):
            pytest.skip(f"No usable Encrypt KAT parameters in {config.vector_file}: {disposition}")
        pytest.skip(f"{entry.mech_name} known answer not checked for every vector; {disposition}")
