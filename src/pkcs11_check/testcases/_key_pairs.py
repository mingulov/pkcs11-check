"""Key pairs for tests that need one only as a means.

Many tests ask for a key pair with several uses (sign and decrypt, sign and derive) but
use only one of them. A correct module may allow one use per key and refuse such a
template. The test then says which use it needs: the usual template is sent first, so a
module that takes it sees the same calls as ever, and only after a clean refusal the same
template with nothing but the needed use. ``KeyUse.ANY`` is for a test that needs some pair and
does not use it, and then any single use will do. If that is refused too, the pair gets a
label, and with the mark ``key_is_a_means`` it may be on the token (see ``_key_forms``).

A test that needs an RSA pair of no certain size gets one that the token has (see
``_usable_sizes``).

Tests of key generation, of templates or of key policy keep their exact uses and do
not use this. Nor does a test that only checks whether a probe process will get its key
pair: it must ask for exactly what the probe asks for.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from enum import Enum
from typing import Any

from pkcs11_check.raw import recipes
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import attr_ulong
from pkcs11_check.raw.recipes import RSAUsage
from pkcs11_check.raw.rv import ASSUMED_NEW, CkrAssertionError, note_request, refusal_name
from pkcs11_check.raw.rv import Kind as Request
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_ENCRYPT,
    CKA_LABEL,
    CKA_PARAMETER_SET,
    CKA_SIGN,
    CKA_SIGN_RECOVER,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VERIFY,
    CKA_VERIFY_RECOVER,
    CKA_WRAP,
    CKM,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SLH_DSA_KEY_PAIR_GEN,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._import_negotiation import refusal_codes
from pkcs11_check.testcases._key_forms import key_is_a_means, make_in_a_form
from pkcs11_check.testcases._usable_sizes import (
    EC,
    ML_DSA,
    ML_KEM,
    RSA,
    SIZES,
    SLH_DSA,
    key_size,
    remember_size,
    sized,
    with_usable_size,
)


class KeyUse(Enum):
    """One use of a key pair, with the attributes that allow it: public key, private key."""

    SIGN = ((CKA_VERIFY,), (CKA_SIGN,))
    DECRYPT = ((CKA_ENCRYPT,), (CKA_DECRYPT,))
    RECOVER = ((CKA_VERIFY_RECOVER,), (CKA_SIGN_RECOVER,))
    WRAP = ((CKA_WRAP,), (CKA_UNWRAP,))
    DERIVE = ((), (CKA_DERIVE,))
    ANY = ((), ())
    """The test does not use the pair: whatever single use the module allows."""

    @property
    def attributes(self) -> frozenset[int]:
        return frozenset(int(attr) for half in self.value for attr in half)


type KeyPair = tuple[int, int]
type Attrs = Mapping[Any, Any]

#: Clean codes with which a module may refuse a combination of uses. Any other code says
#: something else, and fewer uses would not be an answer to it.
USES_REFUSED_RVS: tuple[int, ...] = refusal_codes(
    CKR_TEMPLATE_INCONSISTENT,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ARGUMENTS_BAD,
    CKR_OPERATION_NOT_VALIDATED,
)

# Mechanism, uses of the usual template, needed use.
type _Kind = tuple[int, frozenset[KeyUse], KeyUse]

# Kinds that work only with one use: which one, the code that refused the usual template and
# the requests that no earlier file may have had accepted if that refusal is excused.
_ONE_USE_ONLY: dict[_Kind, tuple[KeyUse, int, tuple[Request, ...]]] = {}
# Kinds whose usual template the module accepted. A later refusal is never generalised.
_ALL_USES_ACCEPTED: set[_Kind] = set()


def reset_key_pair_cache() -> None:
    """Test hook: forget what was learned about the module."""
    _ONE_USE_ONLY.clear()
    _ALL_USES_ACCEPTED.clear()


def _uses(*templates: Attrs) -> frozenset[KeyUse]:
    asked = {int(attr) for each in templates for attr, value in each.items() if value is True}
    return frozenset(use for use in KeyUse if asked & use.attributes)


def _only(use: KeyUse, attrs: Attrs) -> dict[Any, Any]:
    """``attrs`` without the uses besides ``use``. What is set to False stays."""
    spare = frozenset[int]().union(*(each.attributes for each in KeyUse if each is not use))
    return {k: v for k, v in attrs.items() if not (int(k) in spare and v is True)}


def _single_uses(needs: KeyUse, uses: frozenset[KeyUse]) -> list[KeyUse]:
    """The uses to ask for one by one, those of the usual template first."""
    if needs is not KeyUse.ANY:
        return [needs]
    single = [each for each in KeyUse if each is not KeyUse.ANY]
    return sorted(single, key=lambda each: each not in uses)


def _for_one_use(
    needs: KeyUse, use: KeyUse, public: Attrs, private: Attrs
) -> tuple[dict[Any, Any], dict[Any, Any]]:
    """Both templates with nothing but ``use``, which only a test for ANY may not have named."""
    of_public, of_private = use.value if needs is KeyUse.ANY else ((), ())
    return (
        {**_only(use, public), **dict.fromkeys(of_public, True)},
        {**_only(use, private), **dict.fromkeys(of_private, True)},
    )


def _note_one_use(mechanism: int, use: KeyUse, rv: int) -> None:
    from pkcs11_check.compliance import ComplianceLevel, get_notes, note

    text = (
        f"The key pair has only the use this test needs ({use.name.lower()}): "
        f"C_GenerateKeyPair({ckm_name(mechanism)}) refused the template with more uses "
        f"with {refusal_name(rv)}"
    )
    if not any(each.description == text for each in get_notes()):
        note(text, ComplianceLevel.STANDARD, reference="PKCS#11 C_GenerateKeyPair")


def _judge_refusal(exc: CkrAssertionError, mechanism: int) -> None:
    """Return if another template may be tried after ``exc``; raise otherwise."""
    from pkcs11_check.classification import fail_as

    if exc.rv not in USES_REFUSED_RVS:
        raise exc
    if exc.accepted_before:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label="key pair generation stopped working",
            operation="C_GenerateKeyPair",
            mechanism=ckm_name(mechanism),
            expected="CKR_OK",
            actual=exc.rv,
            summary="C_GenerateKeyPair refused a template that it accepted earlier in the run, "
            f"with {refusal_name(exc.rv)}",
        )


def generate_for_use(
    mechanism: int,
    needs: KeyUse,
    public: Attrs,
    private: Attrs,
    generate: Callable[[Attrs, Attrs], KeyPair],
    usual: Callable[[], KeyPair],
) -> KeyPair:
    """Generate a key pair that can at least do ``needs``. Returns (public, private).

    ``public`` and ``private`` are the usual templates and ``usual`` sends them; ``generate``
    sends the narrower ones. If the module cleanly
    refuses both forms, its refusal of the usual template is raised, as without this helper.
    """
    uses = _uses(public, private)
    if needs is not KeyUse.ANY and needs not in uses:
        raise ValueError(f"the template does not ask for {needs.name}")

    if uses == {needs}:
        return usual()
    kind = (int(mechanism), uses, needs)

    def send_one_use(use: KeyUse, refused_with: int) -> KeyPair | None:
        try:
            pair = generate(*_for_one_use(needs, use, public, private))
        except CkrAssertionError as exc:
            _judge_refusal(exc, mechanism)
            return None
        _note_one_use(mechanism, use, refused_with)
        return pair

    learned = _ONE_USE_ONLY.get(kind)
    if learned is not None and (pair := send_one_use(*learned[:2])) is not None:
        note_request(ASSUMED_NEW, *learned[2])
        return pair
    try:
        pair = usual()
    except CkrAssertionError as exc:
        _judge_refusal(exc, mechanism)
        refusal = exc
    else:
        _ONE_USE_ONLY.pop(kind, None)
        _ALL_USES_ACCEPTED.add(kind)
        return pair
    # Outside of the handler: a further error must not look like a consequence of this one.
    for use in _single_uses(needs, uses) if learned is None else ():
        if (one_use := send_one_use(use, refusal.rv)) is not None:
            if kind not in _ALL_USES_ACCEPTED:
                _ONE_USE_ONLY[kind] = use, refusal.rv, refusal.unless_before
            return one_use
    raise refusal


def _in_a_form(
    mechanism: int,
    needs: KeyUse | None,
    public: Attrs | None,
    private: Attrs | None,
    make: Callable[[Attrs | None, Attrs | None], KeyPair],
) -> KeyPair:
    """``make`` with both templates, or with the first form of them that the module takes."""
    if needs is None and not key_is_a_means():
        return make(public, private)
    given = {**(public or {}), **(private or {})}

    def with_more(more: Attrs) -> KeyPair:
        if not more:
            return make(public, private)
        return make({**(public or {}), **more}, {**(private or {}), **more})

    usual = {name: given[name] for name in (CKA_TOKEN, CKA_LABEL) if name in given}
    return make_in_a_form(with_more, usual, mechanism=int(mechanism), function="C_GenerateKeyPair")


def gen_rsa_keypair(
    raw: Any,
    session: int,
    bits: int = 2048,
    needs: KeyUse | None = None,
    *,
    usage: RSAUsage = RSAUsage.SIGN | RSAUsage.DECRYPT,
    public_attrs: Attrs | None = None,
    private_attrs: Attrs | None = None,
    exact: bool = False,
    mechanism: CKM = CKM_RSA_PKCS_KEY_PAIR_GEN,
) -> KeyPair:
    """``recipes.gen_rsa_keypair``, and the uses besides ``needs`` may be given up.

    Without ``needs`` it has exactly these uses. Only the size is another one if the token
    does not have ``bits``, unless the test is about this size and says so with ``exact``.
    """
    if not exact and bits in SIZES[RSA]:

        def generate_size(size: int) -> KeyPair:
            return gen_rsa_keypair(
                raw,
                session,
                size,
                needs,
                usage=usage,
                public_attrs=public_attrs,
                private_attrs=private_attrs,
                exact=True,
                mechanism=mechanism,
            )

        templates = recipes.describe_request(public_attrs, private_attrs)
        asked = (int(mechanism), needs and needs.name, usage.value, templates)
        discard = discard_with(raw, session)
        return with_usable_size(RSA, bits, generate_size, asked=asked, discard=discard)[1]

    public_uses, private_uses = recipes.rsa_usage_attrs(usage)

    def send(usage: RSAUsage, public: Attrs | None, private: Attrs | None) -> KeyPair:
        return recipes.gen_rsa_keypair(
            raw,
            session,
            bits,
            usage=usage,
            public_attrs=public,
            private_attrs=private,
            mechanism=mechanism,
        )

    def make(public: Attrs | None, private: Attrs | None) -> KeyPair:
        if needs is None:
            return send(usage, public, private)
        return generate_for_use(
            int(mechanism),
            needs,
            {**public_uses, **(public or {})},
            {**private_uses, **(private or {})},
            lambda one_public, one_private: send(RSAUsage(0), one_public, one_private),
            lambda: send(usage, public, private),
        )

    return sized(RSA, bits, _in_a_form(mechanism, needs, public_attrs, private_attrs, make))


_PQC_KINDS = {
    int(CKM_ML_DSA_KEY_PAIR_GEN): ML_DSA,
    int(CKM_ML_KEM_KEY_PAIR_GEN): ML_KEM,
    int(CKM_SLH_DSA_KEY_PAIR_GEN): SLH_DSA,
}


def gen_pqc_keypair(
    raw: Any,
    session: int,
    mechanism: int,
    parameter_set: int,
    public_attrs: Attrs,
    private_attrs: Attrs,
) -> KeyPair:
    """An ML-DSA, ML-KEM or SLH-DSA pair of ``parameter_set``, or of a set that the token has.

    ``_usable_sizes.key_size`` tells which set it is.
    """

    def generate(each: int) -> KeyPair:
        def make(public: Attrs | None, private: Attrs | None) -> KeyPair:
            return recipes.gen_keypair(
                raw,
                session,
                mechanism,
                pub_base=[attr_ulong(CKA_PARAMETER_SET, each)],
                priv_base=[],
                public_attrs=public,
                private_attrs=private,
                pub_skip={CKA_PARAMETER_SET},
            )

        return _in_a_form(mechanism, None, public_attrs, private_attrs, make)

    kind = _PQC_KINDS[int(mechanism)]
    asked = recipes.describe_request(public_attrs, private_attrs)
    discard = discard_with(raw, session)
    return with_usable_size(kind, parameter_set, generate, asked=asked, discard=discard)[1]


def with_usable_curve(
    raw: Any,
    session: int,
    generate: Callable[[bytes], KeyPair],
    asked: object,
    *,
    partner: int = 0,
) -> KeyPair:
    """What ``generate`` gives for the parameters of P-256, or else of P-384 or P-521.

    ``asked`` as in ``with_usable_size``. ``_ec_export.nist_curve`` tells the curve.
    With ``partner``, a key of another pair, it is the curve of that one and no other: the two
    can agree on a secret only then.
    """
    if partner:
        curve = key_size(EC, partner)
        return remember_size(EC, curve, generate(encode_named_curve_parameters(curve)), asked)
    return with_usable_size(
        EC,
        SIZES[EC][0],
        lambda curve: generate(encode_named_curve_parameters(curve)),
        asked=asked,
        discard=discard_with(raw, session),
    )[1]


def gen_nist_keypair(
    raw: Any,
    session: int,
    public_attrs: Attrs | None = None,
    private_attrs: Attrs | None = None,
    *,
    needs: KeyUse | None = None,
    partner: int = 0,
) -> KeyPair:
    """`gen_ec_keypair` on P-256, or on another NIST curve that the token has.

    ``partner`` as in ``with_usable_curve``.
    """

    def generate(curve_oid: bytes) -> KeyPair:
        return gen_ec_keypair(raw, session, curve_oid, public_attrs, private_attrs, needs=needs)

    asked = (needs and needs.name, recipes.describe_request(public_attrs, private_attrs))
    return with_usable_curve(raw, session, generate, asked, partner=partner)


def discard_with(raw: Any, session: int) -> Callable[[KeyPair], None]:
    """The ``discard`` of ``with_usable_size`` for a key pair."""

    def discard(pair: KeyPair) -> None:
        for key in pair:
            recipes.destroy_quietly(raw, session, key)

    return discard


def gen_ec_keypair(
    raw: Any,
    session: int,
    curve_oid: bytes,
    public_attrs: Attrs | None = None,
    private_attrs: Attrs | None = None,
    *,
    needs: KeyUse | None = None,
) -> KeyPair:
    """``recipes.gen_ec_keypair``, and the uses besides ``needs`` may be given up.

    Without ``needs`` it has exactly these uses.
    """

    def send(public: Attrs | None, private: Attrs | None) -> KeyPair:
        return recipes.gen_ec_keypair(
            raw, session, curve_oid, public_attrs=public, private_attrs=private
        )

    def make(public: Attrs | None, private: Attrs | None) -> KeyPair:
        if needs is None:
            return send(public, private)
        return generate_for_use(
            int(CKM_EC_KEY_PAIR_GEN),
            needs,
            {CKA_VERIFY: True, **(public or {})},
            {CKA_SIGN: True, **(private or {})},
            # The recipe asks for signing unless it is told not to.
            lambda one_public, one_private: send(
                {CKA_VERIFY: False, **one_public}, {CKA_SIGN: False, **one_private}
            ),
            lambda: send(public, private),
        )

    return _in_a_form(CKM_EC_KEY_PAIR_GEN, needs, public_attrs, private_attrs, make)
