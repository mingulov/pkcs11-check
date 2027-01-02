"""The key size, curve or parameter set that this token has, for a key that is only a means.

Many tests need some AES key or some RSA key pair, and its size is not what they check. A token
need not have the usual size: a policy may allow AES-256 only, or RSA from 3072 bits, or P-384
only. If such a test asks for one size and gives up, it tests nothing on that token, and a real
fault stays unseen.

So the test names its usual size, and the others are tried after a refusal that may be about the
size. A token that takes the usual size sees the same calls as ever. The range in
C_GetMechanismInfo decides nothing: it is wrong in some modules.

A refusal belongs to the request: the kind of key, its size, and what else was asked for. A
policy may refuse RSA-2048 for signing and allow it for decryption, so one refusal tells nothing
about another request. What is remembered is therefore remembered for that request alone, and no
test depends on what another one asked for before. A probe process gets it from its parent.

A length that a test compares comes from the size of its own key: `rsa_len`, `aes_len` and the
others take the handle, which carries the size (`SizedKey`). A copy gets it with `sized_like`.

A test of one size, of a list of sizes or of a vector is ``exact``: it keeps its size.
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from ctypes import byref, string_at
from typing import Any, NamedTuple, cast

from pkcs11_check.compliance import ComplianceLevel, get_notes, note
from pkcs11_check.raw import recipes
from pkcs11_check.raw.pack import PackedAttribute, attr_ulong, mech_simple, template
from pkcs11_check.raw.rv import (
    ASSUMED_NEW,
    CkrAssertionError,
    expect_rv,
    gives_no_reason,
    note_request,
    refusal_name,
)
from pkcs11_check.raw.rv import Kind as Request
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CKA_VALUE_LEN,
    CKM_AES_KEY_GEN,
    CKM_EC_KEY_PAIR_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256,
    CKM_SHA_1,
    CKP_ML_DSA_44,
    CKP_ML_DSA_65,
    CKP_ML_DSA_87,
    CKP_ML_KEM_512,
    CKP_ML_KEM_768,
    CKP_ML_KEM_1024,
    CKP_SLH_DSA_SHA2_128F,
    CKP_SLH_DSA_SHA2_128S,
    CKP_SLH_DSA_SHAKE_128F,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import _parameter_sets
from pkcs11_check.testcases._import_negotiation import refusal_codes
from pkcs11_check.testcases._key_forms import make_in_a_form
from pkcs11_check.testcases._side_question import note_fault

AES = "AES key"
RSA = "RSA key pair"
EC = "EC key pair"
ML_DSA = "ML-DSA key pair"
ML_KEM = "ML-KEM key pair"
SLH_DSA = "SLH-DSA key pair"
DOMAIN_PARAMETERS = "set of domain parameters"
OAEP = "RSA-OAEP encryption"

#: The sizes of each kind in the order to try, after the one that the test asks for.
SIZES: dict[str, tuple[Any, ...]] = {
    AES: (256, 128, 192),
    RSA: (2048, 3072, 4096),
    EC: ("secp256r1", "secp384r1", "secp521r1"),
    ML_DSA: (CKP_ML_DSA_65, CKP_ML_DSA_44, CKP_ML_DSA_87),
    ML_KEM: (CKP_ML_KEM_768, CKP_ML_KEM_1024, CKP_ML_KEM_512),
    # The fast ones first: the small ones need much more time to sign.
    SLH_DSA: (CKP_SLH_DSA_SHA2_128F, CKP_SLH_DSA_SHAKE_128F, CKP_SLH_DSA_SHA2_128S),
    # The small one first: the time to find a safe prime is random. With 2048 bits it is often a
    # minute and sometimes several, with 1024 bits seconds.
    DOMAIN_PARAMETERS: (1024, 2048),
    # Not a size but the same question: the hash function of the padding (see `_oaep`).
    OAEP: (CKM_SHA_1, CKM_SHA256),
}
#: Bytes of an ML-KEM ciphertext: FIPS 203, table 3.
ML_KEM_CIPHERTEXT = {
    int(CKP_ML_KEM_512): 768,
    int(CKP_ML_KEM_768): 1088,
    int(CKP_ML_KEM_1024): 1568,
}

#: Answers that can mean: not this size. The generator has no better code for some of them, and
#: some modules say only that a lower layer failed. An error of the device is no such answer.
SIZE_REFUSED_RVS: tuple[int, ...] = refusal_codes(
    CKR_KEY_SIZE_RANGE,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_ARGUMENTS_BAD,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_FUNCTION_FAILED,
)


class _Refused(NamedTuple):
    """The answer to a size, and the requests that no earlier file may have had accepted."""

    rv: int
    unless_before: tuple[Request, ...] = ()


#: What tells one request from another, apart from the size: the kind of key and `_digest`.
type _Asked = tuple[str, str]

#: The sizes that worked for a request.
_taken: dict[_Asked, set[Any]] = {}
#: The sizes that were refused for a request that then worked with another size.
_refused: dict[_Asked, dict[Any, _Refused]] = {}
#: Requests that were refused with every size, with the usual one.
_refused_with_all: set[tuple[_Asked, Any]] = set()

#: Printed by a probe process that found a size, followed by what its parent has to know.
PROBE_PREFIX = "USABLE_SIZE:"
_in_a_probe = False


def reset_usable_sizes() -> None:
    """Test hook: forget what was learned about the module."""
    global _in_a_probe
    _taken.clear()
    _refused.clear()
    _refused_with_all.clear()
    _in_a_probe = False


def _digest(asked: object) -> str:
    """A name of a request that a probe process gives to the same one."""
    return hashlib.sha256(repr(asked).encode()).hexdigest()[:16]


class SizedKey(int):
    """The handle of a key together with the size that the token was asked for.

    The size goes with the handle and is not looked up by its number: a module gives the number
    of a destroyed key to another one.
    """

    kind: str
    size: Any

    def __new__(cls, handle: int, kind: str, size: Any) -> SizedKey:
        key = super().__new__(cls, handle)
        key.kind, key.size = kind, size
        return key

    def __getnewargs__(self) -> Any:
        """What a copy is made from. The record of a finding is copied when it is written."""
        return int(self), self.kind, self.size


def sized[Made](kind: str, size: Any, made: Made) -> Made:
    """``made``, a handle or a pair of them, as keys of ``size``.

    For a key of known material. A key that `with_usable_size` made has its size already.
    """
    if isinstance(made, tuple):
        return cast(Made, tuple(sized(kind, size, key) for key in made))
    return cast(Made, SizedKey(made, kind, size)) if isinstance(made, int) else made


def sized_like(source: int, key: int) -> int:
    """``key``, a copy of ``source`` or its value unwrapped again, as a key of the same size."""
    assert isinstance(source, SizedKey), "the test does not know the size of the first key"
    return SizedKey(key, source.kind, source.size)


def key_size(kind: str, key: int) -> Any:
    """The size of ``key``, one of the two for a pair.

    It is the size that the token was asked for, so a key of another size is still found. A key
    of which nobody said the size is an error of the test: see `sized` and `sized_like`.
    """
    assert isinstance(key, SizedKey) and key.kind == kind, f"the size of this {kind} is not known"
    return key.size


def ml_kem_ciphertext_len(key: int) -> int:
    """Bytes of a ciphertext for ``key``, a public or private key."""
    return ML_KEM_CIPHERTEXT[int(key_size(ML_KEM, key))]


def aes_len(key: int) -> int:
    """Bytes of the value of ``key``."""
    return int(key_size(AES, key)) // 8


def rsa_len(key: int) -> int:
    """Bytes of the modulus of ``key`` and of its signatures."""
    return int(key_size(RSA, key)) // 8


def remember_size[Made](kind: str, size: Any, made: Made, asked: object) -> Made:
    """The token made ``made`` of ``size`` when it was asked for ``asked``. Returns it `sized`."""
    request = kind, _digest(asked)
    _taken.setdefault(request, set()).add(size)
    _refused.get(request, {}).pop(size, None)
    return made if kind == OAEP else sized(kind, size, made)


def expected_size[Size](kind: str, usual: Size, asked: object) -> Size:
    """The size that `with_usable_size` starts with for this request."""
    size: Size = _order((kind, _digest(asked)), usual)[0]
    return size


def _order(request: _Asked, usual: Any) -> list[Any]:
    refused = _refused.get(request, {})
    left = [size for size in dict.fromkeys((usual, *SIZES[request[0]])) if size not in refused]
    return left[:1] if (request, usual) in _refused_with_all else left


def with_usable_size[Size, Made](
    kind: str,
    usual: Size,
    make: Callable[[Size], Made],
    *,
    asked: object,
    discard: Callable[[Made], object] = lambda _made: None,
    confirm: bool = True,
) -> tuple[Size, Made]:
    """What ``make`` gives for ``usual``, or else for the first size that the token takes.

    ``asked`` tells one request from another, apart from the size: its attributes, or a name for
    them. A refusal counts for the same request only. If no size
    works, the first refusal is raised, as without this function. So is an error without a
    reason that does not come back: it was a fault and no answer to the size. ``discard`` gets
    what was made for nothing then. Without ``confirm`` nobody asks whether it comes back: a
    started operation, for example, would be in the way.
    """
    request = kind, _digest(asked)
    refusals: list[tuple[Size, CkrAssertionError]] = []
    for size in _order(request, usual):
        try:
            made = make(size)
        except CkrAssertionError as exc:
            if exc.rv not in SIZE_REFUSED_RVS or exc.contradicts:
                raise
            refusals.append((size, exc))
            if size in _taken.get(request, ()):
                break  # it took this very request before, so the size is not the reason
            continue
        made = remember_size(kind, size, made, asked)
        for other, refusal in refusals:
            ask_again = confirm and gives_no_reason(refusal.rv)
            if ask_again and (again := _made_now(make, other)) is not None:
                discard(made)
                discard(again[0])
                raise refusal
            # To read it is to rely on it: an earlier file may have got that size.
            _ = refusal.accepted_before
            unless = (*refusal.unless_before, *refusal.unless_contradicts)
            answer = _Refused(int(refusal.rv), unless)
            _refused.setdefault(request, {})[other] = answer
        if size != usual:
            _say_so(request, usual, size, new=bool(refusals))
        return size, made
    _refused_with_all.add((request, usual))
    _parameter_sets.note_none_works(refusals[0][1])
    raise refusals[0][1]


def ask_with_usable_size[Size, Made](
    kind: str,
    usual: Size,
    ask: Callable[[Size], tuple[int, Made]],
    *,
    asked: object,
    discard: Callable[[Made], object] = lambda _made: None,
) -> tuple[int, Made | None]:
    """The same for a caller that judges the answer: ``ask`` and this return it and what it made."""

    def make(size: Size) -> Made:
        rv, made = ask(size)
        expect_rv(rv, CKR_OK, operation="C_GenerateKeyPair" if kind != AES else "C_GenerateKey")
        return made

    try:
        return int(CKR_OK), with_usable_size(kind, usual, make, asked=asked, discard=discard)[1]
    except CkrAssertionError as exc:
        return int(exc.rv), None


def gen_aes_key(
    raw: Any,
    sh: int,
    bits: int = 256,
    attrs: Mapping[Any, Any] | None = None,
    mechanism: int = CKM_AES_KEY_GEN,
) -> int:
    """``recipes.gen_aes_key`` for a key of ``bits`` bits, or of a size that the token has.

    It has a label if the module makes no key without one, and more if the test has the mark
    ``key_is_a_means``: see ``_key_forms``.
    """
    given = attrs or {}

    def generate(size: int) -> int:
        def make(more: Mapping[Any, Any]) -> int:
            wanted = {**given, **more} if more else attrs
            return recipes.gen_aes_key(raw, sh, size, wanted, mechanism)

        return make_in_a_form(make, given, mechanism=mechanism)

    if mechanism != CKM_AES_KEY_GEN or bits not in SIZES[AES]:
        return sized(AES, bits, generate(bits))
    return with_usable_size(
        AES,
        bits,
        generate,
        asked=recipes.describe_request(attrs),
        discard=lambda key: recipes.destroy_quietly(raw, sh, key),
    )[1]


def ask_for_aes_key(raw: Any, sh: int, bits: int, *attributes: PackedAttribute) -> tuple[int, int]:
    """C_GenerateKey with ``attributes`` and the length: its answer and the handle.

    For a caller that judges the answer, or that has attributes which no recipe can pack.
    """

    def ask(size: int) -> tuple[int, int]:
        tmpl = template(attr_ulong(CKA_VALUE_LEN, size // 8), *attributes)
        key = CK_OBJECT_HANDLE(0)
        mech = mech_simple(CKM_AES_KEY_GEN)
        rv = raw.C_GenerateKey(sh, mech.byref(), tmpl.ptr, tmpl.count, byref(key))
        return int(rv), int(key.value)

    given = [each.attribute for each in attributes]
    rv, made = ask_with_usable_size(
        AES,
        bits,
        ask,
        asked=tuple((int(each.type), string_at(each.pValue, each.ulValueLen)) for each in given),
        discard=lambda key: recipes.destroy_quietly(raw, sh, key or 0),
    )
    return rv, made or 0


def _made_now[Size, Made](make: Callable[[Size], Made], size: Size) -> tuple[Made] | None:
    """What ``make`` gives at the second attempt, or None if it is refused again."""
    try:
        return (make(size),)
    except CkrAssertionError as exc:
        if exc.rv not in SIZE_REFUSED_RVS:
            raise
        return None


def _words(kind: str, size: Any) -> str:
    if kind in (AES, RSA, DOMAIN_PARAMETERS):
        return f"{size} bits"
    named = next((each for each in SIZES[kind] if each == size), size)
    return str(getattr(named, "name", named)).removeprefix("CKP_")


def _say_so(request: _Asked, usual: Any, size: Any, *, new: bool) -> None:
    kind, digest = request
    refused = _refused[request]
    if not new:
        note_request(ASSUMED_NEW, *refused[usual].unless_before)
    if _in_a_probe:
        answers = [[each, answer.rv] for each, answer in refused.items()]
        found = {"kind": kind, "asked": digest, "usual": usual, "size": size, "refused": answers}
        # One write, so that two threads of a probe do not mix their lines.
        sys.stdout.write(f"{PROBE_PREFIX}{json.dumps(found)}\n")
        sys.stdout.flush()
    article = "a" if kind == DOMAIN_PARAMETERS else "an"
    text = (
        f"The token refused this request for {article} {kind} with {_words(kind, usual)} "
        f"({refusal_name(refused[usual].rv)}), and this test does not need that size: "
        f"it used {_words(kind, size)}"
    )
    if all(each.description != text for each in get_notes()):
        note(text, ComplianceLevel.STANDARD)


def sizes_for_a_probe() -> list[dict[str, Any]]:
    """What a probe process cannot know yet: each request that needed another size."""
    return [
        {
            "kind": kind,
            "asked": digest,
            "taken": sorted(_taken.get((kind, digest), ()), key=str),
            "refused": [[size, answer.rv] for size, answer in refused.items()],
        }
        for (kind, digest), refused in _refused.items()
        if refused
    ]


def start_probe_with(given: Sequence[Mapping[str, Any]] | None) -> None:
    """In a probe process: start with ``given``, and tell the parent what is found."""
    global _in_a_probe
    _in_a_probe = True
    for known in given or ():
        request = known["kind"], known["asked"]
        _taken[request] = set(known["taken"])
        _refused[request] = {size: _Refused(rv) for size, rv in known["refused"]}


def take_sizes_of_probe(stdout: str) -> str:
    """Remember and note what a probe process used. Returns its output without those lines."""
    kept = []
    for line in stdout.splitlines(keepends=True):
        if not line.startswith(PROBE_PREFIX):
            kept.append(line)
            continue
        found = json.loads(line.removeprefix(PROBE_PREFIX))
        request, usual, size = (found["kind"], found["asked"]), found["usual"], found["size"]
        known = _refused.setdefault(request, {})
        new = usual not in known
        for refused, rv in found["refused"]:
            known.setdefault(refused, _Refused(rv))
        _taken.setdefault(request, set()).add(size)
        _say_so(request, usual, size, new=new)
    return "".join(kept)


#: The generator of a kind of key, and the unit of its range: the bits of a size.
_GENERATORS: dict[str, tuple[int, Callable[[Any], int]]] = {
    AES: (CKM_AES_KEY_GEN, int),
    RSA: (CKM_RSA_PKCS_KEY_PAIR_GEN, int),
    EC: (CKM_EC_KEY_PAIR_GEN, lambda curve: int(curve[4:7])),
}


def normal_size(rs: Any, kind: str, usual: Any = None) -> Any:
    """A size of AES, RSA or EC keys for a request that cannot be tried with one after the other.

    That is the ``usual`` one if the token made such a key before, whatever it was for, or else
    another one that it made after it refused the usual one. If it was not asked yet, it is the
    first one in the range of the generator. Some modules give the range in bits and some in bytes.
    """
    usual = SIZES[kind][0] if usual is None else usual
    taken = {size for (each, _), sizes in _taken.items() if each == kind for size in sizes}
    refused = any(usual in sizes for (each, _), sizes in _refused.items() if each == kind)
    if usual in taken:
        return usual
    if refused and taken:
        return next(size for size in (*SIZES[kind], *taken) if size in taken)
    keygen, bits = _GENERATORS[kind]
    try:
        info = recipes.get_mechanism_info(rs.raw, rs.slot_id, keygen)
    # audit-ok: only chooses a size; the key generation is judged
    except (AttributeError, CkrAssertionError, NotImplementedError) as exc:
        note_fault(getattr(exc, "rv", None), "C_GetMechanismInfo", "which key sizes it offers")
        return usual
    sizes = dict.fromkeys((usual, *SIZES[kind], *((1024,) if kind == RSA else ())))
    for unit in (1, 8):
        for size in sizes:
            if info["min_key_size"] * unit <= bits(size) <= info["max_key_size"] * unit:
                return size
    return usual
