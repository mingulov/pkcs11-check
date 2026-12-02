# Quality checks (QC) register

The QC system is the durable namespace for pkcs11-check's provider-behavior
claim families. Each `QC#` code names one family of production legs
(`src/pkcs11_check/testcases/`) plus its fake-driven meta-test contracts
(`tests/*_contract.py`). QC codes are permanent: unlike internal review
codes, they MUST NOT be renamed (see the naming rule in `AGENTS.md`).

This register is compiled from the module headers and section markers in
the tree. Every code below links the public framework issue that owns it
(all links verified against `github.com/mingulov/pkcs11-check`); dotted
sub-items (`#52.6`) are checklist items inside those issues, cited exactly
as written in the headers. Bare codes (`QC3`, `QC6`, ...) are family
parents grouping their lettered children.

## QC1 - sealed material reads ([#54](https://github.com/mingulov/pkcs11-check/issues/54))

- **QC1** (`#54.1`): protected-component read matrix. Every sealed member
  is unavailable via `C_GetAttributeValue` (`CK_UNAVAILABLE_INFORMATION`,
  both 64- and 32-bit spellings) with sentinel-intact buffers; unsealed
  members read back. RSA six-component set (`CKA_PUBLIC_EXPONENT` stays
  public), EC/DH `CKA_VALUE`, ML-DSA/ML-KEM seed plus value, SLH-DSA
  value only. Production: `testcases/test_sensitivity.py`. Contracts:
  `tests/test_protected_component_contract.py`.
- **QC1b** (`#54.2`): find-by-sealed-component probes. Production:
  `testcases/test_sensitivity.py`.
- **QC1d** (under `#54.1`): alternate-material second key imported for
  the differential read matrix (`p11chk-qc1d-*` labels). Production:
  `testcases/test_sensitivity.py`.

## QC2 - KDF protection inheritance ([#52](https://github.com/mingulov/pkcs11-check/issues/52), normative part of [#54](https://github.com/mingulov/pkcs11-check/issues/54) `.3`)

- **QC2** (`#52.2`): §6.43 byte-operation inheritance. Downgrade
  requests refuse with `CKR_TEMPLATE_INCONSISTENT` and create no object;
  two-key history/protection derives from BOTH sources via the
  mechanism's own rule; short-child and HKDF scope legs included.
  Production: `testcases/test_misc_kdf.py`. Contracts:
  `tests/test_byte_kdf_protection_contract.py`.

## QC3 - copy/set mutability ([#55](https://github.com/mingulov/pkcs11-check/issues/55))

- **QC3**: family. Per-attribute table (forbidden / tightening-only /
  allowed, each with a normative citation) in
  `testcases/_copy_mutability.py`; every verdict cites its own row.
  Contracts: `tests/test_copy_attribute_contract.py`.
- **QC3a**: copy with a different `CKA_VALUE` refuses cleanly, else the
  copy is read back AND independently used (must behave as the ORIGINAL
  material); class/type overrides likewise. Unchanged-value and empty
  templates are compatibility observations. Production:
  `testcases/test_keymgmt.py`.
- **QC3b**: table-driven forbidden rows attempted via Copy and via Set;
  clean refusal passes, ignored input xfails, actual forbidden mutation
  fails proved by an independent functional leg. Includes the
  private-exponent verify legs (readback by integer identity).
  Production: `testcases/security/test_api_security.py`.
- **QC3c**: `CKA_EXTRACTABLE` default through copy: a false-claiming
  source requires the copy to preserve non-extractability, with a
  passing extractable wrap control in the same run. Production:
  `testcases/security/test_tookan.py`.
- **QC3-local**: NOT a family - file-local RSA setup helpers inside
  `testcases/security/test_api_security.py` used by the QC3 legs.

## QC4 - policy effect and malformed objects ([#56](https://github.com/mingulov/pkcs11-check/issues/56))

- **QC4**: family. Tables and shared legs in
  `testcases/ckr/_object_policy.py`. Contracts:
  `tests/test_object_policy_effect_contract.py`.
- **QC4a**: `CKA_ALLOWED_MECHANISMS` per-function constrained key
  (derive → base key, wrap → wrapping key, unwrap → unwrapping key,
  encapsulate → public key, decapsulate → private key). Included legs
  complete with an independently verified effect; excluded legs refuse
  with the policy singleton. Production: `ckr/test_ckr_object.py`,
  `ckr/test_ckr_kem.py`.
- **QC4b**: Create/Unwrap/Generate × RSA/EC/offered-PQC malformed
  class/type matrix. Rejection proves zero inventory delta; acceptance
  inspects the readback identity and uses the material; FAIL only on a
  proved contradiction. Production: `ckr/test_ckr_object.py`.
- **QC4c**: one QC4b RSA malformation re-attempted per node; admitted
  keys run the RSA-sign path with independent local verification.
  Production: `ckr/test_ckr_wrong_key_type_hardening.py`.

## QC5 - signature width and subgroup order ([#57](https://github.com/mingulov/pkcs11-check/issues/57))

- **QC5**: family (Task 14 legs W1/W2/W3). Contracts:
  `tests/test_signature_width_contract.py`.
- **QC5a** (W1): ECDSA overlong zero-padded halves (1/2/100 bytes per
  half, `LEN_RANGE` expectation); Verify permits shorter even
  encodings, Sign must return exactly `2*nLen`.
- **QC5b** (W2): even padded-half DSA in the ordinary profile via a
  bounded fixed-vector fixture (RFC 6979 A.2.2 DSA-2048).
- **QC5c** (W3): trusted subgroup orders stored separately from field
  sizes (SEC 2 citations), `ceil(order.bit_length()/8)` crosscheck,
  independent ECDSA verification. Production legs also in
  `testcases/test_ec_curves.py`.

## QC6 - search and compare truthfulness ([#58](https://github.com/mingulov/pkcs11-check/issues/58))

- **QC6**: family.
- **QC6a** (`#58.1/.2`): exact public-value search. One paging
  `C_FindObjects` loop (pages to the terminating empty page),
  count-vs-capacity validation, always finalized; verdicts recorded
  first, then the strongest record raised. Helper:
  `testcases/_exact_search.py`.
- **QC6b** (`#58.3`): DH public-value empty/restated compare;
  `C_CopyObject` compares against read-back values, never stored
  encodings. Production: `testcases/test_dh_key_agreement.py`.
- **QC6c** (`#58.4`): search-lifecycle oracles - stale handles
  after close, active-search invalidation across
  `C_CloseSession`/`C_CloseAllSessions`, handle-reuse temporal
  identity. Production: `testcases/test_session_edge_cases.py`.
  Contracts: `tests/test_search_lifecycle_contract.py`.

## QC7 - attribute truthfulness ([#59](https://github.com/mingulov/pkcs11-check/issues/59))

- **QC7**: family.
- **QC7a** (`#59.1`): attribute value encodings (DER containers
  vs raw values). Contracts:
  `tests/test_attribute_encoding_contract.py`.
- **QC7b** (`#59.2/.3`): modulus bits (missing reports, accepted
  caller-supplied values). Contracts:
  `tests/test_attribute_encoding_contract.py`.
- **QC7c** (`#59.4`): caller-supplied `CKA_UNIQUE_ID` is forbidden -
  rejected on `C_CreateObject`; reads fail
  `CKR_ATTRIBUTE_READ_ONLY`. Skips below cryptokiVersion 3.0.
  Production: `testcases/test_object_identity.py`. Contracts:
  `tests/test_object_identity_contract.py`.
- **QC7d** (`#59.5`): omitted-flag defaults plus the raw `CK_BBOOL`
  reader. Contracts:
  `tests/test_attribute_encoding_contract.py`.

## QC8 - wrap/KEM handles and derived formats ([#61](https://github.com/mingulov/pkcs11-check/issues/61))

- **QC8a** (`#61.1`): wrap/KEM handle roles. Contracts:
  `tests/test_wrap_kem_handle_contract.py`.
- **QC8b** (`#61.2`): unwrap defaults (incl. `CKA_EXTRACTABLE`).
  Contracts: `tests/test_wrap_kem_handle_contract.py`.
- **QC8c** (`#61.3`): DES-family parity on byte/digest derives.
  Contracts: `tests/test_derived_key_format_contract.py`.

## QC9 - agreement peers and logout ([#52](https://github.com/mingulov/pkcs11-check/issues/52))

- **QC9**: family.
- **QC9a** (`#52.1`): DH peer encoding matrix (ordinary /
  leading-zero-equivalent / full-width, fixed exponent, independent
  `pow()` oracle) plus the malformed slice. Production:
  `testcases/test_dh_key_agreement.py` (`TestDHPeerEncoding`).
  Contracts: `tests/test_dh_peer_encoding_contract.py`.
- **QC9b** (`#52.3`): logout object lifetime - surviving explicitly
  private session objects FAIL; public-session objects remain,
  private-token objects persist and are reacquirable; logout on one
  token leaves another token's login usable. Production:
  `testcases/test_session_state_machine.py`. Contracts:
  `tests/test_logout_object_lifetime_contract.py`.

## QC10 - auth-scoped creation ([#52](https://github.com/mingulov/pkcs11-check/issues/52))

- **QC10**: family.
- **QC10a** (`#52.4`): SO private-creation negatives (Create/Copy/
  Generate/Derive/Unwrap refuse `CKR_USER_NOT_LOGGED_IN` with zero
  inventory delta) with SO public-object and USER private-object
  controls, plus credential scoping via `C_GetSessionInfo`. Includes
  the QC10a unwrap-setup sequence characterization pins. Production:
  `testcases/security/test_public_session_private_creation.py`.
  Contracts: `tests/test_so_private_creation_contract.py`,
  `tests/test_unwrap_setup_pins.py`.
- **QC10b** (`#52.5`): context-auth (always-authenticate) grant
  transitions - terminal consumption succeeds, stale/cross-session/
  second-use grants reject, length queries and multipart Update
  preserve. Production: `testcases/test_always_authenticate.py`.
  Contracts: `tests/test_context_auth_transition_contract.py`.

## QC11 - sacrificial-token administration ([#52](https://github.com/mingulov/pkcs11-check/issues/52) `.6`-`.8`)

- **QC11**: family. Destructive administration runs ONLY on
  sacrificial tokens behind an explicit capability plus the
  `destructive` marker (Invariant I3: the configured PIN is never
  read, embedded, or forwarded). Child probes in
  `testcases/_probes/token_admin.py`, capability/mint/reset in
  `testcases/_throwaway_token.py`. Contracts:
  `tests/test_token_admin_contract.py`.
- **QC11a** (`#52.6`): retry-countdown/lockout burn. Production:
  `testcases/test_pin.py`.
- **QC11b** (`#52.7`): declared-vs-enforced session limits plus
  sacrificial PIN-length legs. Production:
  `testcases/test_session_exhaustion.py`.
- **QC11c** (`#52.8`): provisioning journey (InitToken → SO →
  InitPIN → USER → SetPIN → restart → verify) and reset semantics
  (fresh InitToken destroys exactly the resettable data). Production:
  `testcases/test_so_pin.py`, `ckr/test_ckr_destructive.py`.

## QC12 - recovery composition ([#54](https://github.com/mingulov/pkcs11-check/issues/54))

- **QC12b** (`#54.3`, the recovery half; Task 23): composed 1-byte
  recovery must fail or be refused. Production:
  `testcases/test_misc_kdf.py`. (No `QC12a` exists in-tree.)
