# example-provider - conformance report

passed unknown (give --results-json)

records, also in brackets below (a test can have several): fail 8 (CRITICAL 4 · HIGH 4) · crash 1 or more · deviations 3 · unclassified 1 (no reason code)

## before you report

A PKCS#11 module runs in-process, inside the calling application's trust boundary, and is generally built assuming the application calls the API as documented. This suite deliberately sends hostile input (oversized lengths, malformed templates, invalid parameters) that a correct caller never sends; a finding from such a probe is, on its own, usually a hardening opportunity rather than an exploitable vulnerability in the in-process model. It becomes security-relevant when the module is exposed across a trust boundary (a remote/network PKCS#11 service, a proxy, or a multi-tenant host), a different threat model. Treat each finding as a lead to assess against your deployment - not as a CVE, and not as something to forward to the module's authors without that assessment.

This report is produced by an automated suite and is not hand-verified: it can both MISS real issues (a probe that does not cover them, or a finding mis-bucketed as a benign deviation - false negatives) and OVER-REPORT (false positives, or harness artifacts that are not module defects). Also, a large number of failures or deviations is usually one underlying behavior repeated across many test vectors, not that many distinct defects - read the per-finding count, the `by param` breakdown, and the reproducer before concluding. Treat every line as a lead to verify against the module's behavior and the PKCS#11 spec; investigate deeper before acting on or forwarding it.

## CRASH (1 record)

[1] tests/test_arithmetic_overflow.py - process crashed with SIGSEGV

## CRITICAL - fail (4 records)

### crypto · accepted_invalid
[2] C_Verify CKM_ECDSA_SHA256 - ECDSA accepts forged signature
  want CKR_SIGNATURE_INVALID · got CKR_OK · PKCS#11 v3.2 §6.8 · tests/test_acvp_ecdsa.py::test_sigver[tc1] (+1 more test) · repro acvp [tc1 tc2]

### crypto · wrong_result
[1] C_Decrypt CKM_RSA_PKCS_OAEP - RSA-OAEP decrypt returns wrong plaintext
  got CKR_OK · PKCS#11 v3.2 §6.7 · tests/test_rsa_decrypt.py::test_wrong_output · repro wycheproof [tc77]

### policy · self_contradiction
[1] C_GetAttributeValue CKM_AES_KEY_GEN - CKA_SENSITIVE key value extractable
  got CKR_OK · PKCS#11 v3.2 §4.9 · tests/test_attr_sensitive.py::test_leak

## HIGH - fail (4 records)

### lifecycle · self_contradiction
[1] C_DestroyObject - object usable after destroy reported success
  got CKR_OK · PKCS#11 v3.2 §5.7 · tests/test_lifecycle.py::test_destroy

### metadata · self_contradiction
[1] C_GetAttributeValue - imported key reports CKA_LOCAL=true and CKA_ALWAYS_SENSITIVE=true
  got CKR_OK · PKCS#11 v3.2 §4.9 · tests/test_attr_invariant.py::test_local_pair

### crypto · oracle
[1] C_Decrypt CKM_RSA_PKCS - distinguishable padding-error oracle (Bleichenbacher)
  PKCS#11 v3.2 §6.7 · (soft-token caveat) · tests/test_rsa_oracle.py::test_padding

### other · unclassified
[1] test_legacy_unmigrated.py - raw pytest.fail with no classification
  -> read the message of the test · tests/test_legacy_unmigrated.py::test_old

## capability gaps

- no advertised-capability gaps observed

## deviations (3 records)

[1] not_operational -> the module advertises it, but it does not work

- 1 x C_Encrypt CKM_AES_GCM: CKR_FUNCTION_FAILED - tests/test_mech_gcm.py::test_encrypt

[1] nonspec_reject -> refused, but with an unexpected return code

- 1 x C_Decrypt CKM_RSA_PKCS: CKR_DEVICE_ERROR - tests/test_ckr_decrypt.py::test_malformed

[1] honest_deviation -> find out if it is intended

- 1 x C_Sign CKM_RSA_PKCS_PSS: CKR_ARGUMENTS_BAD - tests/test_mech_pss.py::test_distinct_hash

## appendix

- compliance: 1 sanctioned refusals (CKR_OPERATION_NOT_VALIDATED)
- 1 failures and deviations without a reason code (unclassified)
- full detail (raw stdout/stderr, full traces, full hex): see <provider>.jsonl
