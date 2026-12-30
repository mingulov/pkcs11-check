"""pytest marker definitions for pkcs11-check."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MarkerDef:
    """A pytest marker registered by pkcs11-check."""

    name: str
    description: str


MARKER_DEFINITIONS: list[MarkerDef] = [
    MarkerDef("access", "Attribute enforcement, session type, and access-control tests"),
    MarkerDef(
        "allocation_amplifying",
        "deliberately extreme input that can amplify provider allocation",
    ),
    MarkerDef("acvp", "NIST ACVP known-answer test vector"),
    MarkerDef("benchmark", "Performance benchmark test"),
    MarkerDef("boundary", "Boundary-condition test"),
    MarkerDef("cctv", "CCTV (C2SP) edge-case test vector"),
    MarkerDef("crossverify", "Cross-verification test against an independent implementation"),
    MarkerDef("destructive", "Test changes PINs or stored token state (requires --destructive)"),
    MarkerDef("differential", "Cross-backend differential test"),
    MarkerDef("encrypt", "Encryption and decryption mechanism test"),
    MarkerDef("fault", "Fault-injection or crash-survival test"),
    MarkerDef(
        "fips",
        "Validation objects and session validation flags; no statement about an approval or a mode",
    ),
    MarkerDef("fips186_4_legacy", "ACVP RSA vectors made for FIPS 186-2 or 186-4"),
    MarkerDef("full", "Full correctness profile"),
    MarkerDef("fuzz", "Fuzz or property-based test"),
    MarkerDef(
        "hardware", "Candidate for isolated hardware tests, not authorization for shared tokens"
    ),
    MarkerDef("hardware_only", "Requires real hardware or a hardware-specific feature"),
    MarkerDef(
        "independent_vector",
        "One independent known answer per explicit vec_id; allow planned partitioning",
    ),
    MarkerDef("interop", "Interoperability or malformed-input corpus test"),
    MarkerDef("kat", "Known-answer test vector"),
    MarkerDef(
        "key_is_a_means",
        "The keys are only a means: a module without session objects may make them on the token",
    ),
    MarkerDef("keymgmt", "Key management test"),
    MarkerDef("lab", "Lab profile including expensive or invasive tests"),
    MarkerDef(
        "login_state",
        "What the module does before, at and after a login: never skipped for a missing PIN",
    ),
    MarkerDef("mechflags", "Mechanism flags validation test"),
    MarkerDef("metamorphic", "Metamorphic relation test"),
    MarkerDef(
        "module_session_fast",
        "Skip steady-state shared-session health checks for vector-style tests",
    ),
    MarkerDef("multipart", "Historical multipart family, including one-shot controls"),
    MarkerDef("multipart_control", "One-shot controls in the historical multipart family"),
    MarkerDef("multipart_candidate", "Classic Update/Final candidates, not proof of execution"),
    MarkerDef("operation_state", "C_GetOperationState / C_SetOperationState test"),
    MarkerDef("pqc", "Post-quantum cryptography test"),
    MarkerDef("nonce_quality", "ECDSA/DSA nonce quality or reuse analysis"),
    MarkerDef("padding_oracle", "Padding-oracle detection test"),
    MarkerDef("protocol", "Protocol integration test"),
    MarkerDef("regressions", "Regression test for a known issue or CVE"),
    MarkerDef("search", "Object search and enumeration test"),
    MarkerDef("security", "Security attack-vector test"),
    MarkerDef("sign", "Signing or signature-verification mechanism test"),
    MarkerDef("smoke", "Quick smoke profile"),
    MarkerDef("slow", "Long-running test"),
    MarkerDef(
        "split_vectors",
        "Allow planned partitioning of exact vec_id cases; stream= names the vec key whose "
        "equal values stay together",
    ),
    MarkerDef("needs_mechanism", "Test needs a specific PKCS#11 mechanism"),
    MarkerDef("needs_function", "Test needs a specific PKCS#11 C_* function to be present"),
    MarkerDef("stateful", "State-machine or stateful property test"),
    MarkerDef("stress", "Concurrency, resource, or longevity stress test"),
    MarkerDef("subprocess", "Test always runs in isolated subprocess (crash-prone operations)"),
    MarkerDef("subprocess_per_test", "Each test in file runs in its own subprocess"),
    MarkerDef("surface_audit", "API surface audit or hidden-capability probe"),
    MarkerDef("thread_safe", "Test requires --thread-safe (concurrent same-session ops)"),
    MarkerDef("timing", "Timing side-channel or timing-behavior test"),
    MarkerDef("v30", "PKCS#11 v3.0-specific test"),
    MarkerDef("v32", "PKCS#11 v3.2-specific test"),
    MarkerDef("vendor", "Vendor-specific extension or mechanism test"),
    MarkerDef("cert", "X.509 certificate operation test"),
    MarkerDef("object", "Generic PKCS#11 object operation test"),
    MarkerDef("compliance", "PKCS#11 standard or profile compliance verification"),
    MarkerDef("wycheproof", "Wycheproof edge-case vector test"),
    MarkerDef("mechanism_coverage", "Mechanism-driven parametrized test"),
    MarkerDef("negative", "Negative test (wrong key type, invalid params, missing perms)"),
    MarkerDef("lifecycle", "Composite multi-step workflow test"),
    MarkerDef("keygen", "Key generation test"),
    MarkerDef("wrap", "Key wrap/unwrap test"),
    MarkerDef("derive", "Key derivation test"),
    MarkerDef("kem", "Key encapsulation/decapsulation test"),
    MarkerDef("sign_recover", "Sign-recover/verify-recover test"),
    MarkerDef("message_based", "v3.0 message-based operation test"),
    MarkerDef("state_machine", "Operation state machine violation test"),
    MarkerDef("flag_validation", "CKF_* flag correctness test"),
    MarkerDef("digest", "Digest/hash mechanism test"),
    MarkerDef("provisioning", "Key-provisioning (C_CreateObject / unwrap injection) test"),
]
